package rpc

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/operation"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/hacrubin/hacbox/core-shared/subscription"
)

// Keep the preview an error internally. Scheduled and batch refreshes must
// never interpret an uncommitted group as a successful refresh.
type subscriptionReview struct {
	firstBlock string
	previewID  string
	blocked    bool
	warnings   []string
}

func (r *subscriptionReview) Error() string {
	if r.blocked {
		return "subscription conversion would change policy behavior"
	}
	return "subscription conversion requires confirmation"
}

type subscriptionConfirmation struct {
	Warnings    []string `json:"confirmedWarnings"`
	PreviewID   string   `json:"confirmedPreviewId"`
	interactive bool
	preview     *subscriptionPreview
}

// Request tokens are local to this daemon process. Only the approval digest
// is persisted in the local store, never the body or a reusable request token.
var subscriptionPreviewKey = []byte(rand.Text())

func (s *Server) reviewSubscription(group model.ProxyGroup, raw string, bundle *subscription.ParsedBundle, confirmation subscriptionConfirmation) (string, error) {
	if bundle.BlocksFullImport {
		return "", &subscriptionReview{blocked: true, warnings: bundle.Warnings, firstBlock: bundle.FirstBlockingWarning}
	}
	requested := confirmation.PreviewID != "" || len(confirmation.Warnings) != 0
	if len(bundle.Warnings) == 0 && !requested {
		return "", nil
	}
	// Include the expanded providers as well as the original document. A
	// second fetch can return new nodes without changing the parent text.
	hash := sha256.New()
	if err := json.NewEncoder(hash).Encode([]any{group.SubscriptionUrl, group.UserAgent, group.ImportMode, raw, bundle.Proxies, bundle.Warnings}); err != nil {
		return "", err
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if !requested && group.ID > 0 && s.store.AcceptedSubscription(group.ID) == digest {
		return digest, nil
	}
	token := hmac.New(sha256.New, subscriptionPreviewKey)
	if err := json.NewEncoder(token).Encode([]any{digest, group.ID, group.Type, group.Name, group.ProxyOnly, group.AutoUpdate, group.AutoUpdateIntervalHr}); err != nil {
		return "", err
	}
	previewID := hex.EncodeToString(token.Sum(nil))
	warnings := bundle.Warnings
	if len(warnings) == 0 {
		warnings = []string{"订阅内容已变化，新内容没有兼容性警告，请重新确认。"}
		digest = ""
	}
	if pending := confirmation.preview; pending != nil {
		pending.id = rand.Text()
		pending.bundle = bundle
		pending.approval = digest
		pending.warnings = slices.Clone(warnings)
		s.keepSubscriptionPreview(pending)
		return "", &subscriptionReview{previewID: pending.id, warnings: warnings}
	}
	if confirmation.PreviewID != previewID || !slices.Equal(warnings, confirmation.Warnings) {
		return "", &subscriptionReview{previewID: previewID, warnings: warnings}
	}
	return digest, nil
}

type providerFailure struct{ warnings []string }

func (e *providerFailure) Error() string {
	return "proxy-provider fetch failed; existing nodes preserved"
}

func subscriptionReply(result any, err error) (any, error) {
	var review *subscriptionReview
	if errors.As(err, &review) {
		decision := "confirm"
		if review.blocked {
			decision = "nodesOnly"
		}
		return map[string]any{"conversion": decision, "firstBlock": review.firstBlock, "warnings": review.warnings, "blocked": review.blocked, "needsConfirmation": !review.blocked, "previewId": review.previewID}, nil
	}
	var issue parser.ImportIssue
	if errors.As(err, &issue) {
		return nil, issue
	}
	// The underlying errors can include a full subscription URL or server
	// response. Only fixed labels may be shown or logged by the desktop.
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, store.ErrStagedRevisionConflict):
		return nil, err
	case errors.Is(err, engine.ErrSubscriptionProxy), errors.Is(err, engine.ErrEgressUnavailable):
		return nil, errors.New("subscription_proxy_unavailable")
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, engine.ErrEgressTimeout):
		return nil, errors.New("subscription_timeout")
	case errors.Is(err, parser.ErrSubscriptionDownload):
		return nil, errors.New("subscription_download_failed")
	}
	if errors.Is(err, errAlreadyRefreshing) {
		return nil, errors.New("subscription_busy")
	}
	if err != nil && strings.Contains(err.Error(), "subscription_policy_conflict") {
		return nil, errors.New("subscription_policy_conflict")
	}
	if err != nil {
		for _, label := range []string{
			"mac_keychain_unavailable", "mac_keychain_missing", "mac_state_invalid", "mac_state_busy", "mac_state_write_failed",
			"mac_proxy_restore_failed", "mac_proxy_recovery_pending", "mac_tun_authorization_required",
			"failed to reload running core", "existing configuration preserved", "existing nodes preserved",
			"no valid proxy nodes", "context deadline exceeded", "timeout",
		} {
			if strings.Contains(err.Error(), label) {
				switch label {
				case "failed to reload running core":
					return nil, errors.New("subscription_reload_failed")
				case "existing configuration preserved", "existing nodes preserved":
					return nil, errors.New("subscription_preserved")
				case "no valid proxy nodes":
					return nil, errors.New("subscription_empty")
				case "context deadline exceeded", "timeout":
					return nil, errors.New("subscription_timeout")
				}
				return nil, errors.New(label)
			}
		}
		return nil, errors.New("subscription_invalid")
	}
	if applied, ok := result.(map[string]any); ok {
		applied["conversion"] = "compatible"
	}
	return result, err
}

var errAlreadyRefreshing = errors.New("subscription is already refreshing")

type refreshGroupResult struct {
	GroupID    int64    `json:"groupId"`
	Status     string   `json:"status"`
	Count      int      `json:"count,omitempty"`
	ReasonCode string   `json:"reasonCode,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
}

func failedRefresh(id int64, err error) refreshGroupResult {
	result := refreshGroupResult{GroupID: id, Status: "failed", ReasonCode: "failed", Reason: "下载、解析或应用订阅失败"}
	var review *subscriptionReview
	var provider *providerFailure
	switch {
	case errors.Is(err, engine.ErrSubscriptionProxy), errors.Is(err, engine.ErrEgressUnavailable):
		result.ReasonCode, result.Reason = "proxy", "代理未就绪，请先连接可用节点"
	case errors.Is(err, parser.ErrSubscriptionDownload):
		result.ReasonCode, result.Reason = "download", "下载失败，请检查订阅服务和网络"
	case errors.As(err, &provider):
		result.Reason = "提供方加载失败，已保留原配置，请稍后重试"
		result.Warnings = provider.warnings
	case errors.Is(err, errAlreadyRefreshing):
		result.ReasonCode, result.Reason = "busy", "已有刷新任务在进行，请稍后重试"
	case errors.As(err, &review):
		result.Warnings = review.warnings
		if review.blocked {
			result.ReasonCode, result.Reason = "blocked", "转换会改变配置行为，已保留原配置"
		} else {
			result.ReasonCode, result.Reason = "confirmation", "转换需要确认，请单独刷新此订阅"
		}
	}
	return result
}

func (s *Server) refreshSubscriptions(ctx context.Context, raw json.RawMessage) (any, error) {
	var p struct {
		GroupIDs []int64 `json:"groupIds"`
	}
	if len(raw) != 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
	}
	// An explicit empty list is a no-op, never a request to refresh everything.
	selected := make(map[int64]bool, len(p.GroupIDs))
	for _, id := range p.GroupIDs {
		selected[id] = true
	}
	results := make([]refreshGroupResult, 0)
	updatedGroups, totalNodes := 0, 0
	groups := s.store.Groups()
	total := len(selected)
	if p.GroupIDs == nil {
		for _, g := range groups {
			if g.Type == model.GroupSubscription {
				total++
			}
		}
	}
	ticket := operation.From(ctx)
	for _, group := range groups {
		if group.Type != model.GroupSubscription || p.GroupIDs != nil && !selected[group.ID] {
			continue
		}
		delete(selected, group.ID)
		if !ticket.Progress(len(results), total) {
			results = append(results, refreshGroupResult{GroupID: group.ID, Status: "skipped", ReasonCode: "cancelled", Reason: "已按要求停止刷新"})
			continue
		}
		group.EditRevision = groupEditRevision(s.instanceID, group)
		if strings.TrimSpace(group.SubscriptionUrl) == "" {
			results = append(results, refreshGroupResult{GroupID: group.ID, Status: "skipped", ReasonCode: "missingURL", Reason: "未设置订阅地址"})
			continue
		}
		res, err := s.refreshConfirmedSubscription(ctx, group, false, subscriptionConfirmation{})
		if err != nil {
			results = append(results, failedRefresh(group.ID, err))
			continue
		}
		count, ok := res["count"].(int)
		if !ok {
			results = append(results, failedRefresh(group.ID, errors.New("invalid subscription count")))
			continue
		}
		results = append(results, refreshGroupResult{GroupID: group.ID, Status: "success", Count: count})
		updatedGroups++
		totalNodes += count
	}
	for _, id := range p.GroupIDs {
		if selected[id] {
			results = append(results, refreshGroupResult{GroupID: id, Status: "skipped", ReasonCode: "unavailable", Reason: "订阅组已删除或不再是订阅"})
			delete(selected, id)
		}
	}
	ticket.Progress(len(results), total)
	return map[string]any{"updatedGroups": updatedGroups, "totalNodes": totalNodes, "results": results, "state": s.stateSnapshot()}, nil
}
