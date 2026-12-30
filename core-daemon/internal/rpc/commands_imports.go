package rpc

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

func (s *Server) importsCommands(probeCtx context.Context, method string, rawParams json.RawMessage) (any, error) {
	switch method {
	case "subscription/refreshAll":
		return s.refreshSubscriptions(probeCtx, rawParams)

	case "import/text":
		var p struct {
			Review    bool   `json:"review"`
			Text      string `json:"text"`
			GroupID   int64  `json:"groupId"`
			GroupName string `json:"groupName"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		raw := strings.TrimSpace(p.Text)
		if raw == "" {
			return nil, parser.EmptyText
		}
		// If it looks like a subscription URL (HTTP/HTTPS, sub://, clash://, sing-box://, etc.), fetch it as a subscription group
		if subURL, ok := parser.ExtractSubscriptionURL(raw); ok {
			return subscriptionReply(s.importSubscriptionURL(subURL, p.GroupName))
		}
		report := parser.InspectContent(raw, false)
		if report.Issue != "" {
			return nil, report.Issue
		}
		parsed := report.Nodes
		if p.Review {
			for i, node := range parsed {
				if err := topology.CompatibilityError(node.Config); err != nil {
					return map[string]any{"incompatible": i + 1, "field": topology.IncompatibleField(err)}, nil
				}
			}
		}
		view, commit := s.store.PrepareSubscription()
		gid, err := view.ManualTarget(p.GroupID, p.GroupName)
		if err != nil {
			return nil, err
		}
		toAdd := make([]model.ProxyProfile, 0, len(parsed))
		for _, item := range parsed {
			toAdd = append(toAdd, model.ProxyProfile{
				GroupID:  gid,
				Name:     item.Name,
				Protocol: item.Config.Protocol,
				Config:   item.Config,
			})
		}
		added, err := view.AddProfiles(gid, toAdd)
		if err != nil {
			return nil, err
		}
		if err := view.PruneEmptyDefaultGroup(); err != nil {
			return nil, err
		}
		if err := commit(); err != nil {
			return nil, err
		}
		return map[string]any{"count": len(added), "warnings": report.Warnings, "state": s.stateSnapshot()}, nil

	case "subscription/add":
		var p struct {
			subscriptionConfirmation
			URL                  string `json:"url"`
			Name                 string `json:"name"`
			ImportMode           string `json:"importMode"`
			UserAgent            string `json:"userAgent"`
			AutoUpdate           *bool  `json:"autoUpdate"`
			AutoUpdateIntervalHr int    `json:"autoUpdateIntervalHr"`
			ProxyOnly            bool   `json:"proxyOnly"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		autoUpdate := true
		if p.AutoUpdate != nil {
			autoUpdate = *p.AutoUpdate
		}
		p.interactive = true
		return subscriptionReply(s.addSubscription(probeCtx, p.ProxyOnly, p.URL, p.Name, p.ImportMode, p.UserAgent, autoUpdate, p.AutoUpdateIntervalHr, p.subscriptionConfirmation))

	case "subscription/importRaw":
		var p struct {
			subscriptionConfirmation
			Name       string `json:"name"`
			Content    string `json:"content"`
			ImportMode string `json:"importMode"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		name := strings.TrimSpace(p.Name)
		if name == "" {
			name = "Imported Config"
		}
		mode := strings.ToUpper(strings.TrimSpace(p.ImportMode))
		if mode != "FULL_CONFIG" {
			mode = "NODES_ONLY"
		}
		grp := model.ProxyGroup{
			Name:          name,
			Type:          model.GroupManual,
			ImportMode:    mode,
			LastUpdatedMs: model.NowMs(),
		}
		applyCtx, applyCancel := context.WithTimeout(probeCtx, 20*time.Second)
		count, pgCount, ruleCount, warnings, handled, fErr := s.applyFullSubscriptionWithPublisher(applyCtx, &grp, p.Content, 0, false, applyCtx.Err, nil, p.subscriptionConfirmation)
		applyCancel()
		if fErr != nil {
			return subscriptionReply(nil, fErr)
		}
		if !handled {
			return nil, parser.NeedsFullConfig
		}
		grp, _ = s.store.GetGroup(grp.ID)
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{
			"group": grp, "conversion": "compatible",
			"count":     count,
			"pgCount":   pgCount,
			"ruleCount": ruleCount,
			"warnings":  warnings,
			"state":     snap,
		}, nil

	case "subscription/refresh":
		var p struct {
			subscriptionConfirmation
			GroupID int64 `json:"groupId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		grp, ok := s.store.GetGroup(p.GroupID)
		if !ok || strings.TrimSpace(grp.SubscriptionUrl) == "" {
			return nil, fmt.Errorf("subscription group not found")
		}
		p.interactive = true
		return subscriptionReply(s.refreshConfirmedSubscription(probeCtx, grp, false, p.subscriptionConfirmation))

	}
	return unknownCommand(method)
}
