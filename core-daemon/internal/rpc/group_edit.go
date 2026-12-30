package rpc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

// The optimistic version belongs only to the fields the dialog can edit. A
// download updating counters, hosts or the final route must not invalidate it.
// Generate it on the snapshot copy, never in the store or its backup.
func groupEditRevision(instance string, g model.ProxyGroup) string {
	raw, _ := json.Marshal([]any{instance, g.ID, g.Type, g.Name, g.SubscriptionUrl,
		g.UserAgent, g.ProxyOnly, g.AutoUpdate, g.AutoUpdateIntervalHr, g.ImportMode, g.RoutingProfileID})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type groupEdit struct {
	ID            int64                      `json:"id"`
	BaseRevision  string                     `json:"baseRevision"`
	DiscardCustom bool                       `json:"discardCustom"`
	Revision      *uint64                    `json:"revision"`
	Changes       map[string]json.RawMessage `json:"changes"`
}

var errInvalidGroupEdit = errors.New("invalid group edit")

func (patch groupEdit) apply(g *model.ProxyGroup) error {
	for key, value := range patch.Changes {
		var dst any
		switch key {
		case "name":
			dst = &g.Name
		case "routingProfileId":
			dst = &g.RoutingProfileID
		default:
			if g.Type != model.GroupSubscription {
				return errInvalidGroupEdit
			}
			switch key {
			case "subscriptionUrl":
				dst = &g.SubscriptionUrl
			case "userAgent":
				dst = &g.UserAgent
			case "proxyOnly":
				dst = &g.ProxyOnly
			case "autoUpdate":
				dst = &g.AutoUpdate
			case "autoUpdateIntervalHr":
				dst = &g.AutoUpdateIntervalHr
			case "importMode":
				dst = &g.ImportMode
			default:
				return errInvalidGroupEdit
			}
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) || json.Unmarshal(value, dst) != nil {
			return errInvalidGroupEdit
		}
	}
	if _, changed := patch.Changes["name"]; changed && strings.TrimSpace(g.Name) == "" {
		return errInvalidGroupEdit
	}
	if _, changed := patch.Changes["importMode"]; changed && g.ImportMode != "FULL_CONFIG" && g.ImportMode != "NODES_ONLY" {
		return errInvalidGroupEdit
	}
	return nil
}

func (s *Server) saveGroup(method string, params json.RawMessage) (any, error) {
	var legacy model.ProxyGroup
	var edit groupEdit
	if method == "group/edit" {
		if json.Unmarshal(params, &edit) != nil || edit.ID <= 0 || edit.BaseRevision == "" || len(edit.Changes) == 0 {
			return nil, errInvalidGroupEdit
		}
	} else {
		if err := json.Unmarshal(params, &legacy); err != nil {
			return nil, err
		}
		edit.ID = legacy.ID
		edit.BaseRevision = legacy.EditRevision
	}

	var resetID int64
	var undo *store.Undo
	s.opMu.Lock()
	err := s.applyStagedRuntimeMutationLocked("group save", func(view *store.Store) (bool, error) {
		resetID, undo = 0, nil
		old, found := view.GetGroup(edit.ID)
		if edit.ID > 0 && !found {
			return false, errors.New("group no longer exists")
		}
		if edit.BaseRevision != "" && edit.BaseRevision != groupEditRevision(s.instanceID, old) {
			return false, errors.New("group changed; reopen the editor")
		}
		next := old
		if method == "group/edit" {
			if err := edit.apply(&next); err != nil {
				return false, err
			}
		} else {
			// Existing clients send an entire row. Never copy server-owned fields.
			if !found {
				next.Type = legacy.Type
			}
			next.Name, next.RoutingProfileID = legacy.Name, legacy.RoutingProfileID
			next.ImportMode = legacy.ImportMode
			next.SubscriptionUrl, next.UserAgent = legacy.SubscriptionUrl, legacy.UserAgent
			next.AutoUpdate, next.AutoUpdateIntervalHr = legacy.AutoUpdate, legacy.AutoUpdateIntervalHr
		}
		if _, changed := edit.Changes["userAgent"]; changed || method == "group/save" {
			next.UserAgent = parser.NormalizeStoredUserAgent(next.UserAgent)
		}
		if _, changed := edit.Changes["autoUpdateIntervalHr"]; changed || method == "group/save" {
			if next.AutoUpdateIntervalHr < 1 {
				next.AutoUpdateIntervalHr = 24
			} else if next.AutoUpdateIntervalHr > 720 {
				next.AutoUpdateIntervalHr = 720
			}
		}
		if !found {
			_, err := view.CreateGroup(next)
			return false, err
		}
		if edit.Revision != nil && view.StageRevision() != *edit.Revision {
			return false, store.ErrStagedRevisionConflict
		}
		if edit.DiscardCustom {
			if edit.Revision == nil || method != "group/edit" {
				return false, errInvalidGroupEdit
			}
			if _, err := view.DiscardGroupRouting(next, *edit.Revision); err != nil {
				return false, err
			}
		} else if _, err := view.UpdateGroup(next); err != nil {
			return false, err
		}
		if next.SubscriptionUrl != old.SubscriptionUrl || edit.DiscardCustom {
			undo = view.UndoFor("subscription")
		}
		if next.AutoUpdate {
			resetID = next.ID
		}
		return old.RoutingProfileID != next.RoutingProfileID ||
			!strings.EqualFold(old.ImportMode, next.ImportMode), nil
	})
	if err == nil && undo != nil {
		s.undo = undo
	}
	s.opMu.Unlock()
	if err != nil {
		return nil, err
	}
	if resetID > 0 {
		s.refreshMu.Lock()
		delete(s.autoUpdateAttemptMs, resetID)
		s.refreshMu.Unlock()
	}
	return s.stateSnapshot(), nil
}
