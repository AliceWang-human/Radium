package rpc

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func editRevisionFor(t *testing.T, s *Server, id int64) string {
	t.Helper()
	for _, g := range s.stateSnapshot().Groups {
		if g.ID == id && g.EditRevision != "" {
			return g.EditRevision
		}
	}
	t.Fatal("no revision in snapshot")
	return ""
}

func submitGroupEdit(s *Server, id int64, base string, changes map[string]any) error {
	body, _ := json.Marshal(map[string]any{"id": id, "baseRevision": base, "changes": changes})
	_, err := s.dispatch("group/edit", body)
	return err
}

func TestMacGroupEditAfterBackgroundRefresh(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%v", legacy), func(t *testing.T) {
			s := newIsolatedRPCServer(t)
			draft, err := s.store.CreateGroup(model.ProxyGroup{
				Type: model.GroupSubscription, Name: "Old", SubscriptionUrl: "https://example.invalid/source", ImportMode: "FULL_CONFIG",
				AutoUpdateIntervalHr: 24, LastUpdatedMs: 100, TotalBytes: 100,
			})
			if err != nil {
				t.Fatal(err)
			}
			base := editRevisionFor(t, s, draft.ID)
			fresh := draft
			fresh.LastUpdatedMs, fresh.TotalBytes, fresh.UploadBytes, fresh.DownloadBytes, fresh.ExpireMs = 200, 900, 210, 300, 777
			fresh.HostsJson = `{"router.example":["192.0.2.1"]}`
			if _, err := s.store.UpdateGroup(fresh); err != nil {
				t.Fatal(err)
			}
			if base != editRevisionFor(t, s, draft.ID) {
				t.Fatal("metadata invalidated open editor")
			}
			if legacy {
				draft.Name = "Updated"
				body, _ := json.Marshal(draft)
				_, err = s.dispatch("group/save", body)
			} else {
				err = submitGroupEdit(s, draft.ID, base, map[string]any{"name": "Updated"})
			}
			if err != nil {
				t.Fatal(err)
			}
			fresh.Name = "Updated"
			if got, _ := s.store.GetGroup(draft.ID); got != fresh {
				t.Fatalf("metadata rollback: %+v", got)
			}
			if raw, err := s.store.ExportBackupJSON(); err != nil || strings.Contains(raw, "editRevision") {
				t.Fatal("transient edit metadata in backup", err)
			}
			newBase := editRevisionFor(t, s, draft.ID)
			if newBase == base {
				t.Fatal("edit did not change version")
			}
			before := s.store.Snapshot()
			for _, tc := range []struct {
				rev, key string
				value    any
			}{
				{base, "name", "stale edit"}, {newBase, "orderIndex", 1}, {newBase, "uploadBytes", 0},
				{newBase, "hostsJson", ""}, {newBase, "defaultOutbound", "direct"},
				{newBase, "importMode", "bad mode"}, {newBase, "autoUpdate", nil}, {newBase, "type", "MANUAL"},
			} {
				if err := submitGroupEdit(s, draft.ID, tc.rev, map[string]any{tc.key: tc.value}); err == nil || !reflect.DeepEqual(before, s.store.Snapshot()) {
					t.Fatalf("invalid field %s or revision modified group", tc.key)
				}
			}
			if err := submitGroupEdit(s, draft.ID, newBase, map[string]any{"importMode": "NODES_ONLY", "autoUpdateIntervalHr": 1000}); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.store.GetGroup(draft.ID); got.HostsJson != "" || got.AutoUpdateIntervalHr != 720 {
				t.Fatalf("downgrade or clamp failed: %+v", got)
			}
		})
	}
}

func TestMacGroupEditBeforeRefreshCommit(t *testing.T) {
	request, release := make(chan struct{}, 1), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case request <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("Subscription-Userinfo", "upload=200; download=300; total=9999")
		fmt.Fprint(w, `proxies:
  - {name: Proxy, type: socks5, server: 192.0.2.10, port: 1080}
`)
	}))
	defer srv.Close()
	s := newTestRPCServer(t)
	group, err := s.store.CreateGroup(model.ProxyGroup{Name: "Before", Type: model.GroupSubscription, SubscriptionUrl: srv.URL, ImportMode: "NODES_ONLY"})
	if err != nil {
		t.Fatal(err)
	}
	base := editRevisionFor(t, s, group.ID)
	done := make(chan error, 1)
	go func() {
		_, err := s.refreshSubscriptionGroup(group)
		done <- err
	}()
	select {
	case <-request:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("refresh did not reach fixture")
	}
	err = submitGroupEdit(s, group.ID, base, map[string]any{"name": "After"})
	close(release)
	if refreshErr := <-done; err != nil || refreshErr != nil {
		t.Fatalf("edit=%v refresh=%v", err, refreshErr)
	}
	got, _ := s.store.GetGroup(group.ID)
	if got.Name != "After" || got.LastUpdatedMs <= 0 || got.TotalBytes != 9999 || got.UploadBytes != 200 || got.DownloadBytes != 300 || len(s.groupProfiles(group.ID)) != 1 {
		t.Fatalf("concurrent edit or refresh was lost: %+v", got)
	}
}
