package rpc

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Exercise two independent stores with real encrypted envelopes and an
// in-memory loopback WebDAV. macOS additionally enforces an HTTPS origin.
func TestReviewTwoClientSync(t *testing.T) {
	var lock sync.Mutex
	var version int
	var raw []byte
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lock.Lock()
		defer lock.Unlock()
		etag := fmt.Sprintf(`"v%d"`, version)
		switch r.Method {
		case "MKCOL":
			w.WriteHeader(405)
		case "GET":
			if version == 0 {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("ETag", etag)
			w.Write(raw)
		case "PUT":
			if version == 0 && r.Header.Get("If-None-Match") != "*" || version > 0 && r.Header.Get("If-Match") != etag {
				w.WriteHeader(412)
				return
			}
			raw, _ = io.ReadAll(r.Body)
			version++
			w.WriteHeader(201)
		}
	}))
	defer remote.Close()
	a, b := newTestRPCServer(t), newTestRPCServer(t)
	for _, s := range []*Server{a, b} {
		if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
			st.WebdavUrl = remote.URL + "/dav"
			st.SyncEncryptionPassword = "fixture password"
		}); err != nil {
			t.Fatal(err)
		}
	}
	push := func(s *Server, token string) map[string]any {
		result, err := s.handleSyncPush(token)
		if err != nil {
			t.Fatal(err)
		}
		return result.(map[string]any)
	}
	if push(a, "")["ok"] != true {
		t.Fatal("first upload")
	}
	first := push(b, "")
	if first["conflict"] != true {
		t.Fatal("different client overwrote")
	}
	if _, err := a.store.CreateGroup(model.ProxyGroup{Name: "next", Type: model.GroupManual}); err != nil {
		t.Fatal(err)
	}
	if push(a, "")["ok"] != true {
		t.Fatal("known parent")
	}
	if _, err := b.handleSyncPush(first["token"].(string)); !errors.Is(err, cloudsync.ErrRemoteConflict) {
		t.Fatal("stale confirmation", err)
	}
	second := push(b, "")
	if push(b, second["token"].(string))["ok"] != true {
		t.Fatal("confirmation")
	}
	if _, err := b.handleSyncPush(second["token"].(string)); !errors.Is(err, cloudsync.ErrRemoteConflict) {
		t.Fatal("reused confirmation", err)
	}
	lock.Lock()
	defer lock.Unlock()
	if version != 3 {
		t.Fatal("unexpected writes", version)
	}
}
