package rpc

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// The listener and both upstreams are loopback-only. Each upstream terminates
// the CONNECT itself, so there is no DNS, external service, or host proxy change.
func localSelectorMember(t *testing.T, s *Server, marker string) model.ProxyProfile {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "127.0.0.1:1" {
			http.Error(w, "not this test connection", http.StatusForbidden)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		for {
			line, err := rw.ReadString('\n')
			if err != nil || line != "who\n" {
				return
			}
			if _, err = io.WriteString(conn, marker+"\n"); err != nil {
				return
			}
		}
	}))
	t.Cleanup(upstream.Close)
	p, err := s.store.SaveProfile(model.ProxyProfile{
		Name: marker, Protocol: model.ProtocolHTTP,
		Config: model.ProxyConfig{Protocol: model.ProtocolHTTP, Server: "127.0.0.1", ServerPort: upstream.Listener.Addr().(*net.TCPAddr).Port},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func selectorStream(t *testing.T, s *Server, want string) func() {
	t.Helper()
	conn, err := net.DialTimeout("tcp", localAddress(s.store.Settings().MixedPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = io.WriteString(conn, "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	in := bufio.NewReader(conn)
	res, err := http.ReadResponse(in, &http.Request{Method: http.MethodConnect})
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v %v", res, err)
	}
	check := func() {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, "who\n"); err != nil {
			t.Fatal(err)
		}
		if line, err := in.ReadString('\n'); err != nil || line != want+"\n" {
			t.Fatalf("want %s, got %q (%v)", want, line, err)
		}
	}
	check()
	return check
}

func TestReviewLocalSelectorRetainsOpenTunnel(t *testing.T) {
	s, driver := continuityServer(t)
	a, b := localSelectorMember(t, s, "upstream-a"), localSelectorMember(t, s, "upstream-b")
	pg, err := s.store.SavePolicyGroup(model.PolicyGroup{
		Tag: "Main", Type: "selector", Selected: fmt.Sprintf("node:%d", a.ID),
		MemberRefs:                []string{fmt.Sprintf("node:%d", a.ID), fmt.Sprintf("node:%d", b.ID)},
		InterruptExistConnections: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.store.UpdateSettings(func(st *model.AppSettings) {
		st.SelectedProfileId = a.ID
		st.SelectedGroupId = a.GroupID
		st.AllowLan, st.TunEnabled, st.SystemProxyEnabled = false, false, false
		st.PolicyGroupsEnabled = true
		st.OutboundMode = "GLOBAL"
	}); err != nil {
		t.Fatal(err)
	}
	if err = s.startCore(); err != nil {
		t.Fatal(err)
	}
	generation, initial := s.runtimeGen, *driver
	checkPolicySelection(t, s, a)
	first := selectorStream(t, s, a.Name)
	switchTo := func(method string, target model.ProxyProfile) {
		t.Helper()
		params := map[string]any{"profileId": target.ID}
		if method == "policy/select" {
			params = map[string]any{
				"groupTag": pg.Tag, "targetTag": fmt.Sprintf("node_%d", target.ID), "subGroupId": target.GroupID,
			}
		}
		raw, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.dispatch(method, raw); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		if s.runtimeGen != generation || *driver != initial {
			t.Fatalf("%s restarted core or touched proxy", method)
		}
		checkPolicySelection(t, s, target)
	}
	switchTo("profile/select", b)
	second := selectorStream(t, s, b.Name)
	first()
	switchTo("policy/select", a)
	selectorStream(t, s, a.Name)
	second()
	first()
}
