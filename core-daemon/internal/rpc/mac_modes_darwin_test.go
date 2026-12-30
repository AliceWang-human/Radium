//go:build mac_release

package rpc

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func setTestOutbound(s *Server, mode string) error {
	_, err := s.dispatch("settings/update", json.RawMessage(fmt.Sprintf(`{"settings":{"outboundMode":%q},"fields":["outboundMode"],"reloadIfRunning":true}`, mode)))
	return err
}

// Both the target and the fake HTTP proxy listen on ephemeral loopback ports.
// Existing CONNECT traffic must survive and new requests must take the new route.
func TestMacOutboundSwitchKeepsStreamsAndRoutesNewFlows(t *testing.T) {
	s, d := continuityServer(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "direct")
	}))
	defer origin.Close()
	addFixtureProxy(t, s)
	runContinuity(t, s, "RULE")
	if st := s.store.Settings(); !st.BypassLan || !st.BypassLanInCore || !st.SystemProxyEnabled || !d.active {
		t.Fatal("expected default private address bypass and an active simulated system proxy")
	}
	check := persistentTunnel(t, s)
	gen, before, since := s.runtimeGen, *d, s.connectedSinceMs
	addr := localAddress(s.store.Settings().MixedPort)
	keepAlive, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer keepAlive.Close()
	reader := bufio.NewReader(keepAlive)
	socks := &url.URL{Scheme: "socks5", Host: addr}
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(socks), DisableKeepAlives: true}}
	for _, mode := range []string{"RULE", "GLOBAL", "DIRECT", "GLOBAL", "RULE"} {
		if err := setTestOutbound(s, mode); err != nil {
			t.Fatal(err)
		}
		if s.runtimeGen != gen || s.connectedSinceMs != since || *d != before {
			t.Fatalf("%s replaced the listener or touched proxy preferences", mode)
		}
		check()
		for _, scheme := range []string{"http", "socks5"} {
			var res *http.Response
			if scheme == "http" {
				keepAlive.SetDeadline(time.Now().Add(4 * time.Second))
				req, _ := http.NewRequest("GET", origin.URL, nil)
				req.Header.Set("Proxy-Connection", "keep-alive")
				if err = req.WriteProxy(keepAlive); err != nil {
					t.Fatal(err)
				}
				res, err = http.ReadResponse(reader, req)
			} else {
				res, err = client.Get(origin.URL)
			}
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			want := "direct"
			if mode == "GLOBAL" {
				want = "proxy"
			}
			if err != nil || string(body) != want {
				t.Fatalf("%s %s got %q, want %q (%v)", mode, scheme, body, want, err)
			}
		}
		if mode == "DIRECT" && (s.engine.ProxyDialer() != nil || !s.engine.IsOutboundDirect("") || s.activeProfileID != -1) {
			t.Fatal("direct mode exposed the retained proxy")
		}
	}
}

func TestMacOutboundStandardVLESS(t *testing.T) {
	s, d := continuityServer(t)
	_, err := s.store.SaveProfile(model.ProxyProfile{
		Name: "fixture", Protocol: model.ProtocolVLESS,
		Config: model.ProxyConfig{Protocol: model.ProtocolVLESS, Server: "node.invalid", ServerPort: 443, TlsEnabled: true, UUID: "22222222-2222-2222-2222-222222222222"},
	})
	if err != nil {
		t.Fatal(err)
	}
	runContinuity(t, s, "GLOBAL")
	gen, before := s.runtimeGen, *d
	for _, mode := range []string{"RULE", "GLOBAL", "DIRECT", "RULE"} {
		if err := setTestOutbound(s, mode); err != nil {
			t.Fatal(err)
		}
		if s.runtimeGen != gen || *d != before {
			t.Fatalf("%s replaced VLESS or touched the proxy driver", mode)
		}
	}
}

func TestMacOutboundMissingNodePreservesDirect(t *testing.T) {
	s, d := continuityServer(t)
	runContinuity(t, s, "DIRECT")
	check := persistentTunnel(t, s)
	gen, before := s.runtimeGen, *d
	for _, mode := range []string{"RULE", "GLOBAL"} {
		if err := setTestOutbound(s, mode); err == nil {
			t.Fatal("missing proxy profile accepted")
		}
		if s.runtimeGen != gen || s.store.Settings().OutboundMode != "DIRECT" || before != *d {
			t.Fatal("missing node disturbed direct mode")
		}
		check()
	}
}

func addFixtureProxy(t *testing.T, s *Server) {
	t.Helper()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			io.WriteString(w, "proxy")
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		if _, err := http.ReadRequest(rw.Reader); err == nil {
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nproxy")
		}
	}))
	t.Cleanup(proxy.Close)
	_, err := s.store.SaveProfile(model.ProxyProfile{
		Name: "fixture", Protocol: model.ProtocolHTTP,
		Config: model.ProxyConfig{Protocol: model.ProtocolHTTP, Server: "127.0.0.1", ServerPort: proxy.Listener.Addr().(*net.TCPAddr).Port},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestMacRangePriorityOnLiveTraffic(t *testing.T) {
	s, _ := continuityServer(t)
	s.instanceID = "range"
	addFixtureProxy(t, s)
	save := func(out, ports string) int64 {
		r, err := s.store.SaveRule(model.RoutingRule{Domains: "office.invalid", Enabled: true, Ports: ports, Outbound: out})
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	lower, higher := save("proxy", ""), save("block", "1000-1030")
	runContinuity(t, s, "RULE")
	socks, _ := url.Parse("socks5://" + localAddress(s.store.Settings().MixedPort))
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(socks), DisableKeepAlives: true}}
	check := func(host string, port int, blocked bool) {
		t.Helper()
		q := map[string]any{"host": host, "port": port, "network": "tcp"}
		result, err := auditRPC(t, s, "rule/explain", q)
		if err != nil || (result.(routePreview).Action == "reject") != blocked {
			t.Fatal("explanation", host, port, err)
		}
		res, err := client.Get(fmt.Sprintf("http://%s:%d/", host, port))
		if err != nil {
			if !blocked || os.IsTimeout(err) {
				t.Fatal(host, port, err)
			}
			return
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if blocked || err != nil || string(body) != "proxy" {
			t.Fatal("live path", host, port, res.StatusCode, err)
		}
	}
	for _, p := range []int{999, 1000, 1030, 1031} {
		check("office.invalid", p, p >= 1000 && p <= 1030)
	}
	check("unrelated.invalid", 1001, false)
	if _, err := auditRPC(t, s, "rule/swapOrder", map[string]any{"first": higher, "second": lower, "instance": s.instanceID, "revision": s.store.ConfigRevision()}); err != nil {
		t.Fatal(err)
	}
	check("office.invalid", 1000, false)
	if _, err := auditRPC(t, s, "config/undo", map[string]any{"token": s.stateSnapshot().UndoToken}); err != nil {
		t.Fatal(err)
	}
	check("office.invalid", 1000, true)
}
