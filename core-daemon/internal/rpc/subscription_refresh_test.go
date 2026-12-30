package rpc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func newTestRPCServer(t *testing.T) *Server {
	t.Helper()
	dataDir := t.TempDir()
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	freePort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	if _, err := st.UpdateSettings(func(s *model.AppSettings) {
		s.MixedPort = freePort
		s.SystemProxyEnabled = false
		s.TunEnabled = false
		s.WinBridgeEnabled = false
	}); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	return &Server{
		dataDir:             dataDir,
		store:               st,
		engine:              engine.New(filepath.Join(dataDir, "runtime"), t.TempDir()),
		rules:               engine.NewRuleSetManager(dataDir, ""),
		clients:             make(map[*clientConn]struct{}),
		refreshingGroups:    make(map[int64]bool),
		autoUpdateAttemptMs: make(map[int64]int64),
		stopCh:              make(chan struct{}),
	}
}

func TestRefreshPreservesExistingNodesWhenProxyProviderReturns503(t *testing.T) {
	var failProvider atomic.Bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/provider.yaml" {
			if failProvider.Load() {
				http.Error(w, "temporary outage", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`
proxies:
  - name: Provider-Node-1
    type: socks5
    server: 198.51.100.31
    port: 1080
`))
			return
		}
		_, _ = fmt.Fprintf(w, `
proxy-providers:
  subA:
    type: http
    url: %s/provider.yaml
proxy-groups:
  - name: Proxy
    type: select
    use:
      - subA
rules:
  - MATCH,Proxy
`, srv.URL)
	}))
	defer srv.Close()

	s := newTestRPCServer(t)
	if _, err := s.importSubscriptionURLWithOptions(srv.URL+"/main.yaml", "FullSub", "FULL_CONFIG", "", true, 1); err != nil {
		t.Fatalf("initial import failed: %v", err)
	}
	var subGrp model.ProxyGroup
	for _, g := range s.store.Groups() {
		if g.Type == model.GroupSubscription {
			subGrp = g
			break
		}
	}
	if subGrp.ID == 0 {
		t.Fatalf("expected created subscription group")
	}
	if got := s.groupProfiles(subGrp.ID); len(got) != 1 {
		t.Fatalf("expected 1 initial node, got %d", len(got))
	}

	// Simulate stale timestamp so auto-update considers it due, then fail the remote provider with HTTP 503.
	staleTs := model.NowMs() - 2*3_600_000
	subGrp.LastUpdatedMs = staleTs
	if _, err := s.store.UpdateGroup(subGrp); err != nil {
		t.Fatalf("UpdateGroup: %v", err)
	}
	failProvider.Store(true)

	if updated := s.checkAndAutoUpdateDueSubscriptions(); updated != 0 {
		t.Fatalf("expected auto-update to count 0 successes on provider 503, got %d", updated)
	}
	if got := s.groupProfiles(subGrp.ID); len(got) != 1 || got[0].Name != "Provider-Node-1" {
		t.Fatalf("existing node was wiped on provider 503: %+v", got)
	}
	afterGrp, ok := s.store.GetGroup(subGrp.ID)
	if !ok {
		t.Fatalf("group missing after failed refresh")
	}
	if afterGrp.LastUpdatedMs != staleTs {
		t.Fatalf("LastUpdatedMs must not advance on failed refresh: got %d want %d", afterGrp.LastUpdatedMs, staleTs)
	}
}

func TestRefreshSkipsCoreReloadWhenEffectiveConfigUnchanged(t *testing.T) {
	var serverPort atomic.Int32
	serverPort.Store(1080)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `
proxies:
  - name: Stable-SOCKS
    type: socks5
    server: 198.51.100.40
    port: %d
`, serverPort.Load())
	}))
	defer srv.Close()

	s := newTestRPCServer(t)
	if _, err := s.importSubscriptionURLWithOptions(srv.URL, "StableSub", "NODES_ONLY", "", false, 24); err != nil {
		t.Fatalf("initial import failed: %v", err)
	}
	var subGrp model.ProxyGroup
	for _, g := range s.store.Groups() {
		if g.Type == model.GroupSubscription {
			subGrp = g
			break
		}
	}
	if err := s.startCore(); err != nil {
		t.Fatalf("startCore failed: %v", err)
	}
	defer func() { _ = s.stopCore() }()

	s.opMu.Lock()
	initialSince := s.connectedSinceMs
	initialCfg := s.activeConfigJSON
	s.opMu.Unlock()

	time.Sleep(15 * time.Millisecond)

	// 1. Refresh with identical content must NOT restart the running core.
	if _, err := s.refreshSubscriptionGroup(subGrp); err != nil {
		t.Fatalf("unchanged refresh failed: %v", err)
	}
	s.opMu.Lock()
	afterUnchangedSince := s.connectedSinceMs
	afterUnchangedCfg := s.activeConfigJSON
	s.opMu.Unlock()
	if afterUnchangedSince != initialSince || afterUnchangedCfg != initialCfg {
		t.Fatalf("unchanged refresh unnecessarily restarted core: since %d->%d", initialSince, afterUnchangedSince)
	}

	// 2. Refresh with changed port MUST reload the running core with the new config.
	serverPort.Store(2080)
	time.Sleep(15 * time.Millisecond)
	if _, err := s.refreshSubscriptionGroup(subGrp); err != nil {
		t.Fatalf("changed refresh failed: %v", err)
	}
	s.opMu.Lock()
	afterChangedSince := s.connectedSinceMs
	afterChangedCfg := s.activeConfigJSON
	s.opMu.Unlock()
	if afterChangedCfg == initialCfg || afterChangedSince == initialSince {
		t.Fatalf("expected core reload when active node port changed")
	}
}

func TestRefreshDiscardsStaleResponseWhenGroupEditedMidFlight(t *testing.T) {
	startedCh := make(chan struct{})
	releaseCh := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-startedCh:
		default:
			close(startedCh)
		}
		<-releaseCh
		_, _ = w.Write([]byte(`
proxies:
  - name: Stale-Node-From-Old-URL
    type: socks5
    server: 198.51.100.99
    port: 1080
`))
	}))
	defer srv.Close()

	s := newTestRPCServer(t)
	grp, err := s.store.CreateGroup(model.ProxyGroup{
		Name:            "RaceSub",
		Type:            model.GroupSubscription,
		SubscriptionUrl: srv.URL + "/old",
		ImportMode:      "NODES_ONLY",
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	origCfg := model.DefaultProxyConfig()
	origCfg.Protocol = model.ProtocolSOCKS5
	origCfg.Server = "198.51.100.10"
	origCfg.ServerPort = 1080
	if _, err := s.store.ReplaceGroupProfiles(grp.ID, []model.ProxyProfile{{
		Name:     "Original-Node",
		Protocol: model.ProtocolSOCKS5,
		Config:   origCfg,
	}}); err != nil {
		t.Fatalf("ReplaceGroupProfiles: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, rErr := s.refreshSubscriptionGroup(grp)
		errCh <- rErr
	}()

	<-startedCh
	// Simulate concurrent edit changing SubscriptionUrl while refresh is in flight.
	edited, ok := s.store.GetGroup(grp.ID)
	if !ok {
		t.Fatalf("group missing")
	}
	edited.SubscriptionUrl = srv.URL + "/new-url"
	if _, err := s.store.UpdateGroup(edited); err != nil {
		t.Fatalf("UpdateGroup: %v", err)
	}
	close(releaseCh)

	if err := <-errCh; err == nil {
		t.Fatalf("expected stale refresh to be rejected after mid-flight URL change")
	}
	gotProfiles := s.groupProfiles(grp.ID)
	if len(gotProfiles) != 1 || gotProfiles[0].Name != "Original-Node" {
		t.Fatalf("stale refresh overwrote profiles: %+v", gotProfiles)
	}
	afterGrp, _ := s.store.GetGroup(grp.ID)
	if afterGrp.SubscriptionUrl != srv.URL+"/new-url" {
		t.Fatalf("edited SubscriptionUrl was lost: %q", afterGrp.SubscriptionUrl)
	}
}

func TestImportOfficialTrustTunnelSubscriptionJSONWithBasicAuth(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vpn.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"vpn.example.com"},
	}, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vpn.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	var corruptCert atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "ttsubuser" || p != "ttsubpass" {
			w.Header().Set("WWW-Authenticate", `Basic realm="TrustTunnel"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		certVal := certPEM
		if corruptCert.Load() {
			certVal = "-----BEGIN CERTIFICATE-----\nCORRUPT\n-----END CERTIFICATE-----"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":           1,
			"hostname":          "vpn.example.com",
			"address":           "198.51.100.30:8443",
			"username":          "ttnodeuser",
			"password":          "ttnodepass+1",
			"has_ipv6":          true,
			"upstream_protocol": "http3",
			"anti_dpi":          false,
			"skip_verification": false,
			"certificate":       certVal,
			"custom_sni":        "cdn.example.org",
			"tls_profile":       "firefox",
			"name":              "TT-Official-Sub",
			"dns_upstreams":     []string{"1.1.1.1"},
		})
	}))
	defer srv.Close()

	authURL := strings.Replace(srv.URL, "http://", "http://ttsubuser:ttsubpass@", 1) + "/subscription"
	s := newTestRPCServer(t)
	if _, err := s.importSubscriptionURLWithOptions(authURL, "", "NODES_ONLY", "", false, 24); err != nil {
		t.Fatalf("import official TrustTunnel subscription JSON failed: %v", err)
	}
	var subGrp model.ProxyGroup
	for _, g := range s.store.Groups() {
		if g.Type == model.GroupSubscription {
			subGrp = g
			break
		}
	}
	if subGrp.ID == 0 {
		t.Fatal("expected subscription group to be created")
	}
	profiles := s.groupProfiles(subGrp.ID)
	if len(profiles) != 1 {
		t.Fatalf("expected 1 TrustTunnel node from official subscription response, got %d", len(profiles))
	}
	node := profiles[0]
	if node.Name != "TT-Official-Sub" || node.Protocol != model.ProtocolTrustTunnel ||
		node.Config.Server != "198.51.100.30" || node.Config.ServerPort != 8443 ||
		node.Config.Username != "ttnodeuser" || node.Config.Password != "ttnodepass+1" ||
		node.Config.Sni != "cdn.example.org" || !node.Config.TrustTunnelQuic ||
		node.Config.UtlsFingerprint != "firefox" || node.Config.AllowInsecure ||
		!strings.Contains(node.Config.TlsCertificate, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("imported TrustTunnel node mismatch: %+v", node)
	}

	// Corrupted certificate in subscription JSON MUST fail closed instead of dropping cert pinning.
	corruptCert.Store(true)
	if _, err := s.importSubscriptionURLWithOptions(authURL, "", "NODES_ONLY", "", false, 24); err == nil {
		t.Fatal("expected official TrustTunnel subscription with corrupted certificate to fail closed")
	}
}

func TestFullConfigDetourDependencyIntegrity(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		valid     bool
	}{
		{
			name:  "valid_direct_entry",
			raw:   `{"endpoints":[{"type":"openconnect","tag":"office","server":"https://gateway.example/staff","username":"test","detour":"entry"}],"outbounds":[{"type":"socks","tag":"entry","server":"entry.example","server_port":1080}]}`,
			valid: true,
		},
		{
			name:  "valid_policy_group_entry",
			raw:   `{"endpoints":[{"type":"openconnect","tag":"office","server":"https://gateway.example/staff","username":"test","detour":"entry-group"}],"outbounds":[{"type":"selector","tag":"entry-group","outbounds":["entry"]},{"type":"socks","tag":"entry","server":"entry.example","server_port":1080}]}`,
			valid: true,
		},
		{
			name:  "bad_realm_entry",
			raw:   `{"endpoints":[{"type":"openconnect","tag":"office","server":"https://gateway.example/staff","username":"test","detour":"entry"}],"outbounds":[{"type":"hysteria2","tag":"entry","realm":{"server_url":"ftp://coord.example","realm_id":"lab"},"password":"unit"}]}`,
			valid: false,
		},
		{
			name:  "bad_awg_entry",
			raw:   `{"endpoints":[{"type":"openconnect","tag":"office","server":"https://gateway.example/staff","username":"test","detour":"entry"},{"type":"amneziawg","tag":"entry","private_key":"PRIV","amnezia":{"Jc":"4","jc":"5"},"peers":[{"address":"198.51.100.1","port":51820,"public_key":"PUB"}]}]}`,
			valid: false,
		},
		{
			name:  "broken_policy_group_entry",
			raw:   `{"endpoints":[{"type":"openconnect","tag":"office","server":"https://gateway.example/staff","username":"test","detour":"entry-group"}],"outbounds":[{"type":"selector","tag":"entry-group","outbounds":["entry"]},{"type":"hysteria2","tag":"entry","realm":{"server_url":"ftp://coord.example","realm_id":"lab"},"password":"unit"}]}`,
			valid: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestRPCServer(t)
			grp, err := s.store.CreateGroup(model.ProxyGroup{Name: "private-test", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
			if err != nil {
				t.Fatal(err)
			}
			_, _, _, _, ok, err := s.applyFullSubscriptionBody(t.Context(), grp, tc.raw, 0, false, nil)
			if !tc.valid {
				if err == nil {
					t.Fatalf("expected unresolved detour dependency error, got ok=%v profiles=%+v", ok, s.groupProfiles(grp.ID))
				}
				if got := s.groupProfiles(grp.ID); len(got) != 0 {
					t.Fatalf("failed import wrote %d profiles", len(got))
				}
				return
			}
			if !ok || err != nil {
				t.Fatalf("valid import failed: ok=%v err=%v", ok, err)
			}
			all := s.groupProfiles(grp.ID)
			var exit model.ProxyProfile
			for _, node := range all {
				if node.Name == "office" {
					exit = node
				}
			}
			if exit.ID == 0 || exit.Config.DetourRef == "" {
				t.Fatalf("valid detour was not persisted: %+v", exit)
			}
		})
	}
}

func TestFullConfigRefreshPreservesDetourOnBrokenEntry(t *testing.T) {
	s := newTestRPCServer(t)
	grp, err := s.store.CreateGroup(model.ProxyGroup{Name: "offline", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
	if err != nil {
		t.Fatal(err)
	}
	good := `{"endpoints":[{"type":"openconnect","tag":"office","server":"https://gateway.example/staff","username":"test","detour":"entry"}],"outbounds":[{"type":"hysteria2","tag":"entry","password":"unit","realm":{"server_url":"https://coord.example","realm_id":"lab"}}]}`
	if _, _, _, _, ok, err := s.applyFullSubscriptionBody(t.Context(), grp, good, 0, false, nil); !ok || err != nil {
		t.Fatalf("initial import failed: ok=%v err=%v", ok, err)
	}
	before := s.groupProfiles(grp.ID)
	var beforeOffice model.ProxyProfile
	for _, p := range before {
		if p.Name == "office" {
			beforeOffice = p
		}
	}
	if len(before) != 2 || !strings.HasPrefix(beforeOffice.Config.DetourRef, "node:") {
		t.Fatalf("unexpected initial state: len=%d ref=%q", len(before), beforeOffice.Config.DetourRef)
	}

	bad := strings.Replace(good, "https://coord.example", "ftp://coord.example", 1)
	if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), grp, bad, 0, true, nil); err == nil {
		t.Fatal("expected refresh with broken entry dependency to fail")
	}
	after := s.groupProfiles(grp.ID)
	if len(after) != 2 {
		t.Fatalf("failed refresh mutated profile count: %d", len(after))
	}
	var afterOffice model.ProxyProfile
	for _, p := range after {
		if p.Name == "office" {
			afterOffice = p
		}
	}
	if afterOffice.ID != beforeOffice.ID || afterOffice.Config.DetourRef != beforeOffice.Config.DetourRef {
		t.Fatalf("failed refresh changed persisted node/detour: before=(%d,%q) after=(%d,%q)",
			beforeOffice.ID, beforeOffice.Config.DetourRef, afterOffice.ID, afterOffice.Config.DetourRef)
	}
}

func TestInvalidOnlyRefreshRejectedAndPreservesWorkingNodes(t *testing.T) {
	const good = `{"outbounds":[{"type":"socks","tag":"saved","server":"entry.example","server_port":1080}]}`
	const bad = `{"outbounds":[{"type":"hysteria2","tag":"bad","password":"pw","realm":{"server_url":"https://demo:synthetic@coord.example","realm_id":"lab","stun_servers":["stun.example:3478"]},"tls":{"enabled":true}}]}`
	for _, mode := range []string{"NODES_ONLY", "FULL_CONFIG"} {
		t.Run(mode, func(t *testing.T) {
			var invalid atomic.Bool
			httpSub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if invalid.Load() {
					_, _ = fmt.Fprint(w, bad)
					return
				}
				_, _ = fmt.Fprint(w, good)
			}))
			defer httpSub.Close()

			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{
				Name: "loopback", Type: model.GroupSubscription, ImportMode: mode, SubscriptionUrl: httpSub.URL,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.refreshSubscriptionGroup(g); err != nil {
				t.Fatalf("initial refresh failed: %v", err)
			}
			old := s.groupProfiles(g.ID)
			if len(old) != 1 || old[0].Name != "saved" {
				t.Fatalf("unexpected initial nodes: %+v", old)
			}

			invalid.Store(true)
			if _, err := s.refreshSubscriptionGroup(g); err == nil {
				t.Fatal("invalid-only refresh unexpectedly succeeded")
			}
			got := s.groupProfiles(g.ID)
			if len(got) != 1 || got[0].ID != old[0].ID || got[0].Name != "saved" || got[0].Protocol != model.ProtocolSOCKS5 {
				t.Fatalf("invalid-only refresh corrupted saved subscription: %+v", got)
			}
		})
	}
}

func TestAWGConfOptionalBlankPassesCoreCheckConfig(t *testing.T) {
	priv := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	pub := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	for _, field := range []string{"", "I1 =\n"} {
		name := "absent"
		if field != "" {
			name = "empty_i1"
		}
		t.Run(name, func(t *testing.T) {
			raw := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\nJc = 4\nJmin = 12\nJmax = 42\n%s[Peer]\nPublicKey = %s\nEndpoint = 198.51.100.1:51820\n", priv, field, pub)
			nodes := parser.ParseSubscriptionContentWithOptions(raw, true)
			if len(nodes) != 1 {
				t.Fatalf("expected 1 imported AWG node, got %d", len(nodes))
			}
			probe, err := config.BuildUrlTestConfig(nodes[0].Config, model.AppSettings{})
			if err != nil {
				t.Fatal(err)
			}
			e := engine.New(t.TempDir(), t.TempDir())
			if err := e.CheckConfig(probe); err != nil {
				t.Fatalf("CheckConfig failed for %s: %v", name, err)
			}
		})
	}
}

func TestYAMLRefreshZeroValidNodesPreservesExisting(t *testing.T) {
	for _, tc := range []struct {
		name, replacement string
		wantErr           bool
	}{
		{"valid", "{name: entry, type: socks5, server: new.example, port: 1080}", false},
		{"bad_port", "{name: entry, type: socks5, server: new.example, port: 0}", true},
		{"duplicate_awg", "{name: entry, type: wireguard, server: new.example, port: 51820, private-key: PRIV, public-key: PUB, ip: 10.0.0.2, amnezia-wg-option: {Jc: 4, jc: 5}}", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var updated atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				node := "{name: entry, type: socks5, server: old.example, port: 1080}"
				if updated.Load() {
					node = tc.replacement
				}
				_, _ = fmt.Fprintf(w, "proxies:\n  - %s\nproxy-groups:\n  - {name: picker, type: select, proxies: [entry]}\nrules:\n  - MATCH,picker\n", node)
			}))
			defer srv.Close()

			s := newTestRPCServer(t)
			grp, err := s.store.CreateGroup(model.ProxyGroup{
				Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: srv.URL,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.refreshSubscriptionGroup(grp); err != nil {
				t.Fatalf("initial refresh failed: %v", err)
			}
			before := s.groupProfiles(grp.ID)
			if len(before) != 1 || before[0].Config.Server != "old.example" {
				t.Fatalf("unexpected initial state: %+v", before)
			}

			updated.Store(true)
			_, err = s.refreshSubscriptionGroup(grp)
			after := s.groupProfiles(grp.ID)
			if tc.wantErr {
				if err == nil || len(after) != 1 || after[0].ID != before[0].ID || after[0].Config.Server != "old.example" {
					t.Fatalf("unusable YAML overwrote subscription: err=%v after=%+v", err, after)
				}
			} else if err != nil || len(after) != 1 || after[0].Config.Server != "new.example" {
				t.Fatalf("valid refresh failed: err=%v after=%+v", err, after)
			}
		})
	}
}

func TestProviderEmptyNodesRefreshPreservesExisting(t *testing.T) {
	var updated atomic.Bool
	child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if updated.Load() {
			_, _ = fmt.Fprint(w, "proxies: []\n")
			return
		}
		_, _ = fmt.Fprint(w, "proxies:\n  - {name: entry, type: socks5, server: old.example, port: 1080}\n")
	}))
	defer child.Close()
	parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			child.Config.Handler.ServeHTTP(w, r)
			return
		}
		_, _ = fmt.Fprintf(w, "proxy-providers:\n  carrier: {type: http, url: %s/child, interval: 600}\nproxy-groups:\n  - {name: picker, type: select, use: [carrier]}\n", "http://"+r.Host)
	}))
	defer parent.Close()

	s := newTestRPCServer(t)
	g, err := s.store.CreateGroup(model.ProxyGroup{
		Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: parent.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.refreshSubscriptionGroup(g); err != nil {
		t.Fatal(err)
	}
	old := s.groupProfiles(g.ID)
	if len(old) != 1 || old[0].Config.Server != "old.example" {
		t.Fatalf("unexpected initial nodes: %+v", old)
	}

	updated.Store(true)
	if _, err := s.refreshSubscriptionGroup(g); err == nil {
		t.Fatal("expected error when provider returned HTTP 200 with zero valid nodes")
	}
	got := s.groupProfiles(g.ID)
	if len(got) != 1 || got[0].ID != old[0].ID || got[0].Config.Server != "old.example" {
		t.Fatalf("empty provider response overwrote existing nodes: %+v", got)
	}
}

func TestCycleWithValidSiblingAndInvalidFilterRejectedOnRefresh(t *testing.T) {
	makeJSON := func(members string) string {
		return fmt.Sprintf(`{"outbounds":[{"type":"selector","tag":"route","outbounds":["office"]},{"type":"selector","tag":"entry-group","outbounds":%s},{"type":"socks","tag":"entry","server":"entry.example","server_port":1080},{"type":"socks","tag":"office","server":"office.example","server_port":1080,"detour":"entry-group"}]}`, members)
	}
	for _, members := range []string{`["entry","office"]`, `["office","entry"]`, `["entry","entry-group"]`} {
		t.Run("cycle_"+members, func(t *testing.T) {
			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, _, ok, err := s.applyFullSubscriptionBody(t.Context(), g, makeJSON(`["entry"]`), 0, false, nil); !ok || err != nil {
				t.Fatalf("initial import failed: ok=%v err=%v", ok, err)
			}
			before := s.groupProfiles(g.ID)
			if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, makeJSON(members), 0, true, nil); err == nil {
				t.Fatalf("cyclic refresh %s unexpectedly succeeded", members)
			}
			after := s.groupProfiles(g.ID)
			if len(after) != len(before) || after[0].ID != before[0].ID || after[1].ID != before[1].ID {
				t.Fatalf("cyclic refresh mutated stored profiles: before=%+v after=%+v", before, after)
			}
		})
	}

	makeFilterYAML := func(filter string) string {
		return fmt.Sprintf("proxies:\n  - {name: entry, type: socks5, server: own.example, port: 1080}\n  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: entry-group}\nproxy-groups:\n  - {name: route, type: select, proxies: [office]}\n  - {name: entry-group, type: select, include-all: true, filter: '%s'}\n", filter)
	}
	t.Run("invalid_filter", func(t *testing.T) {
		s := newTestRPCServer(t)
		g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, ok, err := s.applyFullSubscriptionBody(t.Context(), g, makeFilterYAML("^entry$"), 0, false, nil); !ok || err != nil {
			t.Fatalf("initial filter import failed: ok=%v err=%v", ok, err)
		}
		before := s.groupProfiles(g.ID)
		if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, makeFilterYAML("["), 0, true, nil); err == nil {
			t.Fatal("invalid regex filter refresh unexpectedly succeeded")
		}
		after := s.groupProfiles(g.ID)
		if len(after) != len(before) || after[0].ID != before[0].ID || after[1].ID != before[1].ID {
			t.Fatalf("invalid filter refresh mutated stored profiles")
		}
	})
}

func TestScopedProbeSameGroupNameAndSingleNodeDetour(t *testing.T) {
	makeJSON := func(host string) string {
		return fmt.Sprintf(`{"outbounds":[{"type":"selector","tag":"route","outbounds":["office"]},{"type":"selector","tag":"entry-group","outbounds":["entry"]},{"type":"socks","tag":"entry","server":"%s","server_port":1080},{"type":"socks","tag":"office","server":"office.example","server_port":1080,"detour":"entry-group"}]}`, host)
	}
	s := newTestRPCServer(t)
	var groups []model.ProxyGroup
	for _, host := range []string{"a.example", "b.example"} {
		g, err := s.store.CreateGroup(model.ProxyGroup{Name: host, Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, ok, err := s.applyFullSubscriptionBody(t.Context(), g, makeJSON(host), 0, false, nil); !ok || err != nil {
			t.Fatalf("setup %s failed: ok=%v err=%v", host, ok, err)
		}
		groups = append(groups, g)
	}

	extractProbeEntry := func(raw string, officeTag string) string {
		var cfg struct {
			Outbounds []struct{ Tag, Server, Detour string }
		}
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatal(err)
		}
		var hop string
		for _, ob := range cfg.Outbounds {
			if ob.Tag == officeTag {
				hop = ob.Detour
			}
		}
		for _, ob := range cfg.Outbounds {
			if ob.Tag == hop {
				return ob.Server
			}
		}
		return ""
	}

	var bothOffices []model.ProxyProfile
	for _, g := range groups {
		var office model.ProxyProfile
		for _, p := range s.groupProfiles(g.ID) {
			if p.Name == "office" {
				office = p
			}
		}
		bothOffices = append(bothOffices, office)

		// Single-target probe with ALL policy groups passed must stay within g.ID.
		raw, err := config.BuildBatchUrlTestConfigWithTopology([]model.ProxyProfile{office}, s.store.Profiles(), s.store.PolicyGroups(), s.store.Settings())
		if err != nil {
			t.Fatal(err)
		}
		if got := extractProbeEntry(raw, fmt.Sprintf("node-%d", office.ID)); got != g.Name {
			t.Fatalf("scoped probe for %s used wrong entry %q", g.Name, got)
		}

		// Both PolicyGroupsEnabled=true and PolicyGroupsEnabled=false must compile & pass CheckConfig.
		for _, policyMode := range []bool{true, false} {
			st := s.store.Settings()
			st.OutboundMode = "RULE"
			st.PolicyGroupsEnabled = policyMode
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = office.ID
			built, err := s.buildActiveRuntimeWithOverrides(office.ID, st, "")
			if err != nil {
				t.Fatalf("%s policy=%v buildActiveRuntimeWithOverrides failed: %v", g.Name, policyMode, err)
			}
			if !strings.Contains(built.ConfigJSON, g.Name) || !strings.Contains(built.ConfigJSON, "office.example") {
				t.Fatalf("%s policy=%v missing expected entry/exit in runtime config", g.Name, policyMode)
			}
			if !policyMode && built.MultiGroupMode {
				t.Fatalf("single-node mode unexpectedly activated MultiGroupMode")
			}
			if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
				t.Fatalf("%s policy=%v CheckConfig failed: %v", g.Name, policyMode, err)
			}
		}
	}

	// Combined multi-subscription batch probe must resolve BOTH targets to their respective entries.
	rawBatch, err := config.BuildBatchUrlTestConfigWithTopology(bothOffices, s.store.Profiles(), s.store.PolicyGroups(), s.store.Settings())
	if err != nil {
		t.Fatal(err)
	}
	for i, g := range groups {
		if got := extractProbeEntry(rawBatch, fmt.Sprintf("node-%d", bothOffices[i].ID)); got != g.Name {
			t.Fatalf("combined batch probe for %s got %q", g.Name, got)
		}
	}
}

func TestDynamicGroupCycleIndependentOfGroupOrder(t *testing.T) {
	for _, dynamicFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("dynamic_first_%t", dynamicFirst), func(t *testing.T) {
			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
			if err != nil {
				t.Fatal(err)
			}
			initial := "proxies:\n  - {name: entry, type: socks5, server: own.example, port: 1080}\n  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: entry-group}\nproxy-groups:\n  - {name: route, type: select, proxies: [office]}\n  - {name: entry-group, type: select, include-all: true, filter: '^entry$'}\n"
			if _, _, _, _, ok, err := s.applyFullSubscriptionBody(t.Context(), g, initial, 0, false, nil); !ok || err != nil {
				t.Fatalf("initial import failed: ok=%v err=%v", ok, err)
			}
			updated := "proxies:\n  - {name: entry, type: socks5, server: own.example, port: 1080}\n  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: entry-group}\nproxy-groups:\n"
			if dynamicFirst {
				updated += "  - {name: entry-group, type: select, include-all: true}\n  - {name: route, type: select, proxies: [office]}\n"
			} else {
				updated += "  - {name: route, type: select, proxies: [office]}\n  - {name: entry-group, type: select, include-all: true}\n"
			}
			if _, _, _, _, ok, err := s.applyFullSubscriptionBody(t.Context(), g, updated, 0, true, nil); !ok || err != nil {
				t.Fatalf("refresh failed: ok=%v err=%v", ok, err)
			}
			var office model.ProxyProfile
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "office" {
					office = p
				}
			}
			st := s.store.Settings()
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = office.ID
			st.PolicyGroupsEnabled = true
			st.OutboundMode = "RULE"
			built, err := s.buildActiveRuntimeWithOverrides(office.ID, st, "")
			if err != nil {
				t.Fatalf("buildActiveRuntimeWithOverrides: %v", err)
			}
			if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
				t.Fatalf("CheckConfig failed (dynamic_first=%t): %v", dynamicFirst, err)
			}
			var parsed struct {
				Outbounds []struct {
					Tag       string   `json:"tag"`
					Server    string   `json:"server"`
					Outbounds []string `json:"outbounds"`
				} `json:"outbounds"`
			}
			if err := json.Unmarshal([]byte(built.ConfigJSON), &parsed); err != nil {
				t.Fatal(err)
			}
			tagServer := map[string]string{}
			for _, ob := range parsed.Outbounds {
				if ob.Server != "" {
					tagServer[ob.Tag] = ob.Server
				}
			}
			for _, ob := range parsed.Outbounds {
				if ob.Tag == "entry-group" {
					for _, m := range ob.Outbounds {
						if tagServer[m] == "office.example" {
							t.Fatalf("entry-group included its own dependent exit office.example: %v", ob.Outbounds)
						}
					}
				}
			}
		})
	}
}

func TestStalePolicyGroupSelectionIgnoredOnSingleNodeAndProbe(t *testing.T) {
	extractVia := func(t *testing.T, raw, host string) string {
		t.Helper()
		var parsed struct {
			Outbounds []struct{ Tag, Server, Detour string }
		}
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			t.Fatal(err)
		}
		for _, ob := range parsed.Outbounds {
			if ob.Server != host {
				continue
			}
			for _, inner := range parsed.Outbounds {
				if inner.Tag == ob.Detour && inner.Server != "" {
					return inner.Server
				}
			}
			return ob.Detour
		}
		return "missing"
	}

	makeJSON := func(host, members string) string {
		return fmt.Sprintf(`{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"route","outbounds":["office"]},{"type":"selector","tag":"entry-group","outbounds":%s},{"type":"socks","tag":"entry","server":"%s","server_port":1080},{"type":"socks","tag":"office","server":"office.example","server_port":1080,"detour":"entry-group"}]}`, members, host)
	}
	for _, kind := range []string{"still_member", "removed_direct", "filtered_node"} {
		t.Run(kind, func(t *testing.T) {
			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
			if err != nil {
				t.Fatal(err)
			}
			oldDoc := makeJSON("entry.example", `["direct","entry"]`)
			newDoc := makeJSON("new.example", `["entry","direct"]`)
			want := ""
			if kind == "removed_direct" {
				newDoc = makeJSON("new.example", `["entry"]`)
				want = "new.example"
			}
			if kind == "filtered_node" {
				oldDoc = "proxies:\n  - {name: entry, type: socks5, server: own.example, port: 1080}\n  - {name: other, type: socks5, server: other.example, port: 1080}\n  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: entry-group}\nproxy-groups:\n  - {name: route, type: select, proxies: [office]}\n  - {name: entry-group, type: select, include-all: true, filter: '^(entry|other)$'}\n"
				newDoc = strings.Replace(oldDoc, "^(entry|other)$", "^entry$", 1)
				want = "own.example"
			}
			if _, _, _, _, ok, err := s.applyFullSubscriptionBody(t.Context(), g, oldDoc, 0, false, nil); !ok || err != nil {
				t.Fatalf("initial import failed: ok=%v err=%v", ok, err)
			}
			sel := "direct"
			if kind == "filtered_node" {
				for _, p := range s.groupProfiles(g.ID) {
					if p.Name == "other" {
						sel = fmt.Sprintf("node:%d", p.ID)
					}
				}
			}
			if err := s.store.UpdatePolicyGroupSelectionForOrigin("entry-group", sel, g.ID); err != nil {
				t.Fatal(err)
			}
			if _, _, _, _, ok, err := s.applyFullSubscriptionBody(t.Context(), g, newDoc, 0, true, nil); !ok || err != nil {
				t.Fatalf("refresh failed: ok=%v err=%v", ok, err)
			}
			var office model.ProxyProfile
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "office" {
					office = p
				}
			}
			st := s.store.Settings()
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = office.ID
			st.PolicyGroupsEnabled = false
			st.OutboundMode = "RULE"
			built, err := s.buildActiveRuntimeWithOverrides(office.ID, st, "")
			if err != nil {
				t.Fatal(err)
			}
			probeRaw, err := config.BuildBatchUrlTestConfigWithTopology([]model.ProxyProfile{office}, s.store.Profiles(), s.store.AllEffectivePolicyGroups(), s.store.Settings())
			if err != nil {
				t.Fatal(err)
			}
			singleVia := extractVia(t, built.ConfigJSON, "office.example")
			probeVia := extractVia(t, probeRaw, "office.example")
			if singleVia != want || probeVia != want {
				t.Fatalf("%s: single=%q probe=%q want=%q", kind, singleVia, probeVia, want)
			}
		})
	}
}

func TestPartialProviderFailurePreservesScopedGroupAndOldNodes(t *testing.T) {
	for _, state := range []string{"ok", "http_error", "empty", "invalid"} {
		t.Run(state, func(t *testing.T) {
			var updated atomic.Bool
			child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if updated.Load() && r.URL.Path == "/a" {
					switch state {
					case "http_error":
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					case "empty":
						_, _ = fmt.Fprint(w, "proxies: []\n")
						return
					case "invalid":
						_, _ = fmt.Fprint(w, "temporarily unavailable")
						return
					}
				}
				name := strings.TrimPrefix(r.URL.Path, "/")
				_, _ = fmt.Fprintf(w, "proxies:\n  - {name: %s, type: socks5, server: %s.example, port: 1080}\n", name, name)
			}))
			defer child.Close()
			parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" {
					child.Config.Handler.ServeHTTP(w, r)
					return
				}
				_, _ = fmt.Fprintf(w, "proxy-providers:\n  a: {type: http, url: %s/a}\n  b: {type: http, url: %s/b}\nproxy-groups:\n  - {name: A-only, type: select, use: [a]}\n  - {name: B-only, type: select, use: [b]}\n", "http://"+r.Host, "http://"+r.Host)
			}))
			defer parent.Close()

			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{
				Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: parent.URL,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.refreshSubscriptionGroup(g); err != nil {
				t.Fatal(err)
			}
			updated.Store(true)
			_, err = s.refreshSubscriptionGroup(g)
			if state != "ok" && err == nil {
				t.Fatalf("state=%s: expected refresh error preserving previous nodes", state)
			}
			if state == "ok" && err != nil {
				t.Fatalf("state=ok: unexpected refresh error: %v", err)
			}
			got := s.groupProfiles(g.ID)
			if len(got) != 2 {
				t.Fatalf("state=%s: expected 2 preserved nodes, got %d", state, len(got))
			}
			st := s.store.Settings()
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = got[0].ID
			st.PolicyGroupsEnabled = true
			st.OutboundMode = "RULE"
			built, err := s.buildActiveRuntimeWithOverrides(got[0].ID, st, "")
			if err != nil {
				t.Fatal(err)
			}
			var parsed struct {
				Outbounds []struct {
					Tag       string   `json:"tag"`
					Server    string   `json:"server"`
					Outbounds []string `json:"outbounds"`
				} `json:"outbounds"`
			}
			if err := json.Unmarshal([]byte(built.ConfigJSON), &parsed); err != nil {
				t.Fatal(err)
			}
			tagServer := map[string]string{}
			for _, ob := range parsed.Outbounds {
				if ob.Server != "" {
					tagServer[ob.Tag] = ob.Server
				}
			}
			for _, ob := range parsed.Outbounds {
				if ob.Tag == "A-only" {
					if len(ob.Outbounds) != 1 || tagServer[ob.Outbounds[0]] != "a.example" {
						t.Fatalf("state=%s: A-only members corrupted: %v (%v)", state, ob.Outbounds, tagServer)
					}
				}
			}
		})
	}
}

func TestCrossSubscriptionRuleAndChainResolveOwnDetourScope(t *testing.T) {
	extractVia := func(t *testing.T, raw, host string) string {
		t.Helper()
		var parsed struct {
			Outbounds []struct{ Tag, Server, Detour string }
		}
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			t.Fatal(err)
		}
		for _, ob := range parsed.Outbounds {
			if ob.Server != host {
				continue
			}
			for _, inner := range parsed.Outbounds {
				if inner.Tag == ob.Detour && inner.Server != "" {
					return inner.Server
				}
			}
			return ob.Detour
		}
		return "missing"
	}

	for _, chainInA := range []bool{false, true} {
		t.Run(fmt.Sprintf("chain_in_A_%t", chainInA), func(t *testing.T) {
			s := newTestRPCServer(t)
			var exits []model.ProxyProfile
			for _, name := range []string{"a", "b"} {
				g, err := s.store.CreateGroup(model.ProxyGroup{Name: name, Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
				if err != nil {
					t.Fatal(err)
				}
				raw := fmt.Sprintf(`{"outbounds":[{"type":"selector","tag":"route","outbounds":["office"]},{"type":"selector","tag":"entry-group","outbounds":["entry"]},{"type":"socks","tag":"entry","server":"%s-entry.example","server_port":1080},{"type":"socks","tag":"office","server":"%s-office.example","server_port":1080,"detour":"entry-group"}]}`, name, name)
				if _, _, _, _, ok, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, false, nil); !ok || err != nil {
					t.Fatalf("setup %s failed: ok=%v err=%v", name, ok, err)
				}
				for _, p := range s.groupProfiles(g.ID) {
					if p.Name == "office" {
						exits = append(exits, p)
					}
				}
			}
			a, b := exits[0], exits[1]

			// 1. Direct rule targeting B's node while A is active.
			if _, err := s.store.SaveRule(model.RoutingRule{
				Name: "direct-B", Enabled: true, Domains: "direct-b.example", Outbound: fmt.Sprintf("node:%d", b.ID),
			}); err != nil {
				t.Fatal(err)
			}
			// 2. Two-hop chain (owned by A or B) whose first hop is B's node -> landing.
			landingCfg := model.DefaultProxyConfig()
			landingCfg.Protocol = model.ProtocolSOCKS5
			landingCfg.Server = "landing.example"
			landingCfg.ServerPort = 1080
			landing, err := s.store.SaveProfile(model.ProxyProfile{GroupID: b.GroupID, Name: "landing", Protocol: landingCfg.Protocol, Config: landingCfg})
			if err != nil {
				t.Fatal(err)
			}
			owner := b.GroupID
			if chainInA {
				owner = a.GroupID
			}
			chainCfg := model.DefaultProxyConfig()
			chainCfg.Protocol = model.ProtocolChain
			chainCfg.ChainHops = []string{fmt.Sprintf("node:%d", b.ID), fmt.Sprintf("node:%d", landing.ID)}
			chain, err := s.store.SaveProfile(model.ProxyProfile{GroupID: owner, Name: "B-chain", Protocol: model.ProtocolChain, Config: chainCfg})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.store.SaveRule(model.RoutingRule{
				Name: "chain-B", Enabled: true, Domains: "chain-b.example", Outbound: fmt.Sprintf("node:%d", chain.ID),
			}); err != nil {
				t.Fatal(err)
			}

			st := s.store.Settings()
			st.SelectedGroupId = a.GroupID
			st.SelectedProfileId = a.ID
			st.PolicyGroupsEnabled = false
			st.OutboundMode = "RULE"
			built, err := s.buildActiveRuntimeWithOverrides(a.ID, st, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
				t.Fatalf("CheckConfig failed: %v", err)
			}
			if via := extractVia(t, built.ConfigJSON, "b-office.example"); via != "b-entry.example" {
				t.Fatalf("runtime resolved B node detour to %q, want b-entry.example", via)
			}
			if via := extractVia(t, built.ConfigJSON, "a-office.example"); via != "a-entry.example" {
				t.Fatalf("runtime resolved A node detour to %q, want a-entry.example", via)
			}
			probeRaw, err := config.BuildBatchUrlTestConfigWithTopology([]model.ProxyProfile{chain}, s.store.Profiles(), s.store.AllEffectivePolicyGroups(), s.store.Settings())
			if err != nil {
				t.Fatal(err)
			}
			if via := extractVia(t, probeRaw, "b-office.example"); via != "b-entry.example" {
				t.Fatalf("chain probe resolved B node detour to %q, want b-entry.example", via)
			}
		})
	}
}

func TestProviderFilterIsolationAndInvalidProviderRegex(t *testing.T) {
	extractGroupMembers := func(t *testing.T, raw string, tag string) []string {
		t.Helper()
		var doc struct {
			Outbounds []struct {
				Tag       string   `json:"tag"`
				Server    string   `json:"server"`
				Outbounds []string `json:"outbounds"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		byTag := map[string]string{}
		var refs []string
		for _, ob := range doc.Outbounds {
			if ob.Server != "" {
				byTag[ob.Tag] = ob.Server
			}
			if ob.Tag == tag {
				refs = ob.Outbounds
			}
		}
		out := make([]string, 0, len(refs))
		for _, r := range refs {
			if s := byTag[r]; s != "" {
				out = append(out, s)
			} else {
				out = append(out, r)
			}
		}
		return out
	}

	for _, scenario := range []string{"unchanged", "provider_no_match", "group_no_match", "provider_bad_filter", "provider_bad_exclude", "group_bad_filter", "empty_body"} {
		t.Run(scenario, func(t *testing.T) {
			var update atomic.Bool
			children := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/b" {
					fmt.Fprint(w, "proxies:\n  - {name: b, type: socks5, server: b.example, port: 1080}\n")
					return
				}
				if update.Load() && scenario == "empty_body" {
					fmt.Fprint(w, "proxies: []\n")
					return
				}
				fmt.Fprintln(w, "proxies:")
				if !update.Load() || (scenario != "provider_no_match" && scenario != "group_no_match") {
					fmt.Fprintln(w, "  - {name: allowed, type: socks5, server: allowed.example, port: 1080}")
				}
				fmt.Fprintln(w, "  - {name: excluded, type: socks5, server: excluded.example, port: 1080}")
			}))
			defer children.Close()

			parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" {
					children.Config.Handler.ServeHTTP(w, r)
					return
				}
				provider := ", filter: '^allowed$'"
				group := ""
				switch scenario {
				case "group_no_match", "group_bad_filter":
					provider = ""
					group = ", filter: '^allowed$'"
					if update.Load() && scenario == "group_bad_filter" {
						group = ", filter: '['"
					}
				case "provider_bad_filter":
					if update.Load() {
						provider = ", filter: '['"
					}
				case "provider_bad_exclude":
					provider = ", exclude-filter: '^excluded$'"
					if update.Load() {
						provider = ", exclude-filter: '['"
					}
				}
				fmt.Fprintf(w, `proxy-providers:
  a: {type: http, url: %s/a%s}
  b: {type: http, url: %s/b}
proxy-groups:
  - {name: A-only, type: select, use: [a]%s}
  - {name: B-only, type: select, use: [b]}
rules:
  - DOMAIN,service.example,A-only
  - MATCH,B-only
`, "http://"+r.Host, provider, "http://"+r.Host, group)
			}))
			defer parent.Close()

			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{
				Name:            "local",
				Type:            model.GroupSubscription,
				SubscriptionUrl: parent.URL,
				ImportMode:      "FULL_CONFIG",
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.refreshSubscriptionGroup(g); err != nil {
				t.Fatalf("initial refresh failed: %v", err)
			}
			var b model.ProxyProfile
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "b" {
					b = p
				}
			}
			if b.ID == 0 {
				t.Fatal("missing node b")
			}
			if _, err := s.store.UpdateSettings(func(cfg *model.AppSettings) {
				cfg.SelectedGroupId = g.ID
				cfg.SelectedProfileId = b.ID
				cfg.PolicyGroupsEnabled = true
				cfg.OutboundMode = "RULE"
			}); err != nil {
				t.Fatal(err)
			}

			update.Store(true)
			_, refreshErr := s.refreshSubscriptionGroup(g)
			if scenario == "unchanged" {
				if refreshErr != nil {
					t.Fatalf("unchanged refresh failed: %v", refreshErr)
				}
			} else if refreshErr == nil {
				t.Fatalf("scenario %s expected refresh error to preserve previous scoped config", scenario)
			} else if strings.Contains(refreshErr.Error(), children.URL) {
				t.Fatalf("scenario %s leaked provider URL in error: %v", scenario, refreshErr)
			}

			st := s.store.Settings()
			built, err := s.buildActiveRuntimeWithOverrides(st.SelectedProfileId, st, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
				t.Fatalf("CheckConfig failed: %v", err)
			}
			after := extractGroupMembers(t, built.ConfigJSON, "A-only")
			if len(after) != 1 || after[0] != "allowed.example" {
				t.Fatalf("scenario %s: A-only members=%v, want [allowed.example]", scenario, after)
			}
		})
	}
}

func TestNestedDynamicEntryBothOrdersPolicySingleAndProbe(t *testing.T) {
	extractVia := func(t *testing.T, raw string, server string) string {
		t.Helper()
		var doc struct {
			Outbounds []struct {
				Tag    string `json:"tag"`
				Server string `json:"server"`
				Detour string `json:"detour"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		byTag := map[string]string{}
		for _, ob := range doc.Outbounds {
			if ob.Server != "" {
				byTag[ob.Tag] = ob.Server
			}
		}
		for _, ob := range doc.Outbounds {
			if ob.Server == server {
				if s := byTag[ob.Detour]; s != "" {
					return s
				}
				return ob.Detour
			}
		}
		return "missing"
	}

	for _, tc := range []struct {
		filter    string
		poolFirst bool
	}{
		{"^entry$", false},
		{"^(entry|middle)$", false},
		{"^(entry|office)$", false},
		{"", false},
		{"", true},
	} {
		t.Run(fmt.Sprintf("poolFirst_%t_filter_%s", tc.poolFirst, tc.filter), func(t *testing.T) {
			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
			if err != nil {
				t.Fatal(err)
			}
			raw := fmt.Sprintf(`proxies:
  - {name: entry, type: socks5, server: entry.example, port: 1080}
  - {name: middle, type: socks5, server: middle.example, port: 1080, dialer-proxy: pool}
  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: middle}
proxy-groups:
  - {name: route, type: select, proxies: [office]}
  - {name: pool, type: select, include-all: true, filter: '%s'}
`, tc.filter)
			if tc.poolFirst {
				lines := strings.Split(raw, "\n")
				lines[5], lines[6] = lines[6], lines[5]
				raw = strings.Join(lines, "\n")
			}
			n, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, false, nil)
			if err != nil || n != 3 {
				t.Fatalf("setup failed: n=%d err=%v", n, err)
			}
			var exit model.ProxyProfile
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "office" {
					exit = p
				}
			}
			st := s.store.Settings()
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = exit.ID
			st.OutboundMode = "RULE"
			for _, policy := range []bool{true, false} {
				st.PolicyGroupsEnabled = policy
				built, err := s.buildActiveRuntimeWithOverrides(exit.ID, st, "")
				if err != nil {
					t.Fatalf("policy=%t runtime build failed: %v", policy, err)
				}
				if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
					t.Fatalf("policy=%t CheckConfig failed: %v", policy, err)
				}
				if got := extractVia(t, built.ConfigJSON, "office.example"); got != "middle.example" {
					t.Fatalf("policy=%t exit via=%q, want middle.example", policy, got)
				}
				if !policy {
					if got := extractVia(t, built.ConfigJSON, "middle.example"); got != "entry.example" {
						t.Fatalf("single-node middle via=%q, want entry.example", got)
					}
				}
			}
			probeRaw, err := config.BuildBatchUrlTestConfigWithTopology([]model.ProxyProfile{exit}, s.store.Profiles(), s.store.AllEffectivePolicyGroups(), st)
			if err != nil {
				t.Fatalf("probe build failed: %v", err)
			}
			if got := extractVia(t, probeRaw, "office.example"); got != "middle.example" {
				t.Fatalf("probe exit via=%q, want middle.example", got)
			}
			if got := extractVia(t, probeRaw, "middle.example"); got != "entry.example" {
				t.Fatalf("probe middle via=%q, want entry.example", got)
			}
		})
	}
}

func TestLegacyUnderscoreSelectionSurvivesIdRemap(t *testing.T) {
	extractVia := func(t *testing.T, raw string, server string) string {
		t.Helper()
		var doc struct {
			Outbounds []struct {
				Tag    string `json:"tag"`
				Server string `json:"server"`
				Detour string `json:"detour"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		byTag := map[string]string{}
		for _, ob := range doc.Outbounds {
			if ob.Server != "" {
				byTag[ob.Tag] = ob.Server
			}
		}
		for _, ob := range doc.Outbounds {
			if ob.Server == server {
				return byTag[ob.Detour]
			}
		}
		return "missing"
	}

	for _, prefix := range []string{"node:", "node_"} {
		t.Run(prefix, func(t *testing.T) {
			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
			if err != nil {
				t.Fatal(err)
			}
			raw := `proxies:
  - {name: entry, type: socks5, server: first.example, port: 1080}
  - {name: preferred, type: socks5, server: preferred.example, port: 1080}
  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: pool}
proxy-groups:
  - {name: pool, type: select, proxies: [entry, preferred]}
`
			if n, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, false, nil); err != nil || n != 3 {
				t.Fatalf("setup failed: n=%d err=%v", n, err)
			}
			var pref, exit model.ProxyProfile
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "preferred" {
					pref = p
				} else if p.Name == "office" {
					exit = p
				}
			}
			if err := s.store.UpdatePolicyGroupSelectionForOrigin("pool", fmt.Sprintf("%s%d", prefix, pref.ID), g.ID); err != nil {
				t.Fatal(err)
			}
			changed := strings.Replace(raw, "proxy-groups:", "  - {name: extra, type: socks5, server: extra.example, port: 1080}\nproxy-groups:", 1)
			if n, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, changed, 0, true, nil); err != nil || n != 4 {
				t.Fatalf("refresh failed: n=%d err=%v", n, err)
			}
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "office" {
					exit = p
				}
			}
			st := s.store.Settings()
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = exit.ID
			st.PolicyGroupsEnabled = false
			st.OutboundMode = "RULE"
			built, err := s.buildActiveRuntimeWithOverrides(exit.ID, st, "")
			if err != nil {
				t.Fatal(err)
			}
			if via := extractVia(t, built.ConfigJSON, "office.example"); via != "preferred.example" {
				t.Fatalf("prefix %s lost preferred selection after ID remap: got %q, want preferred.example", prefix, via)
			}
		})
	}
}

func TestScopedProviderMemberIdentityNoKeywordOrGroupHijack(t *testing.T) {
	extractGroupMembers := func(t *testing.T, raw string, tag string) []string {
		t.Helper()
		var doc struct {
			Outbounds []struct {
				Tag       string   `json:"tag"`
				Server    string   `json:"server"`
				Outbounds []string `json:"outbounds"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		byTag := map[string]string{}
		var refs []string
		for _, ob := range doc.Outbounds {
			if ob.Server != "" {
				byTag[ob.Tag] = ob.Server
			}
			if ob.Tag == tag {
				refs = ob.Outbounds
			}
		}
		out := make([]string, 0, len(refs))
		for _, r := range refs {
			if s := byTag[r]; s != "" {
				out = append(out, s)
			} else {
				out = append(out, r)
			}
		}
		return out
	}

	for _, tc := range []struct {
		name, label, groupExtra, want string
	}{
		{"normal", "standard", "", "a.example"},
		{"empty_filter", "standard", ", filter: '^nothing$'", "block"},
		{"same_as_group", "Other", "", "a.example"},
		{"same_as_direct", "Direct", "", "a.example"},
		{"same_as_pass", "pass", "", "a.example"},
		{"explicit_direct", "standard", ", proxies: [DIRECT], filter: '^nothing$'", "direct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, "proxies:\n  - {name: '%s', type: socks5, server: a.example, port: 1080}\n", tc.label)
			}))
			defer child.Close()
			raw := fmt.Sprintf(`proxies:
  - {name: b, type: socks5, server: b.example, port: 1080}
proxy-providers:
  a: {type: http, url: %s/nodes}
proxy-groups:
  - {name: A-only, type: select, use: [a]%s}
  - {name: Other, type: select, proxies: [b]}
rules:
  - DOMAIN,service.example,A-only
  - MATCH,Other
`, child.URL, tc.groupExtra)
			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
			if err != nil {
				t.Fatal(err)
			}
			n, _, _, warnings, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, false, nil)
			if tc.name == "empty_filter" {
				review, ok := err.(*subscriptionReview)
				if !ok || review.blocked || len(warnings) != 1 || len(s.groupProfiles(g.ID)) != 0 {
					t.Fatalf("empty scoped group should require confirmation before saving: %v", err)
				}
				n, _, _, _, _, err = s.applyFullSubscriptionWithPublisher(t.Context(), &g, raw, 0, false, nil, nil, subscriptionConfirmation{Warnings: warnings, PreviewID: review.previewID})
			}
			if err != nil || n != 2 {
				t.Fatalf("import failed: n=%d err=%v", n, err)
			}
			var b model.ProxyProfile
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "b" {
					b = p
				}
			}
			st := s.store.Settings()
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = b.ID
			st.PolicyGroupsEnabled = true
			st.OutboundMode = "RULE"
			built, err := s.buildActiveRuntimeWithOverrides(b.ID, st, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
				t.Fatalf("CheckConfig failed: %v", err)
			}
			members := extractGroupMembers(t, built.ConfigJSON, "A-only")
			if len(members) != 1 || members[0] != tc.want {
				t.Fatalf("%s: A-only=%v, want [%s]", tc.name, members, tc.want)
			}
		})
	}
}

func TestDeterministicProviderRefreshAndStableNodeIdentityRemap(t *testing.T) {
	selectorDefaultServer := func(t *testing.T, raw string, groupTag string) string {
		t.Helper()
		var doc struct {
			Outbounds []struct {
				Tag     string `json:"tag"`
				Server  string `json:"server"`
				Default string `json:"default"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		byTag := map[string]string{}
		for _, ob := range doc.Outbounds {
			if ob.Server != "" {
				byTag[ob.Tag] = ob.Server
			}
		}
		for _, ob := range doc.Outbounds {
			if ob.Tag == groupTag {
				return byTag[ob.Default]
			}
		}
		return ""
	}

	// 1. Repeated identical refreshes with colliding names across providers stay 100% stable (0 ID churn, 0 drift).
	t.Run("unchanged_duplicate_providers", func(t *testing.T) {
		child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := strings.TrimPrefix(r.URL.Path, "/")
			fmt.Fprintf(w, "proxies:\n  - {name: Berlin01, type: socks5, server: %s.example, port: 1080}\n", host)
		}))
		defer child.Close()
		raw := fmt.Sprintf(`proxy-providers:
  a: {type: http, url: %s/a}
  b: {type: http, url: %s/b}
proxy-groups:
  - {name: both, type: select, use: [a, b]}
`, child.URL, child.URL)
		s := newTestRPCServer(t)
		g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
		if err != nil {
			t.Fatal(err)
		}
		if n, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, false, nil); err != nil || n != 2 {
			t.Fatalf("setup failed: n=%d err=%v", n, err)
		}
		var wantA model.ProxyProfile
		for _, p := range s.groupProfiles(g.ID) {
			if p.Config.Server == "a.example" {
				wantA = p
			}
		}
		if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = wantA.ID
			st.PolicyGroupsEnabled = true
			st.OutboundMode = "RULE"
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.store.UpdatePolicyGroupSelectionForOrigin("both", fmt.Sprintf("node:%d", wantA.ID), g.ID); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 20; i++ {
			if n, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, true, nil); err != nil || n != 2 {
				t.Fatalf("refresh %d failed: n=%d err=%v", i, n, err)
			}
			active, ok := s.store.GetProfile(s.store.Settings().SelectedProfileId)
			if !ok || active.ID != wantA.ID || active.Config.Server != "a.example" {
				t.Fatalf("refresh %d drifted: active=%+v wantID=%d", i, active, wantA.ID)
			}
		}
	})

	// 2. Adding a new inline node with the same name as an existing provider node must NOT hijack selection.
	t.Run("new_inline_name_collision", func(t *testing.T) {
		child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintln(w, "proxies:\n  - {name: Berlin01, type: socks5, server: a.example, port: 1080}")
		}))
		defer child.Close()
		raw := fmt.Sprintf(`proxy-providers:
  a: {type: http, url: %s/a}
proxy-groups:
  - {name: both, type: select, include-all: true}
`, child.URL)
		s := newTestRPCServer(t)
		g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
		if err != nil {
			t.Fatal(err)
		}
		if n, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, false, nil); err != nil || n != 1 {
			t.Fatalf("setup failed: n=%d err=%v", n, err)
		}
		wanted := s.groupProfiles(g.ID)[0]
		if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = wanted.ID
			st.PolicyGroupsEnabled = true
			st.OutboundMode = "RULE"
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.store.UpdatePolicyGroupSelectionForOrigin("both", fmt.Sprintf("node:%d", wanted.ID), g.ID); err != nil {
			t.Fatal(err)
		}
		updated := "proxies:\n  - {name: Berlin01, type: socks5, server: inline.example, port: 1080}\n" + raw
		if n, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, updated, 0, true, nil); err != nil || n != 2 {
			t.Fatalf("refresh failed: n=%d err=%v", n, err)
		}
		st := s.store.Settings()
		active, ok := s.store.GetProfile(st.SelectedProfileId)
		if !ok || active.Config.Server != "a.example" {
			t.Fatalf("active profile hijacked by new inline node: %+v", active)
		}
		built, err := s.buildActiveRuntimeWithOverrides(active.ID, st, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := selectorDefaultServer(t, built.ConfigJSON, "both"); got != "a.example" {
			t.Fatalf("selector default hijacked to %q, want a.example", got)
		}
	})

	// 3. Shared host with distinct accounts & same-provider IP rotation preserve exact identity.
	t.Run("shared_host_accounts_and_provider_ip_rotation", func(t *testing.T) {
		var rotated atomic.Bool
		child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := "a1.example"
			if rotated.Load() {
				host = "a2.example"
			}
			fmt.Fprintf(w, "proxies:\n  - {name: Berlin01, type: socks5, server: %s, port: 1080}\n", host)
		}))
		defer child.Close()
		buildDoc := func(renamed bool) string {
			n1, n2 := "Acct1", "Acct2"
			if renamed {
				n1, n2 = "Acct1-Renamed", "Acct2-Renamed"
			}
			return fmt.Sprintf(`proxies:
  - {name: %s, type: socks5, server: shared.example, port: 1080, username: u1, password: p1}
  - {name: %s, type: socks5, server: shared.example, port: 1080, username: u2, password: p2}
proxy-providers:
  a: {type: http, url: %s/a}
proxy-groups:
  - {name: both, type: select, include-all: true}
`, n1, n2, child.URL)
		}
		s := newTestRPCServer(t)
		g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
		if err != nil {
			t.Fatal(err)
		}
		if n, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, buildDoc(false), 0, false, nil); err != nil || n != 3 {
			t.Fatalf("setup failed: n=%d err=%v", n, err)
		}
		var acct2, provA model.ProxyProfile
		for _, p := range s.groupProfiles(g.ID) {
			if p.Config.Username == "u2" {
				acct2 = p
			} else if p.Config.SourceProvider == "a" {
				provA = p
			}
		}
		if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = acct2.ID
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.store.UpdatePolicyGroupSelectionForOrigin("both", fmt.Sprintf("node:%d", provA.ID), g.ID); err != nil {
			t.Fatal(err)
		}
		rotated.Store(true)
		if n, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, buildDoc(true), 0, true, nil); err != nil || n != 3 {
			t.Fatalf("refresh failed: n=%d err=%v", n, err)
		}
		active, _ := s.store.GetProfile(s.store.Settings().SelectedProfileId)
		if active.Config.Username != "u2" {
			t.Fatalf("shared-host account drifted on rename: got username=%q, want u2", active.Config.Username)
		}
		st := s.store.Settings()
		st.PolicyGroupsEnabled = true
		built, err := s.buildActiveRuntimeWithOverrides(active.ID, st, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := selectorDefaultServer(t, built.ConfigJSON, "both"); got != "a2.example" {
			t.Fatalf("same-provider IP rotation lost selection: got %q, want a2.example", got)
		}
	})
}

func TestAsymmetricDynamicGroupsPreserveReachableGroupInBothOrders(t *testing.T) {
	extractGroupMembers := func(t *testing.T, raw string, tag string) []string {
		t.Helper()
		var doc struct {
			Outbounds []struct {
				Tag       string   `json:"tag"`
				Server    string   `json:"server"`
				Outbounds []string `json:"outbounds"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		byTag := map[string]string{}
		var refs []string
		for _, ob := range doc.Outbounds {
			if ob.Server != "" {
				byTag[ob.Tag] = ob.Server
			}
			if ob.Tag == tag {
				refs = ob.Outbounds
			}
		}
		out := make([]string, 0, len(refs))
		for _, r := range refs {
			if s := byTag[r]; s != "" {
				out = append(out, s)
			} else {
				out = append(out, r)
			}
		}
		return out
	}

	for _, tc := range []struct {
		name             string
		reverse, overlap bool
	}{
		{"no_overlap", false, false},
		{"a_first", false, true},
		{"b_first", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
			if err != nil {
				t.Fatal(err)
			}
			filter := "^entry$"
			if tc.overlap {
				filter = "^(entry|relay-a)$"
			}
			a := fmt.Sprintf("  - {name: pool-a, type: select, include-all: true, filter: '%s'}", filter)
			b := "  - {name: pool-b, type: select, include-all: true, filter: '^relay-b$'}"
			if tc.reverse {
				a, b = b, a
			}
			raw := fmt.Sprintf(`proxies:
  - {name: entry, type: socks5, server: entry.example, port: 1080}
  - {name: relay-a, type: socks5, server: a.example, port: 1080, dialer-proxy: pool-b}
  - {name: relay-b, type: socks5, server: b.example, port: 1080, dialer-proxy: pool-a}
proxy-groups:
%s
%s
rules:
  - DOMAIN,service.example,pool-b
  - MATCH,pool-a
`, a, b)
			if n, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, false, nil); err != nil || n != 3 {
				t.Fatalf("import failed: n=%d err=%v", n, err)
			}
			var target model.ProxyProfile
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "relay-b" {
					target = p
				}
			}
			st := s.store.Settings()
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = target.ID
			st.PolicyGroupsEnabled = true
			st.OutboundMode = "RULE"
			built, err := s.buildActiveRuntimeWithOverrides(target.ID, st, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
				t.Fatalf("CheckConfig failed: %v", err)
			}
			if gotB := extractGroupMembers(t, built.ConfigJSON, "pool-b"); len(gotB) != 1 || gotB[0] != "b.example" {
				t.Fatalf("%s: pool-b=%v, want [b.example]", tc.name, gotB)
			}
			if gotA := extractGroupMembers(t, built.ConfigJSON, "pool-a"); len(gotA) != 1 || gotA[0] != "entry.example" {
				t.Fatalf("%s: pool-a=%v, want [entry.example]", tc.name, gotA)
			}
		})
	}
}

func TestProbeCompileFailureClearsStaleLatencyAndClassifiesError(t *testing.T) {
	s := newTestRPCServer(t)
	g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupManual})
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := s.store.ReplaceGroupProfiles(g.ID, []model.ProxyProfile{
		{GroupID: g.ID, Name: "stale-secret-node", Protocol: "SOCKS5", Config: model.ProxyConfig{Protocol: "SOCKS5", Server: "secret-host.example", ServerPort: 1080, DetourRef: "pg:missing"}},
		{GroupID: g.ID, Name: "fine", Protocol: "SOCKS5", Config: model.ProxyConfig{Protocol: "SOCKS5", Server: "fine.example", ServerPort: 1080}},
	})
	if err != nil || len(nodes) != 2 {
		t.Fatal(err)
	}
	id := nodes[0].ID
	if err := s.store.UpdateProfileLatency(id, 42); err != nil {
		t.Fatal(err)
	}
	_, runErr := s.runUrlTestBatch([]int64{id})
	if runErr == nil {
		t.Fatal("expected compile failure error")
	}
	if runErr.Error() != "configuration: missing detour target" {
		t.Fatalf("unexpected sanitized error: %q", runErr.Error())
	}
	for _, forbidden := range []string{"stale-secret-node", "secret-host.example", "missing"} {
		if forbidden != "missing" && strings.Contains(runErr.Error(), forbidden) {
			t.Fatalf("error leaked %q: %q", forbidden, runErr.Error())
		}
	}
	after, ok := s.store.GetProfile(id)
	if !ok || after.LatencyMs != 0 {
		t.Fatalf("stale latency not cleared after all-failed compile: latency=%d", after.LatencyMs)
	}
}

func TestScopedProviderRawNameFilteringImmuneToDedupSuffix(t *testing.T) {
	extractGroupMembers := func(t *testing.T, raw string, tag string) []string {
		t.Helper()
		var doc struct {
			Outbounds []struct {
				Tag       string   `json:"tag"`
				Server    string   `json:"server"`
				Outbounds []string `json:"outbounds"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		byTag := map[string]string{}
		var refs []string
		for _, ob := range doc.Outbounds {
			if ob.Server != "" {
				byTag[ob.Tag] = ob.Server
			}
			if ob.Tag == tag {
				refs = ob.Outbounds
			}
		}
		out := make([]string, 0, len(refs))
		for _, r := range refs {
			if s := byTag[r]; s != "" {
				out = append(out, s)
			} else {
				out = append(out, r)
			}
		}
		return out
	}

	for _, tc := range []struct {
		name, groupFilter, providerFilter, want string
		collision                               bool
	}{
		{"unchanged", ", filter: '^Berlin01$'", "", "b.example", false},
		{"group_include", ", filter: '^Berlin01$'", "", "b.example", true},
		{"group_exclude", ", exclude-filter: '^Berlin01$'", "", "safe.example", true},
		{"provider_include", "", ", filter: '^Berlin01$'", "b.example", true},
		{"provider_exclude", "", ", exclude-filter: '^Berlin01$'", "safe.example", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var refreshed atomic.Bool
			child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/a" {
					name := "Other"
					if tc.collision && refreshed.Load() {
						name = "Berlin01"
					}
					fmt.Fprintf(w, "proxies:\n  - {name: %s, type: socks5, server: a.example, port: 1080}\n", name)
					return
				}
				fmt.Fprintln(w, "proxies:\n  - {name: Berlin01, type: socks5, server: b.example, port: 1080}\n  - {name: Safe, type: socks5, server: safe.example, port: 1080}")
			}))
			defer child.Close()
			raw := fmt.Sprintf(`proxy-providers:
  a: {type: http, url: %s/a}
  b: {type: http, url: %s/b%s}
proxy-groups:
  - {name: B-only, type: select, use: [b]%s}
  - {name: A-only, type: select, use: [a]}
rules:
  - DOMAIN,service.example,B-only
  - MATCH,A-only
`, child.URL, child.URL, tc.providerFilter, tc.groupFilter)

			getMembers := func(s *Server, g model.ProxyGroup) string {
				t.Helper()
				st := s.store.Settings()
				profs := s.groupProfiles(g.ID)
				st.SelectedGroupId = g.ID
				st.SelectedProfileId = profs[0].ID
				st.PolicyGroupsEnabled = true
				st.OutboundMode = "RULE"
				built, err := s.buildActiveRuntimeWithOverrides(profs[0].ID, st, "")
				if err != nil {
					t.Fatal(err)
				}
				if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
					t.Fatal(err)
				}
				return strings.Join(extractGroupMembers(t, built.ConfigJSON, "B-only"), ",")
			}

			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, false, nil); err != nil {
				t.Fatal(err)
			}
			if got := getMembers(s, g); got != tc.want {
				t.Fatalf("before=%s want=%s", got, tc.want)
			}
			refreshed.Store(true)
			if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, true, nil); err != nil {
				t.Fatalf("refresh failed: %v", err)
			}
			if after := getMembers(s, g); after != tc.want {
				t.Fatalf("after refresh=%s want=%s", after, tc.want)
			}
			// Fresh import under collision must also preserve exact SourceName filtering.
			s2 := newTestRPCServer(t)
			g2, err := s2.store.CreateGroup(model.ProxyGroup{Name: "fresh", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, _, _, err := s2.applyFullSubscriptionBody(t.Context(), g2, raw, 0, false, nil); err != nil {
				t.Fatalf("fresh import failed: %v", err)
			}
			if fresh := getMembers(s2, g2); fresh != tc.want {
				t.Fatalf("fresh import=%s want=%s", fresh, tc.want)
			}
		})
	}
}

func TestProviderDetourPrefersSameSourceOverCollidingNames(t *testing.T) {
	extractVia := func(t *testing.T, raw string, server string) string {
		t.Helper()
		var doc struct {
			Outbounds []struct {
				Tag    string `json:"tag"`
				Server string `json:"server"`
				Detour string `json:"detour"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		byTag := map[string]string{}
		for _, ob := range doc.Outbounds {
			if ob.Server != "" {
				byTag[ob.Tag] = ob.Server
			}
		}
		for _, ob := range doc.Outbounds {
			if ob.Server == server {
				return byTag[ob.Detour]
			}
		}
		return "missing"
	}

	for _, scenario := range []string{"unrelated", "inline", "provider"} {
		t.Run(scenario, func(t *testing.T) {
			child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/a" {
					fmt.Fprintln(w, "proxies:\n  - {name: entry, type: socks5, server: a.example, port: 1080}")
					return
				}
				fmt.Fprint(w, "proxies:\n  - {name: entry, type: socks5, server: b.example, port: 1080}\n  - {name: exit, type: socks5, server: office.example, port: 1080, dialer-proxy: entry}\n")
			}))
			defer child.Close()
			raw := fmt.Sprintf("proxy-providers:\n  b: {type: http, url: %s/b}\nproxy-groups:\n  - {name: B-only, type: select, use: [b], filter: '^exit$'}\n", child.URL)
			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, false, nil); err != nil {
				t.Fatal(err)
			}
			updated := raw
			switch scenario {
			case "provider":
				updated = strings.Replace(raw, "proxy-providers:", fmt.Sprintf("proxy-providers:\n  a: {type: http, url: %s/a}", child.URL), 1)
			case "inline":
				updated = "proxies:\n  - {name: entry, type: socks5, server: inline.example, port: 1080}\n" + raw
			default:
				updated = "proxies:\n  - {name: other, type: socks5, server: inline.example, port: 1080}\n" + raw
			}
			if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, updated, 0, true, nil); err != nil {
				t.Fatalf("refresh failed: %v", err)
			}
			var exit model.ProxyProfile
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "exit" {
					exit = p
				}
			}
			st := s.store.Settings()
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = exit.ID
			st.OutboundMode = "RULE"
			for _, policy := range []bool{true, false} {
				st.PolicyGroupsEnabled = policy
				built, err := s.buildActiveRuntimeWithOverrides(exit.ID, st, "")
				if err != nil {
					t.Fatal(err)
				}
				if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
					t.Fatal(err)
				}
				if via := extractVia(t, built.ConfigJSON, "office.example"); via != "b.example" {
					t.Fatalf("scenario=%s policy=%t office via=%q, want b.example", scenario, policy, via)
				}
			}
			probeRaw, err := config.BuildBatchUrlTestConfigWithTopology([]model.ProxyProfile{exit}, s.store.Profiles(), s.store.AllEffectivePolicyGroups(), st)
			if err != nil {
				t.Fatal(err)
			}
			if via := extractVia(t, probeRaw, "office.example"); via != "b.example" {
				t.Fatalf("scenario=%s probe office via=%q, want b.example", scenario, via)
			}
		})
	}
}

func TestProviderResponse8MiBBoundaryRejectsOverflowWithoutTruncation(t *testing.T) {
	const limit = 8 << 20
	const head = "proxies:\n  - {name: one, type: socks5, server: one.example, port: 1080}\n"
	const tail = "  - {name: two, type: socks5, server: two.example, port: 1080}\n"

	for _, scenario := range []string{"exact", "over_fixed", "over_chunked", "interrupted"} {
		t.Run(scenario, func(t *testing.T) {
			var update atomic.Bool
			child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !update.Load() {
					fmt.Fprint(w, head+tail)
					return
				}
				if scenario == "interrupted" {
					w.Header().Set("Content-Length", fmt.Sprint(len(head+tail)))
					fmt.Fprint(w, head)
					return
				}
				size := limit
				if scenario != "exact" {
					size += len(tail)
				}
				if scenario == "over_chunked" {
					w.(http.Flusher).Flush()
				} else {
					w.Header().Set("Content-Length", fmt.Sprint(size))
				}
				fmt.Fprint(w, head, "#", strings.Repeat("x", size-len(head)-len(tail)-2), "\n", tail)
			}))
			defer child.Close()
			raw := fmt.Sprintf("proxy-providers:\n  a: {type: http, url: %s/a}\nproxy-groups:\n  - {name: group, type: select, use: [a]}\n", child.URL)
			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
			if err != nil {
				t.Fatal(err)
			}
			if n, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, false, nil); err != nil || n != 2 {
				t.Fatalf("setup failed: n=%d err=%v", n, err)
			}
			var two model.ProxyProfile
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "two" {
					two = p
				}
			}
			if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
				st.SelectedGroupId = g.ID
				st.SelectedProfileId = two.ID
			}); err != nil {
				t.Fatal(err)
			}
			update.Store(true)
			_, _, _, _, _, refreshErr := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, true, nil)
			if scenario == "exact" && refreshErr != nil {
				t.Fatalf("exact 8 MiB response rejected: %v", refreshErr)
			}
			if scenario != "exact" && refreshErr == nil {
				t.Fatalf("scenario %s expected rejection, got nil", scenario)
			}
			active, _ := s.store.GetProfile(s.store.Settings().SelectedProfileId)
			if len(s.groupProfiles(g.ID)) != 2 || active.Name != "two" {
				t.Fatalf("scenario %s corrupted stored nodes/selection: count=%d active=%q", scenario, len(s.groupProfiles(g.ID)), active.Name)
			}
		})
	}
}

func TestProviderAccountRenumberingPreservesSelectedAccount(t *testing.T) {
	for _, tc := range []struct {
		name            string
		provider, reuse bool
	}{
		{"inline_reused", false, true},
		{"provider_disjoint", true, false},
		{"provider_reused", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var changed atomic.Bool
			payload := func() string {
				offset := 1
				if changed.Load() {
					offset = 3
					if tc.reuse {
						offset = 2
					}
				}
				return fmt.Sprintf("proxies:\n  - {name: Seat%d, type: socks5, server: shared.example, port: 1080, username: account-one}\n  - {name: Seat%d, type: socks5, server: shared.example, port: 1080, username: account-two}\n", offset, offset+1)
			}
			child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, payload())
			}))
			defer child.Close()
			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
			if err != nil {
				t.Fatal(err)
			}
			apply := func(refresh bool) {
				t.Helper()
				changed.Store(refresh)
				body := payload()
				if tc.provider {
					body = fmt.Sprintf("proxy-providers:\n  b: {type: http, url: %s/b}\n", child.URL)
				}
				body += "proxy-groups:\n  - {name: both, type: select, include-all: true}\n"
				if n, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, body, 0, refresh, nil); n != 2 || err != nil {
					t.Fatalf("apply(refresh=%v) failed: n=%d err=%v", refresh, n, err)
				}
			}
			apply(false)
			var selected model.ProxyProfile
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "Seat2" {
					selected = p
				}
			}
			if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
				st.SelectedGroupId = g.ID
				st.SelectedProfileId = selected.ID
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.store.UpdatePolicyGroupSelectionForOrigin("both", fmt.Sprintf("node:%d", selected.ID), g.ID); err != nil {
				t.Fatal(err)
			}
			apply(true)
			active, _ := s.store.GetProfile(s.store.Settings().SelectedProfileId)
			groups, _ := s.store.EffectivePolicyGroupsForSub(g.ID)
			var selectorUser string
			for _, p := range s.groupProfiles(g.ID) {
				if groups[0].Selected == fmt.Sprintf("node:%d", p.ID) {
					selectorUser = p.Config.Username
				}
			}
			if active.Config.Username != "account-two" || selectorUser != "account-two" {
				t.Fatalf("%s swapped account: active=%q selector=%q, want account-two", tc.name, active.Config.Username, selectorUser)
			}
		})
	}
}

func TestDynamicGroupOptionalUnavailableSiblingOrderIndependent(t *testing.T) {
	extractGroupMembers := func(t *testing.T, raw string, tag string) []string {
		t.Helper()
		var doc struct {
			Outbounds []struct {
				Tag       string   `json:"tag"`
				Server    string   `json:"server"`
				Outbounds []string `json:"outbounds"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		byTag := map[string]string{}
		var refs []string
		for _, ob := range doc.Outbounds {
			if ob.Server != "" {
				byTag[ob.Tag] = ob.Server
			}
			if ob.Tag == tag {
				refs = ob.Outbounds
			}
		}
		out := make([]string, 0, len(refs))
		for _, r := range refs {
			if s := byTag[r]; s != "" {
				out = append(out, s)
			} else {
				out = append(out, r)
			}
		}
		return out
	}

	for _, extra := range []string{"none", "empty", "reject"} {
		for _, reverse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s_reverse_%t", extra, reverse), func(t *testing.T) {
				s := newTestRPCServer(t)
				g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
				if err != nil {
					t.Fatal(err)
				}
				a := "  - {name: pool-a, type: select, include-all: true, filter: '^(entry|relay-a)$'}"
				optional := ""
				child := ""
				if extra != "none" {
					optional = ", proxies: [optional]"
					child = "  - {name: optional, type: select, include-all: true, filter: '^offline$'}\n"
					if extra == "reject" {
						child = "  - {name: optional, type: select, proxies: [REJECT]}\n"
					}
				}
				b := "  - {name: pool-b, type: select, include-all: true, filter: '^relay-b$'" + optional + "}"
				if reverse {
					a, b = b, a
				}
				raw := fmt.Sprintf("proxies:\n  - {name: entry, type: socks5, server: entry.example, port: 1080}\n  - {name: relay-a, type: socks5, server: a.example, port: 1080, dialer-proxy: pool-b}\n  - {name: relay-b, type: socks5, server: b.example, port: 1080, dialer-proxy: pool-a}\nproxy-groups:\n%s%s\n%s\nrules:\n  - DOMAIN,service.example,pool-b\n  - MATCH,pool-a\n", child, a, b)
				if n, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, false, nil); err != nil || n != 3 {
					t.Fatalf("import failed: n=%d err=%v", n, err)
				}
				var target model.ProxyProfile
				for _, p := range s.groupProfiles(g.ID) {
					if p.Name == "relay-b" {
						target = p
					}
				}
				if err := s.store.UpdatePolicyGroupSelectionForOrigin("pool-b", fmt.Sprintf("node:%d", target.ID), g.ID); err != nil {
					t.Fatal(err)
				}
				st := s.store.Settings()
				st.SelectedGroupId = g.ID
				st.SelectedProfileId = target.ID
				st.PolicyGroupsEnabled = true
				st.OutboundMode = "RULE"
				built, err := s.buildActiveRuntimeWithOverrides(target.ID, st, "")
				if err != nil {
					t.Fatal(err)
				}
				if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
					t.Fatal(err)
				}
				membersB := strings.Join(extractGroupMembers(t, built.ConfigJSON, "pool-b"), ",")
				if !strings.Contains(membersB, "b.example") {
					t.Fatalf("pool-b lost working member relay-b: got %s", membersB)
				}
			})
		}
	}
}

func TestProviderPolicyGroupDetourNotHijackedBySameNamedNode(t *testing.T) {
	resolveOfficeHop := func(t *testing.T, raw string) string {
		t.Helper()
		var doc struct {
			Outbounds []struct {
				Tag       string   `json:"tag"`
				Server    string   `json:"server"`
				Detour    string   `json:"detour"`
				Outbounds []string `json:"outbounds"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		serverByTag := map[string]string{}
		groupMembers := map[string][]string{}
		detour := ""
		for _, ob := range doc.Outbounds {
			if ob.Server != "" {
				serverByTag[ob.Tag] = ob.Server
			}
			if len(ob.Outbounds) > 0 {
				groupMembers[ob.Tag] = ob.Outbounds
			}
			if ob.Server == "office.example" {
				detour = ob.Detour
			}
		}
		if s := serverByTag[detour]; s != "" {
			return s
		}
		if members := groupMembers[detour]; len(members) > 0 {
			if s := serverByTag[members[0]]; s != "" {
				return s
			}
		}
		return detour
	}

	for _, tc := range []struct {
		name           string
		officeDetour   string
		extraProvider  string
		extraInline    string
		dropGroup      bool
		wantRefreshErr bool
		wantDetourRef  string
	}{
		{
			name:          "different_node_added",
			officeDetour:  "gateway",
			extraProvider: "  - {name: other, type: socks5, server: other.example, port: 1080}\n",
			wantDetourRef: "pg:gateway",
		},
		{
			name:          "same_provider_colliding_node_added",
			officeDetour:  "gateway",
			extraProvider: "  - {name: gateway, type: socks5, server: new.example, port: 1080}\n",
			wantDetourRef: "pg:gateway",
		},
		{
			name:          "explicit_pg_prefix",
			officeDetour:  "pg:gateway",
			extraProvider: "  - {name: gateway, type: socks5, server: new.example, port: 1080}\n",
			wantDetourRef: "pg:gateway",
		},
		{
			name:          "inline_colliding_node_added",
			officeDetour:  "gateway",
			extraInline:   "  - {name: gateway, type: socks5, server: new.example, port: 1080}\n",
			wantDetourRef: "pg:gateway",
		},
		{
			name:           "policy_group_removed_node_remains_rejected",
			officeDetour:   "gateway",
			extraProvider:  "  - {name: gateway, type: socks5, server: new.example, port: 1080}\n",
			dropGroup:      true,
			wantRefreshErr: true,
			wantDetourRef:  "pg:gateway",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var phase atomic.Int32
			child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				extra := ""
				if phase.Load() == 1 {
					extra = tc.extraProvider
				}
				fmt.Fprintf(w, "proxies:\n%s  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: %s}\n", extra, tc.officeDetour)
			}))
			defer child.Close()

			buildMain := func(updated bool) string {
				inlineExtra := ""
				if updated {
					inlineExtra = tc.extraInline
				}
				gwGroup := "  - {name: gateway, type: select, proxies: [old-entry]}\n"
				if updated && tc.dropGroup {
					gwGroup = ""
				}
				return fmt.Sprintf("proxies:\n  - {name: old-entry, type: socks5, server: old.example, port: 1080}\n%sproxy-providers:\n  b: {type: http, url: %s/b}\nproxy-groups:\n%s  - {name: B-only, type: select, use: [b]}\n", inlineExtra, child.URL, gwGroup)
			}

			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, buildMain(false), 0, false, nil); err != nil {
				t.Fatalf("initial import failed: %v", err)
			}

			phase.Store(1)
			_, _, _, _, _, refreshErr := s.applyFullSubscriptionBody(t.Context(), g, buildMain(true), 0, true, nil)
			if tc.wantRefreshErr && refreshErr == nil {
				t.Fatalf("%s: expected refresh error, got nil", tc.name)
			}
			if !tc.wantRefreshErr && refreshErr != nil {
				t.Fatalf("%s: unexpected refresh error: %v", tc.name, refreshErr)
			}

			var office model.ProxyProfile
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "office" {
					office = p
				}
			}
			if office.Config.DetourRef != tc.wantDetourRef {
				t.Fatalf("%s: stored detourRef=%q, want %q", tc.name, office.Config.DetourRef, tc.wantDetourRef)
			}
			st := s.store.Settings()
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = office.ID
			st.OutboundMode = "RULE"
			for _, policy := range []bool{true, false} {
				st.PolicyGroupsEnabled = policy
				built, err := s.buildActiveRuntimeWithOverrides(office.ID, st, "")
				if err != nil {
					t.Fatal(err)
				}
				if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
					t.Fatal(err)
				}
				if via := resolveOfficeHop(t, built.ConfigJSON); via != "old.example" {
					t.Fatalf("%s policy=%t office via=%q, want old.example", tc.name, policy, via)
				}
			}
			probeRaw, err := config.BuildBatchUrlTestConfigWithTopology([]model.ProxyProfile{office}, s.store.Profiles(), s.store.AllEffectivePolicyGroups(), st)
			if err != nil {
				t.Fatal(err)
			}
			if via := resolveOfficeHop(t, probeRaw); via != "old.example" {
				t.Fatalf("%s probe office via=%q, want old.example", tc.name, via)
			}
		})
	}
}

func TestRefreshRejectsDetourProvenanceShiftAcrossSources(t *testing.T) {
	extractOfficeDetourServer := func(t *testing.T, raw string) string {
		t.Helper()
		var doc struct {
			Outbounds []struct {
				Tag    string `json:"tag"`
				Server string `json:"server"`
				Detour string `json:"detour"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		serverByTag := map[string]string{}
		detour := ""
		for _, ob := range doc.Outbounds {
			serverByTag[ob.Tag] = ob.Server
			if ob.Server == "office.example" {
				detour = ob.Detour
			}
		}
		return serverByTag[detour]
	}

	for _, scenario := range []string{
		"keep_b_entry",
		"remove_b_entry_no_other",
		"remove_b_entry_a_has_same",
		"exclude_b_entry_a_has_same",
		"remove_b_entry_inline_has_same",
		"add_policy_group_same_name_rejected",
		"rotate_b_entry_ip_allowed",
		"explicit_rename_allowed",
	} {
		t.Run(scenario, func(t *testing.T) {
			var updated atomic.Bool
			child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/a" {
					if scenario == "remove_b_entry_no_other" {
						fmt.Fprint(w, "proxies:\n  - {name: other-a, type: socks5, server: a.example, port: 1080}\n")
						return
					}
					fmt.Fprint(w, "proxies:\n  - {name: entry, type: socks5, server: a.example, port: 1080}\n  - {name: alt, type: socks5, server: alt.example, port: 1080}\n")
					return
				}
				if !updated.Load() {
					fmt.Fprint(w, "proxies:\n  - {name: entry, type: socks5, server: b.example, port: 1080}\n  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: entry}\n")
					return
				}
				switch scenario {
				case "keep_b_entry", "exclude_b_entry_a_has_same", "add_policy_group_same_name_rejected":
					fmt.Fprint(w, "proxies:\n  - {name: entry, type: socks5, server: b.example, port: 1080}\n  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: entry}\n")
				case "rotate_b_entry_ip_allowed":
					fmt.Fprint(w, "proxies:\n  - {name: entry, type: socks5, server: b2.example, port: 1080}\n  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: entry}\n")
				case "explicit_rename_allowed":
					fmt.Fprint(w, "proxies:\n  - {name: entry, type: socks5, server: b.example, port: 1080}\n  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: alt}\n")
				default:
					fmt.Fprint(w, "proxies:\n  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: entry}\n")
				}
			}))
			defer child.Close()

			buildDoc := func(second bool) string {
				inlineProxies := ""
				if second && scenario == "remove_b_entry_inline_has_same" {
					inlineProxies = "proxies:\n  - {name: entry, type: socks5, server: inline.example, port: 1080}\n"
				}
				bFilter := ""
				if second && scenario == "exclude_b_entry_a_has_same" {
					bFilter = ", exclude-filter: '^entry$'"
				}
				extraGroup := ""
				if second && scenario == "add_policy_group_same_name_rejected" {
					extraGroup = "  - {name: entry, type: select, proxies: [DIRECT]}\n"
				}
				return fmt.Sprintf("%sproxy-providers:\n  a: {type: http, url: %s/a}\n  b: {type: http, url: %s/b%s}\nproxy-groups:\n%s  - {name: B-only, type: select, use: [b]}\n", inlineProxies, child.URL, child.URL, bFilter, extraGroup)
			}

			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, buildDoc(false), 0, false, nil); err != nil {
				t.Fatalf("initial import failed: %v", err)
			}

			updated.Store(true)
			_, _, _, _, _, refreshErr := s.applyFullSubscriptionBody(t.Context(), g, buildDoc(true), 0, true, nil)

			wantErr := scenario == "remove_b_entry_no_other" ||
				scenario == "remove_b_entry_a_has_same" ||
				scenario == "exclude_b_entry_a_has_same" ||
				scenario == "remove_b_entry_inline_has_same" ||
				scenario == "add_policy_group_same_name_rejected"
			if wantErr && refreshErr == nil {
				t.Fatalf("%s: expected refresh rejection, got nil", scenario)
			}
			if !wantErr && refreshErr != nil {
				t.Fatalf("%s: unexpected refresh error: %v", scenario, refreshErr)
			}

			wantServer := "b.example"
			if scenario == "rotate_b_entry_ip_allowed" {
				wantServer = "b2.example"
			} else if scenario == "explicit_rename_allowed" {
				wantServer = "alt.example"
			}

			var office model.ProxyProfile
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "office" {
					office = p
				}
			}
			st := s.store.Settings()
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = office.ID
			st.OutboundMode = "RULE"
			for _, policy := range []bool{true, false} {
				st.PolicyGroupsEnabled = policy
				built, err := s.buildActiveRuntimeWithOverrides(office.ID, st, "")
				if err != nil {
					t.Fatal(err)
				}
				if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
					t.Fatal(err)
				}
				if got := extractOfficeDetourServer(t, built.ConfigJSON); got != wantServer {
					t.Fatalf("%s policy=%t office via=%q, want %q", scenario, policy, got, wantServer)
				}
			}
			probeRaw, err := config.BuildBatchUrlTestConfigWithTopology([]model.ProxyProfile{office}, s.store.Profiles(), s.store.AllEffectivePolicyGroups(), st)
			if err != nil {
				t.Fatal(err)
			}
			if got := extractOfficeDetourServer(t, probeRaw); got != wantServer {
				t.Fatalf("%s probe office via=%q, want %q", scenario, got, wantServer)
			}
		})
	}

	// Verify intentional first-time cross-source dependency remains allowed.
	t.Run("first_time_intentional_cross_source_allowed", func(t *testing.T) {
		child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/a" {
				fmt.Fprint(w, "proxies:\n  - {name: shared-entry, type: socks5, server: a.example, port: 1080}\n")
				return
			}
			fmt.Fprint(w, "proxies:\n  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: shared-entry}\n")
		}))
		defer child.Close()
		raw := fmt.Sprintf("proxy-providers:\n  a: {type: http, url: %s/a}\n  b: {type: http, url: %s/b}\nproxy-groups:\n  - {name: B-only, type: select, use: [b]}\n", child.URL, child.URL)
		s := newTestRPCServer(t)
		g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, false, nil); err != nil {
			t.Fatalf("first-time cross-source import failed: %v", err)
		}
		var office model.ProxyProfile
		for _, p := range s.groupProfiles(g.ID) {
			if p.Name == "office" {
				office = p
			}
		}
		st := s.store.Settings()
		st.SelectedGroupId = g.ID
		st.SelectedProfileId = office.ID
		st.PolicyGroupsEnabled = false
		st.OutboundMode = "RULE"
		built, err := s.buildActiveRuntimeWithOverrides(office.ID, st, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := extractOfficeDetourServer(t, built.ConfigJSON); got != "a.example" {
			t.Fatalf("expected intentional cross-source entry a.example, got %q", got)
		}
	})
}

func TestR10ExplicitSuffixEditAndFixedGroupMemberDrift(t *testing.T) {
	resolveOfficeHop := func(t *testing.T, raw string) string {
		t.Helper()
		var doc struct {
			Outbounds []struct {
				Tag       string   `json:"tag"`
				Server    string   `json:"server"`
				Detour    string   `json:"detour"`
				Outbounds []string `json:"outbounds"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		serverByTag := map[string]string{}
		groupMembers := map[string][]string{}
		detour := ""
		for _, ob := range doc.Outbounds {
			if ob.Server != "" {
				serverByTag[ob.Tag] = ob.Server
			}
			if len(ob.Outbounds) > 0 {
				groupMembers[ob.Tag] = ob.Outbounds
			}
			if ob.Server == "office.example" {
				detour = ob.Detour
			}
		}
		cur := detour
		for depth := 0; depth < 6; depth++ {
			if s := serverByTag[cur]; s != "" {
				return s
			}
			members := groupMembers[cur]
			if len(members) == 0 {
				break
			}
			cur = members[0]
		}
		return cur
	}

	// 1. Explicit edit from "entry" to a newly created policy group named "entry (2)" must NOT be falsely rejected.
	t.Run("explicit_edit_to_synthetic_suffix_group_allowed", func(t *testing.T) {
		var updated atomic.Bool
		child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/a" {
				fmt.Fprint(w, "proxies:\n  - {name: entry, type: socks5, server: a.example, port: 1080}\n")
				return
			}
			detour := "entry"
			if updated.Load() {
				detour = "'entry (2)'"
			}
			fmt.Fprintf(w, "proxies:\n  - {name: entry, type: socks5, server: b.example, port: 1080}\n  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: %s}\n", detour)
		}))
		defer child.Close()
		buildDoc := func(second bool) string {
			extraGroup := ""
			if second {
				extraGroup = "  - {name: 'entry (2)', type: select, proxies: [new-gw]}\n"
			}
			return fmt.Sprintf("proxies:\n  - {name: new-gw, type: socks5, server: new.example, port: 1080}\nproxy-providers:\n  a: {type: http, url: %s/a}\n  b: {type: http, url: %s/b}\nproxy-groups:\n%s  - {name: B-only, type: select, use: [b]}\n", child.URL, child.URL, extraGroup)
		}
		s := newTestRPCServer(t)
		g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, buildDoc(false), 0, false, nil); err != nil {
			t.Fatalf("initial import failed: %v", err)
		}
		updated.Store(true)
		if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, buildDoc(true), 0, true, nil); err != nil {
			t.Fatalf("explicit rename to 'entry (2)' should be allowed, got: %v", err)
		}
		var office model.ProxyProfile
		for _, p := range s.groupProfiles(g.ID) {
			if p.Name == "office" {
				office = p
			}
		}
		st := s.store.Settings()
		st.SelectedGroupId = g.ID
		st.SelectedProfileId = office.ID
		st.PolicyGroupsEnabled = false
		st.OutboundMode = "RULE"
		built, err := s.buildActiveRuntimeWithOverrides(office.ID, st, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := resolveOfficeHop(t, built.ConfigJSON); got != "new.example" {
			t.Fatalf("expected office via new.example, got %q", got)
		}
	})

	// 2. Fixed policy group members (`proxies: [entry]`, direct or nested) must not silently shift from B to A
	// when provider A adds a colliding "entry" node while B's entry stays intact.
	for _, nested := range []bool{false, true} {
		name := "fixed_group_direct_collision"
		if nested {
			name = "fixed_group_nested_collision"
		}
		t.Run(name, func(t *testing.T) {
			var addAEntry atomic.Bool
			child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/a" {
					if addAEntry.Load() {
						fmt.Fprint(w, "proxies:\n  - {name: entry, type: socks5, server: a.example, port: 1080}\n  - {name: other-a, type: socks5, server: a-other.example, port: 1080}\n")
						return
					}
					fmt.Fprint(w, "proxies:\n  - {name: other-a, type: socks5, server: a-other.example, port: 1080}\n")
					return
				}
				fmt.Fprint(w, "proxies:\n  - {name: entry, type: socks5, server: b.example, port: 1080}\n  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: gateway}\n")
			}))
			defer child.Close()

			groupsYAML := "  - {name: gateway, type: select, proxies: [entry]}\n"
			if nested {
				groupsYAML = "  - {name: child, type: select, proxies: [entry]}\n  - {name: gateway, type: select, proxies: [child]}\n"
			}
			doc := fmt.Sprintf("proxy-providers:\n  a: {type: http, url: %s/a}\n  b: {type: http, url: %s/b}\nproxy-groups:\n%s  - {name: B-only, type: select, use: [b]}\n", child.URL, child.URL, groupsYAML)

			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: child.URL + "/index"})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, doc, 0, false, nil); err != nil {
				t.Fatalf("initial import failed: %v", err)
			}

			addAEntry.Store(true)
			_, _, _, _, _, refreshErr := s.applyFullSubscriptionBody(t.Context(), g, doc, 0, true, nil)
			if refreshErr == nil {
				t.Fatalf("%s: expected refresh rejection on fixed member shift B->A, got nil", name)
			}

			var office model.ProxyProfile
			for _, p := range s.groupProfiles(g.ID) {
				if p.Name == "office" {
					office = p
				}
			}
			st := s.store.Settings()
			st.SelectedGroupId = g.ID
			st.SelectedProfileId = office.ID
			st.OutboundMode = "RULE"
			for _, policy := range []bool{true, false} {
				st.PolicyGroupsEnabled = policy
				built, err := s.buildActiveRuntimeWithOverrides(office.ID, st, "")
				if err != nil {
					t.Fatal(err)
				}
				if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
					t.Fatal(err)
				}
				if got := resolveOfficeHop(t, built.ConfigJSON); got != "b.example" {
					t.Fatalf("%s policy=%t office via=%q, want b.example", name, policy, got)
				}
			}
		})
	}
}

func TestReviewNodesOnlyRefreshRejectsPartialProviders(t *testing.T) {
	for _, state := range []string{"unavailable", "provider-partial", "parent-partial"} {
		t.Run(state, func(t *testing.T) {
			var updated atomic.Bool
			child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if updated.Load() && r.URL.Path == "/a" {
					if state == "unavailable" {
						w.WriteHeader(503)
						return
					}
					if state == "provider-partial" {
						w.WriteHeader(http.StatusPartialContent)
					}
				}
				n := strings.TrimPrefix(r.URL.Path, "/")
				_, _ = fmt.Fprintf(w, "proxies:\n  - {name: %s, type: socks5, server: %s.example, port: 1080}\n", n, n)
			}))
			defer child.Close()
			parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" {
					child.Config.Handler.ServeHTTP(w, r)
					return
				}
				if updated.Load() && state == "parent-partial" {
					w.WriteHeader(http.StatusPartialContent)
				}
				_, _ = fmt.Fprintf(w, "proxy-providers:\n  a: {type: http, url: %s/a}\n  b: {type: http, url: %s/b}\n", "http://"+r.Host, "http://"+r.Host)
			}))
			defer parent.Close()
			s := newTestRPCServer(t)
			g, err := s.store.CreateGroup(model.ProxyGroup{Name: "test", Type: model.GroupSubscription, ImportMode: "NODES_ONLY", SubscriptionUrl: parent.URL})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.refreshSubscriptionGroup(g); err != nil {
				t.Fatal(err)
			}
			before := s.groupProfiles(g.ID)
			if len(before) != 2 {
				t.Fatalf("initial count %d", len(before))
			}
			updated.Store(true)
			if _, err = s.refreshSubscriptionGroup(g); err == nil {
				t.Error("published a partial response")
			}
			after := s.groupProfiles(g.ID)
			if len(after) != 2 || after[0].ID != before[0].ID || after[1].ID != before[1].ID {
				t.Errorf("lost original nodes, count %d", len(after))
			}
		})
	}
}

func TestHostsRequireConfirmationOnChange(t *testing.T) {
	s := newTestRPCServer(t)
	g, err := s.store.CreateGroup(model.ProxyGroup{Name: "map", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
	if err != nil {
		t.Fatal(err)
	}
	raw := `hosts:
  intranet.example: 192.0.2.1
proxies:
  - {name: a, type: socks5, server: a.example, port: 1080}
`
	_, _, _, warnings, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, false, nil)
	review, ok := err.(*subscriptionReview)
	if !ok || review.blocked || !strings.Contains(strings.Join(warnings, " "), "静态 DNS") || len(s.groupProfiles(g.ID)) != 0 {
		t.Fatalf("missing preview %v %v", err, warnings)
	}
	accept := subscriptionConfirmation{Warnings: warnings, PreviewID: review.previewID}
	if _, _, _, _, _, err = s.applyFullSubscriptionWithPublisher(t.Context(), &g, raw, 0, false, nil, nil, accept); err != nil {
		t.Fatal(err)
	}
	saved, _ := s.store.GetGroup(g.ID)
	if !strings.Contains(saved.HostsJson, "192.0.2.1") {
		t.Fatal("mapping not saved")
	}
	if _, _, _, _, _, err = s.applyFullSubscriptionBody(t.Context(), saved, raw, 0, true, nil); err != nil {
		t.Fatalf("unchanged %v", err)
	}
	newDoc := strings.Replace(raw, "192.0.2.1", "192.0.2.2", 1)
	_, _, _, _, _, err = s.applyFullSubscriptionWithPublisher(t.Context(), &saved, newDoc, 0, true, nil, nil, accept)
	if _, ok := err.(*subscriptionReview); !ok {
		t.Fatalf("new mapping reused old consent: %v", err)
	}
	after, _ := s.store.GetGroup(g.ID)
	if after.HostsJson != saved.HostsJson {
		t.Fatal("mapping changed before confirmation")
	}
}
