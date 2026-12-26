package coreruntime

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/sagernet/sing/service/pause"
)

func TestBuildDoHDestinationURLPreservesQueryParameters(t *testing.T) {
	u, err := buildDoHDestinationURL("dns.example.com", 443, "/dns-query?profile=A&edns=1")
	if err != nil {
		t.Fatalf("buildDoHDestinationURL failed: %v", err)
	}
	if u.Path != "/dns-query" || u.RawQuery != "profile=A&edns=1" {
		t.Fatalf("expected path=/dns-query rawQuery=profile=A&edns=1, got path=%q rawQuery=%q full=%q", u.Path, u.RawQuery, u.String())
	}
	if u.RequestURI() != "/dns-query?profile=A&edns=1" {
		t.Fatalf("unexpected RequestURI: %q", u.RequestURI())
	}

	uDefault, err := buildDoHDestinationURL("1.1.1.1", 443, "")
	if err != nil {
		t.Fatalf("default path failed: %v", err)
	}
	if uDefault.RequestURI() != "/dns-query" {
		t.Fatalf("expected default /dns-query, got %q", uDefault.RequestURI())
	}

	uQueryOnly, err := buildDoHDestinationURL("dns.example.com", 8443, "?token=abc")
	if err != nil {
		t.Fatalf("query-only path failed: %v", err)
	}
	if uQueryOnly.RequestURI() != "/dns-query?token=abc" {
		t.Fatalf("expected /dns-query?token=abc, got %q", uQueryOnly.RequestURI())
	}
}

// TestDoHTransportPreservesQueryParamsOnWire boots a real sing-box instance using
// WrapDNSTransportRegistry and asserts that an HTTPS DoH server with query parameters
// sends the literal "?profile=A&edns=1" query string rather than percent-encoding "%3F".
func TestDoHTransportPreservesQueryParamsOnWire(t *testing.T) {
	var (
		mu              sync.Mutex
		gotRequestURI   string
		gotPath         string
		gotRawQuery     string
		gotProfileParam string
	)
	var unavailable atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/unavailable" {
			unavailable.Add(1)
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		mu.Lock()
		gotRequestURI = r.URL.RequestURI()
		gotPath = r.URL.Path
		gotRawQuery = r.URL.RawQuery
		gotProfileParam = r.URL.Query().Get("profile")
		mu.Unlock()

		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var req mDNS.Msg
		if err := req.Unpack(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := new(mDNS.Msg)
		resp.SetReply(&req)
		if len(req.Question) > 0 {
			resp.Answer = append(resp.Answer, &mDNS.A{
				Hdr: mDNS.RR_Header{
					Name:   req.Question[0].Name,
					Rrtype: mDNS.TypeA,
					Class:  mDNS.ClassINET,
					Ttl:    60,
				},
				A: net.IPv4(198, 51, 100, 42),
			})
		}
		packed, err := resp.Pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	}))
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	cfgObj := map[string]any{
		"log": map[string]any{"level": "error"},
		"dns": map[string]any{
			"servers": []map[string]any{
				{"tag": "entry", "type": dohFallbackType, "servers": []string{"primary", "doh-query"}},
				{
					"tag": "primary", "type": "https", "server": host, "server_port": port,
					"path": "/unavailable", "tls": map[string]any{"enabled": true, "insecure": true},
				},
				{
					"tag":         "doh-query",
					"type":        "https",
					"server":      host,
					"server_port": port,
					"path":        "/dns-query?profile=A&edns=1",
					"tls": map[string]any{
						"enabled":  true,
						"insecure": true,
					},
				},
			},
			"final": "entry",
		},
		"outbounds": []map[string]any{
			{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"final": "direct",
		},
	}
	rawCfg, err := json.Marshal(cfgObj)
	if err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	baseCtx := service.ContextWithDefaultRegistry(ctx)
	baseCtx = filemanager.WithDefault(baseCtx, tmpDir, tmpDir, 0, 0)
	baseCtx = pause.WithDefaultManager(baseCtx)
	baseCtx = box.Context(
		baseCtx,
		include.InboundRegistry(),
		include.OutboundRegistry(),
		include.EndpointRegistry(),
		WrapDNSTransportRegistry(include.DNSTransportRegistry()),
		include.ServiceRegistry(),
		include.CertificateProviderRegistry(),
	)

	opts, err := singjson.UnmarshalExtendedContext[option.Options](baseCtx, rawCfg)
	if err != nil {
		t.Fatalf("UnmarshalExtendedContext failed: %v", err)
	}
	inst, err := box.New(box.Options{Context: baseCtx, Options: opts})
	if err != nil {
		t.Fatalf("box.New failed: %v", err)
	}
	defer func() { _ = inst.Close() }()
	if err := inst.Start(); err != nil {
		t.Fatalf("inst.Start failed: %v", err)
	}

	dnsRouter := service.FromContext[adapter.DNSRouter](baseCtx)
	if dnsRouter == nil {
		t.Fatalf("DNSRouter not registered in context")
	}
	addrs, err := dnsRouter.Lookup(baseCtx, "doh-query-test.example", adapter.DNSQueryOptions{
		Strategy: 0,
	})
	if err != nil {
		t.Fatalf("DNSRouter.Lookup failed: %v", err)
	}
	if unavailable.Load() == 0 {
		t.Fatal("primary DoH was not queried")
	}
	wantAddr := netip.MustParseAddr("198.51.100.42")
	if len(addrs) == 0 || addrs[0] != wantAddr {
		t.Fatalf("expected resolved addr %s, got %v", wantAddr, addrs)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotPath != "/dns-query" || gotRawQuery != "profile=A&edns=1" || gotProfileParam != "A" || gotRequestURI != "/dns-query?profile=A&edns=1" {
		t.Fatalf(
			"DoH query parameters corrupted on wire: uri=%q path=%q rawQuery=%q profile=%q",
			gotRequestURI, gotPath, gotRawQuery, gotProfileParam,
		)
	}
}

func TestBuildDoHDestinationURLAuthority(t *testing.T) {
	for _, tc := range []struct {
		host string
		port uint16
		want string
	}{
		{"resolver.example:9443", 8443, "resolver.example:9443"},
		{"resolver.example", 8443, "resolver.example:8443"},
		{"2001:db8::1", 443, "[2001:db8::1]"},
		{"[2001:db8::1]:8443", 443, "[2001:db8::1]:8443"},
		{"[2001:db8::1]", 9443, "[2001:db8::1]:9443"},
	} {
		got, err := buildDoHDestinationURL(tc.host, tc.port, "/dns-query?profile=A%2FB")
		if err != nil || got.Host != tc.want || got.RequestURI() != "/dns-query?profile=A%2FB" {
			t.Errorf("host %s: got %q, err %v", tc.host, got.Host, err)
		}
	}
}
