package subscription

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProviderParallelFetchKeepsStableNames(t *testing.T) {
	var active, peak atomic.Int32
	first, gate := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		defer active.Add(-1)
		for current := peak.Load(); current < n && !peak.CompareAndSwap(current, n); current = peak.Load() {
		}
		switch r.URL.Path {
		case "/0":
			close(first)
			select {
			case <-gate:
			case <-r.Context().Done():
				return
			}
		case "/1":
			select {
			case <-first:
			case <-r.Context().Done():
				return
			}
			defer close(gate)
		}
		if r.Header.Get("User-Agent") != "provider-test" {
			t.Error("lost user agent")
		}
		_, _ = fmt.Fprintf(w, "proxies:\n  - {name: same, type: socks5, server: n%s.example, port: 1080}\n", r.URL.Path[1:])
	}))
	defer srv.Close()
	bundle := &ParsedBundle{}
	for i := range 10 {
		key := strconv.Itoa(i)
		bundle.ProxyProviders = append(bundle.ProxyProviders, ProxyProviderSpec{Name: key, URL: srv.URL + "/" + key, Type: "http"})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	FetchAndMergeProxyProviders(ctx, bundle, 0, "provider-test", srv.URL)
	if len(bundle.ProviderFetchFailures) != 0 || len(bundle.Proxies) != 10 {
		t.Fatalf("only %d of 10 providers completed", len(bundle.Proxies))
	}
	if got := peak.Load(); got < 2 || got > 4 {
		t.Errorf("unexpected concurrency %d", got)
	}
	for i, p := range bundle.Proxies {
		want := "same"
		if i > 0 {
			want = fmt.Sprintf("same (%d)", i+1)
		}
		if p.Name != want || p.Config.Server != fmt.Sprintf("n%d.example", i) || p.Config.SourceProvider != strconv.Itoa(i) {
			t.Errorf("provider order changed for node %d", i)
		}
	}
}

func TestProviderDeadlineReservesTimeForRemainingSources(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/0":
			<-r.Context().Done()
		case "/1":
			w.WriteHeader(http.StatusPartialContent)
			_, _ = fmt.Fprint(w, "proxies:\n  - {name: half, type: socks5, server: n.example, port: 1080}\n")
		default:
			_, _ = fmt.Fprint(w, "proxies:\n  - {name: ok, type: socks5, server: n.example, port: 1080}\n")
		}
	}))
	defer srv.Close()
	bundle := &ParsedBundle{}
	for i := range 5 {
		key := strconv.Itoa(i)
		bundle.ProxyProviders = append(bundle.ProxyProviders, ProxyProviderSpec{Name: key, URL: srv.URL + "/" + key, Type: "http"})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
	defer cancel()
	FetchAndMergeProxyProviders(ctx, bundle, 0, "", srv.URL)
	if !reflect.DeepEqual(bundle.ProviderFetchFailures, []string{"0", "1"}) || len(bundle.Proxies) != 3 || bundle.Proxies[2].Config.SourceProvider != "4" {
		t.Fatalf("failures=%v count=%d", bundle.ProviderFetchFailures, len(bundle.Proxies))
	}
}

func TestProviderRecognizesExtendedLinksWithoutImportingWebPages(t *testing.T) {
	input := "socks5://user:sample@edge.example:1080#A\nhttps://example.invalid/feed\nnaive+https://user:sample@edge.example:443#B\nssh://tester:sample@edge.example:22#C"
	for _, raw := range []string{input, base64.StdEncoding.EncodeToString([]byte(input))} {
		b := &ParsedBundle{}
		if n := MergeProviderProxies(b, ProxyProviderSpec{Name: "Mixed"}, raw); n != 3 {
			t.Fatalf("got %d of 3 explicit links", n)
		}
		for i, want := range []string{"SOCKS5", "NAIVE", "SSH"} {
			if string(b.Proxies[i].Config.Protocol) != want || b.Proxies[i].Config.SourceProvider != "Mixed" {
				t.Fatalf("incorrect node %d", i)
			}
		}
	}
}

func TestProviderTrustAndBudget(t *testing.T) {
	parent, _ := url.Parse("https://parent.example/index")
	p := providerPolicy{parent}
	for _, raw := range []string{"http://other.example/list", "https://localhost:12/", "https://127.1/", "https://[::ffff:127.0.0.1]/", "https://10.0.0.9/", "https://[fe80::1]/", "https://client.local/", "https://u@other.example/list", "file:///tmp/x"} {
		u, _ := url.Parse(raw)
		if p.allows(u) {
			t.Errorf("unexpected source %s", raw)
		}
	}
	u, _ := url.Parse("https://feed.example/list")
	if !p.allows(u) {
		t.Fatal("public feed blocked")
	}
	var left atomic.Int64
	left.Store(4)
	for i, text := range []string{"123", "4", "5"} {
		_, err := io.ReadAll(providerBody{strings.NewReader(text), &left})
		if (err != nil) != (i == 2) {
			t.Fatalf("read %d: %v", i, err)
		}
	}
	bundle := ParsedBundle{ProxyProviders: make([]ProxyProviderSpec, maxProviderCount+1)}
	FetchAndMergeProxyProviders(t.Context(), &bundle, 0, "", parent.String())
	if len(bundle.ProviderFetchFailures) != 1 {
		t.Fatal("provider count not limited")
	}
}

func TestProviderDoesNotFallBackToDirect(t *testing.T) {
	var hits atomic.Int32
	child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer child.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { t.Error("unexpected open proxy") }))
	port := proxy.Listener.Addr().(*net.TCPAddr).Port
	proxy.Close()
	for _, tc := range []struct {
		source string
		port   int
	}{{"https://external.example", 0}, {child.URL, port}} {
		bundle := ParsedBundle{ProxyProviders: []ProxyProviderSpec{{Name: "list", Type: "http", URL: child.URL + "/nodes"}}}
		FetchAndMergeProxyProviders(t.Context(), &bundle, tc.port, "", tc.source)
		if len(bundle.ProviderFetchFailures) != 1 || hits.Load() != 0 {
			t.Fatal("unauthorized direct contact")
		}
	}
}

func TestProviderOriginAndRemoteResolution(t *testing.T) {
	parent, _ := url.Parse("https://feed.example/list")
	u, _ := url.Parse("https://FEED.example:443/list")
	if !sameOrigin(parent, u) {
		t.Fatal("effective ports differ")
	}
	for _, text := range []string{"http://feed.example:443/", "https://feed.example:8443/", "https://other.example/"} {
		test, _ := url.Parse(text)
		if sameOrigin(parent, test) {
			t.Fatal("unexpected origin", text)
		}
	}
	local, _ := url.Parse("http://127.0.0.1:2020/")
	other, _ := url.Parse("http://127.0.0.1:2021/")
	if (providerPolicy{local}).allows(other) {
		t.Fatal("different port was trusted")
	}
	var dialed []string
	route := Route{
		LookupProvider: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("192.0.2.10")}, nil
		},
		DialProxy: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return nil, errors.New("mock dial")
		},
	}
	p := providerPolicy{parent}
	tr := p.client(route).Transport.(*http.Transport)
	for _, name := range []string{"feed.example:443", "other.example:443", "feed.example:8443"} {
		_, _ = tr.DialContext(t.Context(), "tcp", name)
	}
	if !reflect.DeepEqual(dialed, []string{"feed.example:443", "192.0.2.10:443", "192.0.2.10:8443"}) {
		t.Fatal(dialed)
	}
	route.LookupProvider = nil
	tr = p.client(route).Transport.(*http.Transport)
	_, _ = tr.DialContext(t.Context(), "tcp", "other.example:443")
	if len(dialed) != 3 {
		t.Fatal("fell back after missing proxy resolver")
	}
}
