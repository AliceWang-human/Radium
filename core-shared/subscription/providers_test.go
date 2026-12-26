package subscription

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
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
	FetchAndMergeProxyProviders(ctx, bundle, 0, "provider-test")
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
	FetchAndMergeProxyProviders(ctx, bundle, 0, "")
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
