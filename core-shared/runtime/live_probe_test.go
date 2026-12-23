package coreruntime

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type localProbeDialer struct{ N.Dialer }

func (localProbeDialer) DialContext(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, target.String())
}

func TestLiveProbeUsesHeadersAndChecksStatus(t *testing.T) {
	requests := make(chan string, 5)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Method
		switch {
		case r.URL.Path == "/generate_204":
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/legacy" && r.Method == http.MethodHead:
			w.WriteHeader(http.StatusMethodNotAllowed)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()
	for _, path := range []string{"/gen_204", "/legacy", "/generate_204"} {
		ms, err := probeDialerBounded(context.Background(), nil, server.URL+path, localProbeDialer{}, time.Second)
		if (err != nil) != (path == "/generate_204") || (err == nil && ms == 0) {
			t.Fatalf("%s: delay=%d, err=%v", path, ms, err)
		}
	}
	for _, want := range []string{"HEAD", "HEAD", "GET", "HEAD"} {
		select {
		case got := <-requests:
			if got != want {
				t.Fatalf("got %s, want %s", got, want)
			}
		default:
			t.Fatal("missing probe")
		}
	}
}
