package urltest

import (
	"bufio"
	"context"
	"fmt"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"net"
	"net/http"
	"testing"
	"time"
)

type probeFixture struct {
	N.Dialer
	status int
}

func (d probeFixture) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	c, s := net.Pipe()
	go func() {
		defer s.Close()
		req, err := http.ReadRequest(bufio.NewReader(s))
		if err != nil {
			return
		}
		status := d.status
		if req.Method == "GET" {
			status = 204
		}
		fmt.Fprintf(s, "HTTP/1.1 %d test\r\nContent-Length: 0\r\n\r\n", status)
	}()
	return c, nil
}
func TestMacAutomaticProbeStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for _, status := range []int{204, 200, 302, 405, 501, 503} {
		ms, err := URLTest(ctx, "http://test.invalid/generate_204", probeFixture{status: status})
		want := status == 204 || status == 405 || status == 501
		if (err == nil && ms > 0) != want {
			t.Errorf("status %d: %v %d", status, err, ms)
		}
	}
}
