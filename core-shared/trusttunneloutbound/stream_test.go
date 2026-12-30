package trusttunneloutbound

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

type responder func(*http.Request) (*http.Response, error)

func (f responder) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func openFixture(t *testing.T, body io.ReadCloser) *ttStreamConn {
	t.Helper()
	h := &Outbound{ctx: t.Context(), transport: responder(func(req *http.Request) (*http.Response, error) {
		t.Cleanup(func() { _ = req.Body.Close() })
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	})}
	stream, err := h.openConnectStream(t.Context(), "example.invalid:443", "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stream.Close()
		if h.streams != 0 {
			t.Error("stream not released")
		}
	})
	return stream
}
func TestCancelledHandshakeClosesLateResponse(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	r, w := io.Pipe()
	defer w.Close()
	h := &Outbound{ctx: t.Context(), transport: responder(func(req *http.Request) (*http.Response, error) {
		cancel()
		<-req.Context().Done()
		return &http.Response{StatusCode: http.StatusOK, Body: r}, nil
	})}
	if _, err := h.openConnectStream(ctx, "test", "test"); !errors.Is(err, context.Canceled) || h.streams != 0 {
		t.Fatalf("cancel: %v", err)
	}
	if _, err := r.Read(nil); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}
func TestStreamDeadlinesAndPartialUDP(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	stream := openFixture(t, r)
	c := &ttPacketConn{stream: stream}
	if err := c.SetWriteDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte("blocked")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("write: %v", err)
	}
	frame := make([]byte, 43)
	binary.BigEndian.PutUint32(frame, 39)
	copy(frame[40:], "abc")
	go func() { _, _ = w.Write(frame[:41]) }()
	if err := c.SetReadDeadline(time.Now().Add(60 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var data [8]byte
	if _, _, err := c.ReadFrom(data[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read: %v", err)
	}
	go func() { _, _ = w.Write(frame[41:]) }()
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, _, err := c.ReadFrom(data[:])
	if err != nil || string(data[:n]) != "abc" {
		t.Fatalf("resume: %d %v", n, err)
	}
}
func TestRejectLargeDatagramBeforeBody(t *testing.T) {
	stream := openFixture(t, io.NopCloser(bytes.NewReader([]byte{255, 255, 255, 255})))
	c := &ttPacketConn{stream: stream}
	if _, err := c.WriteTo(make([]byte, 65536), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}); err == nil {
		t.Fatal("long UDP write")
	}
	if _, _, err := c.ReadFrom(nil); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("length: %v", err)
	}
}
