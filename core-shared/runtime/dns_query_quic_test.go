//go:build with_quic

package coreruntime

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"

	mDNS "github.com/miekg/dns"
)

func TestDoHTransportHTTP3MessageBounds(t *testing.T) {
	msg := new(mDNS.Msg)
	msg.SetQuestion("resolver.example.", mDNS.TypeA)
	raw, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, length := range []int64{-1, int64(len(raw))} {
		got, err := readDoH3Message(bytes.NewReader(raw), length)
		if err != nil || got.Id != msg.Id || len(got.Question) != 1 || got.Question[0] != msg.Question[0] {
			t.Fatalf("failed to parse DNS message, length %d: %v", length, err)
		}
	}
	if _, err := readDoH3Message(bytes.NewReader(raw), int64(len(raw)+1)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("accepted truncated response: %v", err)
	}
	if _, err := readDoH3Message(bytes.NewReader(raw), mDNS.MaxMsgSize+1); err == nil {
		t.Error("accepted oversized Content-Length")
	}
	body := bytes.NewReader(make([]byte, 2*mDNS.MaxMsgSize))
	if _, err := readDoH3Message(body, -1); err == nil || body.Len() != mDNS.MaxMsgSize-1 {
		t.Error("unbounded body read")
	}
}

func TestDoHTransportHTTP3ResetCannotReopenAfterClose(t *testing.T) {
	s := new(queryAwareHTTP3Transport)
	s.transport = s.newTransport()
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			if i%3 == 0 {
				_ = s.close()
			} else {
				s.Reset()
			}
		})
	}
	wg.Wait()
	s.Reset()
	if _, err := s.Exchange(t.Context(), new(mDNS.Msg)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed resolver got %v", err)
	}
}
