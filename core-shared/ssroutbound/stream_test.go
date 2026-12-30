package ssroutbound

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestReadFirstSendsAddressOnce(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	c := &lazyAddrConn{Conn: client, addrBytes: []byte("test")}
	go func() {
		if _, err := io.CopyN(io.Discard, peer, 4); err == nil {
			_, _ = peer.Write([]byte("ok"))
		}
	}()
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "ok" {
		t.Fatal(err)
	}
}
func TestBoundedDeflateFrames(t *testing.T) {
	frame := func(size int) []byte {
		var out bytes.Buffer
		w := zlib.NewWriter(&out)
		_, _ = w.Write(bytes.Repeat([]byte{'x'}, size))
		_ = w.Close()
		b := out.Bytes()
		binary.BigEndian.PutUint16(b, uint16(len(b)))
		return b
	}
	c := verifyDeflateProtocol{}.wrapStream(nil, nil).(*framedProtoConn)
	src := bytes.NewBuffer(append(frame(32768), frame(12)...))
	var decoded bytes.Buffer
	for _, size := range []int{32768, 12} {
		if err := c.decodeFn(&decoded, src); err != nil || decoded.Len() != size {
			t.Fatalf("decoded %d: %v", decoded.Len(), err)
		}
		decoded.Reset()
	}
	if c.decodeFn(&decoded, bytes.NewBuffer(frame(32769))) == nil {
		t.Error("accepted oversized frame")
	}
}
func TestTicketReadsFragmentedAndCoalescedRecords(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(2 * time.Second))
	c := &tls12TicketConn{Conn: a, ready: true, handshakeStatus: 8}
	data := bytes.Repeat([]byte("abcd"), 20000)
	var out bytes.Buffer
	packTLSRecords(&out, data)
	go func() { _, _ = b.Write(out.Next(3)); _, _ = b.Write(out.Bytes()) }()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(data, got) {
		t.Fatal("fragmented frames", err)
	}
}
func TestEarlySessionDataFailsCleanly(t *testing.T) {
	s := &authChainASession{}
	if err := s.decode(new(bytes.Buffer), bytes.NewBufferString("early")); err == nil {
		t.Error("accepted uninitialized response")
	}
}
