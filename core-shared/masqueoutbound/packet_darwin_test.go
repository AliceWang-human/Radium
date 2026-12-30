//go:build with_quic && with_gvisor

package masqueoutbound

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
)

type v6OnlyDNS struct{ adapter.DNSRouter }

func (v6OnlyDNS) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("2001:db8::7")}, nil
}

func TestMasquePacketDomainChoosesCompatibleFamily(t *testing.T) {
	h := &Outbound{logger: log.NewNOPFactory().Logger(), dnsRouter: v6OnlyDNS{}, mtu: DefaultMTU,
		localAddresses: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32"), netip.MustParsePrefix("2001:db8::2/128")}}
	a, b := net.Pipe()
	defer b.Close()
	defer h.Close()
	_, err := h.tunnels.Get(t.Context(), func(context.Context) (*masqueTunnel, error) {
		return h.openIPStack(capsuleChannel{Reader: a, Writer: a, close: func() { a.Close() }})
	})
	if err != nil {
		t.Fatal(err)
	}
	pc, err := h.ListenPacket(t.Context(), M.ParseSocksaddrHostPort("only6.invalid", 1234))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if !M.SocksaddrFromNet(pc.LocalAddr()).IsIPv6() {
		t.Fatalf("IPv6-only target bound to %v", pc.LocalAddr())
	}
	// A correctly bound socket must also route the original domain to
	// the IPv6 address on the wire, without asking the host resolver.
	_ = b.SetDeadline(time.Now().Add(2 * time.Second))
	sent := make(chan error, 1)
	go func() {
		_, e := pc.WriteTo([]byte("test"), M.ParseSocksaddrHostPort("only6.invalid", 1234))
		sent <- e
	}()
	parser := http3.NewCapsuleParser(b)
	kind, r, e := parser.Next()
	if e != nil || kind != capsuleTypeDatagram {
		t.Fatalf("read capsule: %v", e)
	}
	packet, e := io.ReadAll(r)
	if e != nil || len(packet) < 49 || packet[1]>>4 != 6 || netip.AddrFrom16([16]byte(packet[25:41])) != netip.MustParseAddr("2001:db8::7") {
		t.Fatalf("wrong IPv6 destination, length=%d: %v", len(packet), e)
	}
	if e := <-sent; e != nil {
		t.Fatal(e)
	}
}

func TestMasqueCancelAtResponse(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	called := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { close(called) })
	cancel()
	<-called
	closed := 0
	tun, err := new(Outbound).adopt(ctx, stop, capsuleChannel{close: func() { closed++ }})
	if tun != nil || err != context.Canceled || closed != 1 {
		t.Fatalf("handed out cancelled tunnel %v, %v, closed=%d", tun, err, closed)
	}
}

func TestMasqueShutdownUnblocksCapsuleWriter(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	h := &Outbound{mtu: DefaultMTU}
	started := make(chan struct{})
	carrier := capsuleChannel{Reader: a, Writer: notifyWrite{a, started}, close: func() { a.Close() }}
	tun, err := h.openIPStack(carrier)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- tun.sendIPPacket([]byte{0x45, 0, 0, 0}) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("no capsule write")
	}
	go tun.Shutdown()
	select {
	case e := <-result:
		if e == nil {
			t.Fatal("blocked write succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("close did not interrupt blocked write")
	}
}

type notifyWrite struct {
	net.Conn
	started chan struct{}
}

func (w notifyWrite) Write(p []byte) (int, error) { close(w.started); return w.Conn.Write(p) }
