package amneziawg

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/wireguard-go/conn"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestDeviceConfigRejectsInjectedOptions(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	peer := option.WireGuardPeer{PublicKey: key}
	var opts Options
	opts.PrivateKey = key
	for _, fields := range []map[string]string{
		{"jc": "5\nlisten_port=10000"},
		{"private_key": "bad"},
		{"jc": "129", "jmin": "10", "jmax": "20"},
		{"jc": "1", "jmin": "8", "jmax": "8193"},
		{"jc": "1", "jmin": "100", "jmax": "50"},
		{"jc": "1", "jmin": "10"},
		{"jc": "128", "jmin": "10", "jmax": "4096"},
		{"jmax": "9999999"},
		{"s4": "-1"},
		{"Jc": "4", "jc": "5"},
		{"h1": "10-9"}, {"h2": "abc"}, {"h3": "16-20", "h4": "20-25"}, {"h1": "2"},
		{"i1": "<r -1>"}, {"i2": "<b 1>"}, {"i3": "<t"}, {"i4": "<r 8000><rd 300>"}, {"i5": "<unknown>"},
	} {
		opts.Amnezia = fields
		if _, err := deviceConfig(opts, peer); err == nil {
			t.Errorf("invalid option accepted: %v", fields)
		}
	}
	opts.Amnezia = map[string]string{"i1": "<b 0XABcd><d 0XABcd>"}
	if got, err := deviceConfig(opts, peer); err != nil || !strings.Contains(got, "<b 0xABcd><d 0XABcd>") {
		t.Fatal("byte prefix normalization", err)
	}
	opts.Amnezia = map[string]string{"s3": "5", "s4": "10", "h1": "1024-1200"}
	config, err := deviceConfig(opts, peer)
	if err != nil || !strings.Contains(config, "h1=1024-1200\n") {
		t.Fatal("AWG 2.0 header range did not survive")
	}
}

type failOnceConn struct {
	net.Conn
	failWrite atomic.Bool
}

func (c *failOnceConn) Write(p []byte) (int, error) {
	if c.failWrite.Load() {
		return 0, errors.New("simulated network drop")
	}
	return c.Conn.Write(p)
}

type fakePipeDialer struct {
	mu      sync.Mutex
	dials   int
	peers   []net.Conn
	clients []*failOnceConn
}

func (d *fakePipeDialer) DialContext(_ context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	c1, c2 := net.Pipe()
	fc := &failOnceConn{Conn: c1}
	d.mu.Lock()
	d.dials++
	d.clients = append(d.clients, fc)
	d.peers = append(d.peers, c2)
	d.mu.Unlock()
	return fc, nil
}

func (d *fakePipeDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unused")
}

func TestClientBindRecoversBrokenSocketWithoutKillingReceive(t *testing.T) {
	dialer := &fakePipeDialer{}
	b := &clientBind{
		ctx:    context.Background(),
		dialer: dialer,
		server: M.ParseSocksaddr("198.51.100.1:51820"),
	}
	if err := b.Send([][]byte{[]byte("early")}, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Send before Open expected ErrClosed, got %v", err)
	}
	recvs, _, err := b.Open(0)
	if err != nil || len(recvs) != 1 {
		t.Fatalf("Open failed: %v", err)
	}
	defer b.Close()

	// Start receiver in background.
	got := make(chan string, 2)
	recvErr := make(chan error, 1)
	go func() {
		bufs := [][]byte{make([]byte, 64)}
		sizes := make([]int, 1)
		eps := make([]conn.Endpoint, 1)
		for {
			n, err := recvs[0](bufs, sizes, eps)
			if err != nil {
				recvErr <- err
				return
			}
			if n == 1 {
				got <- string(bufs[0][:sizes[0]])
			}
		}
	}()

	// First send dials socket #1.
	go func() {
		for {
			dialer.mu.Lock()
			var p net.Conn
			if len(dialer.peers) >= 1 {
				p = dialer.peers[0]
			}
			dialer.mu.Unlock()
			if p != nil {
				buf := make([]byte, 16)
				_, _ = p.Read(buf)
				_, _ = p.Write([]byte("pong1"))
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if err := b.Send([][]byte{[]byte("ping1")}, nil); err != nil {
		t.Fatalf("first Send failed: %v", err)
	}
	select {
	case msg := <-got:
		if msg != "pong1" {
			t.Fatalf("got %q want pong1", msg)
		}
	case err := <-recvErr:
		t.Fatalf("receiver exited prematurely: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for pong1")
	}

	// Simulate broken socket #1 on write; bind must reset and redial on next Send.
	dialer.mu.Lock()
	dialer.clients[0].failWrite.Store(true)
	dialer.mu.Unlock()
	if err := b.Send([][]byte{[]byte("drop")}, nil); err == nil {
		t.Fatal("expected simulated write error")
	}

	// Next Send should transparently dial socket #2 and receiver must still be alive.
	go func() {
		for {
			dialer.mu.Lock()
			var p net.Conn
			if len(dialer.peers) >= 2 {
				p = dialer.peers[1]
			}
			dialer.mu.Unlock()
			if p != nil {
				buf := make([]byte, 16)
				_, _ = p.Read(buf)
				_, _ = p.Write([]byte("pong2"))
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if err := b.Send([][]byte{[]byte("ping2")}, nil); err != nil {
		t.Fatalf("second Send after recovery failed: %v", err)
	}
	select {
	case msg := <-got:
		if msg != "pong2" {
			t.Fatalf("got %q want pong2", msg)
		}
	case err := <-recvErr:
		t.Fatalf("receiver died on socket reset: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for pong2")
	}
	dialer.mu.Lock()
	dials := dialer.dials
	dialer.mu.Unlock()
	if dials != 2 {
		t.Fatalf("expected 2 dials after socket recovery, got %d", dials)
	}
}
