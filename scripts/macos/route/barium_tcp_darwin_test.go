package route

import (
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

func tcpTestPair(t *testing.T, test func(*testing.T, *bariumTCP, net.Conn, net.Conn)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		client, local := net.Pipe()
		remote, peer := net.Pipe()
		defer client.Close()
		defer local.Close()
		defer remote.Close()
		defer peer.Close()
		g := newBariumTCP(local, remote)
		defer g.stop()
		test(t, &g, client, peer)
	})
}

func TestMacTCPBlockedWrite(t *testing.T) {
	for _, buffered := range []bool{false, true} {
		tcpTestPair(t, func(t *testing.T, g *bariumTCP, client, peer net.Conn) {
			dst, _ := N.UnwrapCountWriter(g.writer(g.remote, false), nil)
			finished := make(chan error, 1)
			go func() {
				if buffered {
					finished <- dst.(N.ExtendedWriter).WriteBuffer(buf.As([]byte("x")))
				} else {
					_, err := dst.Write([]byte("x"))
					finished <- err
				}
			}()
			synctest.Wait()
			time.Sleep(89 * time.Second)
			if len(finished) != 0 {
				t.Fatal("premature write failure")
			}
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if len(finished) != 1 || <-finished == nil {
				t.Fatal("stalled write did not wake")
			}
			if _, err := client.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("local end: %v", err)
			}
			if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("remote end: %v", err)
			}
		})
	}
}

func TestMacTCPResumeAndIdle(t *testing.T) {
	tcpTestPair(t, func(t *testing.T, g *bariumTCP, client, peer net.Conn) {
		dst := g.writer(g.remote, false)
		send := func(delay time.Duration) {
			go func() {
				if _, err := dst.Write([]byte("x")); err != nil {
					t.Error(err)
				}
			}()
			synctest.Wait()
			time.Sleep(delay)
			var p [1]byte
			if _, err := io.ReadFull(peer, p[:]); err != nil || p[0] != 'x' {
				t.Fatalf("resume: %v", err)
			}
			synctest.Wait()
		}
		send(80 * time.Second)
		time.Sleep(24 * time.Hour)
		send(80 * time.Second)
		g.halfClose()
		g.stop()
		time.Sleep(24 * time.Hour)
		synctest.Wait()
		if err := client.SetDeadline(time.Time{}); err != nil {
			t.Fatal("stale timer closed idle connection")
		}
	})
}

func TestMacTCPHalfCloseProgress(t *testing.T) {
	tcpTestPair(t, func(t *testing.T, g *bariumTCP, client, peer net.Conn) {
		_, counters := N.UnwrapCountWriter(g.writer(g.local, true), nil)
		if len(counters) != 1 {
			t.Fatal("missing reverse transfer counter")
		}
		g.halfClose()
		for range 4 {
			time.Sleep(100 * time.Second)
			counters[0](1)
		}
		time.Sleep(119 * time.Second)
		synctest.Wait()
		if err := client.SetDeadline(time.Time{}); err != nil {
			t.Fatal("active half-close expired")
		}
		counters[0](0)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("idle half-close: %v", err)
		}
	})
}
