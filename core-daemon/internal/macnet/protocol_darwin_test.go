//go:build darwin && mac_release

package macnet

import (
	"golang.org/x/sys/unix"
	"net"
	"os"
	"slices"
	"testing"
	"time"
)

// No named socket is opened; both ends belong to the test process.
func pair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	fds, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if e != nil {
		t.Fatal(e)
	}
	wrap := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "fixture")
		c, e := net.FileConn(f)
		f.Close()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c.(*net.UnixConn)
	}
	return wrap(fds[0]), wrap(fds[1])
}

func TestMacSignedSocket(t *testing.T) {
	a, _ := pair(t)
	if InstalledCore() {
		t.Fatal("test process eligible for installation")
	}
	hash, e := SelfHash()
	if e != nil || len(hash) != 40 {
		t.Fatal("test signature", e)
	}
	if _, e = CheckPeer(a, 0, hash); e == nil {
		t.Fatal("wrong owner")
	}
	if _, e = CheckPeer(a, uint32(os.Getuid()), ""); e == nil {
		t.Fatal("wrong hash")
	}
	if pid, e := CheckPeer(a, uint32(os.Getuid()), hash); e != nil || pid != os.Getpid() {
		t.Fatalf("peer %d: %v", pid, e)
	}
}

func TestMacDescriptorProtocol(t *testing.T) {
	a, b := pair(t)
	for _, r := range []Request{{Op: "run"}, {Op: "proxy", Port: 80}, {Op: "open"}, {Op: "close", Port: 8000}, {Op: "start", Tun: &TunConfig{}}} {
		if send(a, r) == nil {
			t.Fatal(r)
		}
	}
	r := Request{Op: "open", Tun: &TunConfig{MTU: 1500}}
	if send(a, r) != nil {
		t.Fatal("send")
	}
	if got, e := Receive(b, false); e != nil || got.Tun.MTU != 1500 {
		t.Fatal(got, e)
	}
	rd, wr, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer rd.Close()
	defer wr.Close()
	if Reply(b, nil, int(wr.Fd())) != nil {
		t.Fatal("rights")
	}
	fd, e := readReply(a, true)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	if _, e = unix.Write(fd, []byte("a")); e != nil {
		t.Fatal(e)
	}
	var got [1]byte
	if _, e = rd.Read(got[:]); e != nil || got[0] != 'a' {
		t.Fatal("wrong descriptor")
	}
	if Reply(b, nil, int(wr.Fd())) != nil {
		t.Fatal("rights")
	}
	if _, e = readReply(a, false); e != ErrLost {
		t.Fatal("unexpected descriptor accepted")
	}
	for _, v := range replies {
		if Reply(b, v, -1) != nil {
			t.Fatal("reply")
		}
		if _, e = readReply(a, false); e != v {
			t.Fatal(v, e)
		}
	}
}

func TestMacTunnelDisconnect(t *testing.T) {
	for _, crash := range []bool{true, false} {
		a, b := pair(t)
		finished := make(chan bool, 1)
		go func() {
			r, e := Receive(b, false)
			if e != nil || r.Op != "start" || Reply(b, nil, -1) != nil {
				finished <- false
				return
			}
			if !crash {
				r, e = Receive(b, true)
				if e != nil || r.Op != "close" || Reply(b, nil, -1) != nil {
					finished <- false
					return
				}
			}
			b.Close()
			finished <- true
		}()
		lost := make(chan bool, 1)
		session := Tunnel{c: a}
		if e := session.Start(func() { lost <- true }); e != nil {
			t.Fatal(e)
		}
		if crash {
			select {
			case <-lost:
			case <-time.After(3 * time.Second):
				t.Fatal("FD cleanup missed")
			}
		}
		if e := session.Close(); (e != nil) != crash {
			t.Fatal(e)
		}
		if !<-finished {
			t.Fatal("unexpected command")
		}
	}
}

func TestMacProxyObservedDisconnect(t *testing.T) {
	a, b := pair(t)
	proxy.conn = a
	defer func() { proxy.conn = nil; proxy.pending = false }()
	if !ProxyAlive() {
		t.Fatal("healthy lease marked dead")
	}
	b.Close()
	if ProxyAlive() || !proxy.pending || proxy.conn != nil {
		t.Fatal("old lease survived service restart")
	}
	if e := ClearProxy(); e != ErrUnavailable || !proxy.pending {
		t.Fatal("lost write acknowledged without confirmation")
	}
}

type tunnelReply struct {
	op     string
	result error
}

// The peer only has the anonymous socket. Any second connection, command
// out of order or callback blocked on the command mutex must fail the test.
func scriptedTunnel(t *testing.T, script ...tunnelReply) (*Tunnel, <-chan error) {
	t.Helper()
	a, b := pair(t)
	session := &Tunnel{c: a}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer b.Close()
		for _, step := range append([]tunnelReply{{"start", nil}}, script...) {
			r, err := Receive(b, false)
			if err != nil || r.Op != step.op {
				t.Errorf("expected %s, received %s (%v)", step.op, r.Op, err)
				return
			}
			if r.Op == "tun-proxy" && (r.Port != 17891 || !slices.Equal(r.Bypass, []string{"localhost"})) {
				t.Error("missing tunnel proxy settings")
			}
			if step.result == ErrLost {
				return // close before acknowledgement
			}
			if step.result == os.ErrDeadlineExceeded {
				// Expire the in-flight read without a 15-second sleep.
				if err := a.SetReadDeadline(time.Now()); err != nil {
					t.Error(err)
				}
				if _, err := Receive(b, false); err == nil {
					t.Error("timed-out socket was reused")
				}
				return
			}
			if err := Reply(b, step.result, -1); err != nil {
				t.Errorf("reply to %s: %v", r.Op, err)
				return
			}
		}
	}()
	t.Cleanup(func() {
		b.Close()
		<-done
		session.Close()
		proxy.Lock()
		defer proxy.Unlock()
		if proxy.tun != nil || proxy.conn != nil {
			t.Error("closed TUN retained control socket")
		}
		proxy.pending = false
	})
	lost := make(chan error, 1)
	if err := session.Start(func() { lost <- session.Close() }); err != nil {
		t.Fatal(err)
	}
	return session, lost
}

func TestMacTunnelProxyCommands(t *testing.T) {
	session, lost := scriptedTunnel(t,
		tunnelReply{"tun-proxy", nil}, tunnelReply{"ping", nil}, tunnelReply{"ping", ErrPending},
		tunnelReply{"unproxy", ErrPending}, tunnelReply{"unproxy", nil}, tunnelReply{"close", nil})
	if ProxyAlive() {
		t.Fatal("TUN reported proxy active before enable")
	}
	if err := SetProxy(17891, []string{"localhost"}); err != nil || !ProxyAlive() {
		t.Fatal("proxy did not attach", err)
	}
	if probeLease() != nil || probeLease() != ErrPending {
		t.Fatal("proxy health did not reflect external handoff")
	}
	if ClearProxy() != ErrPending || !ProxyAlive() || ClearProxy() != nil || ProxyAlive() {
		t.Fatal("failed restore discarded lease or successful retry did not detach")
	}
	if ClearProxy() != nil || session.Close() != nil || session.Close() != nil {
		t.Fatal("non-idempotent teardown")
	}
	select {
	case <-lost:
		t.Fatal("normal teardown invoked loss callback")
	default:
	}
}

func TestMacTunnelProxyRollback(t *testing.T) {
	session, _ := scriptedTunnel(t, tunnelReply{"tun-proxy", ErrConflict}, tunnelReply{"unproxy", nil}, tunnelReply{"close", nil})
	if SetProxy(17891, []string{"localhost"}) != ErrConflict || ClearProxy() != nil || session.Close() != nil {
		t.Fatal("failed enable did not roll back on the same session")
	}
}

func TestMacTunnelProxyLostAck(t *testing.T) {
	for _, failure := range []error{ErrLost, os.ErrDeadlineExceeded} {
		t.Run(failure.Error(), func(t *testing.T) {
			_, lost := scriptedTunnel(t, tunnelReply{"tun-proxy", nil}, tunnelReply{"unproxy", failure})
			if SetProxy(17891, []string{"localhost"}) != nil || ClearProxy() != ErrLost {
				t.Fatal("unconfirmed cleanup acknowledged")
			}
			select {
			case err := <-lost:
				if err != ErrLost || ProxyAlive() || probeLease() != ErrPending {
					t.Fatal("missing recovery after helper loss", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("loss callback blocked on teardown")
			}
		})
	}
}

func TestMacTunnelProxyParallelStop(t *testing.T) {
	session, _ := scriptedTunnel(t, tunnelReply{"tun-proxy", nil}, tunnelReply{"unproxy", nil}, tunnelReply{"close", nil})
	if err := SetProxy(17891, []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	const workers = 8
	results := make(chan error, workers)
	for range workers {
		go func() {
			if err := ClearProxy(); err != nil {
				results <- err
				return
			}
			results <- session.Close()
		}()
	}
	for range workers {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
}

func TestMacPendingBeforeMutation(t *testing.T) {
	a, b := pair(t)
	proxy.conn = a
	defer func() { proxy.conn = nil; proxy.pending = false }()
	go func() {
		if _, e := Receive(b, false); e == nil {
			_ = Reply(b, ErrPending, -1)
		}
		b.Close()
	}()
	if err := SetProxy(30000, nil); err != ErrPending {
		t.Fatal(err)
	}
	if err := ClearProxy(); err != nil || proxy.pending {
		t.Fatal("spurious cleanup", err)
	}
}
