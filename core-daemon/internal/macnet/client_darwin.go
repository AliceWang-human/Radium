//go:build darwin && mac_release

package macnet

import (
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// The path restriction is also applied to probes. A development or Lab
// process must not contact the installed service, even for a status check.
func InstalledCore() bool {
	exe, err := os.Executable()
	return err == nil && exe == Core && os.Getuid() != 0 && os.Getuid() == os.Geteuid()
}

func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var inner error
	err = raw.Control(func(fd uintptr) { cred, inner = unix.GetsockoptXucred(int(fd), 0, unix.LOCAL_PEERCRED) })
	if err != nil || inner != nil || cred == nil {
		return 0, ErrUnavailable
	}
	return cred.Uid, nil
}

func exchange(c *net.UnixConn, r Request) (int, error) {
	if err := send(c, r); err != nil {
		return -1, err
	}
	return readReply(c, r.Op == "open")
}

// Idle status reads do not start a process. With a live proxy, use the
// existing lease to detect a handoff without opening a second connection.
func Probe(expected string) error {
	g, err := coreGrant()
	if err != nil || g.SHA256 != expected {
		return ErrUnavailable
	}
	return probeLease()
}

func probeLease() error {
	if !proxy.TryLock() {
		return nil
	}
	defer proxy.Unlock()
	if proxy.pending {
		return ErrPending
	}
	if t := proxy.tun; t != nil && t.proxy {
		if err := t.request(Request{Op: "ping"}); err != nil {
			proxy.pending = errors.Is(err, ErrLost)
			return ErrPending
		}
		return nil
	}
	if proxy.conn == nil {
		return nil
	}
	_, err := exchange(proxy.conn, Request{Op: "ping"})
	if err != nil && !errors.Is(err, ErrPending) {
		proxy.conn.Close()
		proxy.conn = nil
		proxy.pending = true
		return ErrPending
	}
	return err
}

var proxy struct {
	sync.Mutex
	conn    *net.UnixConn
	tun     *Tunnel
	pending bool
}

func SetProxy(port int, bypass []string) error {
	proxy.Lock()
	defer proxy.Unlock()
	if t := proxy.tun; t != nil {
		// A write can succeed before its acknowledgement is lost.
		t.proxy = true
		err := t.request(Request{Op: "tun-proxy", Port: port, Bypass: bypass})
		proxy.pending = errors.Is(err, ErrLost)
		return err
	}
	if proxy.conn == nil {
		c, err := dial()
		if err != nil {
			return err
		}
		proxy.conn = c
	}
	_, err := exchange(proxy.conn, Request{Op: "proxy", Port: port, Bypass: bypass})
	proxy.pending = errors.Is(err, ErrLost)
	if proxy.pending || errors.Is(err, ErrBusy) || errors.Is(err, ErrPending) {
		proxy.conn.Close()
		proxy.conn = nil
	}
	return err
}

// Check this lease, not a fresh connection to a potentially restarted daemon.
// No bytes are consumed, and status reads never request a preferences write.
func ProxyAlive() bool {
	proxy.Lock()
	defer proxy.Unlock()
	c := proxy.conn
	if t := proxy.tun; t != nil && t.proxy {
		return !t.disconnected.Load() && !t.closing.Load()
	}
	if c == nil {
		return false
	}
	raw, err := c.SyscallConn()
	var alive bool
	if err == nil {
		err = raw.Control(func(fd uintptr) {
			var b [1]byte
			n, _, e := unix.Recvfrom(int(fd), b[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
			alive = n > 0 || errors.Is(e, unix.EAGAIN) || errors.Is(e, unix.EINTR)
		})
	}
	if err == nil && alive {
		return true
	}
	c.Close()
	proxy.conn = nil
	proxy.pending = true
	return false
}

// RecoverOnLaunch uses the existing authenticated one-shot command. No
// prompt on first launch, no new grant and no competing live owner.
func RecoverOnLaunch() error {
	proxy.Lock()
	defer proxy.Unlock()
	if proxy.conn != nil || proxy.tun != nil {
		return ErrBusy
	}
	if _, err := coreGrant(); err != nil {
		return nil
	}
	return cleanLocked()
}

func cleanLocked() error {
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = exchange(c, Request{Op: "clean"})
	proxy.pending = err != nil
	return err
}

func ClearProxy() error {
	proxy.Lock()
	defer proxy.Unlock()
	if t := proxy.tun; t != nil && t.proxy {
		err := t.request(Request{Op: "unproxy"})
		proxy.pending = errors.Is(err, ErrLost)
		if err == nil {
			t.proxy = false
		}
		return err
	}
	if proxy.conn == nil {
		if !proxy.pending {
			return nil
		}
		return cleanLocked()
	}
	_, err := exchange(proxy.conn, Request{Op: "close"})
	proxy.pending = errors.Is(err, ErrLost)
	if err == nil || proxy.pending {
		proxy.conn.Close()
		proxy.conn = nil
	}
	return err
}

// Tunnel holds the control socket. The descriptor is owned independently by
// the caller. Both copies must be released, even if either process crashes.
type Tunnel struct {
	c            *net.UnixConn
	proxy        bool // guarded by proxy.Mutex, includes writes awaiting rollback
	replies      chan error
	waiting      atomic.Bool
	disconnected atomic.Bool
	closing      atomic.Bool
	once         sync.Once
	err          error
}

func OpenTunnel(cfg TunConfig) (*Tunnel, int, error) {
	c, err := dial()
	if err != nil {
		return nil, -1, err
	}
	fd, err := exchange(c, Request{Op: "open", Tun: &cfg})
	if err != nil {
		c.Close()
		return nil, -1, err
	}
	return &Tunnel{c: c}, fd, nil
}

func (t *Tunnel) Start(lost func()) error {
	proxy.Lock()
	defer proxy.Unlock()
	if proxy.tun != nil || proxy.conn != nil {
		return ErrBusy
	}
	if _, err := exchange(t.c, Request{Op: "start"}); err != nil {
		return err
	}
	if err := t.c.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	proxy.tun = t
	// A successful open has already recovered any earlier transaction.
	proxy.pending = false
	t.replies = make(chan error, 1)
	go t.watch(lost)
	return nil
}

// A single reader handles replies and detects owner loss even while idle.
// Do not acquire proxy.Mutex here. A caller can be awaiting a reply under
// that lock, and the loss callback may synchronously call Close.
func (t *Tunnel) watch(lost func()) {
	for {
		_, err := receiveReply(t.c, false)
		if err == ErrLost || !t.waiting.Swap(false) || t.c.SetReadDeadline(time.Time{}) != nil {
			break
		}
		t.replies <- err
	}
	t.disconnected.Store(true)
	t.c.Close()
	close(t.replies)
	if !t.closing.Load() {
		lost()
	}
}

// All commands, including close, are serialized by proxy.Mutex. A timeout
// invalidates the socket so a late acknowledgement cannot satisfy a retry.
func (t *Tunnel) request(r Request) error {
	t.waiting.Store(true)
	if t.c.SetReadDeadline(time.Now().Add(Timeout)) != nil || send(t.c, r) != nil {
		t.c.Close()
		return ErrLost
	}
	err, ok := <-t.replies
	if !ok {
		return ErrLost
	}
	return err
}

func (t *Tunnel) Close() error {
	t.once.Do(func() {
		proxy.Lock()
		defer proxy.Unlock()
		defer t.c.Close()
		if t.replies == nil {
			_, t.err = exchange(t.c, Request{Op: "close"})
			return
		}
		t.closing.Store(true)
		t.err = t.request(Request{Op: "close"})
		if proxy.tun != t {
			return
		}
		proxy.tun = nil
		if t.proxy {
			proxy.pending = t.err != nil
		}
	})
	return t.err
}
