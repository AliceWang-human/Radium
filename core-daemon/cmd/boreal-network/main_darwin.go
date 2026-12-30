//go:build darwin && mac_release

// The single-session helper has no user store, keychain, subscription reader or
// general RPC endpoint. Only the fixed network protocol is accepted.
package main

import (
	"context"
	"errors"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
	"github.com/hacrubin/hacbox/core-daemon/internal/mactun"
	"github.com/hacrubin/hacbox/core-daemon/internal/sysproxy"
)

type device interface {
	FD() int
	Start() error
	Close() error
}
type proxyDriver interface {
	Enable(int, []string) error
	Disable() error
	Recover() error
	CleanupPending() bool
	CheckTunnel() error
}

type service struct {
	proxy   proxyDriver
	open    func(macnet.TunConfig) (device, error)
	lock    func() (func(), error)
	owner   sync.Mutex
	pending atomic.Bool
}

func (s *service) recover() {
	if !s.owner.TryLock() {
		return
	}
	defer s.owner.Unlock()
	unlock, err := s.lock()
	if err != nil {
		s.pending.Store(true)
		return
	}
	defer unlock()
	s.pending.Store(s.proxy.Recover() != nil)
}

func (s *service) serveSession(ctx context.Context, c *net.UnixConn) {
	stop := context.AfterFunc(ctx, func() { _ = c.CloseRead() })
	defer stop()
	s.handle(c)
}

func (s *service) handle(c *net.UnixConn) {
	defer c.Close()
	first, err := macnet.Receive(c, false)
	if err != nil {
		return
	}
	if first.Op == "ping" {
		macnet.Reply(c, s.proxyHealth(), -1)
		return
	}
	// Only acknowledge a finished session after releasing both locks. The
	// next request may be a TUN/proxy switch on another connection.
	if result, reply := s.runLease(c, first); reply {
		macnet.Reply(c, result, -1)
	}
}

func (s *service) runLease(c *net.UnixConn, first macnet.Request) (result error, reply bool) {
	if !s.owner.TryLock() {
		return macnet.ErrBusy, true
	}
	defer s.owner.Unlock()
	unlock, err := s.lock()
	if err != nil {
		if errors.Is(err, macnet.ErrUnavailable) {
			return macnet.ErrUnavailable, true
		}
		return macnet.ErrBusy, true
	}
	defer unlock()
	if err := s.proxy.Recover(); err != nil {
		s.pending.Store(true)
		if first.Op == "clean" && errors.Is(err, sysproxy.ErrDetachedCleanup) {
			// A previous close may have lost its reply after detachment.
			return nil, true
		}
		return macnet.ErrPending, true
	}
	s.pending.Store(false)
	switch first.Op {
	case "clean":
		return nil, true
	case "proxy":
		return nil, s.proxySession(c, first)
	case "open":
		return s.tunSession(c, *first.Tun)
	default:
		return macnet.ErrLost, true
	}
}

// Retry with fresh settings while still holding both locks. A persistent
// conflict is never forced through.
func (s *service) closeProxy() bool {
	started := time.Now()
	for _, pause := range [...]time.Duration{0, 100 * time.Millisecond, 300 * time.Millisecond} {
		if pause > 0 {
			if time.Since(started) >= macnet.Timeout/3 {
				break
			}
			time.Sleep(pause)
		}
		if s.proxy.Disable() == nil {
			s.pending.Store(s.proxy.CleanupPending())
			return true
		}
		s.pending.Store(true)
	}
	return false
}

func (s *service) proxyHealth() error {
	if health, ok := s.proxy.(interface{ Healthy() bool }); s.pending.Load() || (ok && !health.Healthy()) {
		return macnet.ErrPending
	}
	return nil
}

func (s *service) enableProxy(r macnet.Request) error {
	if s.pending.Load() {
		return macnet.ErrPending
	}
	if err := s.proxy.Enable(r.Port, r.Bypass); errors.Is(err, sysproxy.ErrProxyChanged) {
		return macnet.ErrConflict
	} else if err != nil {
		return macnet.ErrProxy
	}
	return nil
}

func (s *service) proxySession(c *net.UnixConn, r macnet.Request) bool {
	// Treat EOF, malformed frames and failed sends as owner loss. A failed
	// normal stop keeps the live connection available for an explicit retry.
	for {
		var result error
		switch r.Op {
		case "proxy":
			result = s.enableProxy(r)
		case "ping":
			result = s.proxyHealth()
		case "close":
			if s.closeProxy() {
				return true
			}
			result = macnet.ErrPending
		default:
			s.closeProxy()
			return false
		}
		if macnet.Reply(c, result, -1) != nil {
			break
		}
		next, err := macnet.Receive(c, true)
		if err != nil {
			break
		}
		r = next
	}
	s.closeProxy()
	return false
}

func (s *service) checkTunnel() error {
	switch err := s.proxy.CheckTunnel(); {
	case err == nil:
		return nil
	case errors.Is(err, sysproxy.ErrProxyChanged):
		return macnet.ErrConflict
	case errors.Is(err, sysproxy.ErrProxyRecoveryDeferred):
		return macnet.ErrPending
	default:
		return macnet.ErrTun
	}
}

func (s *service) tunSession(c *net.UnixConn, config macnet.TunConfig) (result error, reply bool) {
	if err := s.checkTunnel(); err != nil {
		return err, true
	}
	dev, err := s.open(config)
	if err != nil {
		return macnet.ErrTun, true
	}
	defer func() {
		if dev.Close() != nil && result == nil {
			result = macnet.ErrTun
		}
	}()
	if macnet.Reply(c, nil, dev.FD()) != nil {
		return nil, false
	}
	r, err := macnet.Receive(c, false)
	if err != nil {
		return nil, false
	}
	if r.Op == "start" {
		if err := s.checkTunnel(); err != nil {
			return err, true
		}
		if dev.Start() != nil {
			return macnet.ErrTun, true
		}
		if macnet.Reply(c, nil, -1) != nil {
			return nil, false
		}
		return s.activeTunnel(c)
	}
	if err == nil && r.Op == "close" {
		return nil, true
	}
	return nil, false
}

// The already authenticated TUN session retains both locks. Even a failed
// apply may have committed preferences. Always detach before closing TUN,
// including on EOF, malformed input and a lost acknowledgement.
func (s *service) activeTunnel(c *net.UnixConn) (result error, reply bool) {
	ownsProxy := false
	defer func() {
		if ownsProxy && !s.closeProxy() {
			result = macnet.ErrPending
		}
	}()
	for {
		r, err := macnet.Receive(c, true)
		if err != nil {
			return nil, false
		}
		switch r.Op {
		case "tun-proxy":
			ownsProxy = true
			err = s.enableProxy(r)
		case "unproxy":
			if ownsProxy && !s.closeProxy() {
				// Keep both leases available while the core retries restoration.
				err = macnet.ErrPending
			} else {
				ownsProxy = false
			}
		case "ping":
			err = s.proxyHealth()
		case "close":
			return nil, true
		default:
			return nil, false
		}
		if macnet.Reply(c, err, -1) != nil {
			return nil, false
		}
	}
}

// Only a signed parent holding the other end of fd 3 may request a lease.
// Reject generic invocations, old launchd arguments and inherited sockets
// from an unrelated process before reading any network preferences.
func session() error {
	exe, err := os.Executable()
	parent := os.Getppid()
	if err != nil || exe != macnet.Tool || os.Getuid() == 0 || parent <= 1 {
		return macnet.ErrUnavailable
	}
	grant, err := macnet.ReadGrant()
	if err != nil {
		return err
	}
	c, err := macnet.SessionConn(3)
	if err != nil {
		return err
	}
	defer c.Close()
	pid, err := macnet.CheckPeer(c, grant.UID, grant.CoreHash)
	if err != nil || pid != parent || os.Getppid() != parent {
		return macnet.ErrUnavailable
	}
	owner, err := sysproxy.NewServiceProxy(stateDir)
	if err != nil {
		return err
	}
	s := &service{proxy: owner, open: func(cfg macnet.TunConfig) (device, error) { return mactun.Open(cfg) }, lock: func() (func(), error) {
		f, err := lockService()
		if err != nil {
			return nil, err
		}
		// A revoke or upgrade can race the child launch. Bind the lease
		// to the same grant again while holding the installation lock.
		if current, err := macnet.ReadGrant(); err != nil || current != grant {
			f.Close()
			return nil, macnet.ErrUnavailable
		}
		return func() { f.Close() }, nil
	}}
	// During logout the system can terminate the helper before the core.
	// Wake the same reader as EOF; it owns rollback and the service lock.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP, os.Interrupt)
	defer stop()
	s.serveSession(ctx, c)
	// EOF already closes TUN and restores our proxy. Give transient cleanup
	// failures bounded retries, then leave the journal for the next lease.
	for _, pause := range []time.Duration{150 * time.Millisecond, 500 * time.Millisecond, time.Second} {
		if !s.pending.Load() {
			return nil
		}
		time.Sleep(pause)
		s.recover()
	}
	if s.pending.Load() {
		return macnet.ErrPending
	}
	return nil
}

func run(args []string) error {
	if os.Geteuid() != 0 {
		return macnet.ErrUnavailable
	}
	syscall.Umask(0077)
	os.Clearenv()
	if err := os.Chdir("/"); err != nil {
		return err
	}
	if len(args) == 1 && args[0] == "session" {
		return session()
	}
	// The installed setuid file cannot grant, change or revoke authority.
	// These operations require a separate system administrator prompt.
	if os.Getuid() != 0 || len(args) != 3 || (args[0] != "install" && args[0] != "revoke") {
		return macnet.ErrUnavailable
	}
	uid, err := principal(args[1], args[2])
	if err != nil {
		return err
	}
	if args[0] == "revoke" {
		return revoke(uid, args[2])
	}
	if err = secureDir(stateDir, true); err != nil {
		return err
	}
	return install(uid, args[2])
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, macnet.ErrBusy) {
			os.Exit(75)
		}
		if errors.Is(err, macnet.ErrPending) {
			os.Exit(76)
		}
		os.Exit(1)
	}
}
