//go:build darwin && mac_release

// Package mactun owns the network service's side of a single managed utun.
// It accepts no profile, interface name, routes, DNS server or file path.
package mactun

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
)

const (
	local4     = "172.19.0.1/30"
	local6     = "fdfe:dcba:9877::1/126"
	resolverIP = "172.19.0.2"
)

// Recheck the engine's policy at the privilege boundary. Split the default
// routes like sing-tun on Darwin, leaving the physical default routes intact.
func routePlan(cfg macnet.TunConfig) ([]netip.Prefix, error) {
	if cfg.MTU < 1280 || cfg.MTU > 9000 || len(cfg.Exclude) > 11 {
		return nil, errors.New("invalid managed TUN options")
	}
	var ranges netipx.IPSetBuilder
	ranges.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	ranges.RemovePrefix(netip.MustParsePrefix("0.0.0.0/8"))
	if cfg.IPv6 {
		ranges.AddPrefix(netip.MustParsePrefix("::/0"))
		ranges.RemovePrefix(netip.MustParsePrefix("::/8"))
	}
	seen := make(map[string]bool)
	for _, value := range cfg.Exclude {
		switch value {
		case "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/15",
			"172.18.0.0/16", "172.20.0.0/14", "172.24.0.0/13", "192.168.0.0/16",
			"224.0.0.0/4", "fe80::/10", "ff00::/8":
		default:
			return nil, errors.New("unexpected managed TUN exclusion")
		}
		if seen[value] {
			return nil, errors.New("duplicate managed TUN exclusion")
		}
		seen[value] = true
		ranges.RemovePrefix(netip.MustParsePrefix(value))
	}
	set, err := ranges.IPSet()
	if err != nil {
		return nil, err
	}
	// A more specific LAN route could otherwise receive the system's DNS.
	// A conflicting host route fails activation before publishing the resolver.
	dns := netip.MustParsePrefix(resolverIP + "/32")
	return append([]netip.Prefix{dns}, set.Prefixes()...), nil
}

type network struct {
	allocate  func(uint32) (int, string, error)
	ifconfig  func(...string) error
	addRoutes func(string, []netip.Prefix) error
	publish   func() (func(), error)
	close     func(int) error
}

type Session struct {
	mu         sync.Mutex
	net        network
	fd         int
	name       string
	routes     []netip.Prefix
	releaseDNS func()
}

// Open prepares only the device. The core receives a duplicate socket and
// must close it on teardown, failed startup or helper disconnect.
func Open(cfg macnet.TunConfig) (*Session, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("managed TUN requires the authorized network service")
	}
	return openSession(cfg, network{
		allocate: allocate, ifconfig: ifconfig,
		addRoutes: addRoutes, publish: publishResolver, close: unix.Close,
	})
}

func openSession(cfg macnet.TunConfig, n network) (*Session, error) {
	routes, err := routePlan(cfg)
	if err != nil {
		return nil, err
	}
	fd, name, err := n.allocate(cfg.MTU)
	if err != nil {
		return nil, err
	}
	s := &Session{net: n, fd: fd, name: name, routes: routes}
	unit, ok := strings.CutPrefix(name, "utun")
	if _, err := strconv.ParseUint(unit, 10, 32); !ok || err != nil || len(name) >= unix.IFNAMSIZ {
		return nil, errors.Join(errors.New("invalid kernel utun name"), s.Close())
	}
	// Like sing-tun, use the local address on both ends. This leaves the
	// DNS peer's /32 available until Start installs its direct route.
	if err := n.ifconfig(name, "inet", local4, "172.19.0.1", "mtu", strconv.Itoa(int(cfg.MTU)), "up"); err != nil {
		return nil, errors.Join(fmt.Errorf("configure TUN IPv4: %w", err), s.Close())
	}
	if cfg.IPv6 {
		if err := n.ifconfig(name, "inet6", local6, "alias"); err != nil {
			return nil, errors.Join(fmt.Errorf("configure TUN IPv6: %w", err), s.Close())
		}
	}
	return s, nil
}

// FD returns the borrowed descriptor for SCM_RIGHTS transfer.
func (s *Session) FD() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fd
}

// Start is called after the core confirms its packet stack is running.
func (s *Session) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fd < 0 {
		return os.ErrClosed
	}
	if s.releaseDNS != nil {
		return nil
	}
	if err := s.net.addRoutes(s.name, s.routes); err != nil {
		return errors.Join(err, s.closeLocked())
	}
	release, err := s.net.publish()
	if err != nil {
		return errors.Join(err, s.closeLocked())
	}
	s.releaseDNS = release
	return nil
}

func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeLocked()
}

func (s *Session) closeLocked() error {
	if s.fd < 0 {
		return nil
	}
	if s.releaseDNS != nil {
		s.releaseDNS()
		s.releaseDNS = nil
	}
	// Darwin removes the interface and its link routes on the last socket
	// close. Never issue a delete by prefix, which could hit a later owner.
	fd := s.fd
	s.fd = -1
	return s.net.close(fd)
}
