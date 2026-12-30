package model

import (
	"errors"
	"net/netip"
	"runtime"

	"github.com/hacrubin/hacbox/core-shared/controller"
)

// A build's identity and the availability of its native drivers are separate.
// Neither is taken from a profile, a backup, an environment variable or RPC.
type MacEdition string

var ErrMacLocalResource = errors.New("mac_local_resource")

const (
	MacLab     MacEdition = "lab"
	MacRelease MacEdition = "release"
)

type MacDrivers struct {
	SystemProxy bool `json:"systemProxy"`
	TUN         bool `json:"tun"`
}

type MacNetwork struct {
	Edition MacEdition `json:"edition"`
	PerApp  bool       `json:"perApp"`
	MacDrivers
}

func MacPolicyFor(edition MacEdition, available MacDrivers) MacNetwork {
	// Unknown builds, including a missing identity, have no takeover rights.
	p := MacNetwork{Edition: edition}
	if edition == MacRelease {
		p.MacDrivers = available
		p.PerApp = available.TUN
	}
	return p
}

func DesktopNetwork() *MacNetwork {
	if runtime.GOOS != "darwin" {
		return nil // preserve the native policies on other platforms
	}
	p := MacPolicyFor(macBuild, macDrivers())
	return &p
}

func IsMacRelease() bool { return runtime.GOOS == "darwin" && macBuild == MacRelease }

func (p MacNetwork) Normalize(s *AppSettings) {
	// Do not silently downgrade a saved combined takeover on a partial build.
	if s.SystemProxyEnabled && s.TunEnabled && (!p.SystemProxy || !p.TUN) {
		s.SystemProxyEnabled, s.TunEnabled = false, false
	}
	s.SystemProxyEnabled = s.SystemProxyEnabled && p.SystemProxy
	s.TunEnabled = s.TunEnabled && p.TUN
	// Keep both lists when TUN is off. Only a TUN inbound may use them.
	s.PerAppEnabled = s.PerAppEnabled && p.PerApp
	s.WinBridgeEnabled = false
	s.AllowLan = false
}

func (p MacNetwork) Validate(s AppSettings) error {
	switch {
	case s.SystemProxyEnabled && !p.SystemProxy:
		return ErrLabSystemProxy
	case s.TunEnabled && !p.TUN:
		return ErrLabTUN
	case s.WinBridgeEnabled || (s.PerAppEnabled && !p.PerApp):
		return errors.New("mac_unsupported_mode: application routing is unavailable for this driver")
	case s.AllowLan:
		return ErrLabLAN
	}
	return nil
}

var (
	ErrLabSystemProxy = errors.New("Barium Lab local-only mode does not support system proxy")
	ErrLabTUN         = errors.New("Barium Lab local-only mode does not support TUN")
	ErrLabLAN         = errors.New("Barium Lab local-only mode does not support LAN listeners")
)

func CheckLabController(c controller.Settings) error {
	if DesktopNetwork() != nil && c.Enabled {
		host, err := netip.ParseAddr(c.EffectiveHost())
		if err != nil || !host.IsLoopback() {
			return ErrLabLAN
		}
	}
	return nil
}
