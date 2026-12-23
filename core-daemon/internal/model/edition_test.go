package model

import (
	"errors"
	"runtime"
	"testing"
)

func TestMacLabEditionMatrix(t *testing.T) {
	for _, edition := range []MacEdition{MacLab, MacRelease, "", "other"} {
		for _, drivers := range []MacDrivers{{}, {SystemProxy: true}, {TUN: true}, {SystemProxy: true, TUN: true}} {
			p := MacPolicyFor(edition, drivers)
			s := AppSettings{SystemProxyEnabled: true, TunEnabled: true, AllowLan: true}
			p.Normalize(&s)
			wantProxy := edition == MacRelease && drivers.SystemProxy
			wantTun := edition == MacRelease && drivers.TUN
			apps := AppSettings{PerAppEnabled: true, PerAppEntries: []PerAppEntry{{Name: "example", Enabled: true}}}
			if p.PerApp != wantTun || (p.Validate(apps) == nil) != wantTun || p.Validate(AppSettings{WinBridgeEnabled: true}) == nil {
				t.Fatalf("unexpected app routing permissions for %+v", p)
			}
			p.Normalize(&apps)
			if apps.PerAppEnabled != wantTun || len(apps.PerAppEntries) != 1 || apps.TunEnabled || apps.SystemProxyEnabled {
				t.Fatalf("app rules changed a network mode or lost saved selections: %+v", p)
			}
			dual := wantProxy && wantTun
			if (p.Validate(AppSettings{SystemProxyEnabled: true, TunEnabled: true}) == nil) != dual ||
				s.SystemProxyEnabled != dual || s.TunEnabled != dual || s.AllowLan || p.Validate(s) != nil {
				t.Fatalf("edition=%q drivers=%+v policy=%+v", edition, drivers, p)
			}
			if (p.Validate(AppSettings{SystemProxyEnabled: true}) == nil) != wantProxy ||
				(p.Validate(AppSettings{TunEnabled: true}) == nil) != wantTun ||
				!errors.Is(p.Validate(AppSettings{AllowLan: true}), ErrLabLAN) {
				t.Fatalf("validation diverged for %+v", p)
			}
		}
	}
	if runtime.GOOS == "darwin" {
		p := DesktopNetwork()
		if p == nil || p.Edition != macBuild || p.SystemProxy != IsMacRelease() || p.TUN != IsMacRelease() {
			t.Fatalf("unexpected build policy: %+v", p)
		}
	} else if DesktopNetwork() != nil {
		t.Fatal("Mac policy leaked onto a different platform")
	}
}
