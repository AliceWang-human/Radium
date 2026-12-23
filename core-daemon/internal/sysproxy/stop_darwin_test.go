//go:build darwin && mac_release

package sysproxy

import (
	"errors"
	"os"
	"testing"
)

func TestMacHandoffDetachedJournalCleanup(t *testing.T) {
	for _, mode := range []string{"unchanged", "replaced", "removed"} {
		t.Run(mode, func(t *testing.T) {
			s, p, want := newHandoff(t)
			if err := s.Enable(17891, nil); err != nil {
				t.Fatal(err)
			}
			p.takeOver("wifi")
			want["wifi"] = handoffExternal()
			// Make unlink fail without touching a real journal or proxy service.
			dir := s.owner.dir
			t.Cleanup(func() { os.Chmod(dir, 0700) })
			if err := os.Chmod(dir, 0500); err != nil {
				t.Fatal(err)
			}
			if err := s.Disable(); err != nil || !s.CleanupPending() || s.owner.active || s.owner.owned != nil || s.owner.lease != nil {
				t.Fatal("verified handoff kept the owner running or lost cleanup", err)
			}
			if err := s.Disable(); err != nil {
				t.Fatal("repeated safe stop", err)
			}
			opens := p.opens
			if err := s.Recover(); err == nil || !s.CleanupPending() {
				t.Fatal("lost journal while still read-only", err)
			}
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "removed":
				if err := os.Remove(s.owner.journalPath()); err != nil {
					t.Fatal(err)
				}
			case "replaced":
				newRecord := *s.owner.retired
				newRecord.Port++
				if err := s.owner.save(&newRecord); err != nil {
					t.Fatal(err)
				}
				if err := s.Recover(); !errors.Is(err, ErrProxyChanged) {
					t.Fatal("discarded another recovery transaction", err)
				}
				if err := s.owner.save(s.owner.retired); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Recover(); err != nil || s.CleanupPending() || p.opens != opens {
				t.Fatal("journal retry attempted to replay network settings", err)
			}
			p.requireWrites(t, 1, 1, "wifi")
			p.requireClean(t, s, want)
		})
	}
}

func TestMacHandoffNoOverrideDuringPropagation(t *testing.T) {
	for _, mode := range []string{"global", "service", "retry"} {
		t.Run(mode, func(t *testing.T) {
			s, p, want := newHandoff(t)
			if err := s.Enable(17891, nil); err != nil {
				t.Fatal(err)
			}
			if mode == "retry" {
				p.failApply = 2
				if err := s.Disable(); err == nil {
					t.Fatal("accepted failed apply")
				}
			}
			if mode == "service" {
				p.setup["wifi"] = handoffExternal()
			} else {
				p.global = handoffExternal().Proxy
			}
			commits, applies := p.commits, p.applies
			if err := s.Disable(); !errors.Is(err, ErrProxyChanged) || !s.retry || p.commits != commits || p.applies != applies {
				t.Fatal("clobbered external proxy before it settled", err)
			}
			p.takeOver("wifi")
			want["wifi"] = handoffExternal()
			if err := s.Disable(); err != nil {
				t.Fatal(err)
			}
			p.requireClean(t, s, want)
		})
	}
}

func TestMacHandoffTunnelPreflight(t *testing.T) {
	for _, mode := range []string{"occupied", "global", "service", "PAC", "no route", "idle adapter"} {
		t.Run(mode, func(t *testing.T) {
			s, p, _ := newHandoff(t)
			switch mode {
			case "occupied":
				p.services["wifi"] = handoffExternal()
			case "global":
				p.global = handoffExternal().Proxy
			case "service":
				p.setup["wifi"] = handoffExternal()
			case "PAC":
				p.global.Automatic = true
			case "no route":
				p.primary = nil
			case "idle adapter":
				p.takeOver("dock")
			}
			if err := s.CheckTunnel(); (err == nil) != (mode == "idle adapter") {
				t.Fatal("incorrect TUN conflict result", err)
			}
			if mode != "idle adapter" && s.Enable(17891, nil) == nil {
				t.Fatal("accepted proxy conflict")
			}
			p.requireWrites(t, 0, 0)
		})
	}
}

func TestMacHandoffTunnelAfterOwnStop(t *testing.T) {
	s, p, initial := newHandoff(t)
	if err := s.Enable(17891, nil); err != nil {
		t.Fatal(err)
	}
	if s.CheckTunnel() == nil {
		t.Fatal("TUN was allowed before releasing our own proxy")
	}
	if err := s.Disable(); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckTunnel(); err != nil {
		t.Fatal("our previous proxy blocked a safe TUN start", err)
	}
	p.requireClean(t, s, initial)
	p.takeOver("wifi")
	if s.CheckTunnel() == nil {
		t.Fatal("accepted a TUN start after a late takeover")
	}
	p.requireWrites(t, 2, 2, "wifi", "wifi")
}

type changedGeneration struct{ *handoffPrefs }

func (f changedGeneration) generation() (string, error) {
	f.revision++
	return f.handoffPrefs.generation()
}

func TestMacHandoffBusyWriterNeedsIndependentProof(t *testing.T) {
	for _, mode := range []string{"external", "global stale", "missing service", "changed generation", "read denied"} {
		t.Run(mode, func(t *testing.T) {
			s, p, want := newHandoff(t)
			if err := s.Enable(17891, nil); err != nil {
				t.Fatal(err)
			}
			ours := p.global
			p.takeOver("wifi")
			want["wifi"] = handoffExternal()
			busy := func() (macPreferences, error) { return nil, errors.New("preferences locked") }
			s.owner.open = busy
			switch mode {
			case "global stale":
				p.global = ours
			case "missing service":
				delete(p.setup, "wifi")
			case "changed generation":
				s.inspect = func() (macPreferences, error) { return changedGeneration{p}, nil }
			case "read denied":
				s.inspect = busy
			}
			if mode != "external" {
				if err := s.Disable(); err == nil || !s.retry || s.owner.lease == nil {
					t.Fatal("released a listener on incomplete independent proof", err)
				}
				s.inspect = p.open
				p.publish()
			}
			if err := s.Disable(); err != nil {
				t.Fatal("verified handover blocked by unrelated writer", err)
			}
			p.requireClean(t, s, want)
			p.requireWrites(t, 1, 1, "wifi")
		})
	}
}

func TestMacHandoffReadBackBeforeRestore(t *testing.T) {
	f := newVerificationFixture(t, 17891)
	f.store["State:/Network/Global/IPv4"] = verificationDict{"PrimaryService": "wifi"}
	j := &proxyJournal{Port: 17891, Before: f.before}
	next := map[string]macService{"wifi": {Enabled: true}, "wired": {Enabled: true}}
	if !f.canRestore(j, next) {
		t.Fatal("blocked a normal release of our endpoints")
	}
	f.store[serviceProxiesKey("wifi")] = verificationEndpoints(2080)
	if f.canRestore(j, next) {
		t.Fatal("overwrote a newly active service proxy")
	}
	f.store[globalProxiesKey] = verificationEndpoints(2080)
	next["wifi"] = handoffExternal()
	if !f.canRestore(j, next) {
		t.Fatal("blocked removal of our own other services after a handover")
	}
	f.store[globalProxiesKey].(verificationDict)["__SCOPED__"] = verificationDict{"en5": verificationEndpoints(1080)}
	if f.canRestore(j, next) {
		t.Fatal("ignored a new conflicting scoped proxy")
	}
	f.store[globalProxiesKey] = verificationEndpoints(0)
	if f.canActivate("wifi") {
		t.Fatal("ignored an active primary service proxy while global settings lagged")
	}
	f.store[serviceProxiesKey("wifi")] = verificationEndpoints(0)
	if !f.canActivate("wifi") {
		t.Fatal("blocked a fully detached primary service")
	}
}
