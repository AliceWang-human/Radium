//go:build darwin && mac_release

package sysproxy

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"testing"
)

// Keep preferences, Setup and global routing independent in memory. Only
// the owner's real lock and journal use the test's private temporary directory.
type handoffPrefs struct {
	*mockPrefs
	setup       map[string]macService
	global      macProxy
	primary     map[string]bool
	touched     []string
	revision    int
	skipPublish int
}

var _ appliedPreferences = (*handoffPrefs)(nil)

func (p *handoffPrefs) open() (macPreferences, error) {
	if p.staged != nil {
		return nil, errors.New("opened a second writer before closing the first")
	}
	_, err := p.mockPrefs.open()
	return p, err
}

func (p *handoffPrefs) Stage(id string, next macProxy) error {
	p.touched = append(p.touched, id)
	return p.mockPrefs.Stage(id, next)
}

func (p *handoffPrefs) Commit() error {
	if err := p.mockPrefs.Commit(); err != nil {
		return err
	}
	p.revision++
	return nil
}

func (p *handoffPrefs) generation() (string, error) {
	return fmt.Sprintf("revision-%d", p.revision), nil
}

func (p *handoffPrefs) publish() {
	p.setup = maps.Clone(p.services)
	p.global = p.setup["wifi"].Proxy
}

func (p *handoffPrefs) Apply() error {
	if err := p.mockPrefs.Apply(); err != nil {
		return err
	}
	if p.applies != p.skipPublish {
		p.publish()
	}
	return nil
}

func (p *handoffPrefs) primaryServices() (map[string]bool, error) {
	return maps.Clone(p.primary), nil
}

func (p *handoffPrefs) canActivate(ids ...string) bool {
	for _, id := range ids {
		if svc, ok := p.setup[id]; !ok || svc.Proxy.protected() {
			return false
		}
	}
	return !p.global.protected()
}

func (p *handoffPrefs) canRestore(j *proxyJournal, next map[string]macService) bool {
	ours := j.target()
	for id := range j.Before {
		if svc, ok := p.setup[id]; !ok || !svc.Proxy.preservedBy(next[id].Proxy, ours) {
			return false
		}
	}
	return p.global.preservedBy(next["wifi"].Proxy, ours)
}

func (p *handoffPrefs) clearOfTarget(id string, port int) bool {
	s, ok := p.setup[id]
	return ok && s.Proxy.detached(port)
}

func (p *handoffPrefs) verifyTarget(before map[string]macProxy, port int, active bool) bool {
	matches := func(proxy macProxy) bool {
		if !active {
			return proxy.detached(port)
		}
		return !proxy.Automatic && reflect.DeepEqual(proxy.Endpoints, (&proxyJournal{Port: port}).target().Endpoints)
	}
	for id := range before {
		disk, present := p.services[id]
		applied, visible := p.setup[id]
		if !present || !visible || !matches(disk.Proxy) || !matches(applied.Proxy) {
			return false
		}
	}
	return len(before) > 0 && matches(p.global)
}

func handoffService(t *testing.T, dir string, p *handoffPrefs) *ServiceProxy {
	t.Helper()
	s := &ServiceProxy{inspect: p.open, owner: macOwner{dir: dir, open: p.open, ready: func(int) bool { return true }}}
	t.Cleanup(func() {
		if s.owner.lease != nil {
			s.owner.release()
		}
	})
	return s
}

func newHandoff(t *testing.T) (*ServiceProxy, *handoffPrefs, map[string]macService) {
	t.Helper()
	owner, prefs := macFixture(t)
	delete(prefs.services, "inactive")
	for _, id := range []string{"dock", "usb", "bridge"} {
		prefs.services[id] = macService{Enabled: true, Proxy: macProxy{Bypass: []string{id + ".invalid"}}}
	}
	p := &handoffPrefs{mockPrefs: prefs, primary: map[string]bool{"wifi": true}}
	p.publish()
	return handoffService(t, owner.dir, p), p, maps.Clone(p.services)
}

func legacyHandoff(t *testing.T) (*ServiceProxy, *handoffPrefs, map[string]macService) {
	t.Helper()
	s, p, before := newHandoff(t)
	// Use the pre-verification path to produce a real v1 five-service journal,
	// then replace the session factory with the current service implementation.
	s.owner.open = p.mockPrefs.open
	if err := s.Enable(17891, []string{"old-client.invalid"}); err != nil {
		t.Fatal(err)
	}
	if len(s.owner.owned.Before) != 5 || p.stages != 5 || p.commits != 1 || p.applies != 1 {
		t.Fatal("invalid legacy setup")
	}
	s.owner.open = p.open
	p.revision++
	p.publish()
	return s, p, before
}

func handoffExternal() macService {
	j := proxyJournal{Port: 2080, Bypass: []string{"external.invalid"}}
	return macService{Enabled: true, Proxy: j.target()}
}

func (p *handoffPrefs) takeOver(ids ...string) {
	for _, id := range ids {
		p.services[id] = handoffExternal()
	}
	p.revision++
	p.publish()
}

func (p *handoffPrefs) requireWrites(t *testing.T, commits, applies int, ids ...string) {
	t.Helper()
	got := slices.Clone(p.touched)
	slices.Sort(got)
	slices.Sort(ids)
	if p.commits != commits || p.applies != applies || !slices.Equal(got, ids) {
		t.Fatalf("got commits/applies/services %d/%d/%v, want %d/%d/%v", p.commits, p.applies, got, commits, applies, ids)
	}
}

func (p *handoffPrefs) requireClean(t *testing.T, s *ServiceProxy, want map[string]macService) {
	t.Helper()
	if s.retry || s.owner.active || s.owner.owned != nil || s.owner.lease != nil || p.staged != nil {
		t.Fatal("retained an owner, session or retry after verified release")
	}
	if pending, err := PendingRecovery(s.owner.dir); err != nil || pending {
		t.Fatal("recovery journal remains", err)
	}
	if !reflect.DeepEqual(p.services, want) || !reflect.DeepEqual(p.setup, want) {
		t.Fatal("persisted or applied services lost original or external settings")
	}
}

func TestMacHandoffLegacyFiveServices(t *testing.T) {
	for _, mode := range []string{"disconnect", "restart"} {
		t.Run(mode, func(t *testing.T) {
			s, p, want := legacyHandoff(t)
			p.takeOver("wifi", "ethernet")
			want["wifi"], want["ethernet"] = handoffExternal(), handoffExternal()
			if mode == "restart" {
				s.owner.release()
				s = handoffService(t, s.owner.dir, p)
				if err := s.Recover(); err != nil {
					t.Fatal(err)
				}
			} else if err := s.Disable(); err != nil {
				t.Fatal(err)
			}
			if err := s.Disable(); err != nil {
				t.Fatal("repeated disconnect", err)
			}
			if !reflect.DeepEqual(p.global, handoffExternal().Proxy) {
				t.Fatal("displaced global 2080 proxy")
			}
			p.requireWrites(t, 2, 2, "bridge", "dock", "usb")
			p.requireClean(t, s, want)
		})
	}
}

func TestMacHandoffDisabledAndMixedEndpoints(t *testing.T) {
	s, p, want := legacyHandoff(t)
	p.takeOver("wifi")
	want["wifi"] = handoffExternal()
	// The user disabled all three proxies without erasing their old ports.
	disabled := p.services["ethernet"]
	off := int64(0)
	for i := range disabled.Proxy.Endpoints {
		disabled.Proxy.Endpoints[i].Enabled = &off
	}
	p.services["ethernet"], want["ethernet"] = disabled, disabled
	// Another app took HTTPS only. Preserve its endpoint and the shared list,
	// even though the latter still happens to match the previous client.
	mixed := p.services["dock"]
	mixed.Proxy.Endpoints[1] = handoffExternal().Proxy.Endpoints[1]
	p.services["dock"] = mixed
	expected := want["dock"]
	expected.Proxy.Endpoints[1] = mixed.Proxy.Endpoints[1]
	expected.Proxy.Bypass = mixed.Proxy.Bypass
	want["dock"] = expected
	p.publish()
	if err := s.Disable(); err != nil {
		t.Fatal(err)
	}
	p.requireWrites(t, 2, 2, "bridge", "dock", "usb")
	p.requireClean(t, s, want)
}

func TestMacHandoffUnconfirmedTakeover(t *testing.T) {
	for _, mode := range []string{"stale setup", "missing setup", "PAC", "unknown port", "same port different host"} {
		t.Run(mode, func(t *testing.T) {
			s, p, want := legacyHandoff(t)
			old := p.setup["wifi"]
			p.takeOver("wifi")
			wifi := p.services["wifi"]
			switch mode {
			case "stale setup":
				p.setup["wifi"] = old
			case "missing setup":
				delete(p.setup, "wifi")
			case "PAC":
				wifi.Proxy.Automatic = true
			case "unknown port":
				wifi.Proxy.Endpoints[0].Port = nil
			case "same port different host":
				host := "external.invalid"
				wifi.Proxy.Endpoints[0].Host = &host
				wifi.Proxy.Endpoints[0].Port = old.Proxy.Endpoints[0].Port
			}
			p.services["wifi"] = wifi
			if err := s.Disable(); err == nil || !s.retry || !s.owner.active || s.owner.lease == nil || s.owner.owned == nil {
				t.Fatal("accepted unconfirmed handoff or lost retry ownership", err)
			}
			p.requireWrites(t, 1, 1)
			p.takeOver("wifi")
			want["wifi"] = handoffExternal()
			if err := s.Recover(); err != nil {
				t.Fatal(err)
			}
			p.requireWrites(t, 2, 2, "bridge", "dock", "ethernet", "usb")
			p.requireClean(t, s, want)
		})
	}
}

func TestMacHandoffRecoveryRetry(t *testing.T) {
	for _, mode := range []string{"commit", "apply", "applied late", "externally repaired"} {
		t.Run(mode, func(t *testing.T) {
			s, p, want := legacyHandoff(t)
			p.takeOver("wifi", "ethernet")
			want["wifi"], want["ethernet"] = handoffExternal(), handoffExternal()
			switch mode {
			case "commit":
				p.failCommit = 2
			case "apply", "externally repaired":
				p.failApply = 2
			case "applied late":
				p.skipPublish = 2
			}
			if err := s.Disable(); err == nil || !s.retry || !s.owner.active || s.owner.lease == nil {
				t.Fatal("forgot the live owner before verified release", err)
			}
			j, err := s.owner.readJournal()
			if err != nil || j == nil || !j.RestorePending || j.FromGeneration == "" {
				t.Fatal("missing verified recovery record", err)
			}
			s.owner.release()
			s = handoffService(t, s.owner.dir, p)
			switch mode {
			case "applied late":
				p.publish()
			case "externally repaired":
				p.takeOver("dock")
				want["dock"] = handoffExternal()
			}
			if err := s.Recover(); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "commit":
				p.requireWrites(t, 3, 2, "bridge", "dock", "usb", "bridge", "dock", "usb")
			case "apply":
				p.requireWrites(t, 2, 3, "bridge", "dock", "usb")
			default:
				p.requireWrites(t, 2, 2, "bridge", "dock", "usb")
			}
			p.requireClean(t, s, want)
		})
	}
}

func TestMacHandoffOnlyPrimary(t *testing.T) {
	for _, mode := range []string{"single", "split routes", "takeover"} {
		t.Run(mode, func(t *testing.T) {
			s, p, want := newHandoff(t)
			// An idle adapter can have its own proxy even with no active global
			// proxy. It must neither block activation nor be edited.
			p.takeOver("usb")
			want["usb"] = handoffExternal()
			if mode == "split routes" {
				p.primary["ethernet"] = true
			}
			if err := s.Enable(17891, nil); err != nil || !s.owner.active {
				t.Fatal("activation failed", err)
			}
			if len(s.owner.owned.Before) != len(p.primary) {
				t.Fatal("journal included an idle interface")
			}
			for id, original := range want {
				if p.primary[id] {
					if !reflect.DeepEqual(s.owner.owned.Before[id], original.Proxy) ||
						!reflect.DeepEqual(p.services[id].Proxy, s.owner.owned.target()) {
						t.Fatal("primary not journaled or activated", id)
					}
				} else if !reflect.DeepEqual(p.services[id], original) {
					t.Fatal("changed idle service", id)
				}
			}
			if mode == "takeover" {
				p.takeOver("wifi")
				want["wifi"] = handoffExternal()
			}
			if err := s.Disable(); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "single":
				p.requireWrites(t, 2, 2, "wifi", "wifi")
			case "split routes":
				p.requireWrites(t, 2, 2, "wifi", "wifi", "ethernet", "ethernet")
			case "takeover":
				p.requireWrites(t, 1, 1, "wifi")
			}
			p.requireClean(t, s, want)
		})
	}
}

func TestMacHandoffLegacyRejectedCommit(t *testing.T) {
	s, p, want := legacyHandoff(t)
	// An older client recorded the intended activation as RestoreFrom even
	// though neither the first commit nor its compensating commit landed.
	assumed := p.services
	p.services = maps.Clone(want)
	p.publish()
	if err := s.owner.recordRestore(p, s.owner.owned, assumed, want); err != nil {
		t.Fatal(err)
	}
	if s.owner.owned.ToGeneration != "" || s.owner.owned.FromGeneration == "" {
		t.Fatal("unexpected legacy proof")
	}
	s.owner.release()
	s = handoffService(t, s.owner.dir, p)
	if err := s.Recover(); err != nil {
		t.Fatal("unchanged preferences and detached dynamic store should retire the stale record", err)
	}
	p.requireWrites(t, 1, 1)
	p.requireClean(t, s, want)
}

func TestMacHandoffActivationGuards(t *testing.T) {
	for _, mode := range []string{"global 2080", "primary 2080", "PAC", "no primary", "missing primary", "route changed", "external race"} {
		t.Run(mode, func(t *testing.T) {
			s, p, want := newHandoff(t)
			switch mode {
			case "global 2080":
				p.global = handoffExternal().Proxy
			case "primary 2080":
				p.takeOver("wifi")
				want["wifi"] = handoffExternal()
				p.global = macProxy{} // Global change has not propagated yet.
			case "PAC":
				p.global.Automatic = true
			case "no primary":
				p.primary = nil
			case "missing primary":
				p.primary["absent"] = true
			case "route changed":
				s.owner.ready = func(int) bool { p.primary = map[string]bool{"dock": true}; return true }
			case "external race":
				s.owner.ready = func(int) bool { p.global = handoffExternal().Proxy; return true }
			}
			if err := s.Enable(17891, nil); err == nil {
				t.Fatal("accepted unsafe activation")
			}
			if mode == "route changed" || mode == "external race" {
				p.requireWrites(t, 0, 0, "wifi")
			} else {
				p.requireWrites(t, 0, 0)
			}
			p.requireClean(t, s, want)
		})
	}
}

func TestMacHandoffActivationRollback(t *testing.T) {
	for _, mode := range []string{"commit rejected", "apply failed", "apply had no effect", "rollback failed"} {
		t.Run(mode, func(t *testing.T) {
			s, p, want := newHandoff(t)
			switch mode {
			case "commit rejected":
				p.failCommit = 1
			case "apply failed":
				p.failApply = 1
			case "apply had no effect":
				p.skipPublish = 1
			case "rollback failed":
				p.failApply, p.failCommit = 1, 2
			}
			err := s.Enable(17891, nil)
			if err == nil || s.owner.active {
				t.Fatal("reported success without a verified active proxy")
			}
			if mode == "apply had no effect" && !errors.Is(err, errProxyNotApplied) {
				t.Fatal("missing failed readback error", err)
			}
			if mode == "rollback failed" {
				if !s.retry || s.owner.owned == nil || !s.owner.owned.RestorePending || s.owner.lease == nil {
					t.Fatal("lost rollback record despite persisted activation")
				}
				if err := s.Recover(); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "commit rejected":
				// A refused initial write needs no compensating write or Apply.
				p.requireWrites(t, 1, 0, "wifi")
			case "rollback failed":
				p.requireWrites(t, 3, 2, "wifi", "wifi", "wifi")
			default:
				p.requireWrites(t, 2, 2, "wifi", "wifi")
			}
			p.requireClean(t, s, want)
		})
	}
}
