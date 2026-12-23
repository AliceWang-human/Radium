package sysproxy

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"reflect"
	"testing"
)

// No test opens system preferences. Model staging, persistence and activation
// separately so a failure after Commit is distinguishable from a rejected edit.
type mockPrefs struct {
	services                         map[string]macService
	staged                           map[string]macService
	opens, stages, commits, applies  int
	failStage, failCommit, failApply int
}

func (p *mockPrefs) open() (macPreferences, error) {
	p.opens++
	p.staged = maps.Clone(p.services)
	return p, nil
}
func (p *mockPrefs) Close()                                   { p.staged = nil }
func (p *mockPrefs) Snapshot() (map[string]macService, error) { return maps.Clone(p.services), nil }
func (p *mockPrefs) Stage(id string, next macProxy) error {
	p.stages++
	if p.failStage == p.stages {
		return errors.New("staging failed")
	}
	s := p.staged[id]
	s.Proxy = next
	p.staged[id] = s
	return nil
}
func (p *mockPrefs) Commit() error {
	p.commits++
	if p.failCommit == p.commits {
		return errors.New("commit failed")
	}
	p.services = maps.Clone(p.staged)
	return nil
}
func (p *mockPrefs) Apply() error {
	p.applies++
	if p.failApply == p.applies {
		return errors.New("apply failed")
	}
	return nil
}

func macFixture(t *testing.T) (*macOwner, *mockPrefs) {
	t.Helper()
	port, off, server := int64(3128), int64(0), "old.invalid"
	p := &mockPrefs{services: map[string]macService{
		"wifi": {Enabled: true, Proxy: macProxy{
			Endpoints: [3]macEndpoint{{Enabled: &off, Host: &server, Port: &port}},
			Bypass:    []string{"internal.invalid", "*.test"},
		}},
		"ethernet": {Enabled: true},
		"inactive": {Enabled: false, Proxy: macProxy{Automatic: true}},
	}}
	m := &macOwner{dir: t.TempDir(), open: p.open, busy: func(context.Context, int) bool { return false }}
	t.Cleanup(func() {
		if m.lease != nil {
			m.release()
		}
	})
	return m, p
}

func TestMacUnownedCleanupDoesNothing(t *testing.T) {
	m, p := macFixture(t)
	if err := m.disable(); err != nil {
		t.Fatal(err)
	}
	if err := m.recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	if p.opens != 0 {
		t.Fatal("opened system preferences without an ownership record")
	}
}

func TestMacRestoreExactlyAcrossPortSwitch(t *testing.T) {
	m, p := macFixture(t)
	initial := maps.Clone(p.services)
	for _, port := range []int{17890, 17891} {
		if err := m.enable(port, []string{"<local>", "example.org"}); err != nil {
			t.Fatal(err)
		}
		if !m.active || !reflect.DeepEqual(p.services["inactive"], initial["inactive"]) {
			t.Fatal("invalid activation")
		}
		for _, id := range []string{"wifi", "ethernet"} {
			prev := p.services[id].Proxy
			for _, ep := range prev.Endpoints {
				if *ep.Enabled != 1 || *ep.Port != int64(port) || *ep.Host != "127.0.0.1" {
					t.Fatal("incorrect endpoint")
				}
			}
			if !reflect.DeepEqual(prev.Bypass, []string{"example.org"}) {
				t.Fatal("incorrect exceptions")
			}
		}
	}
	if err := m.disable(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(initial, p.services) || m.active || m.lease != nil {
		t.Fatal("previous configuration not fully restored")
	}
	if _, err := os.Stat(m.journalPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("left a record after restore")
	}
}

func TestMacRefuseExistingSystemProxy(t *testing.T) {
	for _, mode := range []string{"proxy", "automatic", "authenticated", "same-address"} {
		t.Run(mode, func(t *testing.T) {
			m, p := macFixture(t)
			s := p.services["ethernet"]
			on := int64(1)
			switch mode {
			case "proxy":
				s.Proxy.Endpoints[2].Enabled = &on
			case "automatic":
				s.Proxy.Automatic = true
			case "authenticated":
				s.Proxy.Endpoints[0].Auth = true
			case "same-address":
				s.Proxy = (&proxyJournal{Port: 17890}).target()
			}
			p.services["ethernet"] = s
			if err := m.enable(17890, nil); !errors.Is(err, ErrProxyChanged) {
				t.Fatal(err)
			}
			if p.stages != 0 || p.commits != 0 || m.active || m.lease != nil {
				t.Fatal("wrote before checking all services")
			}
		})
	}
}

func TestMacRollbackFailures(t *testing.T) {
	for _, mode := range []string{"stage", "commit", "apply", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			m, p := macFixture(t)
			initial := maps.Clone(p.services)
			switch mode {
			case "stage":
				p.failStage = 2
			case "commit":
				p.failCommit = 1
			case "apply":
				p.failApply = 1
			case "rollback":
				p.failApply = 1
				p.failCommit = 2
			}
			if err := m.enable(17890, nil); err == nil || m.active {
				t.Fatal("failure reported active")
			}
			if mode == "rollback" {
				if m.owned == nil {
					t.Fatal("missing retry record")
				}
				if err := m.disable(); err != nil {
					t.Fatal(err)
				}
			}
			if !reflect.DeepEqual(p.services, initial) || m.lease != nil {
				t.Fatal("rollback incomplete")
			}
		})
	}
}

func TestMacProtectLaterExternalEdits(t *testing.T) {
	m, p := macFixture(t)
	initial := maps.Clone(p.services)
	if err := m.enable(17890, nil); err != nil {
		t.Fatal(err)
	}
	svc := p.services["wifi"]
	other := "other.invalid"
	svc.Proxy.Endpoints[1].Host = &other
	svc.Proxy.Bypass = []string{"new.invalid"}
	p.services["wifi"] = svc
	want := initial["wifi"]
	want.Proxy.Endpoints[1] = svc.Proxy.Endpoints[1]
	want.Proxy.Bypass = svc.Proxy.Bypass
	initial["wifi"] = want
	if err := m.disable(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(initial, p.services) {
		t.Fatal("external changes lost or other settings not restored")
	}
	if err := m.enable(17890, nil); !errors.Is(err, ErrProxyChanged) {
		t.Fatal("reload reclaimed another proxy")
	}
}

func TestMacCrashAndLiveOwnerRecovery(t *testing.T) {
	m, p := macFixture(t)
	initial := maps.Clone(p.services)
	if err := m.enable(17890, nil); err != nil {
		t.Fatal(err)
	}
	other := macOwner{dir: m.dir, open: p.open, busy: m.busy}
	if err := other.recover(t.Context()); !errors.Is(err, ErrProxyRecoveryDeferred) {
		t.Fatal(err)
	}
	m.release() // simulate failure of the process, without orderly shutdown
	other.busy = func(_ context.Context, port int) bool { return port == 17890 }
	if err := other.recover(t.Context()); !errors.Is(err, ErrProxyRecoveryDeferred) {
		t.Fatal(err)
	}
	if p.opens != 1 {
		t.Fatal("interfered with live owner or reused listener")
	}
	other.busy = m.busy
	p.failApply = 2
	if err := other.recover(t.Context()); err == nil {
		t.Fatal("restore apply error missing")
	}
	if _, err := os.Stat(m.journalPath()); err != nil {
		t.Fatal("lost retry state", err)
	}
	if err := other.recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(initial, p.services) || p.applies != 3 {
		t.Fatal("failed to reapply restored state")
	}
	if err := other.recover(t.Context()); err != nil || p.opens != 3 {
		t.Fatal("cleanup not idempotent")
	}
}

func TestMacCorruptJournalFailClosed(t *testing.T) {
	m, p := macFixture(t)
	if err := os.WriteFile(m.journalPath(), []byte("{bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.recover(t.Context()); err == nil {
		t.Fatal("accepted damaged journal")
	}
	if err := m.enable(17890, nil); err == nil {
		t.Fatal("overwrote damaged journal")
	}
	if p.opens != 0 {
		t.Fatal("opened preferences despite corrupt record")
	}
}

func TestMacResumePartialRestoreAfterApplyFailure(t *testing.T) {
	m, p := macFixture(t)
	delete(p.services, "ethernet")
	if err := m.enable(17890, []string{"<local>"}); err != nil {
		t.Fatal(err)
	}
	changed := p.services["wifi"]
	external := "new.invalid"
	changed.Proxy.Endpoints[1].Host = &external
	// The application wrote an absent key. Another tool explicitly set [].
	changed.Proxy.Bypass = []string{}
	p.services["wifi"] = changed
	p.failApply = 2
	if err := m.disable(); err == nil {
		t.Fatal("missed failure after commit")
	}
	m.release()
	restart := macOwner{dir: m.dir, open: p.open, busy: m.busy}
	if err := restart.recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := p.services["wifi"].Proxy
	if p.applies != 3 || p.commits != 2 || !reflect.DeepEqual(got.Endpoints[1], changed.Proxy.Endpoints[1]) ||
		!reflect.DeepEqual(got.Bypass, []string{}) || !reflect.DeepEqual(got.Endpoints[2], macEndpoint{}) {
		t.Fatal("failed to activate the restored settings or lost a later edit")
	}
}

func TestMacRecoverySkipsUncommittedOrReplacedChanges(t *testing.T) {
	m, p := macFixture(t)
	initial := maps.Clone(p.services)
	if err := m.enable(17890, nil); err != nil {
		t.Fatal(err)
	}
	m.release()
	p.services = initial // all values were already reset by another application
	restart := macOwner{dir: m.dir, open: p.open, busy: m.busy}
	if err := restart.recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	if p.applies != 1 || p.commits != 1 || p.stages != 2 {
		t.Fatal("applied unrelated preferences with no outstanding restore")
	}
}

func TestMacRestoreRequiresEndpointOwnership(t *testing.T) {
	for _, mode := range []string{"same exceptions", "external exceptions", "new PAC", "missing service", "legacy pending"} {
		t.Run(mode, func(t *testing.T) {
			m, p := macFixture(t)
			if err := m.enable(17890, []string{"lab.invalid"}); err != nil {
				t.Fatal(err)
			}
			wifi := p.services["wifi"]
			want := ErrProxyChanged
			switch mode {
			case "same exceptions", "external exceptions":
				host := "external.invalid"
				for i := range wifi.Proxy.Endpoints {
					wifi.Proxy.Endpoints[i].Host = &host
				}
				if mode == "external exceptions" {
					wifi.Proxy.Bypass = []string{"external.invalid"}
				}
				p.services["wifi"] = wifi
			case "new PAC":
				wifi.Proxy.Automatic = true
				p.services["wifi"] = wifi
			case "missing service":
				delete(p.services, "wifi")
			case "legacy pending":
				m.owned.RestorePending = true
				if err := m.save(m.owned); err != nil {
					t.Fatal(err)
				}
				want = ErrProxyRecoveryDeferred
			}
			raw, err := os.ReadFile(m.journalPath())
			if err != nil {
				t.Fatal(err)
			}
			// Ethernet is still ours. Do not partially stage it or apply
			// anything when another service's ownership is uncertain.
			if err := m.disable(); !errors.Is(err, want) || m.lease == nil {
				t.Fatalf("unsafe live restore: %v", err)
			}
			m.release()
			restart := macOwner{dir: m.dir, open: p.open, busy: m.busy}
			if err := restart.recover(t.Context()); !errors.Is(err, want) {
				t.Fatalf("unsafe crash recovery: %v", err)
			}
			if p.stages != 2 || p.commits != 1 || p.applies != 1 {
				t.Fatal("staged or applied another application's proxy settings")
			}
			requireRecord(t, m.journalPath(), raw)
		})
	}
}

func TestMacRestoreRetryVerifiesSnapshot(t *testing.T) {
	for _, phase := range []string{"commit", "apply"} {
		t.Run(phase, func(t *testing.T) {
			m, p := macFixture(t)
			if err := m.enable(17890, nil); err != nil {
				t.Fatal(err)
			}
			wifi := p.services["wifi"]
			host := "third-party.invalid"
			wifi.Proxy.Endpoints[1].Host = &host
			p.services["wifi"] = wifi
			if phase == "commit" {
				p.failCommit = 2
			} else {
				p.failApply = 2
			}
			if err := m.disable(); err == nil || m.owned == nil || !m.owned.RestorePending {
				t.Fatalf("missing retry state after failed %s: %v", phase, err)
			}
			m.release()
			raw, err := os.ReadFile(m.journalPath())
			if err != nil || bytes.Contains(raw, []byte(host)) {
				t.Fatalf("missing or non-private recovery record: %v", err)
			}
			restart := macOwner{dir: m.dir, open: p.open, busy: m.busy}
			before := maps.Clone(p.services)
			stages, commits, applies := p.stages, p.commits, p.applies
			for _, id := range []string{"wifi", "inactive"} {
				s := p.services[id]
				s.Proxy.Bypass = []string{"later.invalid"}
				p.services[id] = s
				if err := restart.recover(t.Context()); !errors.Is(err, ErrProxyChanged) {
					t.Fatalf("accepted external edit after failed %s: %v", phase, err)
				}
				if stages != p.stages || commits != p.commits || applies != p.applies {
					t.Fatal("retried a write against a changed snapshot")
				}
				requireRecord(t, m.journalPath(), raw)
				p.services = maps.Clone(before)
			}
			if err := restart.recover(t.Context()); err != nil {
				t.Fatal(err)
			}
			if phase == "commit" {
				commits++
			}
			if p.commits != commits || p.applies != applies+1 || *p.services["wifi"].Proxy.Endpoints[1].Host != host {
				t.Fatal("retry did not finish the original transaction")
			}
			if pending, err := PendingRecovery(m.dir); err != nil || pending {
				t.Fatalf("successful retry did not finish cleanup: %v", err)
			}
		})
	}
}

func requireRecord(t *testing.T, path string, expected []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, expected) {
		t.Fatalf("recovery record lost or changed: %v", err)
	}
}
