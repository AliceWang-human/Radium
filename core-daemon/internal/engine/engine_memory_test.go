package engine

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	coreruntime "github.com/hacrubin/hacbox/core-shared/runtime"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func TestLogHubRingFilterAndStreamGate(t *testing.T) {
	hub := NewLogHub()
	var streamed atomic.Int32
	hub.SetListener(func(model.CoreLogEntry) {
		streamed.Add(1)
	})

	hub.WriteMessage(log.LevelInfo, "\x1b[32mINFO[0001] first\x1b[0m")
	hub.WriteMessage(log.LevelDebug, "DEBUG[0002] drop me")
	hub.WriteMessage(log.LevelTrace, "TRACE[0003] drop me too")
	hub.WriteMessage(log.LevelWarn, "WARN[0004] second")

	if got := streamed.Load(); got != 0 {
		t.Fatalf("expected 0 streamed entries while disabled, got %d", got)
	}
	if got := hub.Count(); got != 2 {
		t.Fatalf("expected Count()=2 (INFO+WARN only), got %d", got)
	}

	hub.SetStreamEnabled(true)
	for i := 0; i < maxBufferedLogs+15; i++ {
		hub.WriteMessage(log.LevelInfo, fmt.Sprintf("msg-%d", i))
	}
	if got := hub.Count(); got != maxBufferedLogs {
		t.Fatalf("expected ring capped at %d, got %d", maxBufferedLogs, got)
	}
	recent := hub.Recent()
	if len(recent) != maxBufferedLogs || recent[0].Message != "msg-15" || recent[len(recent)-1].Message != fmt.Sprintf("msg-%d", maxBufferedLogs+14) {
		t.Fatalf("unexpected ring order: first=%+v last=%+v", recent[0], recent[len(recent)-1])
	}
	if got := int(streamed.Load()); got != maxBufferedLogs+15 {
		t.Fatalf("expected %d streamed entries, got %d", maxBufferedLogs+15, got)
	}

	hub.Clear()
	if hub.Count() != 0 || len(hub.Recent()) != 0 {
		t.Fatalf("expected empty hub after Clear()")
	}
}

func TestTrackerRoutedFlowDeferredAttach(t *testing.T) {
	tr := NewTrafficTracker()
	meta := adapter.InboundContext{
		Network:     "udp",
		Destination: M.ParseSocksaddrHostPort("1.1.1.1", 443),
	}
	fl := tr.RoutedFlow(nil, meta, nil, nil)
	if tr.Count() != 0 {
		t.Fatalf("unattached flow must not be counted active, got %d", tr.Count())
	}
	fl.AttachFlow(nil)
	if tr.Count() != 1 {
		t.Fatalf("attached flow must be counted active, got %d", tr.Count())
	}
	fl.CloseFlow(0)
	if tr.Count() != 0 {
		t.Fatalf("closed flow must be removed, got %d", tr.Count())
	}
}

func TestMacTrackerShutdownRejectsLateSessions(t *testing.T) {
	tr := NewTrafficTracker()
	pair := func() net.Conn {
		client, server := net.Pipe()
		t.Cleanup(func() { client.Close(); server.Close() })
		tr.RoutedConnection(t.Context(), server, adapter.InboundContext{Network: "tcp"}, nil, nil)
		return client
	}
	assertClosed := func(c net.Conn) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("expected closed connection, got %v", err)
		}
	}
	one := pair()
	tr.CloseAll()
	assertClosed(one)
	two := pair()
	flow := tr.RoutedFlow(t.Context(), adapter.InboundContext{Network: "udp"}, nil, nil)
	if tr.Count() != 1 {
		t.Fatal("normal close-all blocked the next connection")
	}
	eng := New(t.TempDir(), t.TempDir())
	eng.tracker.Store(tr)
	if err := eng.Stop(); err != nil {
		t.Fatal(err)
	}
	assertClosed(two)
	assertClosed(pair())
	flow.AttachFlow(nil)
	if tr.Count() != 0 || !flow.(*trackedFlow).closed {
		t.Fatal("an old tracker accepted traffic after engine shutdown")
	}
}

func TestEngineStartOmitsDuplicateTrafficManagerAndNullLogFile(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "runtime")
	tmpDir := filepath.Join(t.TempDir(), "tmp")
	eng := New(workDir, tmpDir)
	cfg := `{"log":{"level":"info"},"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}
	eng.mu.Lock()
	dup := service.PtrFromContext[trafficcontrol.Manager](eng.ctx)
	cf := service.FromContext[adapter.CacheFile](eng.ctx)
	eng.mu.Unlock()
	stats := eng.Stats()
	if err := eng.Stop(); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}
	if dup != nil {
		t.Fatalf("expected no duplicate upstream trafficcontrol.Manager")
	}
	if cf == nil {
		t.Fatalf("expected implicit adapter.CacheFile registered when cache_file is omitted")
	}
	if stats.LogCount <= 0 {
		t.Fatalf("expected startup INFO logs in LogHub, got LogCount=%d", stats.LogCount)
	}
	entries, err := os.ReadDir(workDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", workDir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.EqualFold(name, "NUL") || name != "cache.db" {
			t.Fatalf("unexpected file created in workingDir: %q (all=%v)", name, entries)
		}
	}
}

func TestEngineImplicitCachePersistsSelectorAndRemoteRuleSet(t *testing.T) {
	var failUpstream atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failUpstream.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":3,"rules":[{"domain":["cached.example"]}]}`))
	}))
	defer srv.Close()

	workDir := filepath.Join(t.TempDir(), "runtime")
	tmpDir := filepath.Join(t.TempDir(), "tmp")
	eng := New(workDir, tmpDir)
	// Intentionally omit experimental.cache_file to verify implicit cache.db compatibility.
	cfg := fmt.Sprintf(`{
		"log":{"level":"info"},
		"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}],
		"outbounds":[
			{"type":"selector","tag":"sel","outbounds":["out-a","out-b"],"default":"out-a"},
			{"type":"direct","tag":"out-a"},
			{"type":"direct","tag":"out-b"}
		],
		"route":{
			"rule_set":[{"type":"remote","tag":"rs-test","format":"source","url":"%s/rs.json","download_detour":"out-a"}],
			"rules":[{"rule_set":["rs-test"],"action":"route","outbound":"sel"}],
			"final":"sel"
		}
	}`, srv.URL)

	if err := eng.Start(cfg); err != nil {
		t.Fatalf("first Engine.Start: %v", err)
	}
	if err := eng.SelectOutbound("sel", "out-b"); err != nil {
		_ = eng.Stop()
		t.Fatalf("SelectOutbound(sel, out-b): %v", err)
	}
	if err := eng.Stop(); err != nil {
		t.Fatalf("first Engine.Stop: %v", err)
	}

	failUpstream.Store(true)
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("second Engine.Start should fall back to cached rule-set on HTTP 503, got: %v", err)
	}
	eng.mu.Lock()
	groups := coreruntime.SnapshotGroups(eng.box, eng.ctx)
	eng.mu.Unlock()
	if err := eng.Stop(); err != nil {
		t.Fatalf("second Engine.Stop: %v", err)
	}
	if len(groups) != 1 || groups[0].Tag != "sel" || groups[0].Selected != "out-b" {
		t.Fatalf("expected persisted selector sel=out-b across restart, got %+v", groups)
	}
}

func TestEngineRestoresPersistedClashModeWithoutClashAPI(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "runtime")
	tmpDir := filepath.Join(t.TempDir(), "tmp")
	eng := New(workDir, tmpDir)
	cfg := `{
		"log":{"level":"info"},
		"experimental":{"cache_file":{"enabled":true}},
		"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}],
		"outbounds":[{"type":"direct","tag":"direct"}],
		"route":{"rules":[{"clash_mode":"Global","action":"reject"}],"final":"direct"}
	}`

	// First start: save "Global" into cache.db.
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("seed Engine.Start: %v", err)
	}
	eng.mu.Lock()
	cf := service.FromContext[adapter.CacheFile](eng.ctx)
	eng.mu.Unlock()
	if cf == nil {
		_ = eng.Stop()
		t.Fatal("expected adapter.CacheFile")
	}
	if err := cf.StoreMode("Global"); err != nil {
		_ = eng.Stop()
		t.Fatalf("StoreMode(Global): %v", err)
	}
	if err := eng.Stop(); err != nil {
		t.Fatalf("seed Engine.Stop: %v", err)
	}

	// Second start: verify "Global" mode is restored without experimental.clash_api or trafficcontrol.Manager.
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("restart Engine.Start: %v", err)
	}
	eng.mu.Lock()
	dup := service.PtrFromContext[trafficcontrol.Manager](eng.ctx)
	cm := service.PtrFromContext[clashmode.Manager](eng.ctx)
	preMatch := eng.box.Router().PreMatch(adapter.InboundContext{
		Network:     "tcp",
		Destination: M.ParseSocksaddrHostPort("1.1.1.1", 443),
	}, nil)
	eng.mu.Unlock()
	if err := eng.Stop(); err != nil {
		t.Fatalf("restart Engine.Stop: %v", err)
	}
	if dup != nil {
		t.Fatal("expected no duplicate trafficcontrol.Manager")
	}
	if cm == nil || cm.Mode() != "Global" {
		t.Fatalf("expected restored clashmode.Manager Mode=Global, got %+v", cm)
	}
	if preMatch.Action != adapter.PreMatchReject {
		t.Fatalf("expected clash_mode=Global reject rule to match (PreMatchReject), got %v", preMatch.Action)
	}
}

func TestEngineClashModeLockContentionSingleOpen(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "runtime")
	tmpDir := filepath.Join(t.TempDir(), "tmp")
	cfg := `{
		"log":{"level":"info"},
		"experimental":{"cache_file":{"enabled":true}},
		"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}],
		"outbounds":[{"type":"direct","tag":"direct"}],
		"route":{"rules":[{"clash_mode":"Global","action":"reject"}],"final":"direct"}
	}`

	eng1 := New(workDir, tmpDir)
	if err := eng1.Start(cfg); err != nil {
		t.Fatalf("eng1.Start: %v", err)
	}
	eng1.mu.Lock()
	cf := service.FromContext[adapter.CacheFile](eng1.ctx)
	eng1.mu.Unlock()
	if err := cf.StoreMode("Global"); err != nil {
		_ = eng1.Stop()
		t.Fatalf("StoreMode(Global): %v", err)
	}

	// Keep eng1 holding cache.db open while eng2 begins starting, then release after 1.2s
	// so eng2 must wait for bbolt's lock retry inside Box.Start() and still load "Global"
	// from the single opened CacheFile.
	eng2 := New(workDir, tmpDir)
	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- eng2.Start(cfg)
	}()

	time.Sleep(1200 * time.Millisecond)
	if err := eng1.Stop(); err != nil {
		t.Fatalf("eng1.Stop: %v", err)
	}
	if err := <-startErrCh; err != nil {
		t.Fatalf("eng2.Start after lock handoff: %v", err)
	}
	eng2.mu.Lock()
	cm := service.PtrFromContext[clashmode.Manager](eng2.ctx)
	preMatch := eng2.box.Router().PreMatch(adapter.InboundContext{
		Network:     "tcp",
		Destination: M.ParseSocksaddrHostPort("1.1.1.1", 443),
	}, nil)
	eng2.mu.Unlock()
	if err := eng2.Stop(); err != nil {
		t.Fatalf("eng2.Stop: %v", err)
	}
	if cm == nil || cm.Mode() != "Global" {
		t.Fatalf("expected eng2 restored Mode=Global after lock handoff, got %+v", cm)
	}
	if preMatch.Action != adapter.PreMatchReject {
		t.Fatalf("expected clash_mode=Global reject rule to match after lock handoff, got %v", preMatch.Action)
	}
}

func TestEngineRejectsSyntheticClashModeInitServiceInJSON(t *testing.T) {
	eng := New(filepath.Join(t.TempDir(), "runtime"), filepath.Join(t.TempDir(), "tmp"))
	cfg := `{
		"log":{"level":"info"},
		"services":[{"type":"__hacbox_clash_mode_init","tag":"forbidden"}],
		"outbounds":[{"type":"direct","tag":"direct"}],
		"route":{"final":"direct"}
	}`
	if err := eng.Start(cfg); err == nil {
		_ = eng.Stop()
		t.Fatal("expected internal clash mode initializer service type to be rejected in user JSON")
	}
}

func TestEngineClashModeLockTimeoutSingleOpen(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping ~10s cache.db lock timeout test in -short mode")
	}
	t.Parallel()
	workDir := filepath.Join(t.TempDir(), "runtime")
	tmpDir := filepath.Join(t.TempDir(), "tmp")
	cfg := `{
		"log":{"level":"info"},
		"experimental":{"cache_file":{"enabled":true}},
		"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}],
		"outbounds":[{"type":"direct","tag":"direct"}],
		"route":{"rules":[{"clash_mode":"Global","action":"reject"}],"final":"direct"}
	}`

	eng1 := New(workDir, tmpDir)
	if err := eng1.Start(cfg); err != nil {
		t.Fatalf("eng1.Start: %v", err)
	}
	eng1.mu.Lock()
	cf := service.FromContext[adapter.CacheFile](eng1.ctx)
	eng1.mu.Unlock()
	if err := cf.StoreMode("Global"); err != nil {
		_ = eng1.Stop()
		t.Fatalf("StoreMode(Global): %v", err)
	}
	releaseTimer := time.AfterFunc(12*time.Second, func() {
		_ = eng1.Stop()
	})
	defer func() {
		releaseTimer.Stop()
		_ = eng1.Stop()
	}()

	// Match upstream single-open timeout (~9.6s): if lock is held past ~10s (released at 12s),
	// eng2.Start must fail with timeout instead of waiting ~19.2s or starting silently in Rule mode.
	eng2 := New(workDir, tmpDir)
	t0 := time.Now()
	err := eng2.Start(cfg)
	elapsed := time.Since(t0)
	if err == nil {
		_ = eng2.Stop()
		t.Fatalf("expected eng2.Start to time out on locked cache.db, succeeded after %v", elapsed)
	}
	if elapsed >= 14*time.Second {
		t.Fatalf("expected single-open timeout (~9.6s, <14s), waited %v (err=%v)", elapsed, err)
	}
}

func TestEngineStartPreservesClashModeWithoutTrafficManager(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "runtime")
	tmpDir := filepath.Join(t.TempDir(), "tmp")
	eng := New(workDir, tmpDir)
	cfg := `{"log":{"level":"info"},"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"clash_mode":"Rule","action":"reject"}],"final":"direct"}}`
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}
	eng.mu.Lock()
	dup := service.PtrFromContext[trafficcontrol.Manager](eng.ctx)
	cm := service.PtrFromContext[clashmode.Manager](eng.ctx)
	preMatch := eng.box.Router().PreMatch(adapter.InboundContext{
		Network:     "tcp",
		Destination: M.ParseSocksaddrHostPort("1.1.1.1", 443),
	}, nil)
	eng.mu.Unlock()
	if err := eng.Stop(); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}
	if dup != nil {
		t.Fatalf("expected no duplicate trafficcontrol.Manager")
	}
	if cm == nil || cm.Mode() != "Rule" {
		t.Fatalf("expected clashmode.Manager with Mode=Rule, got %+v", cm)
	}
	if preMatch.Action != adapter.PreMatchReject {
		t.Fatalf("expected clash_mode=Rule reject rule to match (PreMatchReject), got %v", preMatch.Action)
	}
}
