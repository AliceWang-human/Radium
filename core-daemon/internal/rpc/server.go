package rpc

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/appbundle"
	"github.com/hacrubin/hacbox/core-daemon/internal/appscan"
	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/elevate"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/hacrubin/hacbox/core-daemon/internal/sysproxy"
	"github.com/hacrubin/hacbox/core-daemon/internal/userfile"
	"github.com/hacrubin/hacbox/core-daemon/internal/winbridge"
	"github.com/hacrubin/hacbox/core-shared/controller"
	"github.com/hacrubin/hacbox/core-shared/topology"
	N "github.com/sagernet/sing/common/network"
)

var errInvalidMixedPort = errors.New("local port must be between 1024 and 65535")

type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
	Token   string          `json:"token,omitempty"`
}

type Response struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *RPCError `json:"error,omitempty"`
}

type Notification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

const (
	clientNotifyQueueCap   = 64
	clientWriteTimeout     = 2 * time.Second
	statusFlushGraceWindow = 5 * time.Millisecond
)

type sysProxyDriver struct {
	recoverStale func(ctx context.Context, dataDir string, fromRunOnce bool) error
	isActive     func() bool
	enable       func(host string, port int, bypass []string, userSID string) error
	disable      func(userSID string) error
	syncUser     func(ctx context.Context, target string, bypass []string, clear bool) error
}

var defaultSysProxyDriver = sysProxyDriver{
	recoverStale: sysproxy.RecoverStaleProxy,
	isActive:     sysproxy.IsActive,
	enable:       sysproxy.Enable,
	disable:      sysproxy.Disable,
	syncUser:     sysproxy.SyncUserProxy,
}

type outboundFrame struct {
	raw      []byte
	critical bool
	flushed  chan struct{}
}

type clientConn struct {
	// Only the original stdio owner may hand off the core. An installed
	// system service never exposes these lifecycle operations.
	prepareBackground func() error
	cancelBackground  func()
	exitBackground    func()

	mu        sync.Mutex
	writer    io.Writer
	closer    io.Closer
	broken    bool
	authed    bool
	logStream atomic.Bool
	muted     atomic.Bool

	stalled   atomic.Bool
	queueMu   sync.Mutex
	queue     []outboundFrame
	notifySig chan struct{}
	closedCh  chan struct{}
	closed    bool
	drainerOn sync.Once
	closeOnce sync.Once
}

func (c *clientConn) writeRaw(raw []byte, notification bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.broken {
		return io.ErrClosedPipe
	}
	if c.writer == nil || (notification && c.muted.Load()) {
		return nil
	}
	if conn, ok := c.closer.(net.Conn); ok {
		_ = conn.SetWriteDeadline(time.Now().Add(clientWriteTimeout))
		defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	}
	n, err := c.writer.Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	if err != nil {
		// Any failed or partial write permanently desynchronizes a line-delimited JSON stream;
		// fail closed, sever the transport, and terminate async draining before releasing c.mu.
		c.broken = true
		c.stalled.Store(true)
		if c.closer != nil {
			_ = c.closer.Close()
		}
		c.closeAsync()
		return err
	}
	return nil
}

func (c *clientConn) send(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return c.writeRaw(raw, false)
}

func (c *clientConn) closeAsync() {
	c.closeOnce.Do(func() {
		c.queueMu.Lock()
		c.closed = true
		for i := range c.queue {
			if c.queue[i].flushed != nil {
				close(c.queue[i].flushed)
			}
		}
		c.queue = nil
		ch := c.closedCh
		c.queueMu.Unlock()
		if ch != nil {
			close(ch)
		}
	})
}

func (c *clientConn) enqueueNotification(raw []byte, critical bool, serverStop <-chan struct{}, wantFlush bool) <-chan struct{} {
	if c.writer == nil || c.muted.Load() {
		return nil
	}
	c.queueMu.Lock()
	if c.closed {
		c.queueMu.Unlock()
		return nil
	}
	if c.notifySig == nil {
		c.notifySig = make(chan struct{}, 1)
	}
	if c.closedCh == nil {
		c.closedCh = make(chan struct{})
	}
	if len(c.queue) >= clientNotifyQueueCap {
		if !critical {
			c.queueMu.Unlock()
			return nil
		}
		// Evict the oldest non-critical frame first; fall back to oldest critical frame so latest status wins.
		evictIdx := 0
		for i := range c.queue {
			if !c.queue[i].critical {
				evictIdx = i
				break
			}
		}
		if c.queue[evictIdx].flushed != nil {
			close(c.queue[evictIdx].flushed)
		}
		copy(c.queue[evictIdx:], c.queue[evictIdx+1:])
		c.queue[len(c.queue)-1] = outboundFrame{}
		c.queue = c.queue[:len(c.queue)-1]
	}
	var flushed chan struct{}
	if wantFlush && !c.stalled.Load() {
		flushed = make(chan struct{})
	}
	c.queue = append(c.queue, outboundFrame{
		raw:      raw,
		critical: critical,
		flushed:  flushed,
	})
	sig := c.notifySig
	c.queueMu.Unlock()

	c.drainerOn.Do(func() {
		go c.drainLoop(serverStop)
	})
	select {
	case sig <- struct{}{}:
	default:
	}
	return flushed
}

func (c *clientConn) drainLoop(serverStop <-chan struct{}) {
	for {
		c.queueMu.Lock()
		if c.closed {
			for i := range c.queue {
				if c.queue[i].flushed != nil {
					close(c.queue[i].flushed)
				}
			}
			c.queue = nil
			c.queueMu.Unlock()
			return
		}
		if len(c.queue) == 0 {
			sig := c.notifySig
			closedCh := c.closedCh
			c.queueMu.Unlock()
			select {
			case <-sig:
				continue
			case <-closedCh:
				return
			case <-serverStop:
				c.closeAsync()
				return
			}
		}
		frame := c.queue[0]
		c.queue[0] = outboundFrame{}
		c.queue = c.queue[1:]
		if len(c.queue) == 0 {
			c.queue = nil
		}
		c.queueMu.Unlock()

		err := c.writeRaw(frame.raw, true)
		if frame.flushed != nil {
			close(frame.flushed)
		}
		if err != nil {
			c.stalled.Store(true)
			if c.closer != nil {
				_ = c.closer.Close()
			}
			c.closeAsync()
			return
		}
		c.stalled.Store(false)
	}
}

type Server struct {
	measurementMu                           sync.Mutex
	probeCounter                            atomic.Uint64
	undo                                    *store.Undo // protected by opMu
	ruleSetMu                               sync.Mutex
	backupMu                                sync.Mutex
	localPreview, cloudPreview, pushPreview backupTicket
	proxyRecoveryPending                    atomic.Bool
	// The reader announces a stop before scheduling its worker. A delayed
	// start from this stream must not re-open a port after Stop has returned.
	macStopEpoch    atomic.Uint64
	macStops        atomic.Int32
	macStopDeferred bool // opMu: a live listener is being retained solely for restoration
	dataDir         string
	rulesetDir      string
	userSID         string
	execPath        string
	authToken       string
	requireAuth     bool
	instanceID      string

	store     *store.Store
	traffic   *store.TrafficStore
	engine    *engine.Engine
	diagLog   *engine.DiagnosticLog
	rules     *engine.RuleSetManager
	winBridge *winbridge.Bridge

	stateRev atomic.Uint64

	settingsMu               sync.Mutex
	opMu                     sync.Mutex
	state                    model.CoreState
	coreCleanup              <-chan struct{} // opMu: detached engine still closing
	statusRev                uint64
	activeProfileID          int64
	activeProfile            string
	activeConfigJSON         string
	activeBuilt              *config.RuntimeBuildOutput
	activeProfiles           controller.RuntimeProfiles
	activeController         controller.Settings
	activeNativeDashReady    bool
	controllerEpoch          uint64
	activeWinBridge          bool
	activeWinBridgeEntries   []model.PerAppEntry
	activeSysProxy           bool
	activeSysProxyTarget     string
	connectedSinceMs         int64
	tunActive                bool
	lastError                string
	stopGen                  uint64
	runtimeGen               uint64
	powerEpoch               uint64
	deviceSuspended          bool
	wantRunningAfterRecovery bool
	recoveryOrigSince        int64
	recoveryWantBridge       bool
	pendingResume            pendingResumeState
	pendingHeal              pendingHealState
	recoveryCycleEpoch       uint64
	recoveryCycleActive      bool
	recoveryCycleRecovered   bool
	recoveryCycleExhausted   bool
	recoveryCycleAttempts    int
	winBridgeWaiting         bool
	winBridgeRecovering      bool
	winBridgeFailed          bool
	winBridgeFailureMsg      string
	stuckPauseStreak         int
	lastStuckProbeAt         time.Time
	lastStuckRecoverAt       time.Time

	statusEmitMu         sync.Mutex
	lastEmittedStatusRev uint64
	lastStatus           atomic.Pointer[model.CoreStatus]

	trafficMu             sync.Mutex
	historyResetGen       uint64
	profileResetGen       uint64
	pendingProfileTraffic map[int64][2]int64

	powerEngineMu     sync.Mutex
	powerMu           sync.Mutex
	powerGate         powerResumeGate
	bridgeHealHistory []time.Time

	// Test hooks (nil/zero in production)
	sysProxy            *sysProxyDriver
	nowFn               func() time.Time
	networkProbeFn      func() networkReadiness
	corePauseStateFn    func() (networkPaused, devicePaused bool)
	recoverCoreLockedFn func() error
	stopWinBridgeFn     func()
	winBridgeActiveFn   func() bool
	winBridgeStandbyFn  func() bool
	powerTimings        powerTimingOverrides

	appsCacheMu               sync.Mutex
	appsScanSeq               uint64
	installedCache            []model.InstalledAppInfo
	installedCacheValid       bool
	installedCacheAt          time.Time
	installedCacheDoneSeq     uint64
	installedScanRun          *appScanRun
	installedScanTimedOutSeq  uint64
	installedPathsCache       []model.InstalledAppInfo
	installedPathsCacheValid  bool
	installedPathsCacheAt     time.Time
	installedPathsAppliedSeq  uint64
	installedPathsPartial     []model.InstalledAppInfo
	installedPathsPartialSeq  uint64
	installedPathsScanRun     *appScanRun
	installedPathsScanDone    chan struct{}
	installedPathsTimedOutSeq uint64
	pendingCatchupRuntimeGen  uint64
	pendingCatchupAppliedSeq  uint64
	pendingCatchupPartialSeq  uint64
	pendingCatchupVerified    bool
	coreAppsScanWaitTimeout   time.Duration
	scanInstalledAppsFn       func(string) ([]model.InstalledAppInfo, error)
	scanInstalledAppPathsFn   func(string) ([]model.InstalledAppInfo, error)
	onAppsScanWaitHook        func()
	onLateScanReconcileHook   func(runtimeGen uint64, updated bool)

	urlTestMu       sync.Mutex
	urlTestBatch    *activeURLTest
	macProbes       context.Context
	cancelMacProbes context.CancelFunc
	// Guarded by opMu. Only an idle automatic lookup is cancelled by Start.
	cancelIdleEgress context.CancelFunc

	refreshMu             sync.Mutex
	refreshingGroups      map[int64]bool
	autoUpdateAttemptMs   map[int64]int64
	deferredSubscriptions map[int64]bool // opMu, macOS only

	endpointMu sync.Mutex
	endpoint   *rpcEndpoint

	clientsMu   sync.RWMutex
	clients     map[*clientConn]struct{}
	proxyCancel context.CancelFunc

	stopCh   chan struct{}
	stopOnce sync.Once
}

func NewServer(dataDir, rulesetDir, userSID string) (*Server, error) {
	st, err := store.Open(dataDir)
	if err != nil {
		return nil, err
	}
	eng := engine.New(filepath.Join(dataDir, "runtime"), filepath.Join(dataDir, "tmp"))
	rsm := engine.NewRuleSetManager(dataDir, rulesetDir)
	_ = rsm.EnsureBundled()

	exe, _ := os.Executable()
	if dashSrc := engine.ResolveBundledDashboardDir(rulesetDir, exe); dashSrc != "" {
		engine.EnsureBundledDashboard(filepath.Join(dataDir, "runtime"), dashSrc)
	}
	if err := userfile.RestoreOwnership(dataDir); err != nil {
		eng.LogHub().AppendSystem(3, "restore desktop file ownership: "+err.Error())
	}
	diagDir := dataDir
	if runtime.GOOS == "darwin" {
		// Connection and parse errors may contain credentials. Keep the diagnostic ring in memory.
		diagDir = ""
	}
	instBytes := make([]byte, 16)
	_, _ = rand.Read(instBytes)
	srv := &Server{
		dataDir:             dataDir,
		rulesetDir:          rulesetDir,
		userSID:             userSID,
		execPath:            exe,
		instanceID:          hex.EncodeToString(instBytes),
		store:               st,
		traffic:             st.OpenTrafficStore(),
		engine:              eng,
		diagLog:             engine.NewDiagnosticLog(diagDir),
		rules:               rsm,
		winBridge:           winbridge.New(),
		state:               model.StateStopped,
		statusRev:           1,
		activeProfileID:     -1,
		refreshingGroups:    make(map[int64]bool),
		autoUpdateAttemptMs: make(map[int64]int64),
		clients:             make(map[*clientConn]struct{}),
		stopCh:              make(chan struct{}),
	}
	srv.stateRev.Store(1)
	sysproxy.SetDataDir(dataDir)
	srv.inspectMacRecovery()
	initialStatus := srv.currentStatus()
	srv.lastStatus.Store(&initialStatus)
	st.SetOnMutate(func() {
		srv.stateRev.Add(1)
	})

	eng.LogHub().SetListener(func(entry model.CoreLogEntry) {
		srv.broadcastLog(entry)
	})
	eng.SetTailscaleStatusListener(func(snap model.TailscaleStatusSnapshot) {
		srv.broadcast("event/tailscaleStatus", snap)
	})

	go srv.monitorLoop()
	go srv.autoUpdateLoop()
	return srv, nil
}

func (s *Server) Shutdown() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		s.cancelBackgroundProxy()
		s.clearDetachedProxyOnShutdown()
		s.clientsMu.Lock()
		for c := range s.clients {
			c.closeAsync()
		}
		s.clientsMu.Unlock()
		_ = s.stopCore()
		if s.traffic != nil {
			now := time.Now()
			appDeltas, domDeltas := s.engine.DrainTrafficDeltas()
			s.traffic.Record(now, appDeltas)
			s.traffic.RecordDomains(now, domDeltas)
			_ = s.traffic.Flush()
		}
		s.closeEndpoint()
	})
}

func (s *Server) ServeStdio(r io.Reader, w io.Writer) error {
	// Reserve the authenticated loopback endpoint before acknowledging the
	// handoff. Only start accepting clients once all stdio RPCs have drained.
	var listener net.Listener
	path := filepath.Join(s.dataDir, "background-endpoint.json")
	cc := &clientConn{writer: w, authed: true}
	cc.prepareBackground = func() error {
		if listener != nil {
			return nil
		}
		s.opMu.Lock()
		running := s.state == model.StateRunning
		s.opMu.Unlock()
		if !running {
			return errors.New("background mode requires a running core")
		}
		var err error
		listener, err = s.openEndpoint(path)
		if err == nil {
			s.muteNotifications(cc, true)
		}
		return err
	}
	cc.cancelBackground = func() {
		if listener != nil {
			s.closeEndpoint()
			listener = nil
			s.muteNotifications(cc, false)
		}
	}
	defer cc.cancelBackground()
	s.addClient(cc)
	err := s.serveStream(cc, r)
	s.removeClient(cc)
	if listener == nil {
		return err
	}
	return s.serveListener(listener, nil, true)
}

func (s *Server) ServeTCPService(stopCh <-chan struct{}) error {
	path := filepath.Join(s.dataDir, "service-endpoint.json")
	listener, err := s.openEndpoint(path)
	if err != nil {
		return err
	}
	defer s.closeEndpoint()
	return s.serveListener(listener, stopCh, false)
}

func (s *Server) serveListener(ln net.Listener, stopCh <-chan struct{}, background bool) error {
	s.clientsMu.Lock()
	s.requireAuth = true
	s.clientsMu.Unlock()

	if stopCh != nil {
		go func() {
			select {
			case <-stopCh:
				s.Shutdown()
			case <-s.stopCh:
			}
		}()
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			select {
			case <-stopCh:
				return nil
			case <-s.stopCh:
				return nil
			default:
				return err
			}
		}
		go func(c net.Conn) {
			defer c.Close()
			cc := &clientConn{writer: c, closer: c, authed: false}
			if background {
				cc.exitBackground = s.Shutdown
			}
			s.addClient(cc)
			defer s.removeClient(cc)
			_ = s.serveStream(cc, c)
		}(conn)
	}
}

func (s *Server) cancelBackgroundProxy() {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	if s.proxyCancel != nil {
		s.proxyCancel()
		s.proxyCancel = nil
	}
}

func (s *Server) addClient(c *clientConn) {
	s.clientsMu.Lock()
	s.clients[c] = struct{}{}
	s.clientsMu.Unlock()
}

func (s *Server) removeClient(c *clientConn) {
	s.clientsMu.Lock()
	delete(s.clients, c)
	s.syncLogStreamGateLocked()
	s.clientsMu.Unlock()
	c.closeAsync()
}

func (s *Server) setClientLogStream(c *clientConn, enabled bool) {
	s.clientsMu.Lock()
	c.logStream.Store(enabled)
	s.syncLogStreamGateLocked()
	s.clientsMu.Unlock()
}

func (s *Server) muteNotifications(c *clientConn, muted bool) {
	s.clientsMu.Lock()
	c.muted.Store(muted)
	s.syncLogStreamGateLocked()
	s.clientsMu.Unlock()
}

func (s *Server) syncLogStreamGateLocked() {
	anySubscribed := false
	for c := range s.clients {
		if (!s.requireAuth || c.authed) && c.logStream.Load() && !c.muted.Load() {
			anySubscribed = true
			break
		}
	}
	s.engine.LogHub().SetStreamEnabled(anySubscribed)
}

func marshalNotificationFrame(method string, params any) ([]byte, error) {
	raw, err := json.Marshal(Notification{JSONRPC: "2.0", Method: method, Params: params})
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func (s *Server) broadcastLog(entry model.CoreLogEntry) {
	raw, err := marshalNotificationFrame("event/log", entry)
	if err != nil {
		return
	}
	s.clientsMu.RLock()
	var targets []*clientConn
	for c := range s.clients {
		if (!s.requireAuth || c.authed) && c.logStream.Load() && !c.muted.Load() {
			targets = append(targets, c)
		}
	}
	s.clientsMu.RUnlock()
	for _, c := range targets {
		c.enqueueNotification(raw, false, s.stopCh, false)
	}
}

func (s *Server) broadcast(method string, params any) {
	raw, err := marshalNotificationFrame(method, params)
	if err != nil {
		return
	}
	critical := method == "event/coreState" || method == "event/stateSync" || method == "event/networkResumed"
	s.clientsMu.RLock()
	targets := make([]*clientConn, 0, len(s.clients))
	for c := range s.clients {
		if !s.requireAuth || c.authed {
			targets = append(targets, c)
		}
	}
	s.clientsMu.RUnlock()

	for _, c := range targets {
		c.enqueueNotification(raw, critical, s.stopCh, false)
	}
}

func (s *Server) serveStream(cc *clientConn, r io.Reader) error {
	scanner := bufio.NewScanner(r)
	limit := 16 << 20
	if runtime.GOOS == "darwin" {
		// Up to 32 MiB of JSON in a JSON string, including escaping and the RPC header.
		limit = 65 << 20
	}
	scanner.Buffer(make([]byte, 64*1024), limit)
	var wg sync.WaitGroup
	defer wg.Wait()
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req Request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = cc.send(Response{JSONRPC: "2.0", Error: &RPCError{Code: -32700, Message: "parse error"}})
			continue
		}
		if req.Method == "core/probeStatus" {
			var p struct {
				Token string `json:"token"`
			}
			_ = json.Unmarshal(req.Params, &p)
			if !s.requireAuth || p.Token == s.authToken || req.Token == s.authToken {
				// Read-only status probe for login/startup stale-proxy recovery:
				// never authenticates the client or cancels detached wake workers.
				_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Result: s.probeStatusSnapshot()})
				continue
			}
			_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: -32001, Message: "unauthorized"}})
			if cc.closer != nil {
				_ = cc.closer.Close()
			}
			return fmt.Errorf("unauthorized client")
		}
		if s.requireAuth && !cc.authed {
			if req.Method == "auth" {
				var p struct {
					Token string `json:"token"`
				}
				_ = json.Unmarshal(req.Params, &p)
				if p.Token == s.authToken || req.Token == s.authToken {
					s.clientsMu.Lock()
					cc.authed = true
					s.clientsMu.Unlock()
					s.cancelBackgroundProxy()
					_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
						"ok":         true,
						"background": cc.exitBackground != nil,
						"pid":        os.Getpid(),
					}})
					continue
				}
			}
			_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: -32001, Message: "unauthorized"}})
			if cc.closer != nil {
				_ = cc.closer.Close()
			}
			return fmt.Errorf("unauthorized client")
		}

		if req.Method == "core/prepareBackground" && cc.prepareBackground != nil {
			wg.Wait()
			resp := Response{JSONRPC: "2.0", ID: req.ID, Result: true}
			if err := cc.prepareBackground(); err != nil {
				resp.Result = nil
				resp.Error = &RPCError{Code: -32000, Message: "cannot prepare background endpoint"}
			}
			if err := cc.send(resp); err != nil {
				cc.cancelBackground()
				return err
			}
			continue
		}
		if req.Method == "core/cancelBackground" && cc.cancelBackground != nil {
			cc.cancelBackground()
			_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Result: true})
			continue
		}
		if req.Method == "core/exitBackground" && cc.exitBackground != nil {
			if model.IsMacRelease() {
				s.beginMacStop()
			}
			wg.Wait()
			// Acknowledge a user-initiated quit only once the listener is safe to close.
			if model.IsMacRelease() {
				if err := s.finishMacStop(); err != nil {
					if sendErr := cc.send(Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: -32000, Message: err.Error()}}); sendErr != nil {
						return sendErr
					}
					continue
				}
			}
			_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Result: true})
			cc.exitBackground()
			return nil
		}
		if req.Method == "logs/setStream" {
			// Handle synchronously inside the stream reader loop to preserve strict FIFO ordering
			// across rapid toggle sequences (e.g. React StrictMode mount/unmount/remount).
			var p struct {
				Enabled bool `json:"enabled"`
			}
			_ = json.Unmarshal(req.Params, &p)
			s.setClientLogStream(cc, p.Enabled)
			_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"enabled": p.Enabled}})
			continue
		}

		// Commit stop intent in authenticated wire order, not goroutine order.
		dispatch := s.streamDispatch(req)
		wg.Add(1)
		go func(rq Request) {
			defer wg.Done()
			res, err := dispatch()
			resp := Response{JSONRPC: "2.0", ID: rq.ID}
			if err != nil {
				resp.Error = &RPCError{Code: -32000, Message: err.Error()}
			} else {
				resp.Result = res
			}
			_ = cc.send(resp)
		}(req)
	}
	return scanner.Err()
}

func (s *Server) accumulateProfileTraffic(profileID, txDelta, rxDelta int64) {
	s.trafficMu.Lock()
	gen := s.profileResetGen
	s.trafficMu.Unlock()
	s.accumulateProfileTrafficForGen(profileID, txDelta, rxDelta, gen)
}

func (s *Server) accumulateProfileTrafficForGen(profileID, txDelta, rxDelta int64, expectedProfileGen uint64) {
	if txDelta <= 0 && rxDelta <= 0 {
		return
	}
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()
	if s.profileResetGen != expectedProfileGen {
		return
	}
	if s.traffic != nil && profileID > 0 {
		profileID = s.traffic.CurrentNode(profileID)
	}
	if s.pendingProfileTraffic == nil {
		s.pendingProfileTraffic = make(map[int64][2]int64)
	}
	// Best-effort flush of any other node's pending bytes; if disk write fails, keep them
	// queued per node ID so switching nodes during a transient write error never drops bytes.
	for otherID, pair := range s.pendingProfileTraffic {
		if otherID == profileID || (pair[0] <= 0 && pair[1] <= 0) {
			continue
		}
		if err := s.store.AddProfileTraffic(otherID, pair[0], pair[1]); err == nil {
			delete(s.pendingProfileTraffic, otherID)
		}
	}
	if profileID > 0 {
		cur := s.pendingProfileTraffic[profileID]
		cur[0] += txDelta
		cur[1] += rxDelta
		s.pendingProfileTraffic[profileID] = cur
	}
}

func (s *Server) settleTrafficSnapshot(now time.Time, flushProfile, flushDisk bool) error {
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()
	return s.settleTrafficSnapshotLocked(now, flushProfile, flushDisk)
}

func (s *Server) settleTrafficSnapshotLocked(now time.Time, flushProfile, flushDisk bool) error {
	var profileErr error
	if flushProfile && len(s.pendingProfileTraffic) > 0 {
		for pid, pair := range s.pendingProfileTraffic {
			if pid <= 0 || (pair[0] <= 0 && pair[1] <= 0) {
				delete(s.pendingProfileTraffic, pid)
				continue
			}
			if err := s.store.AddProfileTraffic(pid, pair[0], pair[1]); err != nil {
				if profileErr == nil {
					profileErr = err
				}
			} else {
				delete(s.pendingProfileTraffic, pid)
			}
		}
	}
	if s.traffic != nil {
		appDeltas, domDeltas := s.engine.DrainTrafficDeltas()
		s.traffic.Record(now, appDeltas)
		s.traffic.RecordDomains(now, domDeltas)
		if flushDisk {
			if err := s.traffic.Flush(); err != nil {
				return err
			}
		}
	}
	return profileErr
}

// Publish node history only for a validated, committed subscription. A failed
// traffic flush remains dirty for the next poll and cannot undo a config commit.
func (s *Server) commitSubscription(commit func() error, remap map[int64]int64) error {
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()
	if err := commit(); err != nil {
		return err
	}
	s.remapTrafficLocked(remap)
	return nil
}

// Caller holds trafficMu. Pending per-profile samples and daily totals must
// be redirected at the same point, only after the store commit succeeds.
func (s *Server) remapTrafficLocked(remap map[int64]int64) {
	if len(remap) == 0 {
		return
	}
	if len(s.pendingProfileTraffic) > 0 {
		pending := make(map[int64][2]int64, len(s.pendingProfileTraffic))
		for id, pair := range s.pendingProfileTraffic {
			if next := remap[id]; next > 0 {
				id = next
			}
			total := pending[id]
			pending[id] = [2]int64{total[0] + pair[0], total[1] + pair[1]}
		}
		s.pendingProfileTraffic = pending
	}
	if s.traffic != nil {
		s.traffic.RemapNodes(remap)
		if err := s.traffic.Flush(); err != nil {
			s.engine.LogHub().AppendSystem(3, "failed to persist remapped node traffic: "+err.Error())
		}
	}
}

func (s *Server) resetTrafficAll(resetAppHistory, resetProfileCounters bool) error {
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()

	var prevProfileTraffic map[int64][2]int64
	if resetProfileCounters {
		prevProfileTraffic = s.store.SnapshotProfileTraffic()
		if err := s.store.ResetAllProfileTraffic(); err != nil {
			return err
		}
	}
	if resetAppHistory && s.traffic != nil {
		if err := s.traffic.Reset(); err != nil {
			if resetProfileCounters {
				if rbErr := s.store.RestoreProfileTraffic(prevProfileTraffic); rbErr != nil {
					return fmt.Errorf("%w (rollback profile traffic failed: %v)", err, rbErr)
				}
			}
			return err
		}
	}
	// Commit in-memory generations and pending buffers only after persistent writes succeed.
	if resetAppHistory {
		s.historyResetGen++
		_, _ = s.engine.DrainTrafficDeltas()
	}
	if resetProfileCounters {
		s.profileResetGen++
		s.pendingProfileTraffic = nil
	}
	return nil
}

func (s *Server) monitorLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	var lastProxyUp, lastProxyDown, lastDirectUp, lastDirectDown int64
	lastTick := time.Now()
	lastWall := lastTick.Round(0)
	tickCount := 0

	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			wallNow := now.Round(0)
			wallGap := wallNow.Sub(lastWall)
			lastWall = wallNow
			if shouldTreatAsSleepGap(wallGap) {
				s.HandlePowerEvent("resume", fmt.Sprintf("clock-gap-%ds", int(wallGap.Seconds())))
			}
			s.tickRecoveryWatchdog(wallNow)

			s.trafficMu.Lock()
			profGen := s.profileResetGen
			s.trafficMu.Unlock()
			s.opMu.Lock()
			pidBefore := s.activeProfileID
			s.opMu.Unlock()

			stats := s.engine.Stats()
			dtMs := now.Sub(lastTick).Milliseconds()
			if dtMs < 100 {
				dtMs = 1000
			}
			lastTick = now

			if !stats.Running {
				lastProxyUp, lastProxyDown, lastDirectUp, lastDirectDown = 0, 0, 0, 0
				continue
			}

			puDelta := maxInt64(0, stats.ProxyUplinkTotal-lastProxyUp)
			pdDelta := maxInt64(0, stats.ProxyDownlinkTotal-lastProxyDown)
			duDelta := maxInt64(0, stats.DirectUplinkTotal-lastDirectUp)
			ddDelta := maxInt64(0, stats.DirectDownlinkTotal-lastDirectDown)

			lastProxyUp = stats.ProxyUplinkTotal
			lastProxyDown = stats.ProxyDownlinkTotal
			lastDirectUp = stats.DirectUplinkTotal
			lastDirectDown = stats.DirectDownlinkTotal

			stats.ProxyUpRate = (puDelta * 1000) / dtMs
			stats.ProxyDownRate = (pdDelta * 1000) / dtMs
			stats.DirectUpRate = (duDelta * 1000) / dtMs
			stats.DirectDownRate = (ddDelta * 1000) / dtMs
			stats.UplinkRate = stats.ProxyUpRate + stats.DirectUpRate
			stats.DownlinkRate = stats.ProxyDownRate + stats.DirectDownRate

			s.broadcast("event/stats", stats)

			s.opMu.Lock()
			pidAfter := s.activeProfileID
			s.opMu.Unlock()
			if pidBefore > 0 && pidBefore == pidAfter {
				s.accumulateProfileTrafficForGen(pidBefore, puDelta, pdDelta, profGen)
			}

			tickCount++
			if tickCount%3 == 0 {
				_ = s.settleTrafficSnapshot(wallNow, tickCount%10 == 0, tickCount%60 == 0)
			} else if tickCount%10 == 0 {
				_ = s.settleTrafficSnapshot(wallNow, true, false)
			}
		}
	}
}

func (s *Server) manageSysProxyInCore() bool {
	// On Windows, a LocalSystem Windows Service runs in Session 0 where WinINet
	// cannot update the logged-in user's Connections\DefaultConnectionSettings blob
	// or broadcast WM_SETTINGCHANGE to desktop browsers. Use the interactive session instead.
	return !(runtime.GOOS == "windows" && elevate.IsRunningAsService())
}

type appScanRun struct {
	seq  uint64
	full bool
	done chan struct{}
	apps []model.InstalledAppInfo
	err  error
}

func stripInstalledAppIcons(apps []model.InstalledAppInfo) []model.InstalledAppInfo {
	if len(apps) == 0 {
		return nil
	}
	out := make([]model.InstalledAppInfo, len(apps))
	for i, a := range apps {
		a.IconData = ""
		out[i] = a
	}
	return out
}

func (s *Server) startAppScanLocked(full bool) *appScanRun {
	s.appsScanSeq++
	seq := s.appsScanSeq
	run := &appScanRun{
		seq:  seq,
		full: full,
		done: make(chan struct{}),
	}
	var scanFn func(string) ([]model.InstalledAppInfo, error)
	if full {
		s.installedScanRun = run
		scanFn = s.scanInstalledAppsFn
	} else {
		s.installedPathsScanRun = run
		s.installedPathsScanDone = run.done
		scanFn = s.scanInstalledAppPathsFn
	}
	dataDir := s.dataDir

	go func() {
		if scanFn == nil {
			if full {
				scanFn = appscan.ScanInstalledApps
			} else {
				scanFn = appscan.ScanInstalledAppPaths
			}
		}
		var (
			apps      []model.InstalledAppInfo
			err       error
			succeeded bool
		)
		defer func() {
			var catchupRuntimeGen uint64
			var catchupTargetSeq uint64
			s.appsCacheMu.Lock()
			run.apps = append([]model.InstalledAppInfo(nil), apps...)
			run.err = err
			if succeeded {
				now := time.Now()
				if full {
					s.installedCache = append([]model.InstalledAppInfo(nil), apps...)
					s.installedCacheValid = true
					s.installedCacheAt = now
					s.installedCacheDoneSeq = seq
				}
				// Monotonic path freshness: either full or path-only scan updates the shared
				// path cache without retaining redundant base64 icon payloads.
				if seq >= s.installedPathsAppliedSeq {
					s.installedPathsCache = stripInstalledAppIcons(apps)
					s.installedPathsCacheValid = true
					s.installedPathsCacheAt = now
					s.installedPathsAppliedSeq = seq
					s.installedPathsPartial = nil
				}
			} else if len(apps) > 0 && !s.installedPathsCacheValid && seq >= s.installedPathsPartialSeq {
				// Preserve non-authoritative partial discovery (e.g. Registry succeeded while
				// Start Menu timed out) when no valid complete snapshot exists yet, so running
				// rules can still pick up known install dirs while keeping catch-up pending.
				s.installedPathsPartial = stripInstalledAppIcons(apps)
				s.installedPathsPartialSeq = seq
			}
			if full {
				if s.installedScanRun == nil || s.installedScanRun == run {
					s.installedScanRun = nil
				}
			} else {
				if s.installedPathsScanRun == nil || s.installedPathsScanRun == run {
					s.installedPathsScanRun = nil
					s.installedPathsScanDone = nil
				}
			}
			// Wake pending late-scan catch-up whenever a newer complete snapshot (or cold partial
			// snapshot) is available. Never clear pending catch-up on a failed scan before a
			// reconciliation has actually verified a complete snapshot!
			if s.pendingCatchupRuntimeGen != 0 {
				if s.installedPathsAppliedSeq > s.pendingCatchupAppliedSeq {
					catchupRuntimeGen = s.pendingCatchupRuntimeGen
					catchupTargetSeq = s.installedPathsAppliedSeq
				} else if !s.installedPathsCacheValid && s.installedPathsPartialSeq > s.pendingCatchupPartialSeq {
					catchupRuntimeGen = s.pendingCatchupRuntimeGen
					catchupTargetSeq = s.installedPathsPartialSeq
				} else if s.pendingCatchupVerified && s.installedScanRun == nil && s.installedPathsScanRun == nil {
					s.pendingCatchupRuntimeGen = 0
					s.pendingCatchupAppliedSeq = 0
					s.pendingCatchupPartialSeq = 0
					s.pendingCatchupVerified = false
				}
			}
			close(run.done)
			s.appsCacheMu.Unlock()

			if catchupRuntimeGen != 0 {
				go s.reconcileLateAppScanForGen(catchupRuntimeGen, catchupTargetSeq)
			}
		}()
		apps, err = scanFn(dataDir)
		if err == nil {
			succeeded = true
		}
	}()

	return run
}

func (s *Server) bestCoreInstalledSnapshotLocked() ([]model.InstalledAppInfo, uint64, bool) {
	apps, seq, complete, ok := s.bestCoreInstalledSnapshotWithCompleteLocked()
	if !ok || !complete {
		return nil, 0, false
	}
	return apps, seq, true
}

func (s *Server) bestCoreInstalledSnapshotWithCompleteLocked() ([]model.InstalledAppInfo, uint64, bool, bool) {
	if s.installedPathsCacheValid {
		return append([]model.InstalledAppInfo(nil), s.installedPathsCache...), s.installedPathsAppliedSeq, true, true
	}
	if s.installedCacheValid {
		return stripInstalledAppIcons(s.installedCache), s.installedCacheDoneSeq, true, true
	}
	if len(s.installedPathsPartial) > 0 {
		return append([]model.InstalledAppInfo(nil), s.installedPathsPartial...), s.installedPathsPartialSeq, false, true
	}
	return nil, 0, false, false
}

func (s *Server) getInstalledAppsCachedWithErr(forceRefresh bool) ([]model.InstalledAppInfo, error) {
	s.appsCacheMu.Lock()
	seenSeq := s.installedCacheDoneSeq
	if s.installedScanRun != nil && s.installedScanRun.seq > seenSeq {
		seenSeq = s.installedScanRun.seq
	}
	for {
		// Non-forced UI callers (such as apps/bundles) reuse a valid <60s cache when idle,
		// but wait for an in-flight forced scan so bundles and installed apps stay consistent.
		if (!forceRefresh && s.installedScanRun == nil && s.installedCacheValid && time.Since(s.installedCacheAt) < 60*time.Second) ||
			(forceRefresh && s.installedCacheDoneSeq > seenSeq) {
			cp := append([]model.InstalledAppInfo(nil), s.installedCache...)
			s.appsCacheMu.Unlock()
			return cp, nil
		}
		if s.installedScanRun != nil {
			run := s.installedScanRun
			hook := s.onAppsScanWaitHook
			s.appsCacheMu.Unlock()
			if hook != nil {
				hook()
			}
			<-run.done
			s.appsCacheMu.Lock()
			// If a non-forced waiter waited for a failed cold scan, surface its partial/error result without looping.
			if !forceRefresh && run.err != nil && !s.installedCacheValid {
				if len(run.apps) > 0 {
					cp := append([]model.InstalledAppInfo(nil), run.apps...)
					s.appsCacheMu.Unlock()
					return cp, nil
				}
				err := run.err
				s.appsCacheMu.Unlock()
				return nil, err
			}
			continue
		}
		run := s.startAppScanLocked(true)
		s.appsCacheMu.Unlock()
		<-run.done
		s.appsCacheMu.Lock()
		if run.err == nil {
			// Return this scan's exact snapshot rather than re-reading s.installedCache,
			// which may already have been superseded by a concurrent follow-up scan.
			cp := append([]model.InstalledAppInfo(nil), run.apps...)
			s.appsCacheMu.Unlock()
			return cp, nil
		}
		// Preserve prior complete cache when a refresh fails; on cold cache, return partial
		// discovered apps (without caching as complete) or surface the error when empty.
		if s.installedCacheValid {
			cp := append([]model.InstalledAppInfo(nil), s.installedCache...)
			s.appsCacheMu.Unlock()
			return cp, nil
		}
		if len(run.apps) > 0 {
			cp := append([]model.InstalledAppInfo(nil), run.apps...)
			s.appsCacheMu.Unlock()
			return cp, nil
		}
		err := run.err
		s.appsCacheMu.Unlock()
		return nil, err
	}
}

func (s *Server) getInstalledAppsCached(forceRefresh bool) []model.InstalledAppInfo {
	apps, _ := s.getInstalledAppsCachedWithErr(forceRefresh)
	return apps
}

// getInstalledAppsForCoreWithMeta serves core control paths (start/reload under opMu) using
// fast icon-free path discovery when available, bounding cold waits, avoiding repeated waits on
// the same hung scan, and returning (apps, appliedSeq, degraded) so startCoreWithOptionsLocked
// can register a unified late-scan catch-up whenever discovery was incomplete or in flight.
func (s *Server) getInstalledAppsForCoreWithMeta() ([]model.InstalledAppInfo, uint64, bool) {
	s.appsCacheMu.Lock()
	noScansInFlight := s.installedScanRun == nil && s.installedPathsScanRun == nil
	if noScansInFlight && s.installedPathsCacheValid && time.Since(s.installedPathsCacheAt) < 60*time.Second {
		cp := append([]model.InstalledAppInfo(nil), s.installedPathsCache...)
		seq := s.installedPathsAppliedSeq
		s.appsCacheMu.Unlock()
		return cp, seq, false
	}
	if noScansInFlight && s.installedCacheValid && time.Since(s.installedCacheAt) < 60*time.Second && s.installedCacheDoneSeq >= s.installedPathsAppliedSeq {
		cp := stripInstalledAppIcons(s.installedCache)
		seq := s.installedCacheDoneSeq
		s.appsCacheMu.Unlock()
		return cp, seq, false
	}

	// If a full UI scan is already running, reuse any valid snapshot immediately (zero opMu stall),
	// or wait at most once up to waitTimeout when completely cold.
	if s.installedScanRun != nil {
		run := s.installedScanRun
		if best, seq, ok := s.bestCoreInstalledSnapshotLocked(); ok {
			s.appsCacheMu.Unlock()
			return best, seq, true
		}
		if s.installedScanTimedOutSeq == run.seq {
			s.appsCacheMu.Unlock()
			return nil, 0, true
		}
		waitTimeout := s.effectiveCoreAppsWaitTimeoutLocked()
		s.appsCacheMu.Unlock()
		return s.waitCoreScanRun(run, waitTimeout)
	}

	// Cold or stale cache with no UI scan running: prefer fast icon-free path discovery in production
	// (or when scanInstalledAppPathsFn is injected); share full scan when only scanInstalledAppsFn is injected.
	usePathOnly := s.scanInstalledAppPathsFn != nil || s.scanInstalledAppsFn == nil
	var run *appScanRun
	if usePathOnly {
		if s.installedPathsScanRun != nil {
			run = s.installedPathsScanRun
			if best, seq, ok := s.bestCoreInstalledSnapshotLocked(); ok {
				s.appsCacheMu.Unlock()
				return best, seq, true
			}
			if s.installedPathsTimedOutSeq == run.seq {
				s.appsCacheMu.Unlock()
				return nil, 0, true
			}
		} else {
			run = s.startAppScanLocked(false)
		}
	} else {
		run = s.startAppScanLocked(true)
	}
	waitTimeout := s.effectiveCoreAppsWaitTimeoutLocked()
	s.appsCacheMu.Unlock()
	return s.waitCoreScanRun(run, waitTimeout)
}

func (s *Server) effectiveCoreAppsWaitTimeoutLocked() time.Duration {
	if s.coreAppsScanWaitTimeout > 0 {
		return s.coreAppsScanWaitTimeout
	}
	return 3 * time.Second
}

func (s *Server) waitCoreScanRun(run *appScanRun, waitTimeout time.Duration) ([]model.InstalledAppInfo, uint64, bool) {
	timer := time.NewTimer(waitTimeout)
	timedOut := false
	select {
	case <-run.done:
	case <-timer.C:
		timedOut = true
	}
	timer.Stop()

	s.appsCacheMu.Lock()
	best, seq, hasComplete := s.bestCoreInstalledSnapshotLocked()
	if timedOut {
		if run.full {
			s.installedScanTimedOutSeq = run.seq
		} else {
			s.installedPathsTimedOutSeq = run.seq
		}
	}
	// Degraded if timed out, failed without a strictly newer complete snapshot, or another scan is still running.
	degraded := timedOut || (run.err != nil && !(hasComplete && seq > run.seq)) || s.installedScanRun != nil || s.installedPathsScanRun != nil
	// On cold partial failure (no valid complete snapshot yet, scan failed with partial Registry entries),
	// still supply partial Registry entries for immediate matching while keeping degraded=true.
	if !timedOut && !hasComplete && run.err != nil && len(run.apps) > 0 {
		best = stripInstalledAppIcons(run.apps)
	}
	s.appsCacheMu.Unlock()
	return best, seq, degraded
}

func (s *Server) getInstalledAppsForCore() []model.InstalledAppInfo {
	apps, _, _ := s.getInstalledAppsForCoreWithMeta()
	return apps
}

func (s *Server) registerLateAppScanCatchup(runtimeGen uint64, appliedSeq uint64, partialSeq uint64) {
	if runtimeGen == 0 {
		return
	}
	var triggerSeq uint64
	s.appsCacheMu.Lock()
	s.pendingCatchupRuntimeGen = runtimeGen
	s.pendingCatchupAppliedSeq = appliedSeq
	s.pendingCatchupPartialSeq = partialSeq
	s.pendingCatchupVerified = false
	if s.installedPathsAppliedSeq > appliedSeq {
		// A newer complete scan already finished before startCoreWithOptionsLocked returned.
		triggerSeq = s.installedPathsAppliedSeq
	} else if !s.installedPathsCacheValid && s.installedPathsPartialSeq > partialSeq {
		triggerSeq = s.installedPathsPartialSeq
	}
	s.appsCacheMu.Unlock()

	if triggerSeq != 0 {
		go s.reconcileLateAppScanForGen(runtimeGen, triggerSeq)
	}
}

func (s *Server) clearPendingAppScanCatchup() {
	s.appsCacheMu.Lock()
	s.pendingCatchupRuntimeGen = 0
	s.pendingCatchupAppliedSeq = 0
	s.pendingCatchupPartialSeq = 0
	s.pendingCatchupVerified = false
	s.appsCacheMu.Unlock()
}

func (s *Server) isPowerSuspendedOrRecoveringLocked() bool {
	return s.deviceSuspended ||
		s.pendingResume.active ||
		s.pendingHeal.active ||
		s.recoveryCycleActive ||
		s.wantRunningAfterRecovery ||
		s.winBridgeWaiting ||
		s.winBridgeRecovering ||
		s.isPowerRecovering()
}

func (s *Server) finishCatchupAttempt(expectedRuntimeGen, reconciledSeq uint64, isComplete bool, keepPending bool) {
	s.appsCacheMu.Lock()
	defer s.appsCacheMu.Unlock()
	if s.pendingCatchupRuntimeGen != expectedRuntimeGen {
		return
	}
	if isComplete {
		if reconciledSeq > s.pendingCatchupAppliedSeq {
			s.pendingCatchupAppliedSeq = reconciledSeq
		}
		if !keepPending {
			s.pendingCatchupVerified = true
		}
		if !keepPending && s.installedScanRun == nil && s.installedPathsScanRun == nil && s.installedPathsAppliedSeq <= reconciledSeq {
			s.pendingCatchupRuntimeGen = 0
			s.pendingCatchupAppliedSeq = 0
			s.pendingCatchupPartialSeq = 0
			s.pendingCatchupVerified = false
		}
	} else {
		if reconciledSeq > s.pendingCatchupPartialSeq {
			s.pendingCatchupPartialSeq = reconciledSeq
		}
		// Partial snapshot applied: keep catch-up pending until a complete scan succeeds.
	}
}

func (s *Server) reconcileLateAppScanForGen(expectedRuntimeGen, targetSeq uint64) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	notify := func(updated bool) {
		if hook := s.onLateScanReconcileHook; hook != nil {
			hook(expectedRuntimeGen, updated)
		}
	}

	if s.state != model.StateRunning || s.runtimeGen != expectedRuntimeGen || s.store == nil {
		s.finishCatchupAttempt(expectedRuntimeGen, targetSeq, true, false)
		notify(false)
		return
	}

	// Never interrupt device suspend or post-wake network recovery; keep the refreshed
	// path cache so the recovery flow applies it automatically when the network returns.
	if s.isPowerSuspendedOrRecoveringLocked() {
		notify(false)
		return
	}

	s.appsCacheMu.Lock()
	if s.pendingCatchupRuntimeGen != expectedRuntimeGen {
		s.appsCacheMu.Unlock()
		notify(false)
		return
	}
	latestApps, snapSeq, snapIsComplete, hasSnap := s.bestCoreInstalledSnapshotWithCompleteLocked()
	alreadyApplied := (snapIsComplete && snapSeq <= s.pendingCatchupAppliedSeq) ||
		(!snapIsComplete && snapSeq <= s.pendingCatchupPartialSeq)
	s.appsCacheMu.Unlock()

	if !hasSnap || alreadyApplied {
		if snapIsComplete {
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, true, false)
		}
		notify(false)
		return
	}

	settings := s.store.Settings()
	isDirect := strings.EqualFold(settings.OutboundMode, "DIRECT")
	useWinBridge := runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !isDirect

	// 1. WinBridge transparent proxy: hot-swap matcher atomically when live; only fall back to
	//    a rollback-protected restart if transitioning out of standby (0 prior entries).
	if useWinBridge && s.activeWinBridge && len(settings.WinBridgeBundles) > 0 {
		latestEntries := s.resolveWinBridgeEntriesWithInstalled(settings, latestApps)
		if reflect.DeepEqual(latestEntries, s.activeWinBridgeEntries) {
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(false)
			return
		}
		if s.winBridge != nil && s.winBridge.UpdateMatcher(false, latestEntries) {
			s.activeWinBridgeEntries = latestEntries
			s.logDiagnostic(4, fmt.Sprintf("[appscan] hot-updated WinBridge matcher after late scan (seq=%d, complete=%v, entries=%d)", snapSeq, snapIsComplete, len(latestEntries)))
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(true)
			return
		}
		if s.engine == nil || !s.engine.IsRunning() {
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(false)
			return
		}
		updated := s.reloadWithRollbackForLateScanLocked(settings, s.activeBuilt, latestEntries, true, snapSeq, snapIsComplete)
		s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, !updated)
		notify(updated)
		return
	}

	// 2. TUN per-app routing: build with latest snapshot, skip if effective JSON is identical,
	//    validate before stopping current core, and roll back to previous built config on start failure.
	if settings.TunEnabled && settings.PerAppEnabled && !useWinBridge && len(settings.TunAppBundles) > 0 {
		if s.engine == nil || !s.engine.IsRunning() {
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(false)
			return
		}
		activeID := int64(-1)
		if !isDirect {
			if prof, ok := s.store.GetProfile(settings.SelectedProfileId); ok {
				activeID = prof.ID
			} else if all := s.store.Profiles(); len(all) > 0 {
				activeID = all[0].ID
			} else {
				s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
				notify(false)
				return
			}
		}
		coreSettings := s.resolveTunPerAppWithInstalled(settings, latestApps)
		built, err := s.buildActiveRuntimeWithOverrides(activeID, coreSettings, settings.OverrideJson)
		if err != nil {
			s.logDiagnostic(3, fmt.Sprintf("[appscan] late TUN catch-up config build failed (seq=%d): %v", snapSeq, err))
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(false)
			return
		}
		if s.activeConfigJSON != "" && built.ConfigJSON == s.activeConfigJSON {
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(false)
			return
		}
		if err := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, settings.ExternalController, settings.TunEnabled); err != nil {
			s.logDiagnostic(3, fmt.Sprintf("[appscan] late TUN catch-up config validation failed (seq=%d): %v", snapSeq, err))
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(false)
			return
		}
		updated := s.reloadWithRollbackForLateScanLocked(settings, built, nil, false, snapSeq, snapIsComplete)
		s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
		notify(updated)
		return
	}

	s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
	notify(false)
}

// reloadWithRollbackForLateScanLocked applies a late-scan candidate config while preserving
// controller degradation state and restoring the previous known-good runtime if startup fails.
// builtSnapSeq / builtIsComplete record the exact snapshot that candidateBuilt was compiled from
// so any newer scan finishing during CheckConfig or Start immediately schedules follow-up catch-up.
func (s *Server) reloadWithRollbackForLateScanLocked(
	settings model.AppSettings,
	candidateBuilt *config.RuntimeBuildOutput,
	candidateBridgeEntries []model.PerAppEntry,
	useFixedBridge bool,
	builtSnapSeq uint64,
	builtIsComplete bool,
) bool {
	prevBuilt := s.activeBuilt
	prevBridgeEntries := append([]model.PerAppEntry(nil), s.activeWinBridgeEntries...)
	prevSysProxy := s.activeSysProxy
	keepClashDegraded := settings.ExternalController.Enabled && !s.activeController.Enabled
	keepNativeDegraded := settings.ExternalController.Native.Enabled && !s.activeController.Native.Enabled
	prevWarning := ""
	if keepClashDegraded || keepNativeDegraded {
		prevWarning = s.lastError
	}

	startErr := s.startCoreWithOptionsLocked(candidateBuilt, startCoreOptions{
		allowControllerFallback:  true,
		preserveSystemProxy:      settings.SystemProxyEnabled && prevSysProxy,
		keepClashDegraded:        keepClashDegraded,
		keepNativeDegraded:       keepNativeDegraded,
		preservedWarning:         prevWarning,
		fixedWinBridgeEntries:    candidateBridgeEntries,
		useFixedWinBridgeEntries: useFixedBridge,
		skipLateAppScanCatchup:   true,
	})
	if startErr == nil {
		// Compare against the exact snapshot sequence baked into candidateBuilt, NOT the
		// current cache sequence, so scans completing during validation or startup are never missed.
		s.appsCacheMu.Lock()
		anyInFlight := s.installedScanRun != nil || s.installedPathsScanRun != nil
		newerComplete := !builtIsComplete && s.installedPathsCacheValid || (builtIsComplete && s.installedPathsAppliedSeq > builtSnapSeq)
		newerPartial := !builtIsComplete && !s.installedPathsCacheValid && s.installedPathsPartialSeq > builtSnapSeq
		s.appsCacheMu.Unlock()
		if !builtIsComplete || anyInFlight || newerComplete || newerPartial {
			appliedSeq := uint64(0)
			partialSeq := uint64(0)
			if builtIsComplete {
				appliedSeq = builtSnapSeq
			} else {
				partialSeq = builtSnapSeq
			}
			s.registerLateAppScanCatchup(s.runtimeGen, appliedSeq, partialSeq)
		}
		return true
	}

	s.logDiagnostic(2, fmt.Sprintf("[appscan] late-scan reload failed (%v); restoring previous working core", startErr))
	if prevBuilt != nil {
		rbErr := s.startCoreWithOptionsLocked(prevBuilt, startCoreOptions{
			allowControllerFallback:  true,
			preserveSystemProxy:      prevSysProxy,
			keepClashDegraded:        keepClashDegraded,
			keepNativeDegraded:       keepNativeDegraded,
			preservedWarning:         prevWarning,
			fixedWinBridgeEntries:    prevBridgeEntries,
			useFixedWinBridgeEntries: useFixedBridge,
			skipLateAppScanCatchup:   true,
		})
		if rbErr != nil {
			s.logDiagnostic(2, fmt.Sprintf("[appscan] rollback after late-scan reload failure also failed: %v", rbErr))
		}
	}
	if runtime.GOOS == "darwin" && prevSysProxy && s.state != model.StateRunning {
		if err := s.disableProxy(); err != nil {
			s.logDiagnostic(3, "restore proxy after failed app reload: "+err.Error())
		}
		s.activeSysProxy = false
		s.activeSysProxyTarget = ""
	}
	return false
}

func (s *Server) resolveTunPerAppWithInstalled(settings model.AppSettings, installed []model.InstalledAppInfo) model.AppSettings {
	out := settings
	if !settings.TunEnabled || !settings.PerAppEnabled || len(settings.TunAppBundles) == 0 {
		return out
	}
	out.PerAppEntries = appbundle.CombineScopeEntries(s.dataDir, settings.TunAppBundles, settings.PerAppEntries, installed)
	return out
}

func (s *Server) resolveWinBridgeEntriesWithInstalled(settings model.AppSettings, installed []model.InstalledAppInfo) []model.PerAppEntry {
	if len(settings.WinBridgeBundles) == 0 {
		return append([]model.PerAppEntry(nil), settings.WinBridgeEntries...)
	}
	return appbundle.CombineScopeEntries(s.dataDir, settings.WinBridgeBundles, settings.WinBridgeEntries, installed)
}

func (s *Server) resolveTunPerApp(settings model.AppSettings) model.AppSettings {
	out := settings
	if !settings.TunEnabled || !settings.PerAppEnabled || len(settings.TunAppBundles) == 0 {
		return out
	}
	return s.resolveTunPerAppWithInstalled(settings, s.getInstalledAppsForCore())
}

func (s *Server) resolveWinBridgeEntries(settings model.AppSettings) []model.PerAppEntry {
	if len(settings.WinBridgeBundles) == 0 {
		return append([]model.PerAppEntry(nil), settings.WinBridgeEntries...)
	}
	return s.resolveWinBridgeEntriesWithInstalled(settings, s.getInstalledAppsForCore())
}

func (s *Server) enabledBundlesForScope(settings model.AppSettings, scope string) []string {
	if scope == "" {
		if runtime.GOOS == "windows" {
			scope = "winbridge"
		} else {
			scope = "tun"
		}
	}
	if scope == "tun" {
		return settings.TunAppBundles
	}
	return settings.WinBridgeBundles
}

func (s *Server) commitStatusLocked() model.CoreStatus {
	if s.stateRev.Load() == 0 {
		s.stateRev.CompareAndSwap(0, 1)
	}
	s.statusRev = s.stateRev.Add(1)
	st := s.currentStatus()
	s.lastStatus.Store(&st)
	return st
}

func (s *Server) probeStatusSnapshot() map[string]any {
	if s.opMu.TryLock() {
		st := s.currentStatus()
		var sysProxyEnabled bool
		if s.store != nil {
			sysProxyEnabled = s.store.Settings().SystemProxyEnabled
		}
		sysProxyActive := s.activeSysProxy
		sysProxyTarget := s.activeSysProxyTarget
		if model.IsMacRelease() && !st.SystemProxyActive {
			sysProxyActive, sysProxyTarget = false, ""
		}
		s.opMu.Unlock()
		return map[string]any{
			"state":              string(st.State),
			"coreCleanupPending": st.CoreCleanupPending,
			"systemProxyEnabled": sysProxyEnabled,
			"systemProxyActive":  sysProxyActive,
			"systemProxyTarget":  sysProxyTarget,
			"systemProxyWaiting": st.SystemProxyWaiting,
			"opInProgress":       false,
		}
	}
	stateStr := string(model.StateStarting)
	waiting, cleaning := false, false
	if st := s.lastStatus.Load(); st != nil {
		stateStr = string(st.State)
		waiting = st.SystemProxyWaiting
		cleaning = st.CoreCleanupPending
	}
	return map[string]any{
		"state":              stateStr,
		"coreCleanupPending": cleaning,
		"systemProxyWaiting": waiting,
		"opInProgress":       true,
	}
}

type statusFlushWaiter struct {
	client  *clientConn
	flushed <-chan struct{}
}

func (s *Server) broadcastStatus(st model.CoreStatus) {
	var waiters []statusFlushWaiter

	s.statusEmitMu.Lock()
	if st.StatusRevision > 0 && st.StatusRevision <= s.lastEmittedStatusRev {
		s.statusEmitMu.Unlock()
		return
	}
	if st.StatusRevision > s.lastEmittedStatusRev {
		s.lastEmittedStatusRev = st.StatusRevision
	}
	raw, err := marshalNotificationFrame("event/coreState", st)
	if err == nil {
		s.clientsMu.RLock()
		for c := range s.clients {
			if !s.requireAuth || c.authed {
				if ch := c.enqueueNotification(raw, true, s.stopCh, true); ch != nil {
					waiters = append(waiters, statusFlushWaiter{client: c, flushed: ch})
				}
			}
		}
		s.clientsMu.RUnlock()
	}
	s.statusEmitMu.Unlock()

	if len(waiters) == 0 {
		return
	}
	timer := time.NewTimer(statusFlushGraceWindow)
	defer timer.Stop()
	for i, w := range waiters {
		select {
		case <-w.flushed:
		case <-s.stopCh:
			return
		case <-timer.C:
			w.client.stalled.Store(true)
			for _, rest := range waiters[i+1:] {
				select {
				case <-rest.flushed:
				default:
					rest.client.stalled.Store(true)
				}
			}
			return
		}
	}
}

func (s *Server) sysProxyOps() sysProxyDriver {
	if s.sysProxy != nil {
		return *s.sysProxy
	}
	return defaultSysProxyDriver
}

func (s *Server) currentStatus() model.CoreStatus {
	var settings model.AppSettings
	if s.store != nil {
		settings = s.store.Settings()
	}
	return s.currentStatusWithSettings(settings)
}

func (s *Server) currentStatusWithSettings(settings model.AppSettings) model.CoreStatus {
	return s.currentStatusWithSettingsAndRev(settings, s.stateRev.Load())
}

func (s *Server) currentStatusWithSettingsAndRev(settings model.AppSettings, rev uint64) model.CoreStatus {
	priv := elevate.Status(s.execPath)
	sysProxyActive := s.sysProxyOps().isActive()
	if !s.manageSysProxyInCore() {
		sysProxyActive = s.state == model.StateRunning && settings.SystemProxyEnabled
	}
	winBridgeActive := s.isWinBridgeActive()
	winBridgeStandby := s.isWinBridgeStandby()
	wantWinBridge := runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !strings.EqualFold(settings.OutboundMode, "DIRECT")
	winBridgeState := model.WinBridgeStateOff
	winBridgeMsg := ""
	if s.state == model.StateRunning && (wantWinBridge || s.activeWinBridge) {
		switch {
		case winBridgeActive:
			winBridgeState = model.WinBridgeStateActive
		case winBridgeStandby:
			winBridgeState = model.WinBridgeStateStandby
			winBridgeMsg = "no apps selected"
		case s.winBridgeRecovering:
			winBridgeState = model.WinBridgeStateRecovering
			winBridgeMsg = s.winBridgeFailureMsg
		case s.winBridgeWaiting:
			winBridgeState = model.WinBridgeStateWaitingNetwork
			winBridgeMsg = s.winBridgeFailureMsg
		case s.winBridgeFailed:
			winBridgeState = model.WinBridgeStateFailed
			winBridgeMsg = s.winBridgeFailureMsg
		default:
			winBridgeState = model.WinBridgeStateFailed
			winBridgeMsg = s.winBridgeFailureMsg
		}
	} else if s.state == model.StateStarting && (wantWinBridge || s.recoveryWantBridge) && s.winBridgeRecovering {
		winBridgeState = model.WinBridgeStateRecovering
		winBridgeMsg = s.winBridgeFailureMsg
	} else if s.state == model.StateStopped && (wantWinBridge || s.recoveryWantBridge) {
		switch {
		case s.winBridgeRecovering:
			winBridgeState = model.WinBridgeStateRecovering
			winBridgeMsg = s.winBridgeFailureMsg
		case s.winBridgeWaiting:
			winBridgeState = model.WinBridgeStateWaitingNetwork
			winBridgeMsg = s.winBridgeFailureMsg
		case s.winBridgeFailed:
			winBridgeState = model.WinBridgeStateFailed
			winBridgeMsg = s.winBridgeFailureMsg
		}
	}
	if rev < s.statusRev {
		rev = s.statusRev
	}
	if rev == 0 {
		rev = 1
	}
	activeClashHost := ""
	activeClashPort := 0
	activeNativePort := 0
	nativeDashReady := false
	if s.state == model.StateRunning {
		if s.activeController.Enabled {
			activeClashHost = s.activeController.EffectiveHost()
			activeClashPort = s.activeController.Port
		}
		if s.activeController.Native.Enabled {
			activeNativePort = s.activeController.Native.Port
			nativeDashReady = s.activeNativeDashReady
		}
	}
	tunActive, lastError := s.tunActive, s.lastError
	proxyPending := s.proxyRecoveryPending.Load()
	if model.IsMacRelease() && sysProxyActive && priv.Message == "mac_network_recovery_pending" {
		sysProxyActive, proxyPending = false, true
		if lastError == "" {
			lastError = priv.Message
		}
	}
	if model.IsMacRelease() && tunActive && (s.engine == nil || !s.engine.ManagedTunActive()) {
		tunActive = false
		if lastError == "" && s.state == model.StateRunning {
			lastError = "mac_network_disconnected"
		}
	}
	if model.IsMacRelease() && s.activeSysProxy && !sysProxyActive && lastError == "" && s.state == model.StateRunning {
		lastError = "mac_network_disconnected"
	}
	return model.CoreStatus{
		MacNetwork:           model.DesktopNetwork(),
		ProxyRecoveryPending: proxyPending,
		MacStopDeferred:      s.macStopDeferred,
		CoreCleanupPending:   s.coreCleanup != nil,
		State:                s.state,
		StatusRevision:       rev,
		ServerInstanceId:     s.instanceID,
		ActiveProfileId:      s.activeProfileID,
		ActiveProfileName:    s.activeProfile,
		ConnectedSinceMs:     s.connectedSinceMs,
		SystemProxyActive:    sysProxyActive,
		SystemProxyWaiting:   runtime.GOOS == "windows" && settings.SystemProxyEnabled && (s.pendingResume.active || s.wantRunningAfterRecovery),
		TunActive:            tunActive,
		WinBridgeActive:      winBridgeActive,
		WinBridgeState:       winBridgeState,
		WinBridgeMessage:     winBridgeMsg,
		MixedPort:            settings.MixedPort,
		LastError:            lastError,
		CoreVersion:          engine.Version(),
		SingBoxVersion:       engine.SingBoxVersion(),
		RunningAsService:     elevate.IsRunningAsService(),
		PrivilegeAvailable:   priv.TunReady,
		ActiveClashHost:      activeClashHost,
		ActiveClashPort:      activeClashPort,
		ActiveNativePort:     activeNativePort,
		NativeDashboardReady: nativeDashReady,
		ControllerEpoch:      s.controllerEpoch,
	}
}

func (s *Server) stateSnapshot() model.StateSnapshot {
	s.opMu.Lock()
	var (
		ss          store.StoreSnapshot
		capturedRev uint64
	)
	if s.store != nil {
		// Capture stateRev while holding store.mu.RLock so concurrent store mutations cannot
		// advance stateRev between copying persisted data and reading its revision.
		ss, capturedRev = s.store.SnapshotWithRev(s.stateRev.Load)
	} else {
		capturedRev = s.stateRev.Load()
	}
	var deferred []int64
	if len(s.deferredSubscriptions) > 0 {
		for _, g := range ss.Groups {
			if g.AutoUpdate && s.deferredSubscriptions[g.ID] {
				deferred = append(deferred, g.ID)
			}
		}
	}
	status := s.currentStatusWithSettingsAndRev(ss.Settings, capturedRev)
	var undoKind, undoToken string
	if s.undo != nil && s.undo.Revision == ss.ConfigRevision {
		undoKind = s.undo.Kind
		undoToken = fmt.Sprintf("%s/%d/%s", s.instanceID, ss.ConfigRevision, undoKind)
	} else if s.undo != nil {
		s.undo = nil
	}
	instID := s.instanceID
	s.opMu.Unlock()

	var runtimeGroups []model.OutboundGroupSnapshot
	var tailscaleStatus model.TailscaleStatusSnapshot
	if s.engine != nil {
		runtimeGroups = s.engine.OutboundGroups()
		tailscaleStatus = s.engine.TailscaleStatus()
	} else {
		tailscaleStatus = model.TailscaleStatusSnapshot{Peers: []model.TailscalePeerStatus{}}
	}
	var hasWebDAV, hasEncryption bool
	if runtime.GOOS == "darwin" {
		hasWebDAV = ss.Settings.WebdavPassword != ""
		hasEncryption = strings.TrimSpace(ss.Settings.SyncEncryptionPassword) != ""
		ss.Settings.WebdavPassword = ""
		ss.Settings.SyncEncryptionPassword = ""
		ss.Settings.WebdavUrl = cloudsync.PublicMacWebDAVURL(ss.Settings.WebdavUrl)
	}
	for i := range ss.Groups {
		ss.Groups[i].EditRevision = groupEditRevision(instID, ss.Groups[i])
	}
	return model.StateSnapshot{
		ConfigRevision: ss.ConfigRevision, UndoToken: undoToken, UndoKind: undoKind,
		WebdavPasswordSet:         hasWebDAV,
		SyncEncryptionPasswordSet: hasEncryption,
		DeferredSubscriptionIDs:   deferred,
		SnapshotRevision:          status.StatusRevision,
		ServerInstanceId:          instID,
		Settings:                  ss.Settings,
		Groups:                    ss.Groups,
		Profiles:                  ss.Profiles,
		Rules:                     ss.Rules,
		RoutingProfiles:           ss.RoutingProfiles,
		EffectiveSysProxyBypass:   s.effectiveSysProxyBypassExtras(ss.Settings),
		PolicyGroups:              ss.PolicyGroups,
		RuntimeGroups:             runtimeGroups,
		Status:                    status,
		TailscaleStatus:           tailscaleStatus,
		Privilege:                 elevate.Status(s.execPath),
		Timestamp:                 model.NowMs(),
	}
}

func (s *Server) activeRoutingGroupID(settings model.AppSettings) int64 {
	return s.activeRoutingGroupIDFromStore(s.store, settings)
}

func (s *Server) activeRoutingGroupIDFromStore(source *store.Store, settings model.AppSettings) int64 {
	if source == nil {
		return 0
	}
	if settings.SelectedProfileId > 0 {
		if prof, ok := source.GetProfile(settings.SelectedProfileId); ok && prof.GroupID > 0 {
			if _, exists := source.GetGroup(prof.GroupID); exists {
				return prof.GroupID
			}
		}
	}
	if settings.SelectedGroupId > 0 {
		if _, exists := source.GetGroup(settings.SelectedGroupId); exists {
			return settings.SelectedGroupId
		}
	}
	if groups := source.Groups(); len(groups) > 0 {
		return groups[0].ID
	}
	return 0
}

func (s *Server) effectiveSysProxyBypassExtrasFromStore(source *store.Store, settings model.AppSettings) []string {
	if source == nil || !strings.EqualFold(strings.TrimSpace(settings.OutboundMode), "RULE") {
		return []string{}
	}
	activeGroupID := s.activeRoutingGroupIDFromStore(source, settings)
	effectiveRules, _ := source.EffectiveRoutingForGroup(activeGroupID, settings.PolicyGroupsEnabled, settings.ActiveRoutingProfileID)
	extras := sysproxy.ExtractManualDirectBypassDomains(effectiveRules)
	if extras == nil {
		return []string{}
	}
	return extras
}

func (s *Server) effectiveSysProxyBypassExtras(settings model.AppSettings) []string {
	return s.effectiveSysProxyBypassExtrasFromStore(s.store, settings)
}

func (s *Server) effectiveSysProxyBypassDomainsFromStore(source *store.Store, settings model.AppSettings) []string {
	return sysproxy.MergeBypassDomains(s.effectiveSysProxyBypassExtrasFromStore(source, settings))
}

func (s *Server) effectiveSysProxyBypassDomains(settings model.AppSettings) []string {
	return s.effectiveSysProxyBypassDomainsFromStore(s.store, settings)
}

func (s *Server) startCore() error {
	return s.startCoreAt(s.macStopEpoch.Load(), nil)
}

func (s *Server) startCoreAt(epoch uint64, params json.RawMessage) error {
	mode, err := macStartMode(params)
	if err != nil {
		return err
	}
	if runtime.GOOS == "darwin" {
		s.settingsMu.Lock()
		defer s.settingsMu.Unlock()
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if runtime.GOOS == "darwin" {
		if epoch != s.macStopEpoch.Load() || s.macStops.Load() != 0 {
			return errMacStartCancelled
		}
		if s.macStopDeferred {
			return errMacProxyPending
		}
	}
	if s.coreCleanup != nil {
		return engine.ErrStopTimeout
	}
	if runtime.GOOS == "darwin" && s.state == model.StateRunning && s.engine.IsRunning() {
		return nil
	}
	var rollback func() error
	if mode != "" {
		if s.state != model.StateStopped || s.engine.IsRunning() {
			return errMacServiceBusy
		}
		rollback, err = s.prepareMacStartLocked(mode)
		if err != nil {
			return err
		}
	}
	opts := startCoreOptions{allowControllerFallback: true}
	if runtime.GOOS == "darwin" && s.state == model.StateStopped && !s.engine.IsRunning() {
		opts.initialMacEpoch = &epoch
	}
	s.wantRunningAfterRecovery = false
	s.recoveryOrigSince = 0
	s.recoveryWantBridge = false
	s.resetRecoveryCycleLocked()
	s.powerMu.Lock()
	s.bridgeHealHistory = nil
	s.powerMu.Unlock()
	err = s.startCoreWithOptionsLocked(nil, opts)
	if err == nil && mode != "" && !s.activeSysProxy && s.proxyRecoveryPending.Load() {
		// Do not close a listener that macOS could still be using.
		err = fmt.Errorf("%s%w", macRestoreFailed, errMacProxyPending)
	}
	if err != nil {
		if rollback != nil {
			return errors.Join(err, rollback())
		}
		return err
	}
	if runtime.GOOS == "darwin" {
		if err := s.resyncLocalToolsLocked(s.store.Settings().MixedPort); err != nil {
			s.logDiagnostic(3, "local tool sync skipped after start")
		}
	}
	return nil
}

type startCoreOptions struct {
	initialMacEpoch          *uint64 // fresh explicit start only
	allowControllerFallback  bool
	preserveSystemProxy      bool
	keepClashDegraded        bool
	keepNativeDegraded       bool
	preservedWarning         string
	sourceStore              *store.Store
	fixedWinBridgeEntries    []model.PerAppEntry
	useFixedWinBridgeEntries bool
	skipLateAppScanCatchup   bool
	builtPathsSeq            uint64
	hasBuiltPathsSeq         bool
	builtAppsDegraded        bool
}

func (s *Server) startCoreLocked() error {
	return s.startCoreWithOptionsLocked(nil, startCoreOptions{allowControllerFallback: true})
}

func runtimeProfiles(source *store.Store, built *config.RuntimeBuildOutput, activeID int64, clashEnabled bool) controller.RuntimeProfiles {
	var result controller.RuntimeProfiles
	if !built.MultiGroupMode {
		result.ActiveID = activeID
	}
	if !clashEnabled {
		return result
	}
	// Build the lookup once. GetProfile scans the whole subscription per call.
	names := make(map[int64]string)
	for _, profile := range source.Profiles() {
		names[profile.ID] = profile.Name
	}
	result.Names = make(map[string]string, len(built.TagToProfileID))
	for tag, id := range built.TagToProfileID {
		result.Names[tag] = names[id]
	}
	if result.ActiveID > 0 {
		result.Names["proxy"] = names[result.ActiveID]
	}
	return result
}

func (s *Server) startCoreWithOptionsLocked(built *config.RuntimeBuildOutput, opts startCoreOptions) error {
	if s.cancelIdleEgress != nil {
		s.cancelIdleEgress()
	}
	if s.coreCleanup != nil {
		return engine.ErrStopTimeout
	}
	if s.macStopDeferred {
		return errMacProxyPending
	}
	if s.macStops.Load() != 0 {
		return errMacStartCancelled
	}
	srcStore := opts.sourceStore
	if srcStore == nil {
		srcStore = s.store
	}
	settings := srcStore.Settings()
	if model.IsMacRelease() {
		if err := s.authorizeMacMode(settings); err != nil {
			return err
		}
		// Restore the previous target before dropping a healthy listener.
		// Even a late reload may have changed bypass rules or the mixed port.
		opts.preserveSystemProxy = false
		if err := s.restoreBeforeStopLocked(); err != nil {
			return err
		}
		s.activeSysProxy, s.activeSysProxyTarget = false, ""
	}
	s.cancelBackgroundProxy()
	s.runtimeGen++
	ownerGen := s.runtimeGen
	s.deviceSuspended = false
	s.pendingResume = pendingResumeState{}
	s.pendingHeal = pendingHealState{}
	s.winBridgeWaiting = false
	s.winBridgeRecovering = false
	s.winBridgeFailed = false
	s.winBridgeFailureMsg = ""
	s.stuckPauseStreak = 0
	s.state = model.StateStarting
	s.lastError = ""
	s.broadcastStatus(s.commitStatusLocked())

	if s.winBridge != nil {
		s.winBridge.Stop()
	}
	_ = s.settleTrafficSnapshot(time.Now(), true, true)
	stopErr := s.engine.Stop()
	if !model.IsMacRelease() && !opts.preserveSystemProxy && s.manageSysProxyInCore() {
		if err := s.disableProxy(); err != nil {
			s.engine.LogHub().AppendSystem(3, "system proxy disable warning: "+err.Error())
		}
	}
	if stopErr != nil {
		s.publishEngineStoppedLocked(stopErr, s.engine.PendingCleanup())
		return stopErr
	}
	s.tunActive = false

	isDirect := strings.EqualFold(settings.OutboundMode, "DIRECT")

	var prof model.ProxyProfile
	var hasProf bool
	if !isDirect {
		prof, hasProf = srcStore.GetProfile(settings.SelectedProfileId)
		if !hasProf {
			all := srcStore.Profiles()
			if len(all) > 0 {
				prof = all[0]
				hasProf = true
				_, _ = srcStore.UpdateSettings(func(st *model.AppSettings) {
					st.SelectedProfileId = prof.ID
					st.SelectedGroupId = prof.GroupID
				})
				settings = srcStore.Settings()
			}
		}
		if !hasProf {
			s.state = model.StateStopped
			s.lastError = "No proxy node selected. Please import a subscription or add a node first."
			s.broadcastStatus(s.commitStatusLocked())
			return fmt.Errorf("%s", s.lastError)
		}
	}

	useWinBridge := runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !isDirect

	// The macOS release already verified the helper before touching a live
	// session. Its user core must never be elevated. The engine verifies the
	// helper once more at device creation.
	if (settings.TunEnabled || useWinBridge) && !model.IsMacRelease() && !elevate.IsElevated() {
		s.state = model.StateStopped
		if runtime.GOOS == "windows" {
			s.lastError = "Requires HacBoxCoreService (Administrator). Click 'Enable Service Mode' first."
		} else {
			s.lastError = errMacTunPermission.Error()
		}
		s.broadcastStatus(s.commitStatusLocked())
		return fmt.Errorf("%s", s.lastError)
	}

	// Wait until permissions, node selection and the previous teardown
	// are settled. Reloads, previews and recovery have no initialMacEpoch.
	if epoch := opts.initialMacEpoch; epoch != nil && !isDirect && settings.CampusBootstrapEnabled &&
		strings.EqualFold(strings.TrimSpace(settings.Ipv6Mode), "ENABLE") {
		ctx := s.macProbeContext()
		if *epoch == s.macStopEpoch.Load() && ctx.Err() == nil {
			config.ProbeHostIPv6Reachability(ctx, settings)
		}
		if *epoch != s.macStopEpoch.Load() || ctx.Err() != nil {
			s.publishEngineStoppedLocked(nil, nil)
			return errMacStartCancelled
		}
	}

	s.clearPendingAppScanCatchup()
	needTunBundles := settings.TunEnabled && settings.PerAppEnabled && !useWinBridge && len(settings.TunAppBundles) > 0
	needBridgeBundles := useWinBridge && !opts.useFixedWinBridgeEntries && len(settings.WinBridgeBundles) > 0
	var (
		coreInstalled    []model.InstalledAppInfo
		coreAppliedSeq   uint64
		coreAppsDegraded bool
	)
	if !opts.skipLateAppScanCatchup {
		if built != nil && opts.hasBuiltPathsSeq && needTunBundles {
			// Candidate TUN config was pre-compiled against opts.builtPathsSeq; post-start
			// reconciliation below compares this exact seq against the live cache after startup.
			coreAppliedSeq = opts.builtPathsSeq
			coreAppsDegraded = opts.builtAppsDegraded
		} else if needTunBundles || needBridgeBundles {
			coreInstalled, coreAppliedSeq, coreAppsDegraded = s.getInstalledAppsForCoreWithMeta()
		}
	}

	coreSettings := s.resolveTunPerAppWithInstalled(settings, coreInstalled)
	if useWinBridge {
		// WinDivert bridge handles per-app filtering in strict allowlist mode before forwarding to mixed-in;
		// keep sing-box per-app rules off so loopback connections from hacbox-core.exe aren't double-filtered.
		coreSettings.PerAppEnabled = false
	}

	activeID := int64(-1)
	if !isDirect {
		activeID = prof.ID
	}
	if !isDirect && built == nil && settings.PolicyGroupsEnabled && len(srcStore.Profiles()) > 0 {
		if err := s.repairDanglingSelectorsForGroup(srcStore, s.activeRoutingGroupIDFromStore(srcStore, settings), nil, true); err != nil {
			s.state = model.StateStopped
			s.lastError = err.Error()
			s.broadcastStatus(s.commitStatusLocked())
			return err
		}
		settings = srcStore.Settings()
		if updatedProf, ok := srcStore.GetProfile(settings.SelectedProfileId); ok {
			prof = updatedProf
			activeID = prof.ID
		}
		coreSettings = s.resolveTunPerAppWithInstalled(settings, coreInstalled)
		if useWinBridge {
			coreSettings.PerAppEnabled = false
		}
	}
	if built == nil {
		var err error
		built, err = s.buildRuntimeFromStore(srcStore, activeID, coreSettings, settings.OverrideJson)
		if err != nil {
			s.state = model.StateStopped
			s.lastError = err.Error()
			s.broadcastStatus(s.commitStatusLocked())
			return err
		}
	}

	effectiveController := settings.ExternalController
	if opts.keepClashDegraded && effectiveController.Enabled {
		effectiveController.Enabled = false
		effectiveController.SuppressCustom = true
	}
	if opts.keepNativeDegraded && effectiveController.Native.Enabled {
		effectiveController.Native.Enabled = false
		effectiveController.Native.SuppressCustom = true
	}
	nativeDashReady := false
	if effectiveController.Native.Enabled && effectiveController.Native.Dashboard {
		workDir := filepath.Join(s.dataDir, "runtime")
		if dashSrc := engine.ResolveBundledDashboardDir(s.rulesetDir, s.execPath); dashSrc != "" {
			nativeDashReady = engine.EnsureBundledDashboard(workDir, dashSrc)
		} else {
			nativeDashReady = engine.VerifyInstalledDashboardDir(workDir)
		}
		if !nativeDashReady {
			// Keep native gRPC API running without enabling an incomplete/missing offline dashboard.
			effectiveController.Native.Dashboard = false
			s.engine.LogHub().AppendSystem(3, "sing-box dashboard assets missing or incomplete; disabling built-in dashboard for this session")
		}
	}
	controllerWarning := ""
	switch {
	case opts.keepClashDegraded || opts.keepNativeDegraded:
		controllerWarning = opts.preservedWarning
	case effectiveController.SuppressCustom && effectiveController.Native.SuppressCustom:
		controllerWarning = "Both APIs disabled. Review the saved controller settings."
	case effectiveController.SuppressCustom:
		controllerWarning = "Clash API disabled. Review the saved controller settings."
	case effectiveController.Native.SuppressCustom:
		controllerWarning = "sing-box API disabled. Review the saved controller settings."
	}
	profiles := runtimeProfiles(srcStore, built, activeID, effectiveController.Enabled)
	modes := s.macModesForStart(srcStore, coreSettings, activeID, built)
	var startErr error
	if s.macStops.Load() != 0 {
		startErr = errMacStartCancelled
	} else if modes != nil {
		startErr = s.engine.StartMacModes(modes, settings.OutboundMode, effectiveController, profiles)
		if errors.Is(startErr, engine.ErrMacModesUnsupported) && s.macStops.Load() == 0 {
			// Fall back only when the configs cannot be combined. Retrying
			// after a bind failure could silently replace the next live session.
			startErr = s.engine.StartWithNetworkMode(built.ConfigJSON, effectiveController, profiles, settings.TunEnabled)
		}
	} else {
		startErr = s.engine.StartWithNetworkMode(built.ConfigJSON, effectiveController, profiles, settings.TunEnabled)
	}
	if startErr != nil && opts.allowControllerFallback && s.engine.PendingCleanup() == nil &&
		(effectiveController.Enabled || effectiveController.Native.Enabled) {
		firstMsg := startErr.Error()
		hadClash := effectiveController.Enabled
		hadNative := effectiveController.Native.Enabled
		for _, candidate := range controller.BuildFallbackPlan(effectiveController, firstMsg) {
			if s.macStops.Load() != 0 {
				break
			}
			s.engine.LogHub().AppendSystem(3, fmt.Sprintf(
				"external controller start failed (%s); retrying with clash=%t, native=%t",
				firstMsg, candidate.Enabled, candidate.Native.Enabled,
			))
			if retryErr := s.engine.StartWithNetworkMode(built.ConfigJSON, candidate, profiles, settings.TunEnabled); retryErr == nil {
				effectiveController = candidate
				if !candidate.Native.Enabled || !candidate.Native.Dashboard {
					nativeDashReady = false
				}
				clashDropped := hadClash && !candidate.Enabled
				nativeDropped := hadNative && !candidate.Native.Enabled
				switch {
				case clashDropped && !nativeDropped:
					controllerWarning = "Clash API disabled for this session: " + firstMsg
				case nativeDropped && !clashDropped:
					controllerWarning = "sing-box API disabled for this session: " + firstMsg
				default:
					controllerWarning = "External API disabled for this session: " + firstMsg
				}
				s.engine.LogHub().AppendSystem(3, controllerWarning)
				startErr = nil
				break
			} else if s.engine.PendingCleanup() != nil {
				startErr = retryErr
				break
			}
		}
	}
	// A stop arriving during engine startup wins before any proxy write.
	if s.macStops.Load() != 0 {
		if s.engine.PendingCleanup() == nil {
			startErr = errors.Join(errMacStartCancelled, s.engine.Stop())
		} else {
			startErr = errors.Join(errMacStartCancelled, startErr, engine.ErrStopTimeout)
		}
	}
	if startErr != nil {
		err := tagControllerBindError(startErr, effectiveController)
		s.publishEngineStoppedLocked(err, s.engine.PendingCleanup())
		return err
	}
	s.engine.SetPrimaryTag(built.PrimaryTag)
	if len(built.DesiredSelections) > 0 {
		s.engine.ApplySelections(built.DesiredSelections)
	}
	for _, w := range built.Warnings {
		s.engine.LogHub().AppendSystem(3, "topology warning: "+w)
	}

	var activeBridgeEntries []model.PerAppEntry
	if useWinBridge && s.winBridge != nil {
		if opts.useFixedWinBridgeEntries {
			activeBridgeEntries = append([]model.PerAppEntry(nil), opts.fixedWinBridgeEntries...)
		} else {
			activeBridgeEntries = s.resolveWinBridgeEntriesWithInstalled(settings, coreInstalled)
		}
		err := s.winBridge.Start(winbridge.Config{
			CoreExecPath: s.execPath,
			MixedPort:    settings.MixedPort,
			ProxyDialer:  s.engine.ProxyDialer(),
			BypassMode:   false, // Transparent Proxy is strictly Allowlist ("proxy selected apps only")
			Entries:      activeBridgeEntries,
			LogFunc:      s.logDiagnostic,
			OnFatalError: func(reason string) {
				s.scheduleBridgeRecoveryForGen(ownerGen, reason)
			},
			OnStateChange: func(active bool, reason string) {
				s.handleWinBridgeStateChangeForGen(ownerGen, active, reason)
			},
		})
		if err != nil {
			err = errors.Join(err, s.engine.Stop())
			s.winBridgeFailed = true
			s.winBridgeFailureMsg = err.Error()
			s.publishEngineStoppedLocked(err, s.engine.PendingCleanup())
			return err
		}
	}

	s.activeSysProxy = settings.SystemProxyEnabled
	if settings.SystemProxyEnabled && settings.MixedPort > 0 {
		s.activeSysProxyTarget = fmt.Sprintf("127.0.0.1:%d", settings.MixedPort)
	} else {
		s.activeSysProxyTarget = ""
	}
	if settings.SystemProxyEnabled && !opts.preserveSystemProxy && s.manageSysProxyInCore() {
		if err := s.enableProxy(srcStore, settings, built.ConfigJSON); err != nil {
			s.activeSysProxy = false
			s.activeSysProxyTarget = ""
			if model.IsMacRelease() {
				if cleanupErr := s.disableProxy(); cleanupErr == nil {
					err = errors.Join(err, s.engine.Stop())
					s.publishEngineStoppedLocked(err, s.engine.PendingCleanup())
					return err
				} else {
					// Commit/Apply may have succeeded before reporting failure.
					// Keep serving the port until the user can retry restoration.
					err = errors.Join(err, cleanupErr)
				}
			}
			warning := "system proxy enable warning: " + err.Error()
			if model.IsMacRelease() {
				warning = macRestoreFailed + warning
			}
			s.engine.LogHub().AppendSystem(3, warning)
			controllerWarning = strings.TrimSpace(controllerWarning + "\n" + warning)
		}
	}

	s.state = model.StateRunning
	s.wantRunningAfterRecovery = false
	s.recoveryOrigSince = 0
	s.recoveryWantBridge = false
	s.tunActive = settings.TunEnabled
	s.activeConfigJSON = built.ConfigJSON
	s.activeBuilt = built
	s.activeProfiles = profiles
	if s.traffic != nil {
		s.trafficMu.Lock()
		s.traffic.BeginSession()
		s.trafficMu.Unlock()
	}
	s.activeController = effectiveController
	s.activeNativeDashReady = nativeDashReady
	s.lastError = controllerWarning
	s.controllerEpoch++
	s.activeWinBridge = useWinBridge
	s.activeWinBridgeEntries = activeBridgeEntries
	s.connectedSinceMs = model.NowMs()
	if isDirect {
		s.activeProfileID = -1
		s.activeProfile = "Direct"
	} else {
		s.activeProfileID = prof.ID
		s.activeProfile = prof.Name
	}
	if !opts.skipLateAppScanCatchup && (needTunBundles || needBridgeBundles) {
		// Re-check AFTER engine/bridge startup completes so any scan started or finished
		// during validation or startup is reconciled against the exact seq baked into this core.
		s.appsCacheMu.Lock()
		anyInFlight := s.installedScanRun != nil || s.installedPathsScanRun != nil
		newerComplete := s.installedPathsCacheValid && s.installedPathsAppliedSeq > coreAppliedSeq
		newerPartial := !s.installedPathsCacheValid && s.installedPathsPartialSeq > 0
		s.appsCacheMu.Unlock()
		if coreAppsDegraded || anyInFlight || newerComplete || newerPartial {
			s.registerLateAppScanCatchup(ownerGen, coreAppliedSeq, 0)
		}
	}
	s.broadcastStatus(s.commitStatusLocked())
	return nil
}

func (s *Server) stopCore() error {
	if runtime.GOOS == "darwin" {
		s.beginMacStop()
		return s.finishMacStop()
	}
	return s.stopEngine()
}

func (s *Server) stopEngine() error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	hadPendingRecovery := s.wantRunningAfterRecovery ||
		s.recoveryWantBridge ||
		s.pendingResume.active ||
		s.pendingHeal.active ||
		s.winBridgeWaiting ||
		s.winBridgeRecovering ||
		s.winBridgeFailed
	s.cancelBackgroundProxy()
	s.stopGen++
	s.clearPendingAppScanCatchup()
	s.activeWinBridgeEntries = nil
	s.wantRunningAfterRecovery = false
	s.recoveryOrigSince = 0
	s.recoveryWantBridge = false
	s.pendingResume = pendingResumeState{}
	s.pendingHeal = pendingHealState{}
	s.resetRecoveryCycleLocked()
	s.winBridgeWaiting = false
	s.winBridgeRecovering = false
	s.winBridgeFailed = false
	s.winBridgeFailureMsg = ""
	s.stuckPauseStreak = 0
	s.powerMu.Lock()
	s.bridgeHealHistory = nil
	s.powerMu.Unlock()
	if s.coreCleanup != nil {
		// The proxy was already restored. Do not run its restoration twice
		// or acknowledge a stop while the detached listener is closing.
		return engine.ErrStopTimeout
	}
	// Revoke permission to reconnect even if a failed network recovery
	// requires keeping the current listener reachable for another attempt.
	if model.IsMacRelease() && s.state != model.StateStopped {
		// restoreBeforeStopLocked publishes the failure snapshot itself. Mark
		// the original intent first so every retry button sees the same action.
		s.macStopDeferred = true
		if err := s.restoreBeforeStopLocked(); err != nil {
			return err
		}
	}
	s.macStopDeferred = false
	s.runtimeGen++
	if s.winBridge != nil {
		s.winBridge.Stop()
	}
	if s.state == model.StateStopped {
		s.activeSysProxy = false
		s.activeSysProxyTarget = ""
		var err error
		if s.manageSysProxyInCore() {
			err = s.disableProxy()
		}
		if hadPendingRecovery || model.IsMacRelease() {
			s.broadcastStatus(s.commitStatusLocked())
		}
		return err
	}
	s.state = model.StateStopping
	s.broadcastStatus(s.commitStatusLocked())

	var proxyErr error
	if !model.IsMacRelease() && s.manageSysProxyInCore() {
		proxyErr = s.disableProxy()
	}
	_ = s.settleTrafficSnapshot(time.Now(), true, true)
	err := errors.Join(proxyErr, s.engine.Stop())
	s.publishEngineStoppedLocked(err, s.engine.PendingCleanup())
	return err
}

// Called under opMu. Detaching the engine ends its traffic session, but
// doesn't make the daemon idle until its listener and routes finish closing.
// All start failure, reload and stop paths must publish the same transition.
func (s *Server) publishEngineStoppedLocked(err error, done <-chan struct{}) {
	s.state = model.StateStopped
	s.coreCleanup = done
	if done != nil {
		s.state = model.StateStopping
		warning := engine.ErrStopTimeout.Error()
		if s.tunActive {
			warning += " (TUN routes/DNS may still be active)"
		}
		s.lastError = warning
		s.engine.LogHub().AppendSystem(3, warning)
		go s.awaitEngineCleanup(done, warning)
	} else if err != nil && !errors.Is(err, engine.ErrStopTimeout) {
		s.lastError = err.Error()
	}
	s.activeProfileID = -1
	s.activeProfile = ""
	s.tunActive = false
	s.activeConfigJSON = ""
	s.activeBuilt = nil
	s.activeProfiles = controller.RuntimeProfiles{}
	s.activeController = controller.Settings{}
	s.activeNativeDashReady = false
	s.activeWinBridge = false
	if runtime.GOOS != "windows" || !s.wantRunningAfterRecovery {
		s.activeSysProxy = false
		s.activeSysProxyTarget = ""
	}
	s.connectedSinceMs = 0
	s.activeWinBridgeEntries = nil
	s.broadcastStatus(s.commitStatusLocked())
}

func (s *Server) awaitEngineCleanup(done <-chan struct{}, warning string) {
	select {
	case <-s.stopCh:
		return
	case <-done:
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.coreCleanup != done {
		return
	}
	s.coreCleanup = nil
	s.state = model.StateStopped
	if s.lastError == warning {
		s.lastError = ""
	}
	s.broadcastStatus(s.commitStatusLocked())
}

func (s *Server) reloadCoreIfRunning() error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.coreCleanup != nil {
		return engine.ErrStopTimeout
	}
	if s.state != model.StateRunning {
		return nil
	}
	s.resetRecoveryCycleLocked()
	return s.startCoreLocked()
}

// applyStagedRuntimeMutation runs mutate on an isolated Store clone, pre-validates the
// resulting runtime config BEFORE touching disk or tearing down a live core, starts the
// new core from the staged view BEFORE committing to live storage (so a late OS-level start
// failure leaves live storage, concurrent commits, and settled traffic 100% untouched), and
// commits with optimistic revision checking and config-verified rebase on concurrent writes.
func (s *Server) applyStagedRuntimeMutation(
	reason string,
	mutate func(staged *store.Store) (needReload bool, err error),
) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.applyStagedRuntimeMutationLocked(reason, mutate)
}

func (s *Server) buildAndCheckStagedRuntimeLocked(
	reason string,
	staged *store.Store,
) (*config.RuntimeBuildOutput, uint64, bool, error) {
	settings := staged.Settings()
	isDirect := strings.EqualFold(settings.OutboundMode, "DIRECT")
	activeID := int64(-1)
	if !isDirect {
		prof, ok := staged.GetProfile(settings.SelectedProfileId)
		if !ok {
			if all := staged.Profiles(); len(all) > 0 {
				prof = all[0]
				ok = true
			}
		}
		if !ok {
			return nil, 0, false, fmt.Errorf("no proxy node selected for running core")
		}
		activeID = prof.ID
	}
	useWinBridge := runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !isDirect
	var (
		builtPathsSeq uint64
		builtDegraded bool
		coreSettings  = settings
	)
	if settings.TunEnabled && settings.PerAppEnabled && !useWinBridge && len(settings.TunAppBundles) > 0 {
		var installed []model.InstalledAppInfo
		installed, builtPathsSeq, builtDegraded = s.getInstalledAppsForCoreWithMeta()
		coreSettings = s.resolveTunPerAppWithInstalled(settings, installed)
	}
	if useWinBridge {
		coreSettings.PerAppEnabled = false
	}
	built, err := s.buildRuntimeFromStore(staged, activeID, coreSettings, settings.OverrideJson)
	if err != nil {
		return nil, 0, false, err
	}
	if err := s.validateProxyListener(built.ConfigJSON, settings); err != nil {
		return nil, 0, false, err
	}
	if err := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, settings.ExternalController, settings.TunEnabled); err != nil {
		return nil, 0, false, fmt.Errorf("%s validation failed: %w", reason, err)
	}
	return built, builtPathsSeq, builtDegraded, nil
}

func (s *Server) applyStagedRuntimeMutationLocked(
	reason string,
	mutate func(staged *store.Store) (needReload bool, err error),
) error {
	return s.applyMutationLocked(reason, false, mutate)
}

func (s *Server) applyMutationLocked(reason string, stopIfEmpty bool, mutate func(*store.Store) (bool, error)) error {
	apply := func(view *store.Store) (bool, error) {
		reload, err := mutate(view)
		if err != nil {
			return false, err
		}
		return reload, view.ValidateRemovals()
	}
	for attempt := 0; attempt < 3; attempt++ {
		staged, commit := s.store.PrepareSubscription()
		needReload, err := apply(staged)
		if err != nil {
			return err
		}

		if needReload && s.coreCleanup != nil {
			return engine.ErrStopTimeout
		}
		if stopIfEmpty && s.state == model.StateRunning && len(staged.Profiles()) == 0 && !strings.EqualFold(staged.Settings().OutboundMode, "DIRECT") {
			return s.commitLastRemovalLocked(commit)
		}
		if !needReload || s.state != model.StateRunning {
			if err := commit(); err != nil {
				if errors.Is(err, store.ErrStagedRevisionConflict) && attempt < 2 {
					continue
				}
				return err
			}
			return nil
		}

		built, builtPathsSeq, builtDegraded, err := s.buildAndCheckStagedRuntimeLocked(reason, staged)
		if err != nil {
			return err
		}

		// Start the candidate core from staged BEFORE committing to s.store so any late start
		// failure (e.g. OS port conflict) never requires full-store rollback and never discards
		// concurrent commits or traffic settled from the previous core.
		s.resetRecoveryCycleLocked()
		if startErr := s.startCoreWithOptionsLocked(built, startCoreOptions{
			allowControllerFallback: true,
			sourceStore:             staged,
			builtPathsSeq:           builtPathsSeq,
			hasBuiltPathsSeq:        true,
			builtAppsDegraded:       builtDegraded,
		}); startErr != nil {
			if model.IsMacRelease() && s.state == model.StateRunning && s.engine.IsRunning() {
				return startErr // rejected before touching the live session
			}
			restartErr := s.startCoreLocked()
			if restartErr != nil {
				return fmt.Errorf("reload after %s failed: %w (previous core restart failed: %v)", reason, startErr, restartErr)
			}
			return fmt.Errorf("reload after %s failed (restored previous core): %w", reason, startErr)
		}

		commitErr := commit()
		for rebase := 0; errors.Is(commitErr, store.ErrStagedRevisionConflict) && rebase < 3; rebase++ {
			freshStaged, freshCommit := s.store.PrepareSubscription()
			freshNeedReload, mErr := apply(freshStaged)
			if mErr != nil {
				commitErr = mErr
				break
			}
			if !freshNeedReload {
				// Mutation became a no-op on the latest store (e.g. target group became empty):
				// commit if needed and restore the live core to match the committed store.
				if err := freshCommit(); err != nil {
					commitErr = err
					if errors.Is(err, store.ErrStagedRevisionConflict) {
						continue
					}
					break
				}
				if restartErr := s.startCoreLocked(); restartErr != nil {
					return fmt.Errorf("restore core after %s conflict failed: %w", reason, restartErr)
				}
				return nil
			}
			freshBuilt, freshPathsSeq, freshDegraded, bErr := s.buildAndCheckStagedRuntimeLocked(reason, freshStaged)
			if bErr != nil {
				commitErr = bErr
				break
			}
			// Only restart the core if the concurrent write actually altered the compiled runtime
			// config or selections; harmless concurrent writes (e.g. duplicating an inactive routing
			// profile) reuse the already-running instance with zero extra restart.
			if freshBuilt.ConfigJSON != built.ConfigJSON ||
				freshBuilt.PrimaryTag != built.PrimaryTag ||
				!reflect.DeepEqual(freshBuilt.DesiredSelections, built.DesiredSelections) {
				s.resetRecoveryCycleLocked()
				if startErr := s.startCoreWithOptionsLocked(freshBuilt, startCoreOptions{
					allowControllerFallback: true,
					sourceStore:             freshStaged,
					builtPathsSeq:           freshPathsSeq,
					hasBuiltPathsSeq:        true,
					builtAppsDegraded:       freshDegraded,
				}); startErr != nil {
					commitErr = startErr
					break
				}
				built = freshBuilt
			}
			commitErr = freshCommit()
		}
		if commitErr != nil {
			if restartErr := s.startCoreLocked(); restartErr != nil {
				return fmt.Errorf("commit after %s failed: %w (previous core restore failed: %v)", reason, commitErr, restartErr)
			}
			return fmt.Errorf("commit after %s failed (restored previous core): %w", reason, commitErr)
		}
		return nil
	}
	return store.ErrStagedRevisionConflict
}

// validateAndReloadWithRollback checks the candidate before stopping the live core
// and restarts the previous configuration if the new one fails to start.
func (s *Server) validateAndReloadWithRollback(reason string, rollback func() error, previous []engine.RuleSetFileBackup) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.coreCleanup != nil {
		if rollback != nil {
			return errors.Join(engine.ErrStopTimeout, rollback())
		}
		return engine.ErrStopTimeout
	}
	if s.state != model.StateRunning {
		return nil
	}
	settings := s.store.Settings()
	isDirect := strings.EqualFold(settings.OutboundMode, "DIRECT")
	activeID := int64(-1)
	if !isDirect {
		prof, ok := s.store.GetProfile(settings.SelectedProfileId)
		if !ok {
			if all := s.store.Profiles(); len(all) > 0 {
				prof = all[0]
				ok = true
			}
		}
		if !ok {
			if rollback != nil {
				if rbErr := rollback(); rbErr != nil {
					return fmt.Errorf("no proxy node selected for running core (rollback failed: %v)", rbErr)
				}
			}
			return fmt.Errorf("no proxy node selected for running core")
		}
		activeID = prof.ID
	}
	useWinBridge := runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !isDirect
	coreSettings := s.resolveTunPerApp(settings)
	if useWinBridge {
		coreSettings.PerAppEnabled = false
	}
	built, err := s.buildActiveRuntimeWithOverrides(activeID, coreSettings, settings.OverrideJson)
	if err != nil {
		if rollback != nil {
			if rbErr := rollback(); rbErr != nil {
				return fmt.Errorf("%w (rollback failed: %v)", err, rbErr)
			}
		}
		return err
	}
	if len(previous) > 0 && !s.ruleSetsAffectRuntime(previous, built.ConfigJSON) {
		return nil
	}
	if err := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, settings.ExternalController, settings.TunEnabled); err != nil {
		if rollback != nil {
			if rbErr := rollback(); rbErr != nil {
				return fmt.Errorf("%s validation failed: %w (rollback failed: %v)", reason, err, rbErr)
			}
		}
		return fmt.Errorf("%s validation failed: %w", reason, err)
	}
	s.resetRecoveryCycleLocked()
	if startErr := s.startCoreLocked(); startErr != nil {
		var rbErr error
		if rollback != nil {
			rbErr = rollback()
		}
		if model.IsMacRelease() && s.state == model.StateRunning && s.engine.IsRunning() {
			return errors.Join(startErr, rbErr)
		}
		restartErr := s.startCoreLocked()
		switch {
		case rbErr != nil && restartErr != nil:
			return fmt.Errorf("reload after %s failed: %w (rollback failed: %v; core restore failed: %v)", reason, startErr, rbErr, restartErr)
		case rbErr != nil:
			return fmt.Errorf("reload after %s failed: %w (rollback failed: %v)", reason, startErr, rbErr)
		case restartErr != nil:
			return fmt.Errorf("reload after %s failed: %w (previous core restart failed: %v)", reason, startErr, restartErr)
		default:
			return fmt.Errorf("reload after %s failed (restored previous core): %w", reason, startErr)
		}
	}
	return nil
}

func (s *Server) validateAndReloadAfterRuleSetChange(rollback func() error, previous ...engine.RuleSetFileBackup) error {
	return s.validateAndReloadWithRollback("rule-set update", rollback, previous)
}

func (s *Server) findRulesReferencingRuleSet(tag string) []string {
	target := strings.ToLower(strings.TrimSpace(tag))
	if target == "" {
		return nil
	}
	var names []string
	for _, r := range s.store.Rules() {
		for _, tok := range config.SplitTokens(r.RuleSets) {
			if strings.EqualFold(strings.TrimSpace(tok), target) {
				label := strings.TrimSpace(r.Name)
				if label == "" {
					label = fmt.Sprintf("#%d", r.ID)
				}
				names = append(names, label)
				break
			}
		}
	}
	return names
}

func isAddrNotAvailableError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "cannot assign requested address") ||
		strings.Contains(msg, "can't assign requested address") ||
		strings.Contains(msg, "requested address is not valid") ||
		strings.Contains(msg, "addrnotavail")
}

// A different process may claim the port after we probe it. Keep the old
// listener settings and proxy available if the new controller cannot start.
func tagControllerBindError(err error, next controller.Settings) error {
	if err == nil {
		return nil
	}
	msg := strings.ToLower(err.Error())
	addrUnavailable := isAddrNotAvailableError(err)
	isBind := addrUnavailable ||
		strings.Contains(msg, "bind:") ||
		strings.Contains(msg, "address already in use") ||
		strings.Contains(msg, "only one usage of each socket address")
	if !isBind {
		return err
	}
	if next.Enabled && (strings.Contains(msg, strings.ToLower(next.Address())) ||
		strings.Contains(msg, "external controller") ||
		strings.Contains(msg, "clash")) {
		if addrUnavailable {
			return fmt.Errorf("controller_host_unavailable:clash:%s: %w", next.EffectiveHost(), err)
		}
		return fmt.Errorf("controller_port_busy:clash:%d: %w", next.Port, err)
	}
	if next.Native.Enabled && (strings.Contains(msg, strings.ToLower(next.Native.Address())) ||
		strings.Contains(msg, "service/api")) {
		if addrUnavailable {
			return fmt.Errorf("controller_host_unavailable:native:%s: %w", controller.DefaultHost, err)
		}
		return fmt.Errorf("controller_port_busy:native:%d: %w", next.Native.Port, err)
	}
	return err
}

func settingsFieldEqual(a, b reflect.Value) bool {
	if a.Kind() == reflect.Slice && b.Kind() == reflect.Slice && a.Len() == 0 && b.Len() == 0 {
		return true
	}
	if a.Kind() == reflect.Map && b.Kind() == reflect.Map && a.Len() == 0 && b.Len() == 0 {
		return true
	}
	return reflect.DeepEqual(a.Interface(), b.Interface())
}

func cloneReflectValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Slice:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		cp := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		reflect.Copy(cp, v)
		return cp
	case reflect.Map:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		cp := reflect.MakeMapWithSize(v.Type(), v.Len())
		iter := v.MapRange()
		for iter.Next() {
			cp.SetMapIndex(iter.Key(), iter.Value())
		}
		return cp
	default:
		return v
	}
}

func isServerOwnedSettingsField(jsonName string) bool {
	return jsonName == "syncLastAtMs" || jsonName == "syncLastDevice"
}

// projectAppSettingsFields builds a candidate AppSettings starting from base and copying ONLY
// the JSON-tagged fields listed in fields from incoming (never touching server-owned metadata
// such as syncLastAtMs/syncLastDevice), so stale full-settings snapshots cannot overwrite
// independent commits made prior to settings/update dispatch.
func projectAppSettingsFields(base, incoming model.AppSettings, fields []string) model.AppSettings {
	out := base
	if len(fields) == 0 {
		return out
	}
	wanted := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f != "" && !isServerOwnedSettingsField(f) {
			wanted[f] = struct{}{}
		}
	}
	if len(wanted) == 0 {
		return out
	}
	outVal := reflect.ValueOf(&out).Elem()
	inVal := reflect.ValueOf(incoming)
	t := outVal.Type()
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		tag := sf.Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if _, ok := wanted[name]; !ok {
			continue
		}
		if outVal.Field(i).CanSet() {
			outVal.Field(i).Set(cloneReflectValue(inVal.Field(i)))
		}
	}
	return out
}

// projectTailscaleFields overlays only the specified JSON sub-fields of TailscaleConfig
// onto base so a settings save that only edited hostname/controlUrl cannot resurrect an
// authKey or exitNode that was cleared concurrently by logout or exit-node switching.
func projectTailscaleFields(base, incoming model.TailscaleConfig, fields []string) model.TailscaleConfig {
	if len(fields) == 0 {
		return incoming
	}
	wanted := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			wanted[f] = struct{}{}
		}
	}
	out := base
	outVal := reflect.ValueOf(&out).Elem()
	inVal := reflect.ValueOf(incoming)
	t := outVal.Type()
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if _, ok := wanted[name]; !ok {
			continue
		}
		if outVal.Field(i).CanSet() {
			outVal.Field(i).Set(cloneReflectValue(inVal.Field(i)))
		}
	}
	return out
}

// applyAppSettingsDiff writes only fields where candidate differs from baseline onto current,
// so independent concurrent store commits (e.g. cloud sync metadata, profile selection, or
// Tailscale logout / exit-node switches) landing between snapshot read and store write are
// never overwritten.
func applyAppSettingsDiff(current *model.AppSettings, baseline, candidate model.AppSettings) {
	curVal := reflect.ValueOf(current).Elem()
	baseVal := reflect.ValueOf(baseline)
	candVal := reflect.ValueOf(candidate)
	tailscaleType := reflect.TypeOf(model.TailscaleConfig{})
	for i := 0; i < curVal.NumField(); i++ {
		cf := curVal.Field(i)
		if !cf.CanSet() {
			continue
		}
		bf := baseVal.Field(i)
		nf := candVal.Field(i)
		if settingsFieldEqual(bf, nf) {
			continue
		}
		if cf.Type() == tailscaleType {
			for j := 0; j < cf.NumField(); j++ {
				scf := cf.Field(j)
				if !scf.CanSet() {
					continue
				}
				sbf := bf.Field(j)
				snf := nf.Field(j)
				if settingsFieldEqual(sbf, snf) {
					continue
				}
				scf.Set(cloneReflectValue(snf))
			}
			continue
		}
		cf.Set(cloneReflectValue(nf))
	}
}

// rollbackAppSettingsFields reverts only fields modified by attempted (previous.F != attempted.F)
// whose stored value still equals attempted.F. Any untouched field or independent concurrent
// commit (e.g. SyncLastAtMs / SyncLastDevice / Tailscale logout) is preserved intact.
func rollbackAppSettingsFields(current *model.AppSettings, previous, attempted model.AppSettings) {
	curVal := reflect.ValueOf(current).Elem()
	prevVal := reflect.ValueOf(previous)
	attVal := reflect.ValueOf(attempted)
	tailscaleType := reflect.TypeOf(model.TailscaleConfig{})
	for i := 0; i < curVal.NumField(); i++ {
		cf := curVal.Field(i)
		if !cf.CanSet() {
			continue
		}
		pf := prevVal.Field(i)
		af := attVal.Field(i)
		if settingsFieldEqual(pf, af) {
			continue
		}
		if cf.Type() == tailscaleType {
			t := cf.Type()
			for j := 0; j < cf.NumField(); j++ {
				scf := cf.Field(j)
				if !scf.CanSet() {
					continue
				}
				spf := pf.Field(j)
				saf := af.Field(j)
				if settingsFieldEqual(spf, saf) {
					continue
				}
				fieldName := t.Field(j).Name
				// Never resurrect a cleared authKey or clobber runtime-managed exitNode on reload rollback.
				if fieldName == "ExitNode" {
					continue
				}
				if fieldName == "AuthKey" && strings.TrimSpace(scf.String()) == "" {
					continue
				}
				if settingsFieldEqual(scf, saf) {
					scf.Set(cloneReflectValue(spf))
				}
			}
			continue
		}
		if settingsFieldEqual(cf, af) {
			cf.Set(cloneReflectValue(pf))
		}
	}
}

func (s *Server) reloadControllers(previous, next controller.Settings) error {
	cur := s.store.Settings()
	prevAll := cur
	prevAll.ExternalController = previous
	nextAll := cur
	nextAll.ExternalController = next
	return s.reloadSettingsWithRollback(prevAll, nextAll)
}

func (s *Server) reloadSettingsWithRollback(previous, next model.AppSettings) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.coreCleanup != nil {
		_, err := s.store.UpdateSettings(func(st *model.AppSettings) {
			rollbackAppSettingsFields(st, previous, next)
		})
		return errors.Join(engine.ErrStopTimeout, err)
	}
	if s.state != model.StateRunning {
		return nil
	}
	if s.switchMacModeLocked(previous, next) {
		return nil
	}
	clashChanged := next.ExternalController.Enabled != previous.ExternalController.Enabled ||
		next.ExternalController.EffectiveHost() != previous.ExternalController.EffectiveHost() ||
		next.ExternalController.Port != previous.ExternalController.Port ||
		next.ExternalController.Secret != previous.ExternalController.Secret ||
		next.ExternalController.PanelURL != previous.ExternalController.PanelURL
	nativeChanged := next.ExternalController.Native != previous.ExternalController.Native
	// Keep any untouched controller that is already degraded in this session degraded across
	// unrelated setting reloads (e.g. Sniff, DNS, or enabling the other API), while still
	// strictly validating and rolling back any controller the user actively edited.
	keepClashDegraded := !clashChanged && previous.ExternalController.Enabled && !s.activeController.Enabled
	keepNativeDegraded := !nativeChanged && previous.ExternalController.Native.Enabled && !s.activeController.Native.Enabled
	preservedWarning := ""
	if keepClashDegraded || keepNativeDegraded {
		preservedWarning = s.lastError
	}
	// Preflight: build + validate the candidate BEFORE startCore tears
	// down the live engine. A settings switch that cannot build (e.g.
	// GLOBAL+TUN -> RULE while a default rule's rule-set was never
	// downloaded, which only RULE mode validates) must fail with the
	// previous core still running and proxied, not after TUN routes and
	// the listener are already gone with a direct-traffic window while
	// rollback restarts. Validation only: the start below rebuilds, so
	// per-app installed-app resolution stays on its existing path.
	if built, _, buildErr := s.buildCandidateRuntimeConfig(next, next.OverrideJson); buildErr != nil {
		_, restoreStoreErr := s.store.UpdateSettings(func(st *model.AppSettings) {
			rollbackAppSettingsFields(st, previous, next)
		})
		return errors.Join(buildErr, restoreStoreErr)
	} else if checkErr := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, next.ExternalController, next.TunEnabled); checkErr != nil {
		_, restoreStoreErr := s.store.UpdateSettings(func(st *model.AppSettings) {
			rollbackAppSettingsFields(st, previous, next)
		})
		return errors.Join(checkErr, restoreStoreErr)
	}
	s.resetRecoveryCycleLocked()
	startErr := s.startCoreWithOptionsLocked(nil, startCoreOptions{
		allowControllerFallback: false,
		keepClashDegraded:       keepClashDegraded,
		keepNativeDegraded:      keepNativeDegraded,
		preservedWarning:        preservedWarning,
	})
	if startErr == nil && model.IsMacRelease() && next.SystemProxyEnabled && !s.activeSysProxy && s.proxyRecoveryPending.Load() {
		// Roll back the edit, but keep serving until Stop can restore macOS.
		startErr = fmt.Errorf("%s%w", macRestoreFailed, errMacProxyPending)
	}
	if startErr == nil {
		return nil
	}
	taggedErr := tagControllerBindError(startErr, next.ExternalController)
	_, restoreStoreErr := s.store.UpdateSettings(func(st *model.AppSettings) {
		rollbackAppSettingsFields(st, previous, next)
	})
	if restoreStoreErr != nil {
		return errors.Join(taggedErr, restoreStoreErr)
	}
	if model.IsMacRelease() && s.state == model.StateRunning && s.engine.IsRunning() {
		return taggedErr
	}
	return errors.Join(taggedErr, s.startCoreLocked())
}

func (s *Server) buildCandidateRuntimeConfig(settings model.AppSettings, overrideJson string) (*config.RuntimeBuildOutput, bool, error) {
	return s.buildCandidateFromStore(s.store, settings, overrideJson)
}

func (s *Server) buildCandidateFromStore(source *store.Store, settings model.AppSettings, overrideJson string) (*config.RuntimeBuildOutput, bool, error) {
	isDirect := strings.EqualFold(settings.OutboundMode, "DIRECT")
	activeID := int64(-1)
	if !isDirect {
		if prof, ok := source.GetProfile(settings.SelectedProfileId); ok {
			activeID = prof.ID
		} else if all := source.Profiles(); len(all) > 0 {
			activeID = all[0].ID
		} else {
			return nil, false, fmt.Errorf("no proxy node selected")
		}
	}
	eff := s.resolveTunPerApp(settings)
	if runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !isDirect {
		eff.PerAppEnabled = false
	}
	built, err := s.buildRuntimeFromStore(source, activeID, eff, overrideJson)
	return built, true, err
}

func checkRawOverrideAgainstController(overrideJson string, external controller.Settings) error {
	trimmed := strings.TrimSpace(overrideJson)
	if trimmed == "" {
		return nil
	}
	var wrapper struct {
		Enabled        bool   `json:"enabled"`
		JSONMergePatch string `json:"jsonMergePatch"`
	}
	if err := json.Unmarshal([]byte(trimmed), &wrapper); err != nil {
		return fmt.Errorf("invalid override JSON: %w", err)
	}
	if !wrapper.Enabled || strings.TrimSpace(wrapper.JSONMergePatch) == "" {
		return nil
	}
	return controller.CheckEffectiveConflicts(wrapper.JSONMergePatch, external)
}

// reloadCoreIfRunningIfChanged rebuilds the effective runtime config without stopping the live core;
// if the compiled sing-box JSON and system/bridge modes are identical, active connections remain
// completely untouched. When the effective config did change, it validates the candidate config first
// so a broken candidate never tears down a healthy running core.
func (s *Server) reloadCoreIfRunningIfChanged() (bool, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.reloadCoreIfRunningIfChangedLocked()
}

func (s *Server) reloadCoreIfRunningIfChangedLocked() (bool, error) {
	if s.coreCleanup != nil {
		return false, engine.ErrStopTimeout
	}
	if s.state != model.StateRunning {
		return false, nil
	}

	settings := s.store.Settings()
	isDirect := strings.EqualFold(settings.OutboundMode, "DIRECT")
	var prof model.ProxyProfile
	var hasProf bool
	if !isDirect {
		prof, hasProf = s.store.GetProfile(settings.SelectedProfileId)
		if !hasProf {
			all := s.store.Profiles()
			if len(all) > 0 {
				prof = all[0]
				hasProf = true
				_, _ = s.store.UpdateSettings(func(st *model.AppSettings) {
					st.SelectedProfileId = prof.ID
					st.SelectedGroupId = prof.GroupID
				})
				settings = s.store.Settings()
			}
		}
		if !hasProf {
			return false, fmt.Errorf("no proxy node selected for running core")
		}
	}

	useWinBridge := runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !isDirect
	coreSettings := s.resolveTunPerApp(settings)
	if useWinBridge {
		coreSettings.PerAppEnabled = false
	}
	activeID := int64(-1)
	if !isDirect {
		activeID = prof.ID
	}
	built, err := s.buildActiveRuntimeWithOverrides(activeID, coreSettings, settings.OverrideJson)
	if err != nil {
		return false, err
	}

	if s.activeConfigJSON != "" &&
		built.ConfigJSON == s.activeConfigJSON &&
		reflect.DeepEqual(runtimeProfiles(s.store, built, activeID, settings.ExternalController.Enabled), s.activeProfiles) &&
		settings.ExternalController == s.activeController &&
		useWinBridge == s.activeWinBridge &&
		settings.SystemProxyEnabled == s.activeSysProxy {
		s.engine.SetPrimaryTag(built.PrimaryTag)
		if len(built.DesiredSelections) > 0 {
			s.engine.ApplySelections(built.DesiredSelections)
		}
		if isDirect {
			s.activeProfileID = -1
			s.activeProfile = "Direct"
		} else {
			s.activeProfileID = prof.ID
			s.activeProfile = prof.Name
		}
		return false, nil
	}

	if err := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, settings.ExternalController, settings.TunEnabled); err != nil {
		return false, fmt.Errorf("updated config validation failed: %w", err)
	}
	if err := s.startCoreLocked(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Server) applyPolicyTemplate(language string, revision *uint64) (result error) {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	s.opMu.Lock()
	defer s.opMu.Unlock()

	if language == "" {
		language = s.store.Settings().Language
	}
	view, commit := s.store.PrepareDefaultPolicyGroups(language)
	if revision != nil && *revision != view.StageRevision() {
		return store.ErrStagedRevisionConflict
	}
	defer func() {
		if result == nil {
			s.undo = view.UndoFor("policies")
		}
	}()
	candidate := view.Settings()
	if !s.engine.IsRunning() {
		built, hasNodeOrDirect, err := s.buildCandidateFromStore(view, candidate, candidate.OverrideJson)
		if err != nil {
			if hasNodeOrDirect {
				return err
			}
			if err := checkRawOverrideAgainstController(candidate.OverrideJson, candidate.ExternalController); err != nil {
				return err
			}
		} else if err := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, candidate.ExternalController, candidate.TunEnabled); err != nil {
			return err
		}
		return commit()
	}

	built, builtPathsSeq, builtDegraded, err := s.buildAndCheckStagedRuntimeLocked("policy template", view)
	if err != nil {
		return err
	}

	s.resetRecoveryCycleLocked()
	err = s.startCoreWithOptionsLocked(built, startCoreOptions{
		allowControllerFallback: true,
		sourceStore:             view,
		builtPathsSeq:           builtPathsSeq,
		hasBuiltPathsSeq:        true,
		builtAppsDegraded:       builtDegraded,
	})
	if err == nil {
		err = commit()
	}
	if err != nil {
		// The live store still holds the previous groups, selections and rule targets.
		return errors.Join(err, s.startCoreLocked())
	}
	return nil
}

func (s *Server) dispatch(method string, rawParams json.RawMessage) (any, error) {
	return s.dispatchWithContext(context.Background(), method, rawParams)
}

func (s *Server) dispatchWithContext(probeCtx context.Context, method string, rawParams json.RawMessage) (any, error) {
	// Keep backups, downloads, metadata and rollback serialized without
	// holding the runtime lock across a network request.
	switch method {
	case "ruleset/list", "ruleset/save", "ruleset/update", "ruleset/delete", "ruleset/updateAll", "backup/export", "backup/import", "backup/preview", "sync/pull":
		s.ruleSetMu.Lock()
		defer s.ruleSetMu.Unlock()
	}
	if runtime.GOOS == "darwin" {
		switch method {
		case "backup/export", "backup/preview", "backup/import":
			return s.macBackupRPC(method, rawParams)
		case "sync/inspect", "sync/pull":
			return s.macRemoteBackupRPC(method, rawParams)
		case "sync/test", "sync/push":
			return s.macSyncWriteRPC(method, rawParams)
		}
	}
	switch method {
	case "ping":
		return map[string]any{"pong": true, "version": engine.Version()}, nil

	case "state/get":
		return s.stateSnapshot(), nil

	case "localPort/check", "localPort/suggest", "localPort/tools", "localPort/forgetTool":
		return s.localPortRPC(method, rawParams)

	case "core/start":
		if err := s.startCoreAt(s.macStopEpoch.Load(), rawParams); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "core/stop":
		if err := s.stopCore(); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "core/reload":
		if err := s.reloadCoreIfRunning(); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "core/resetNetwork":
		s.engine.ResetNetwork()
		return map[string]any{"ok": true}, nil

	case "core/powerEvent":
		var p struct {
			Event  string `json:"event"`
			Source string `json:"source"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		s.HandlePowerEvent(p.Event, p.Source)
		return map[string]any{"ok": true}, nil

	case "core/checkConfig":
		var p struct {
			ConfigJson string `json:"configJson"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := s.engine.CheckConfig(p.ConfigJson); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil

	case "core/previewConfig":
		var p struct {
			OverrideJson *string `json:"overrideJson"`
		}
		_ = json.Unmarshal(rawParams, &p)
		settings := s.store.Settings()
		ovJson := settings.OverrideJson
		if p.OverrideJson != nil {
			ovJson = *p.OverrideJson
		}
		previewSettings := settings
		previewSettings.Tailscale.AuthKey = ""
		built, _, err := s.buildCandidateRuntimeConfig(previewSettings, ovJson)
		if err != nil {
			return map[string]any{"configJson": "", "valid": false, "error": err.Error()}, nil
		}
		checkErr := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, settings.ExternalController, settings.TunEnabled)
		errMsg := ""
		if checkErr != nil {
			errMsg = checkErr.Error()
		}
		return map[string]any{
			"configJson": built.ConfigJSON,
			"valid":      checkErr == nil,
			"error":      errMsg,
			"warnings":   built.Warnings,
		}, nil

	case "settings/update":
		var p struct {
			Settings        model.AppSettings `json:"settings"`
			Fields          []string          `json:"fields,omitempty"`
			TailscaleFields []string          `json:"tailscaleFields,omitempty"`
			ReloadIfRun     bool              `json:"reloadIfRunning"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		s.settingsMu.Lock()
		defer s.settingsMu.Unlock()

		s.opMu.Lock()
		cleaning := s.coreCleanup != nil
		s.opMu.Unlock()
		if cleaning {
			return nil, engine.ErrStopTimeout
		}
		prev := s.store.Settings()
		// Older windows send a single-field proxy-off edit from the recovery
		// card or tray. Finish an outstanding full Stop before saving anything.
		// settingsMu prevents a fresh start between this check and stopCore.
		if model.IsMacRelease() && prev.SystemProxyEnabled && !p.Settings.SystemProxyEnabled &&
			len(p.Fields) == 1 && p.Fields[0] == "systemProxyEnabled" && len(p.TailscaleFields) == 0 {
			s.opMu.Lock()
			deferred := s.macStopDeferred
			s.opMu.Unlock()
			if deferred {
				if err := s.stopCore(); err != nil {
					return nil, err
				}
				return s.stateSnapshot(), nil
			}
		}
		var candidate model.AppSettings
		if len(p.Fields) > 0 {
			candidate = projectAppSettingsFields(prev, p.Settings, p.Fields)
		} else {
			candidate = p.Settings
			// Server-owned sync metadata is updated exclusively by cloud sync, never by stale snapshots.
			candidate.SyncLastAtMs = prev.SyncLastAtMs
			candidate.SyncLastDevice = prev.SyncLastDevice
			// Legacy and stale snapshots must never opt this Mac into plaintext
			// node DNS or change app attribution. Require an explicit field edit.
			if runtime.GOOS == "darwin" {
				candidate.LowOverheadMode = prev.LowOverheadMode
				candidate.CampusBootstrapEnabled = prev.CampusBootstrapEnabled
			}
		}
		if runtime.GOOS == "darwin" {
			if err := protectMacSyncSettings(prev, &candidate, p.Fields); err != nil {
				return nil, err
			}
		}
		if err := validateDNSEdit(prev, &candidate, p.Fields, rawParams); err != nil {
			return nil, err
		}
		if len(p.TailscaleFields) > 0 {
			candidate.Tailscale = projectTailscaleFields(prev.Tailscale, p.Settings.Tailscale, p.TailscaleFields)
		}
		// Ignore repeated button / tray events even from an older renderer.
		if runtime.GOOS == "darwin" && len(p.Fields) == 1 && p.Fields[0] == "outboundMode" && len(p.TailscaleFields) == 0 && candidate.OutboundMode == prev.OutboundMode {
			return s.stateSnapshot(), nil
		}
		external := candidate.ExternalController
		if external == (controller.Settings{}) {
			// Settings posted by an older desktop build omit this field.
			external = prev.ExternalController
		} else if external.Native == (controller.NativeSettings{}) {
			// Older clients know only the flat Clash API settings.
			external.Native = prev.ExternalController.Native
		}
		if normHost, err := controller.NormalizeHost(external.Host); err == nil {
			external.Host = normHost
		}
		// Suppression is daemon-owned. An unrelated edit (including an old
		// client's snapshot without these fields) must not resurrect a
		// listener disabled during local settings migration. Successfully
		// enabling the managed endpoint clears its own suppression.
		external.SuppressCustom = prev.ExternalController.SuppressCustom && !external.Enabled
		external.Native.SuppressCustom = prev.ExternalController.Native.SuppressCustom &&
			!external.Native.Enabled && external.Native.Port == prev.ExternalController.Native.Port
		candidate.ExternalController = external
		if policy := model.DesktopNetwork(); policy != nil {
			// Reject the entire edit before probing sockets or saving any fields.
			if err := policy.Validate(candidate); err != nil {
				return nil, err
			}
			if candidate.TunEnabled != prev.TunEnabled || candidate.SystemProxyEnabled != prev.SystemProxyEnabled {
				if err := s.authorizeMacMode(candidate); err != nil {
					return nil, err
				}
			}
			if candidate.MixedPort < 1024 || candidate.MixedPort > 65535 {
				return nil, errInvalidMixedPort
			}
			if err := model.CheckLabController(external); err != nil {
				return nil, err
			}
		}
		if err := external.Validate(candidate.MixedPort); err != nil {
			return nil, err
		}
		candidate.Tailscale = config.NormalizeTailscaleConfig(candidate.Tailscale)
		if candidate.Tailscale.Enabled {
			if err := config.ValidateTailscaleConfig(candidate.Tailscale); err != nil {
				return nil, err
			}
		}
		// Keep TUN and WinDivert non-TUN bridge mutually exclusive before validating candidate config.
		if !prev.WinBridgeEnabled && candidate.WinBridgeEnabled {
			candidate.TunEnabled = false
		} else if !prev.TunEnabled && candidate.TunEnabled {
			candidate.WinBridgeEnabled = false
		}
		// Persist independent Bypass vs Proxy-Only TUN per-app lists across mode switches.
		candidate.PerAppDualInit = true
		if candidate.PerAppBypassMode != prev.PerAppBypassMode {
			// Save previous active lists back into previous mode's slots.
			if prev.PerAppBypassMode {
				candidate.PerAppBypassEntries = append([]model.PerAppEntry(nil), prev.PerAppEntries...)
				candidate.TunBypassBundles = append([]string(nil), prev.TunAppBundles...)
			} else {
				candidate.PerAppProxyEntries = append([]model.PerAppEntry(nil), prev.PerAppEntries...)
				candidate.TunProxyBundles = append([]string(nil), prev.TunAppBundles...)
			}
			// Load target mode's persisted lists unless caller explicitly overwrote them.
			explicitEntries := false
			explicitBundles := false
			for _, f := range p.Fields {
				if f == "perAppEntries" {
					explicitEntries = true
				} else if f == "tunAppBundles" {
					explicitBundles = true
				}
			}
			if !explicitEntries {
				if candidate.PerAppBypassMode {
					candidate.PerAppEntries = append([]model.PerAppEntry(nil), candidate.PerAppBypassEntries...)
				} else {
					candidate.PerAppEntries = append([]model.PerAppEntry(nil), candidate.PerAppProxyEntries...)
				}
			} else {
				if candidate.PerAppBypassMode {
					candidate.PerAppBypassEntries = append([]model.PerAppEntry(nil), candidate.PerAppEntries...)
				} else {
					candidate.PerAppProxyEntries = append([]model.PerAppEntry(nil), candidate.PerAppEntries...)
				}
			}
			if !explicitBundles {
				if candidate.PerAppBypassMode {
					candidate.TunAppBundles = append([]string(nil), candidate.TunBypassBundles...)
				} else {
					candidate.TunAppBundles = append([]string(nil), candidate.TunProxyBundles...)
				}
			} else {
				if candidate.PerAppBypassMode {
					candidate.TunBypassBundles = append([]string(nil), candidate.TunAppBundles...)
				} else {
					candidate.TunProxyBundles = append([]string(nil), candidate.TunAppBundles...)
				}
			}
		} else {
			if candidate.PerAppBypassMode {
				candidate.PerAppBypassEntries = append([]model.PerAppEntry(nil), candidate.PerAppEntries...)
				candidate.TunBypassBundles = append([]string(nil), candidate.TunAppBundles...)
			} else {
				candidate.PerAppProxyEntries = append([]model.PerAppEntry(nil), candidate.PerAppEntries...)
				candidate.TunProxyBundles = append([]string(nil), candidate.TunAppBundles...)
			}
		}

		if err := validateMacPerAppChange(prev, candidate); err != nil {
			return nil, err
		}
		ctrlChanged := external != prev.ExternalController
		clashChanged := external.Enabled != prev.ExternalController.Enabled ||
			external.EffectiveHost() != prev.ExternalController.EffectiveHost() ||
			external.Port != prev.ExternalController.Port ||
			external.Secret != prev.ExternalController.Secret ||
			external.PanelURL != prev.ExternalController.PanelURL
		nativeChanged := external.Native != prev.ExternalController.Native
		overrideOrPolicyChanged := candidate.OverrideJson != prev.OverrideJson ||
			candidate.PolicyGroupsEnabled != prev.PolicyGroupsEnabled
		localOptionsChanged := candidate.LowOverheadMode != prev.LowOverheadMode ||
			candidate.CampusBootstrapEnabled != prev.CampusBootstrapEnabled
		runtimeRelevantChange := ctrlChanged || localOptionsChanged ||
			overrideOrPolicyChanged ||
			candidate.Tailscale != prev.Tailscale ||
			candidate.MixedPort != prev.MixedPort ||
			candidate.AllowLan != prev.AllowLan ||
			candidate.OutboundMode != prev.OutboundMode ||
			candidate.SelectedProfileId != prev.SelectedProfileId ||
			candidate.SelectedGroupId != prev.SelectedGroupId ||
			candidate.TunEnabled != prev.TunEnabled ||
			candidate.WinBridgeEnabled != prev.WinBridgeEnabled

		perAppChanged := candidate.TunEnabled && (candidate.PerAppEnabled != prev.PerAppEnabled ||
			candidate.PerAppEnabled && (candidate.PerAppBypassMode != prev.PerAppBypassMode ||
				!slices.Equal(candidate.PerAppEntries, prev.PerAppEntries) ||
				!slices.Equal(candidate.TunAppBundles, prev.TunAppBundles)))
		if ctrlChanged || localOptionsChanged || perAppChanged || (runtime.GOOS == "darwin" && candidate.MixedPort != prev.MixedPort) ||
			(model.IsMacRelease() && (candidate.OutboundMode != prev.OutboundMode || candidate.TunEnabled != prev.TunEnabled || (candidate.SystemProxyEnabled && runtimeRelevantChange))) {
			p.ReloadIfRun = true
		}

		s.opMu.Lock()
		isRunning := s.engine.IsRunning()
		runningCfg := ""
		activeCtrl := controller.Settings{}
		if isRunning {
			runningCfg = s.activeConfigJSON
			activeCtrl = s.activeController
		}
		s.opMu.Unlock()

		if runtimeRelevantChange {
			built, hasNodeOrDirect, buildErr := s.buildCandidateRuntimeConfig(candidate, candidate.OverrideJson)
			if buildErr != nil {
				// Keep a healthy Direct session when no proxy profile exists.
				if hasNodeOrDirect || (model.IsMacRelease() && isRunning && prev.OutboundMode != candidate.OutboundMode) {
					return nil, buildErr
				}
				if candidate.PolicyGroupsEnabled {
					if err := checkRawOverrideAgainstController(candidate.OverrideJson, external); err != nil {
						return nil, err
					}
				}
			} else if err := s.validateProxyListener(built.ConfigJSON, candidate); err != nil {
				return nil, err
			} else if err := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, external, candidate.TunEnabled); err != nil {
				return nil, err
			}
		}

		if ctrlChanged || overrideOrPolicyChanged || (isRunning && p.ReloadIfRun && (external.Enabled || external.Native.Enabled)) {
			clashDegraded := isRunning && prev.ExternalController.Enabled && !activeCtrl.Enabled
			nativeDegraded := isRunning && prev.ExternalController.Native.Enabled && !activeCtrl.Native.Enabled
			type targetPort struct {
				kind     string
				isNative bool
				host     string
				port     int
				addr     string
				changed  bool
				degraded bool
			}
			var targets []targetPort
			if external.Enabled {
				targets = append(targets, targetPort{
					kind:     "clash",
					isNative: false,
					host:     external.EffectiveHost(),
					port:     external.Port,
					addr:     external.Address(),
					changed:  clashChanged,
					degraded: clashDegraded,
				})
			}
			if external.Native.Enabled {
				targets = append(targets, targetPort{
					kind:     "native",
					isNative: true,
					host:     controller.DefaultHost,
					port:     external.Native.Port,
					addr:     external.Native.Address(),
					changed:  nativeChanged,
					degraded: nativeDegraded,
				})
			}
			for _, t := range targets {
				if isRunning {
					if !t.changed && t.degraded {
						continue
					}
					if controller.IsTCPPortHeldByRunningCore(runningCfg, activeCtrl, t.host, t.port) {
						continue
					}
					if !t.changed && !p.ReloadIfRun {
						continue
					}
				} else {
					// A stopped core owns zero sockets; never claim a saved port as held.
					if !t.changed && !overrideOrPolicyChanged {
						continue
					}
				}
				listener, err := net.Listen(controller.ProbeNetwork(t.host), t.addr)
				if err != nil {
					if isAddrNotAvailableError(err) {
						return nil, fmt.Errorf("controller_host_unavailable:%s:%s: external controller: %w", t.kind, t.host, err)
					}
					return nil, fmt.Errorf("controller_port_busy:%s:%d: external controller: %w", t.kind, t.port, err)
				}
				_ = listener.Close()
			}
		}

		if err := s.preflightLocalPort(prev, candidate); err != nil {
			return nil, err
		}
		updated, err := s.store.UpdateSettings(func(st *model.AppSettings) {
			applyAppSettingsDiff(st, prev, candidate)
		})
		if err != nil {
			return nil, err
		}
		// Serialize the running check and live switch with core shutdown.
		if !p.ReloadIfRun && prev.SystemProxyEnabled != updated.SystemProxyEnabled {
			s.opMu.Lock()
			running := s.engine.IsRunning()
			if s.coreCleanup != nil {
				err = engine.ErrStopTimeout
			} else if s.macStopDeferred {
				// A full Stop failed while this edit was being prepared. Roll
				// back the preference and leave recovery to the Stop path.
				err = errMacProxyPending
			} else if running && s.manageSysProxyInCore() {
				if updated.SystemProxyEnabled {
					err = s.enableProxy(s.store, updated, s.activeConfigJSON)
				} else {
					err = s.disableProxy()
				}
			}
			if err != nil {
				if s.coreCleanup == nil {
					if model.IsMacRelease() && !updated.SystemProxyEnabled {
						err = fmt.Errorf("%s%w", macRestoreFailed, err)
					}
					s.lastError = err.Error()
				}
				_, rollbackErr := s.store.UpdateSettings(func(st *model.AppSettings) {
					st.SystemProxyEnabled = prev.SystemProxyEnabled
				})
				err = errors.Join(err, rollbackErr)
			} else if running {
				s.activeSysProxy = updated.SystemProxyEnabled
				if updated.SystemProxyEnabled && updated.MixedPort > 0 {
					s.activeSysProxyTarget = fmt.Sprintf("127.0.0.1:%d", updated.MixedPort)
				} else {
					s.activeSysProxyTarget = ""
				}
			}
			st := s.commitStatusLocked()
			s.opMu.Unlock()
			s.broadcastStatus(st)
			if err != nil {
				return s.stateSnapshot(), err
			}
		}
		if p.ReloadIfRun && s.engine.IsRunning() {
			if err := s.reloadSettingsWithRollback(prev, candidate); err != nil {
				return s.stateSnapshot(), err
			}
		}
		if prev.MixedPort != updated.MixedPort {
			if runtime.GOOS == "darwin" {
				// settingsMu also serializes explicit tool binding. Never race a newer port.
				s.opMu.Lock()
				syncErr := s.resyncLocalToolsLocked(updated.MixedPort)
				s.opMu.Unlock()
				if syncErr != nil {
					s.logDiagnostic(3, "local tool sync skipped after port change")
					snap := s.stateSnapshot()
					snap.ToolSyncWarning = true
					return snap, nil
				}
			} else {
				go s.resyncLocalToolsLocked(updated.MixedPort)
			}
		}
		return s.stateSnapshot(), nil

	case "profile/select":
		var p struct {
			ProfileID int64 `json:"profileId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}

		// Evaluate active subscription, fast-path eligibility, and staged reload under a SINGLE
		// opMu acquisition so overlapping switch requests never make stale same-group decisions.
		s.opMu.Lock()
		curSettings := s.store.Settings()
		if strings.EqualFold(curSettings.OutboundMode, "DIRECT") {
			s.opMu.Unlock()
			return s.stateSnapshot(), nil
		}
		prof, ok := s.store.GetProfile(p.ProfileID)
		if !ok {
			s.opMu.Unlock()
			return nil, fmt.Errorf("profile not found")
		}
		if runtime.GOOS == "darwin" && !curSettings.PolicyGroupsEnabled &&
			curSettings.SelectedProfileId == prof.ID && curSettings.SelectedGroupId == prof.GroupID &&
			(s.state == model.StateStopped || (s.state == model.StateRunning && s.activeProfileID == prof.ID && s.engine.IsRunning())) {
			s.opMu.Unlock()
			return s.stateSnapshot(), nil
		}
		prevGroupID := s.activeRoutingGroupID(curSettings)
		if s.state == model.StateRunning && s.engine.IsRunning() && prof.GroupID == prevGroupID && curSettings.PolicyGroupsEnabled {
			effectivePGs, _ := s.store.EffectivePolicyGroupsForSub(prof.GroupID)
			if primary := findPrimarySelector(effectivePGs, s.engine.PrimaryTag()); primary != nil {
				nodeTag := topology.NodeTag(prof.ID)
				if liveGroupHasMember(s.engine.OutboundGroups(), primary.Tag, nodeTag) {
					prevSettings := s.store.Settings()
					if saveErr := s.store.SelectProfileAndPolicySelection(
						prof.ID,
						prof.GroupID,
						primary.Tag,
						fmt.Sprintf("node:%d", prof.ID),
						primary.OriginGroupId,
					); saveErr != nil {
						s.opMu.Unlock()
						snap := s.stateSnapshot()
						s.broadcast("event/stateSync", snap)
						return snap, saveErr
					}
					if selErr := s.engine.SelectOutbound(primary.Tag, nodeTag); selErr != nil {
						_ = s.store.RestorePolicySelection(*primary, &prevSettings)
						s.opMu.Unlock()
						snap := s.stateSnapshot()
						s.broadcast("event/stateSync", snap)
						return snap, selErr
					}
					s.activeProfileID = prof.ID
					s.activeProfile = prof.Name
					s.opMu.Unlock()
					snap := s.stateSnapshot()
					s.broadcast("event/stateSync", snap)
					return snap, nil
				}
			}
		}

		switchErr := s.applyStagedRuntimeMutationLocked("node switch", func(staged *store.Store) (bool, error) {
			target, exists := staged.GetProfile(p.ProfileID)
			if !exists {
				return false, fmt.Errorf("profile not found")
			}
			if _, err := staged.UpdateSettings(func(st *model.AppSettings) {
				st.SelectedProfileId = target.ID
				st.SelectedGroupId = target.GroupID
				if st.LastProfileByGroup == nil {
					st.LastProfileByGroup = map[int64]int64{}
				}
				st.LastProfileByGroup[target.GroupID] = target.ID
			}); err != nil {
				return false, err
			}
			// Keep the compiled primary selector aligned with the explicitly chosen node across reloads
			// (rejecting selection when the primary selector explicitly filters out target).
			if err := syncPrimarySelectorToNode(staged, target, true); err != nil {
				return false, err
			}
			return true, nil
		})
		s.opMu.Unlock()
		if switchErr != nil {
			snap := s.stateSnapshot()
			s.broadcast("event/stateSync", snap)
			return snap, switchErr
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "group/activate":
		var p struct {
			GroupID int64 `json:"groupId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if strings.EqualFold(s.store.Settings().OutboundMode, "DIRECT") {
			return map[string]any{"ok": false, "directMode": true, "state": s.stateSnapshot()}, nil
		}
		var chosen model.ProxyProfile
		var outboundChanged, found bool
		if err := s.applyStagedRuntimeMutation("group activation", func(staged *store.Store) (bool, error) {
			var err error
			chosen, outboundChanged, found, err = staged.ActivateGroup(p.GroupID)
			if err != nil {
				return false, err
			}
			if !found {
				return false, nil
			}
			if outboundChanged {
				if err := syncPrimarySelectorToNode(staged, chosen, false); err != nil {
					return false, err
				}
			}
			return outboundChanged, nil
		}); err != nil {
			snap := s.stateSnapshot()
			s.broadcast("event/stateSync", snap)
			return map[string]any{"ok": false, "profile": chosen, "outboundChanged": false, "state": snap}, err
		}
		if !found {
			return map[string]any{"ok": false, "empty": true, "state": s.stateSnapshot()}, nil
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{"ok": true, "profile": chosen, "outboundChanged": outboundChanged, "state": snap}, nil

	case "profile/save":
		var p model.ProxyProfile
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		// Validate advanced WireGuard profiles even while disconnected. The
		// editor exposes only the primary peer, but saves the entire tunnel.
		if p.Config.Protocol == model.ProtocolWireGuard && (len(p.Config.WgAdditionalPeers) > 0 || len(p.Config.WgAllowedIPs) > 0) {
			probe, err := config.BuildUrlTestConfig(p.Config, model.AppSettings{})
			if err != nil || s.engine.CheckConfig(probe) != nil {
				return nil, fmt.Errorf("invalid WireGuard peer configuration")
			}
		}
		var saved model.ProxyProfile
		if err := s.applyStagedRuntimeMutation("profile save", func(staged *store.Store) (bool, error) {
			input := p
			if input.ID <= 0 {
				dest, err := staged.ManualTarget(input.GroupID, "")
				if err != nil {
					return false, err
				}
				input.GroupID = dest
			}
			candidate, err := staged.SaveProfile(input)
			if err != nil {
				return false, err
			}
			st := staged.Settings()
			// Check against the same revision that will be committed, including
			// each retry if a simultaneous mode change invalidates the draft.
			if err := s.validateCustomProfile(candidate, st); err != nil {
				return false, err
			}
			saved = candidate
			if st.PolicyGroupsEnabled && len(staged.Profiles()) > 0 {
				strict := s.state == model.StateRunning && s.engine.IsRunning()
				if err := s.repairDanglingSelectorsForGroup(staged, s.activeRoutingGroupIDFromStore(staged, st), nil, strict); err != nil {
					return false, err
				}
			}
			return st.SelectedProfileId == saved.ID || st.PolicyGroupsEnabled, nil
		}); err != nil {
			snap := s.stateSnapshot()
			s.broadcast("event/stateSync", snap)
			return map[string]any{"profile": saved, "state": snap}, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{"profile": saved, "state": snap}, nil

	case "profile/delete":
		var p struct {
			ProfileID int64 `json:"profileId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		s.opMu.Lock()
		curSt := s.store.Settings()
		wasActive := curSt.SelectedProfileId == p.ProfileID || s.activeProfileID == p.ProfileID
		delErr := s.applyMutationLocked("profile delete", true, func(staged *store.Store) (bool, error) {
			if err := staged.DeleteProfile(p.ProfileID); err != nil {
				return false, err
			}
			if len(staged.Profiles()) == 0 {
				return false, nil
			}
			if err := s.repairPolicySelections(staged, 0, nil); err != nil {
				return false, err
			}
			return wasActive || staged.Settings().PolicyGroupsEnabled, nil
		})
		s.opMu.Unlock()
		if delErr != nil {
			return nil, delErr
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "profiles/clearLatencies":
		groupID, err := s.parseScopedGroupParam(rawParams)
		if err != nil {
			return nil, err
		}
		if err := s.store.ClearGroupLatencies(groupID); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "profiles/resetTraffic":
		if len(rawParams) > 0 {
			var params map[string]json.RawMessage
			if err := json.Unmarshal(rawParams, &params); err != nil || params == nil || len(params) != 0 {
				return nil, errors.New("unexpected profile traffic reset scope")
			}
		}
		if err := s.resetTrafficAll(false, true); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "traffic/stats":
		var p struct {
			Range string `json:"range"`
		}
		_ = json.Unmarshal(rawParams, &p)
		now := time.Now()
		if s.traffic != nil {
			_ = s.settleTrafficSnapshot(now, true, true)
			return s.traffic.Query(p.Range, now), nil
		}
		return model.TrafficStatsResponse{Range: "day"}, nil

	case "traffic/reset":
		// Older clients send {} for history only. A malformed or unknown scope
		// must never turn into a successful destructive default.
		var params map[string]*bool
		if err := json.Unmarshal(rawParams, &params); err != nil || params == nil || len(params) > 1 ||
			(len(params) == 1 && params["includeProfiles"] == nil) {
			return nil, errors.New("invalid traffic reset scope")
		}
		include := params["includeProfiles"]
		if err := s.resetTrafficAll(true, include != nil && *include); err != nil {
			return nil, err
		}
		if s.traffic != nil {
			return s.traffic.Query("day", time.Now()), nil
		}
		return model.TrafficStatsResponse{Range: "day"}, nil

	case "tailscale/status":
		if s.engine == nil {
			return model.TailscaleStatusSnapshot{Peers: []model.TailscalePeerStatus{}}, nil
		}
		return s.engine.TailscaleStatus(), nil

	case "tailscale/setExitNode":
		var p struct {
			StableID string `json:"stableId"`
			ExitNode string `json:"exitNode"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		s.settingsMu.Lock()
		defer s.settingsMu.Unlock()
		var status model.TailscaleStatusSnapshot
		if s.engine != nil {
			status = s.engine.TailscaleStatus()
		}
		stable := strings.TrimSpace(p.StableID)
		exitVal := strings.TrimSpace(p.ExitNode)
		if stable == "" {
			exitVal = ""
		}
		err := switchExitNode(status, stable, s.engine.SetTailscaleExitNode, func() error {
			_, err := s.store.UpdateSettings(func(st *model.AppSettings) { st.Tailscale.ExitNode = exitVal })
			return err
		})
		if err != nil {
			s.broadcast("event/stateSync", s.stateSnapshot())
			return nil, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{
			"status": snap.TailscaleStatus,
			"state":  snap,
		}, nil

	case "tailscale/ping":
		var p struct {
			PeerIP    string `json:"peerIp"`
			TimeoutMs int    `json:"timeoutMs"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if s.engine == nil {
			return nil, fmt.Errorf("core is not running")
		}
		timeout := time.Duration(p.TimeoutMs) * time.Millisecond
		if timeout <= 0 || timeout > 30*time.Second {
			timeout = 8 * time.Second
		}
		ctx, cancel := context.WithTimeout(probeCtx, timeout+2*time.Second)
		defer cancel()
		return s.engine.PingTailscalePeer(ctx, p.PeerIP, timeout)

	case "tailscale/logout":
		if s.engine == nil {
			return nil, fmt.Errorf("core is not running")
		}
		s.settingsMu.Lock()
		defer s.settingsMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := s.engine.LogoutTailscale(ctx); err != nil {
			return nil, err
		}
		if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
			st.Tailscale.AuthKey = ""
			st.Tailscale.ExitNode = ""
		}); err != nil {
			return nil, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{
			"status": snap.TailscaleStatus,
			"state":  snap,
		}, nil

	case "profiles/deleteTimedOut":
		var p struct {
			IDs      []int64 `json:"profileIds"`
			Run      string  `json:"run"`
			Revision *uint64 `json:"revision"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		groupID, err := s.parseScopedGroupParam(rawParams)
		if err != nil {
			return nil, err
		}
		if groupID == 0 && p.Revision == nil {
			return nil, store.ErrStagedRevisionConflict
		}
		var removed int
		var undo *store.Undo
		s.opMu.Lock()
		delErr := s.applyMutationLocked("delete timed out profiles", true, func(staged *store.Store) (bool, error) {
			prevSel := staged.Settings().SelectedProfileId
			var err error
			if p.Revision != nil && staged.StageRevision() != *p.Revision {
				return false, store.ErrStagedRevisionConflict
			}
			removed, err = staged.DeleteTimedOutProfiles(groupID, p.IDs, p.Run)
			if err == nil {
				undo = staged.UndoFor("timeouts")
			}
			if err != nil {
				return false, err
			}
			if removed == 0 {
				return false, nil
			}
			if len(staged.Profiles()) == 0 {
				return false, nil
			}
			if err := s.repairPolicySelections(staged, 0, nil); err != nil {
				return false, err
			}
			return staged.Settings().SelectedProfileId != prevSel || staged.Settings().PolicyGroupsEnabled, nil
		})
		if delErr == nil {
			s.undo = undo
		}
		s.opMu.Unlock()
		if delErr != nil {
			return nil, delErr
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{"removed": removed, "state": snap}, nil

	case "profiles/deduplicate":
		targetGroupID, err := s.parseScopedGroupParam(rawParams)
		if err != nil {
			return nil, err
		}
		var removed int
		var remapped map[int64]int64
		s.opMu.Lock()
		dedupErr := s.applyStagedRuntimeMutationLocked("deduplicate profiles", func(staged *store.Store) (bool, error) {
			prevSel := staged.Settings().SelectedProfileId
			var changedRuntime bool
			var err error
			removed, remapped, changedRuntime, err = staged.DeduplicateProfiles(targetGroupID)
			if err != nil {
				return false, err
			}
			if removed == 0 {
				return false, nil
			}
			if err := s.repairPolicySelections(staged, 0, nil); err != nil {
				return false, err
			}
			return changedRuntime || staged.Settings().SelectedProfileId != prevSel || staged.Settings().PolicyGroupsEnabled, nil
		})
		if dedupErr == nil && len(remapped) > 0 {
			s.trafficMu.Lock()
			s.remapTrafficLocked(remapped)
			s.trafficMu.Unlock()
		}
		s.opMu.Unlock()
		if dedupErr != nil {
			return nil, dedupErr
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{"removed": removed, "state": snap}, nil

	case "profiles/exportLinks":
		targetGroupID, err := s.parseScopedGroupParam(rawParams)
		if err != nil {
			return nil, err
		}
		all := s.store.Profiles()
		filtered := make([]model.ProxyProfile, 0, len(all))
		for _, prof := range all {
			if targetGroupID <= 0 || prof.GroupID == targetGroupID {
				filtered = append(filtered, prof)
			}
		}
		sort.SliceStable(filtered, func(i, j int) bool {
			if filtered[i].GroupID != filtered[j].GroupID {
				return filtered[i].GroupID < filtered[j].GroupID
			}
			if filtered[i].OrderIndex != filtered[j].OrderIndex {
				return filtered[i].OrderIndex < filtered[j].OrderIndex
			}
			return filtered[i].ID < filtered[j].ID
		})
		links, exported, skipped := parser.ExportGroupShareLinks(filtered)
		return map[string]any{
			"links":    links,
			"exported": exported,
			"skipped":  skipped,
		}, nil

	case "subscription/refreshAll":
		return s.refreshSubscriptions(rawParams)

	case "profile/exportLink":
		var p struct {
			ProfileID int64 `json:"profileId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		prof, ok := s.store.GetProfile(p.ProfileID)
		if !ok {
			return nil, fmt.Errorf("profile not found")
		}
		link := parser.ExportShareLink(prof.Name, prof.Config)
		if strings.TrimSpace(link) == "" {
			return nil, fmt.Errorf("this node cannot be exported as a portable share link")
		}
		return map[string]any{"link": link}, nil

	case "import/text":
		var p struct {
			Text      string `json:"text"`
			GroupID   int64  `json:"groupId"`
			GroupName string `json:"groupName"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		raw := strings.TrimSpace(p.Text)
		if raw == "" {
			return nil, fmt.Errorf("empty import text")
		}
		// If it looks like a subscription URL (HTTP/HTTPS, sub://, clash://, sing-box://, etc.), fetch it as a subscription group
		if subURL, ok := parser.ExtractSubscriptionURL(raw); ok {
			return subscriptionReply(s.importSubscriptionURL(subURL, p.GroupName))
		}
		parsed := parser.ParseSubscriptionContent(raw)
		if len(parsed) == 0 {
			return nil, fmt.Errorf("no valid proxy nodes or subscription links recognized")
		}
		view, commit := s.store.PrepareSubscription()
		gid, err := view.ManualTarget(p.GroupID, p.GroupName)
		if err != nil {
			return nil, err
		}
		toAdd := make([]model.ProxyProfile, 0, len(parsed))
		for _, item := range parsed {
			toAdd = append(toAdd, model.ProxyProfile{
				GroupID:  gid,
				Name:     item.Name,
				Protocol: item.Config.Protocol,
				Config:   item.Config,
			})
		}
		added, err := view.AddProfiles(gid, toAdd)
		if err != nil {
			return nil, err
		}
		if err := view.PruneEmptyDefaultGroup(); err != nil {
			return nil, err
		}
		if err := commit(); err != nil {
			return nil, err
		}
		return map[string]any{"count": len(added), "state": s.stateSnapshot()}, nil

	case "subscription/add":
		var p struct {
			subscriptionConfirmation
			URL                  string `json:"url"`
			Name                 string `json:"name"`
			ImportMode           string `json:"importMode"`
			UserAgent            string `json:"userAgent"`
			AutoUpdate           *bool  `json:"autoUpdate"`
			AutoUpdateIntervalHr int    `json:"autoUpdateIntervalHr"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		autoUpdate := true
		if p.AutoUpdate != nil {
			autoUpdate = *p.AutoUpdate
		}
		return subscriptionReply(s.addSubscription(p.URL, p.Name, p.ImportMode, p.UserAgent, autoUpdate, p.AutoUpdateIntervalHr, p.subscriptionConfirmation))

	case "subscription/importRaw":
		var p struct {
			subscriptionConfirmation
			Name       string `json:"name"`
			Content    string `json:"content"`
			ImportMode string `json:"importMode"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		name := strings.TrimSpace(p.Name)
		if name == "" {
			name = "Imported Config"
		}
		mode := strings.ToUpper(strings.TrimSpace(p.ImportMode))
		if mode != "FULL_CONFIG" {
			mode = "NODES_ONLY"
		}
		grp := model.ProxyGroup{
			Name:          name,
			Type:          model.GroupManual,
			ImportMode:    mode,
			LastUpdatedMs: model.NowMs(),
		}
		applyCtx, applyCancel := context.WithTimeout(context.Background(), 20*time.Second)
		count, pgCount, ruleCount, warnings, handled, fErr := s.applyFullSubscriptionWithPublisher(applyCtx, &grp, p.Content, 0, false, nil, nil, p.subscriptionConfirmation)
		applyCancel()
		if fErr != nil {
			return subscriptionReply(nil, fErr)
		}
		if !handled {
			return nil, fmt.Errorf("not a valid Clash/Mihomo YAML or sing-box JSON config")
		}
		grp, _ = s.store.GetGroup(grp.ID)
		if mode == "FULL_CONFIG" && (pgCount > 0 || ruleCount > 0 || grp.DefaultOutbound != "") {
			_, _ = s.store.UpdateSettings(func(st *model.AppSettings) {
				st.PolicyGroupsEnabled = true
				st.SelectedGroupId = grp.ID
			})
		}
		_ = s.store.PruneEmptyDefaultGroup()
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{
			"group":     grp,
			"count":     count,
			"pgCount":   pgCount,
			"ruleCount": ruleCount,
			"warnings":  warnings,
			"state":     snap,
		}, nil

	case "subscription/refresh":
		var p struct {
			subscriptionConfirmation
			GroupID int64 `json:"groupId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		grp, ok := s.store.GetGroup(p.GroupID)
		if !ok || strings.TrimSpace(grp.SubscriptionUrl) == "" {
			return nil, fmt.Errorf("subscription group not found")
		}
		return subscriptionReply(s.refreshConfirmedSubscription(grp, false, p.subscriptionConfirmation))

	case "group/save", "group/edit":
		return s.saveGroup(method, rawParams)

	case "group/delete":
		var p struct {
			GroupID int64 `json:"groupId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		s.opMu.Lock()
		delErr := s.applyMutationLocked("group delete", true, func(staged *store.Store) (bool, error) {
			prevActiveGrp := s.activeRoutingGroupIDFromStore(staged, staged.Settings())
			if err := staged.DeleteGroup(p.GroupID); err != nil {
				return false, err
			}
			if len(staged.Profiles()) == 0 {
				return false, nil
			}
			if err := s.repairPolicySelections(staged, 0, nil); err != nil {
				return false, err
			}
			return prevActiveGrp == p.GroupID || staged.Settings().PolicyGroupsEnabled, nil
		})
		s.opMu.Unlock()
		if delErr != nil {
			return nil, delErr
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "rule/save":
		var p model.RoutingRule
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := s.applyStagedRuntimeMutation("routing rule save", func(staged *store.Store) (bool, error) {
			_, err := staged.SaveRule(p)
			return true, err
		}); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "rule/delete":
		var p struct {
			RuleID int64 `json:"ruleId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := s.applyStagedRuntimeMutation("routing rule delete", func(staged *store.Store) (bool, error) {
			return true, staged.DeleteRule(p.RuleID)
		}); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "config/undo":
		var p struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		s.opMu.Lock()
		u := s.undo
		if u == nil || p.Token != fmt.Sprintf("%s/%d/%s", s.instanceID, u.Revision, u.Kind) {
			s.opMu.Unlock()
			return nil, store.ErrStagedRevisionConflict
		}
		err := s.applyStagedRuntimeMutationLocked("undo", func(v *store.Store) (bool, error) { return true, v.RestoreUndo(u) })
		if err == nil {
			s.undo = nil
		}
		s.opMu.Unlock()
		if err != nil {
			return nil, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "rule/resetDefaults":
		var p struct {
			ProfileID string  `json:"profileId"`
			Revision  *uint64 `json:"revision"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		targetID := strings.TrimSpace(p.ProfileID)
		if targetID == "" {
			return nil, fmt.Errorf("profileId is required to reset routing rules")
		}
		var undo *store.Undo
		s.opMu.Lock()
		err := s.applyStagedRuntimeMutationLocked("routing rule reset", func(v *store.Store) (bool, error) {
			if p.Revision != nil && v.StageRevision() != *p.Revision {
				return false, store.ErrStagedRevisionConflict
			}
			undo = v.UndoFor("rules")
			_, err := v.ResetDefaultRules(targetID)
			return true, err
		})
		if err == nil {
			s.undo = undo
		}
		s.opMu.Unlock()
		if err != nil {
			return nil, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "routingProfile/save":
		var p struct {
			Profile          model.RoutingProfile `json:"profile"`
			SeedDefaultRules bool                 `json:"seedDefaultRules"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		var saved model.RoutingProfile
		if err := s.applyStagedRuntimeMutation("routing profile save", func(staged *store.Store) (bool, error) {
			var err error
			saved, err = staged.SaveRoutingProfile(p.Profile, p.SeedDefaultRules)
			return true, err
		}); err != nil {
			return nil, err
		}
		return map[string]any{"profile": saved, "state": s.stateSnapshot()}, nil

	case "routingProfile/duplicate":
		var p struct {
			SourceID string `json:"sourceId"`
			Name     string `json:"name"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		created, err := s.store.DuplicateRoutingProfile(p.SourceID, p.Name)
		if err != nil {
			return nil, err
		}
		return map[string]any{"profile": created, "state": s.stateSnapshot()}, nil

	case "routingProfile/delete":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := s.applyStagedRuntimeMutation("routing profile delete", func(staged *store.Store) (bool, error) {
			return true, staged.DeleteRoutingProfile(p.ID)
		}); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "routingProfile/select":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		target := strings.TrimSpace(p.ID)
		if target == "" {
			target = model.DefaultRoutingProfileID
		}
		if err := s.applyStagedRuntimeMutation("routing profile switch", func(staged *store.Store) (bool, error) {
			_, err := staged.UpdateSettings(func(cur *model.AppSettings) {
				cur.ActiveRoutingProfileID = target
			})
			return true, err
		}); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "ruleset/list":
		return map[string]any{
			"entries": s.rules.ListEntries(s.store.CustomRuleSets()),
			"catalog": engine.RecommendedCatalog,
		}, nil

	case "ruleset/save":
		var entry model.RuleSetEntry
		if err := json.Unmarshal(rawParams, &entry); err != nil {
			return nil, err
		}
		tag, err := engine.ValidateRuleSetTag(entry.Tag)
		if err != nil {
			return nil, err
		}
		if engine.IsBundledRuleSetTag(tag) {
			return nil, fmt.Errorf("tag %q is reserved for bundled rule-set", tag)
		}
		entry.Tag = tag
		settings := s.store.Settings()
		proxyPort := 0
		if s.engine.IsRunning() && !strings.EqualFold(settings.OutboundMode, "DIRECT") {
			proxyPort = settings.MixedPort
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		prevBackup := s.rules.BackupLocalFiles(tag)
		if bkErr := prevBackup.Err(); bkErr != nil {
			return nil, fmt.Errorf("backup existing rule-set %q failed: %w", tag, bkErr)
		}
		var prevEntry *model.RuleSetEntry
		for _, rs := range s.store.CustomRuleSets() {
			if strings.EqualFold(rs.Tag, tag) {
				cp := rs
				prevEntry = &cp
				break
			}
		}
		downloaded, err := s.rules.DownloadEntry(ctx, entry, settings.RuleSetSource, proxyPort)
		if err != nil {
			return nil, err
		}
		saved, err := s.store.SaveCustomRuleSet(downloaded)
		if err != nil {
			if rbErr := s.rules.RestoreLocalFiles(prevBackup); rbErr != nil {
				return nil, fmt.Errorf("%w (file rollback failed: %v)", err, rbErr)
			}
			return nil, err
		}
		rollback := func() error {
			var errs []string
			if rbErr := s.rules.RestoreLocalFiles(prevBackup); rbErr != nil {
				errs = append(errs, rbErr.Error())
			}
			if prevEntry != nil {
				if _, sErr := s.store.SaveCustomRuleSet(*prevEntry); sErr != nil {
					errs = append(errs, sErr.Error())
				}
			} else if dErr := s.store.DeleteCustomRuleSet(tag); dErr != nil {
				errs = append(errs, dErr.Error())
			}
			if len(errs) > 0 {
				return errors.New(strings.Join(errs, "; "))
			}
			return nil
		}
		if err := s.validateAndReloadAfterRuleSetChange(rollback, prevBackup); err != nil {
			return nil, err
		}
		return saved, nil

	case "ruleset/update":
		var p struct {
			Tag string `json:"tag"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		tag, err := engine.ValidateRuleSetTag(p.Tag)
		if err != nil {
			return nil, err
		}
		settings := s.store.Settings()
		proxyPort := 0
		if s.engine.IsRunning() && !strings.EqualFold(settings.OutboundMode, "DIRECT") {
			proxyPort = settings.MixedPort
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		var target model.RuleSetEntry
		isCustom := false
		if engine.IsBundledRuleSetTag(tag) {
			target = model.RuleSetEntry{Tag: tag, Name: tag, SourceType: "BUNDLED", Format: "binary", MirrorAware: true}
		} else {
			for _, rs := range s.store.CustomRuleSets() {
				if strings.EqualFold(rs.Tag, tag) {
					target = rs
					isCustom = true
					break
				}
			}
			if !isCustom {
				return nil, fmt.Errorf("rule-set %q not found", tag)
			}
		}
		prevBackup := s.rules.BackupLocalFiles(tag)
		if bkErr := prevBackup.Err(); bkErr != nil {
			return nil, fmt.Errorf("backup existing rule-set %q failed: %w", tag, bkErr)
		}
		updated, err := s.rules.DownloadEntry(ctx, target, settings.RuleSetSource, proxyPort)
		if err != nil {
			return nil, err
		}
		if isCustom {
			if _, saveErr := s.store.SaveCustomRuleSet(updated); saveErr != nil {
				if rbErr := s.rules.RestoreLocalFiles(prevBackup); rbErr != nil {
					return nil, fmt.Errorf("%w (file rollback failed: %v)", saveErr, rbErr)
				}
				return nil, saveErr
			}
		}
		rollback := func() error {
			var errs []string
			if rbErr := s.rules.RestoreLocalFiles(prevBackup); rbErr != nil {
				errs = append(errs, rbErr.Error())
			}
			if isCustom {
				if _, sErr := s.store.SaveCustomRuleSet(target); sErr != nil {
					errs = append(errs, sErr.Error())
				}
			}
			if len(errs) > 0 {
				return errors.New(strings.Join(errs, "; "))
			}
			return nil
		}
		if err := s.validateAndReloadAfterRuleSetChange(rollback, prevBackup); err != nil {
			return nil, err
		}
		return updated, nil

	case "ruleset/delete":
		var p struct {
			Tag string `json:"tag"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		tag, err := engine.ValidateRuleSetTag(p.Tag)
		if err != nil {
			return nil, err
		}
		if refs := s.findRulesReferencingRuleSet(tag); len(refs) > 0 {
			return nil, fmt.Errorf("rule-set %q is still referenced by routing rules: %s", tag, strings.Join(refs, ", "))
		}
		prevBackup := s.rules.BackupLocalFiles(tag)
		if bkErr := prevBackup.Err(); bkErr != nil {
			return nil, fmt.Errorf("backup existing rule-set %q failed: %w", tag, bkErr)
		}
		var prevEntry *model.RuleSetEntry
		for _, rs := range s.store.CustomRuleSets() {
			if strings.EqualFold(rs.Tag, tag) {
				cp := rs
				prevEntry = &cp
				break
			}
		}
		if err := s.rules.DeleteLocalFile(tag); err != nil {
			return nil, err
		}
		if err := s.store.DeleteCustomRuleSet(tag); err != nil {
			if rbErr := s.rules.RestoreLocalFiles(prevBackup); rbErr != nil {
				return nil, fmt.Errorf("%w (file rollback failed: %v)", err, rbErr)
			}
			return nil, err
		}
		rollback := func() error {
			var errs []string
			if rbErr := s.rules.RestoreLocalFiles(prevBackup); rbErr != nil {
				errs = append(errs, rbErr.Error())
			}
			if prevEntry != nil {
				if _, sErr := s.store.SaveCustomRuleSet(*prevEntry); sErr != nil {
					errs = append(errs, sErr.Error())
				}
			}
			if len(errs) > 0 {
				return errors.New(strings.Join(errs, "; "))
			}
			return nil
		}
		if err := s.validateAndReloadAfterRuleSetChange(rollback, prevBackup); err != nil {
			return nil, err
		}
		return map[string]any{"deleted": tag}, nil

	case "ruleset/updateAll":
		settings := s.store.Settings()
		proxyPort := 0
		if s.engine.IsRunning() && !strings.EqualFold(settings.OutboundMode, "DIRECT") {
			proxyPort = settings.MixedPort
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		prevCustom := s.store.CustomRuleSets()
		backups := make([]engine.RuleSetFileBackup, 0, len(engine.BundledRuleSetTags)+len(prevCustom))
		for _, tag := range engine.BundledRuleSetTags {
			bk := s.rules.BackupLocalFiles(tag)
			if bkErr := bk.Err(); bkErr != nil {
				return nil, fmt.Errorf("backup existing rule-set %q failed: %w", tag, bkErr)
			}
			backups = append(backups, bk)
		}
		for _, rs := range prevCustom {
			bk := s.rules.BackupLocalFiles(rs.Tag)
			if bkErr := bk.Err(); bkErr != nil {
				return nil, fmt.Errorf("backup existing rule-set %q failed: %w", rs.Tag, bkErr)
			}
			backups = append(backups, bk)
		}
		rollbackAll := func() error {
			var errs []string
			for _, bk := range backups {
				if rbErr := s.rules.RestoreLocalFiles(bk); rbErr != nil {
					errs = append(errs, rbErr.Error())
				}
			}
			for _, rs := range prevCustom {
				if _, sErr := s.store.SaveCustomRuleSet(rs); sErr != nil {
					errs = append(errs, sErr.Error())
				}
			}
			if len(errs) > 0 {
				return errors.New(strings.Join(errs, "; "))
			}
			return nil
		}
		outcome, updatedCustom, err := s.rules.UpdateAll(ctx, settings.RuleSetSource, proxyPort, prevCustom...)
		if err != nil {
			if rbErr := rollbackAll(); rbErr != nil {
				return nil, fmt.Errorf("%w (rollback failed: %v)", err, rbErr)
			}
			return nil, err
		}
		var metaErrs []string
		for _, rs := range updatedCustom {
			if _, sErr := s.store.SaveCustomRuleSet(rs); sErr != nil {
				metaErrs = append(metaErrs, fmt.Sprintf("%s: %v", rs.Tag, sErr))
			}
		}
		if len(metaErrs) > 0 {
			if rbErr := rollbackAll(); rbErr != nil {
				return nil, fmt.Errorf("save rule-set metadata failed (%s); rollback failed: %v", strings.Join(metaErrs, "; "), rbErr)
			}
			return nil, fmt.Errorf("save rule-set metadata failed: %s", strings.Join(metaErrs, "; "))
		}
		if reloadErr := s.validateAndReloadAfterRuleSetChange(rollbackAll, backups...); reloadErr != nil {
			return nil, reloadErr
		}
		return outcome, nil

	case "urltest/batch":
		return s.queueURLTest(probeCtx, rawParams)()

	case "urltest/cancel":
		return s.cancelURLTest(rawParams)

	case "connections/list":
		return s.engine.Connections(), nil

	case "connections/close":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		return map[string]any{"closed": s.engine.CloseConnection(p.ID)}, nil

	case "connections/closeAll":
		s.engine.CloseAllConnections()
		return map[string]any{"ok": true}, nil

	case "logs/recent":
		return s.engine.LogHub().Recent(), nil

	case "logs/clear":
		s.engine.LogHub().Clear()
		return map[string]any{"ok": true}, nil

	case "egress/inspect":
		var p struct {
			OutboundTag string `json:"outboundTag"`
			IdleOnce    bool   `json:"idleOnce"`
		}
		if len(rawParams) > 0 {
			if err := json.Unmarshal(rawParams, &p); err != nil {
				return nil, err
			}
		}
		if p.IdleOnce {
			if runtime.GOOS != "darwin" || !model.IsMacRelease() || p.OutboundTag != "" {
				return nil, errMacServiceBusy
			}
			return s.inspectIdleEgress(probeCtx, engine.InspectIdleEgressIP)
		}
		settings := s.store.Settings()
		proxyPort := 0
		var proxyDialer N.Dialer
		targetTag := strings.TrimSpace(p.OutboundTag)
		isDirectTarget := false
		if s.engine.IsRunning() && !strings.EqualFold(settings.OutboundMode, "DIRECT") {
			proxyPort = settings.MixedPort
			proxyDialer = s.engine.DialerForTag(targetTag)
			isDirectTarget = s.engine.IsOutboundDirect(targetTag)
		}
		ctx, cancel := context.WithTimeout(probeCtx, 12*time.Second)
		defer cancel()
		info, err := engine.InspectEgressIP(ctx, proxyPort, proxyDialer)
		if err != nil {
			return nil, err
		}
		if probeCtx.Err() != nil {
			return nil, probeCtx.Err()
		}
		if isDirectTarget {
			info.IsDirect = true
		}
		if targetTag == "" {
			s.broadcast("event/egressIp", info)
		}
		return info, nil

	case "apps/installed":
		force := true
		if len(rawParams) > 0 && string(rawParams) != "null" {
			var p struct {
				Refresh *bool `json:"refresh"`
			}
			if json.Unmarshal(rawParams, &p) == nil && p.Refresh != nil {
				force = *p.Refresh
			}
		}
		return s.getInstalledAppsCachedWithErr(force)

	case "apps/running":
		return appscan.ListRunningProcesses(s.dataDir)

	case "apps/bundles":
		var p struct {
			Refresh bool   `json:"refresh"`
			Scope   string `json:"scope"`
		}
		_ = json.Unmarshal(rawParams, &p)
		settings := s.store.Settings()
		installed, err := s.getInstalledAppsCachedWithErr(p.Refresh)
		if err != nil && p.Refresh {
			return nil, err
		}
		return appbundle.ListBundles(s.dataDir, s.enabledBundlesForScope(settings, p.Scope), installed), nil

	case "apps/syncLocalTool":
		if runtime.GOOS == "darwin" {
			s.settingsMu.Lock()
			defer s.settingsMu.Unlock()
		}
		var p struct {
			ID           string `json:"id"`
			Enable       *bool  `json:"enable"`
			Scope        string `json:"scope"`
			ExpectedPort *int   `json:"expectedPort"`
			Retry        bool   `json:"retry"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		settings := s.store.Settings()
		if runtime.GOOS == "darwin" && p.Enable == nil {
			return nil, errors.New("explicit tool action required")
		}
		enable := p.Enable != nil && *p.Enable
		if runtime.GOOS == "darwin" && enable {
			if p.ExpectedPort == nil {
				return nil, errors.New("local_port_not_ready")
			}
			// Keep the confirmed listener alive through the protected write.
			s.opMu.Lock()
			defer s.opMu.Unlock()
			if err := s.verifyLocalToolPort(*p.ExpectedPort, settings.MixedPort); err != nil {
				return nil, err
			}
		}
		if p.Retry && (runtime.GOOS != "darwin" || !enable || p.ExpectedPort == nil) {
			return nil, errors.New("retry requires a confirmed live port")
		}
		var syncErr error
		if p.Retry {
			syncErr = retryManagedTool(p.ID, s.dataDir, settings.MixedPort)
		} else {
			syncErr = appbundle.ApplyLocalToolSync(p.ID, s.dataDir, enable, settings.MixedPort)
		}
		if syncErr != nil {
			return nil, syncErr
		}
		if runtime.GOOS == "darwin" {
			// A single tool action does not need an installed-app scan.
			active, target := appbundle.InspectLocalToolSync(p.ID, s.dataDir)
			return []model.AppBundleInfo{{ID: p.ID, SupportsSync: true, SyncActive: active, SyncTarget: target}}, nil
		}
		return appbundle.ListBundles(s.dataDir, s.enabledBundlesForScope(settings, p.Scope), s.getInstalledAppsCached(false)), nil

	case "privilege/status":
		return elevate.Status(s.execPath), nil

	case "privilege/install":
		if err := elevate.RequestInstallService(s.execPath, s.dataDir, s.rulesetDir); err != nil {
			return nil, err
		}
		return elevate.Status(s.execPath), nil

	case "privilege/uninstall":
		if model.IsMacRelease() {
			if err := s.revokeMacService(elevate.RequestUninstallService); err != nil {
				return nil, err
			}
			return elevate.Status(s.execPath), nil
		}
		// Migrate existing root-owned state before relaunching without setuid.
		if os.Getuid() != os.Geteuid() {
			if err := s.store.Flush(); err != nil {
				return nil, err
			}
		}
		if err := elevate.RequestUninstallService(s.execPath); err != nil {
			return nil, err
		}
		return elevate.Status(s.execPath), nil

	case "backup/export":
		raw, err := s.store.ExportBackupJSON()
		if err != nil {
			return nil, err
		}
		return map[string]any{"json": raw}, nil

	case "backup/import":
		var p struct {
			JSON string `json:"json"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := s.applyStagedRuntimeMutation("backup import", func(staged *store.Store) (bool, error) {
			if err := staged.ImportBackupJSON(p.JSON); err != nil {
				return false, err
			}
			return true, nil
		}); err != nil {
			return nil, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "policy/list":
		return map[string]any{
			"policyGroups":  s.store.PolicyGroups(),
			"runtimeGroups": s.engine.OutboundGroups(),
		}, nil

	case "policy/runtimeGroups":
		return s.engine.OutboundGroups(), nil

	case "policy/save":
		var p struct {
			Group    model.PolicyGroup   `json:"group"`
			Bindings []store.RuleBinding `json:"bindings"`
			Revision *uint64             `json:"revision"`
			Enable   bool                `json:"enable"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		var saved model.PolicyGroup
		if err := s.applyStagedRuntimeMutation("policy group save", func(staged *store.Store) (bool, error) {
			var err error
			if p.Revision != nil && *p.Revision != staged.StageRevision() {
				return false, store.ErrStagedRevisionConflict
			}
			saved, err = staged.SavePolicyGroup(p.Group)
			if err != nil {
				return false, err
			}
			if err := staged.BindPolicyRules(saved, p.Bindings); err != nil {
				return false, err
			}
			if p.Enable {
				if _, err := staged.UpdateSettings(func(st *model.AppSettings) { st.PolicyGroupsEnabled = true }); err != nil {
					return false, err
				}
			}
			// Use the same selection checks as a cold start before publishing an edit.
			if err := s.repairPolicySelections(staged, saved.OriginGroupId, nil); err != nil {
				return false, err
			}
			for _, group := range staged.PolicyGroups() {
				if group.ID == saved.ID {
					saved = group
					break
				}
			}
			return staged.Settings().PolicyGroupsEnabled || len(p.Bindings) > 0, nil
		}); err != nil {
			snap := s.stateSnapshot()
			s.broadcast("event/stateSync", snap)
			return map[string]any{"group": saved, "state": snap}, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{"group": saved, "state": snap}, nil

	case "policy/delete":
		var p struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := s.applyStagedRuntimeMutation("policy group delete", func(staged *store.Store) (bool, error) {
			if err := staged.DeletePolicyGroup(p.ID); err != nil {
				return false, err
			}
			return staged.Settings().PolicyGroupsEnabled, s.repairPolicySelections(staged, 0, nil)
		}); err != nil {
			snap := s.stateSnapshot()
			s.broadcast("event/stateSync", snap)
			return snap, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "policy/reorder":
		var p struct {
			IDs []int64 `json:"ids"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := s.applyStagedRuntimeMutation("policy group reorder", func(staged *store.Store) (bool, error) {
			if err := staged.ReorderPolicyGroups(p.IDs); err != nil {
				return false, err
			}
			return staged.Settings().PolicyGroupsEnabled, s.repairPolicySelections(staged, 0, nil)
		}); err != nil {
			snap := s.stateSnapshot()
			s.broadcast("event/stateSync", snap)
			return snap, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "policy/applyTemplate":
		var p struct {
			Language      string  `json:"language"`
			Revision      *uint64 `json:"revision"`
			OriginGroupID int64   `json:"originGroupId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil || p.OriginGroupID != 0 {
			return nil, errors.New("global policy template only")
		}
		err := s.applyPolicyTemplate(strings.TrimSpace(p.Language), p.Revision)
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, err

	case "policy/select":
		var p struct {
			GroupTag   string `json:"groupTag"`
			TargetTag  string `json:"targetTag"`
			SubGroupID int64  `json:"subGroupId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		p.GroupTag = strings.TrimSpace(p.GroupTag)
		p.TargetTag = strings.TrimSpace(p.TargetTag)
		if p.GroupTag == "" || p.TargetTag == "" {
			return nil, fmt.Errorf("groupTag and targetTag are required")
		}
		persistedRef := p.TargetTag
		if pid, ok := topology.ParseProfileIDFromTag(p.TargetTag); ok {
			persistedRef = fmt.Sprintf("node:%d", pid)
		} else if !strings.EqualFold(p.TargetTag, "direct") && !strings.EqualFold(p.TargetTag, "block") && !strings.HasPrefix(p.TargetTag, "pg:") && !strings.HasPrefix(p.TargetTag, "node:") {
			persistedRef = "pg:" + p.TargetTag
		}

		// Evaluate activeSubID and switchingSub under a SINGLE opMu acquisition so overlapping
		// cross-subscription policy/select requests never misclassify as same-group fast switches.
		s.opMu.Lock()
		st := s.store.Settings()
		activeSubID := s.activeRoutingGroupID(st)
		switchingSub := p.SubGroupID > 0 && p.SubGroupID != activeSubID
		targetOrigin := int64(0)
		if p.SubGroupID > 0 {
			if _, isFull := s.store.EffectivePolicyGroupsForSub(p.SubGroupID); isFull {
				targetOrigin = p.SubGroupID
			}
		} else if _, isFull := s.store.EffectivePolicyGroupsForSub(activeSubID); isFull {
			targetOrigin = activeSubID
		}

		if switchingSub {
			switchErr := s.applyStagedRuntimeMutationLocked("policy group switch", func(staged *store.Store) (bool, error) {
				if _, _, found, err := staged.ActivateGroup(p.SubGroupID); err != nil {
					return false, err
				} else if !found {
					return false, fmt.Errorf("selected subscription has no nodes")
				}
				if pid, ok := topology.ParseProfileIDFromTag(p.TargetTag); ok {
					if prof, exists := staged.GetProfile(pid); exists && prof.GroupID == p.SubGroupID {
						if _, err := staged.UpdateSettings(func(cur *model.AppSettings) {
							cur.SelectedProfileId = prof.ID
							cur.SelectedGroupId = prof.GroupID
							if cur.LastProfileByGroup == nil {
								cur.LastProfileByGroup = map[int64]int64{}
							}
							cur.LastProfileByGroup[prof.GroupID] = prof.ID
						}); err != nil {
							return false, err
						}
					}
				}
				effectivePGs, isFull := staged.EffectivePolicyGroupsForSub(p.SubGroupID)
				origin := int64(0)
				if isFull {
					origin = p.SubGroupID
				}
				// Verify the requested targetTag is actually a compiled member of groupTag
				// under the target subscription's policy topology (rejecting excluded/stale targets).
				stagedSettings := staged.Settings()
				if stagedSettings.PolicyGroupsEnabled && len(effectivePGs) > 0 {
					_, _, groupMembers, err := config.CompilePolicyGroupSnapshot(
						stagedSettings.SelectedProfileId,
						p.SubGroupID,
						staged.Profiles(),
						effectivePGs,
						staged.AllEffectivePolicyGroups(),
						stagedSettings,
					)
					if err != nil {
						return false, err
					}
					members, hasGroup := groupMembers[p.GroupTag]
					if !hasGroup || !containsString(members, p.TargetTag) {
						return false, fmt.Errorf("target %q is not a member of policy group %q", p.TargetTag, p.GroupTag)
					}
				}
				if err := staged.UpdatePolicyGroupSelectionForOrigin(p.GroupTag, persistedRef, origin); err != nil {
					return false, err
				}
				return true, nil
			})
			s.opMu.Unlock()
			if switchErr != nil {
				snap := s.stateSnapshot()
				s.broadcast("event/stateSync", snap)
				return snap, switchErr
			}
		} else {
			if s.state == model.StateRunning && s.engine.IsRunning() && !liveGroupHasMember(s.engine.OutboundGroups(), p.GroupTag, p.TargetTag) {
				s.opMu.Unlock()
				return nil, fmt.Errorf("target %q is not a member of policy group %q", p.TargetTag, p.GroupTag)
			}
			var prevSelected model.PolicyGroup
			for _, g := range s.store.PolicyGroups() {
				if g.Tag == p.GroupTag && g.OriginGroupId == targetOrigin {
					prevSelected = g
					break
				}
			}
			if err := s.store.UpdatePolicyGroupSelectionForOrigin(p.GroupTag, persistedRef, targetOrigin); err != nil {
				s.opMu.Unlock()
				snap := s.stateSnapshot()
				s.broadcast("event/stateSync", snap)
				return snap, err
			}
			if s.state == model.StateRunning && s.engine.IsRunning() {
				if err := s.engine.SelectOutbound(p.GroupTag, p.TargetTag); err != nil {
					_ = s.store.RestorePolicySelection(prevSelected, nil)
					s.opMu.Unlock()
					snap := s.stateSnapshot()
					s.broadcast("event/stateSync", snap)
					return snap, err
				}
			}
			s.opMu.Unlock()
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "policy/testGroup":
		var p struct {
			ProbeID   uint64 `json:"probeId"`
			GroupTag  string `json:"groupTag"`
			TimeoutMs int    `json:"timeoutMs"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		st := s.store.Settings()
		timeoutMs := p.TimeoutMs
		if timeoutMs <= 0 {
			timeoutMs = 5000
		}
		conc := st.UrlTestConcurrency
		if conc <= 0 {
			conc = 24
		}
		if conc > 64 {
			conc = 64
		}
		ctx, cancel := context.WithTimeout(probeCtx, 75*time.Second)
		defer cancel()
		var dirty int32
		leaves := map[int64]model.ProxyProfile{}
		for _, node := range s.store.Profiles() {
			leaves[node.ID] = node
		}
		ids := []int64{}
		connected := map[string][]string{}
		for _, g := range s.engine.OutboundGroups() {
			connected[g.Tag] = g.All
		}
		visited := map[string]bool{}
		var collect func(string)
		collect = func(tag string) {
			if visited[tag] {
				return
			}
			visited[tag] = true
			if id, ok := topology.ParseProfileIDFromTag(tag); ok {
				ids = append(ids, id)
				return
			}
			for _, m := range connected[tag] {
				collect(m)
			}
		}
		collect(strings.TrimSpace(p.GroupTag))
		run := s.newMeasurement(ids)
		delays, err := s.engine.TestOutboundGroupStream(ctx, strings.TrimSpace(p.GroupTag), st.UrlTestUrl, timeoutMs, conc, func(tag string, ms int) {
			if probeCtx.Err() != nil {
				return
			}
			if pid, ok := topology.ParseProfileIDFromTag(tag); ok {
				if s.publishMeasurement(leaves[pid], ms, run, p.ProbeID, "", st) {
					atomic.StoreInt32(&dirty, 1)
				}
			}
		})
		if atomic.LoadInt32(&dirty) != 0 {
			_ = s.store.Flush()
		}
		if err != nil {
			return nil, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{
			"delays":        delays,
			"runtimeGroups": snap.RuntimeGroups,
			"state":         snap,
		}, nil

	case "sync/test":
		return s.handleSyncTest()

	case "sync/inspect":
		return s.handleSyncInspect()

	case "sync/push":
		var p struct {
			Token string `json:"token"`
		}
		if len(rawParams) > 0 && json.Unmarshal(rawParams, &p) != nil {
			return nil, errBackupInvalid
		}
		s.backupMu.Lock()
		defer s.backupMu.Unlock()
		return s.handleSyncPush(p.Token)

	case "sync/pull":
		return s.handleSyncPull()

	default:
		return nil, fmt.Errorf("unknown RPC method: %s", method)
	}
}

func (s *Server) activeProxyDialer() N.Dialer {
	st := s.store.Settings()
	if s.engine.IsRunning() && !strings.EqualFold(st.OutboundMode, "DIRECT") {
		return s.engine.ProxyDialer()
	}
	return nil
}

func (s *Server) handleSyncTest() (any, error) {
	st := s.store.Settings()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	detail, err := cloudsync.TestProvider(ctx, &st, s.activeProxyDialer())
	if err != nil {
		return nil, err
	}
	snap := s.stateSnapshot()
	s.broadcast("event/stateSync", snap)
	return map[string]any{
		"ok":     true,
		"detail": detail,
		"state":  snap,
	}, nil
}

func (s *Server) handleSyncInspect() (any, error) {
	st := s.store.Settings()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	raw, err := cloudsync.DownloadRaw(ctx, &st, s.activeProxyDialer())
	if err != nil {
		if errors.Is(err, cloudsync.ErrRemoteNotFound) {
			return &cloudsync.RemoteMeta{Exists: false}, nil
		}
		return nil, err
	}
	return cloudsync.ParseRemoteMeta(raw)
}

func (s *Server) handleSyncPush(confirm string) (any, error) {
	// Keep the upload account, credentials and content in one atomic snapshot.
	view, commit := s.store.PrepareSubscription()
	st := view.Settings()
	if runtime.GOOS == "darwin" && strings.TrimSpace(st.SyncEncryptionPassword) == "" {
		return nil, errBackupPassword
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	// Preserve existing other-platform snapshots (e.g. Android per-app packages).
	// Only treat REMOTE_NOT_FOUND as an empty first-time remote; fail closed on network/auth/decrypt errors.
	var existingSnapshots map[string]json.RawMessage
	var etag string
	prevRaw, dlErr := cloudsync.DownloadRaw(ctx, &st, s.activeProxyDialer(), &etag)
	if dlErr != nil {
		if confirm != "" && errors.Is(dlErr, cloudsync.ErrRemoteNotFound) {
			return nil, cloudsync.ErrRemoteConflict
		}
		if !errors.Is(dlErr, cloudsync.ErrRemoteNotFound) {
			return nil, fmt.Errorf("read existing remote snapshot before push: %w", dlErr)
		}
	} else {
		prevPayload, decErr := cloudsync.DecodeEnvelope(prevRaw, st.SyncEncryptionPassword)
		if decErr != nil {
			return nil, fmt.Errorf("decode existing remote snapshot before push: %w", decErr)
		}
		if prevPayload != nil {
			if runtime.GOOS == "darwin" && (validateMacCloudPayload(prevPayload) != nil ||
				(len(prevPayload.Profiles) > 0 && len(view.Profiles()) == 0)) {
				return nil, errBackupInvalid
			}
			if !cloudsync.StrongETag(etag) {
				return nil, cloudsync.ErrNoValidator
			}
			// Bind the confirmation to the complete remote response, target and local revision.
			identity, _ := json.Marshal([]string{syncTarget(st), etag, remoteVersion(prevRaw)})
			if confirm != "" {
				if !s.pushPreview.consume(view, identity, confirm) {
					return nil, cloudsync.ErrRemoteConflict
				}
			} else if view.RemoteBase(syncTarget(st)) != remoteVersion(prevRaw) {
				return map[string]any{"conflict": true, "token": s.pushPreview.issue(view, identity),
					"groupCount": len(prevPayload.Groups), "profileCount": len(prevPayload.Profiles), "ruleCount": len(prevPayload.Rules),
					"localGroups": len(view.Groups()), "localProfiles": len(view.Profiles()), "localRules": len(view.Rules()),
					"updatedAtMs": prevPayload.UpdatedAtMs}, nil
			}
			existingSnapshots = prevPayload.PlatformSnapshots
		}
	}

	payload := cloudsync.BuildPayload(
		st,
		view.Groups(),
		view.Profiles(),
		view.Rules(),
		existingSnapshots,
		view.PolicyGroups(),
	)
	payload.RoutingProfiles = view.RoutingProfiles()
	entries := view.CustomRuleSets()
	for _, e := range entries {
		payload.CustomRuleSets = append(payload.CustomRuleSets, portableRuleEntry(e))
	}
	if st.SyncEncryptionPassword != "" {
		payload.RuleFiles = s.collectRuleFiles(entries)
	}
	if runtime.GOOS == "darwin" && validateMacCloudPayload(&payload) != nil {
		return nil, errBackupInvalid
	}
	encoded, err := cloudsync.EncodeEnvelope(payload, st.SyncEncryptionPassword)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "darwin" {
		if len(encoded) > backupMaxFile {
			return nil, errBackupSize
		}
		if !s.store.StageCurrent(view) {
			return nil, errBackupStale
		}
	}
	if err := cloudsync.UploadRaw(ctx, &st, s.activeProxyDialer(), encoded, etag); err != nil {
		return nil, err
	}

	if _, err := view.UpdateSettings(func(cur *model.AppSettings) {
		cur.SyncProvider = cloudsync.ProviderWebDAV
		cur.SyncLastAtMs = payload.UpdatedAtMs
		cur.SyncLastDevice = payload.DeviceName
	}); err != nil {
		return nil, err
	}
	if err := view.RecordRemoteBase(syncTarget(st), remoteVersion(encoded)); err != nil {
		return nil, err
	}
	if err := commit(); err != nil {
		return nil, errBackupStale
	}
	snap := s.stateSnapshot()
	s.broadcast("event/stateSync", snap)
	return map[string]any{
		"ok":           true,
		"updatedAtMs":  payload.UpdatedAtMs,
		"groupCount":   len(payload.Groups),
		"profileCount": len(payload.Profiles),
		"ruleCount":    len(payload.Rules),
		"encrypted":    strings.TrimSpace(st.SyncEncryptionPassword) != "",
		"state":        snap,
	}, nil
}

func (s *Server) handleSyncPull() (any, error) {
	st := s.store.Settings()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	raw, err := cloudsync.DownloadRaw(ctx, &st, s.activeProxyDialer())
	if err != nil {
		return nil, err
	}
	payload, err := cloudsync.DecodeEnvelope(raw, st.SyncEncryptionPassword)
	if err != nil {
		return nil, err
	}
	if err := s.applyStagedRuntimeMutation("cloud sync pull", func(staged *store.Store) (bool, error) {
		mergedSettings := cloudsync.MergePayloadIntoSettings(staged.Settings(), payload)
		if err := staged.ReplaceSyncedDataWithRoutingProfiles(mergedSettings, payload.Groups, payload.Profiles, payload.Rules, payload.PolicyGroups, payload.RoutingProfiles); err != nil {
			return false, err
		}
		for _, entry := range payload.CustomRuleSets {
			if _, err := engine.ValidateRuleSetTag(entry.Tag); err != nil || engine.IsBundledRuleSetTag(entry.Tag) {
				return false, errBackupInvalid
			}
			if _, err := staged.SaveCustomRuleSet(portableRuleEntry(entry)); err != nil {
				return false, err
			}
		}
		return true, staged.RecordRemoteBase(syncTarget(st), remoteVersion(raw))
	}); err != nil {
		return nil, err
	}
	snap := s.stateSnapshot()
	s.broadcast("event/stateSync", snap)
	return map[string]any{
		"ok":           true,
		"updatedAtMs":  payload.UpdatedAtMs,
		"deviceName":   payload.DeviceName,
		"platform":     payload.Platform,
		"groupCount":   len(payload.Groups),
		"profileCount": len(payload.Profiles),
		"ruleCount":    len(payload.Rules),
		"state":        snap,
	}, nil
}

func (s *Server) importSubscriptionURL(rawURL, customName string) (any, error) {
	return s.importSubscriptionURLWithOptions(rawURL, customName, "NODES_ONLY", "", true, 24)
}

func normalizeImportMode(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), "FULL_CONFIG") {
		return "FULL_CONFIG"
	}
	return "NODES_ONLY"
}

func (s *Server) fetchSubscriptionWithFallback(
	rawURL string,
	proxyPort int,
	userAgent string,
	allowFullConfig, requirePolicies bool,
) (*parser.SubscriptionFetchResult, error) {
	primaryCtx, primaryCancel := context.WithTimeout(context.Background(), 15*time.Second)
	res, err := parser.FetchSubscriptionForGroup(primaryCtx, rawURL, proxyPort, userAgent, allowFullConfig, requirePolicies)
	primaryCancel()
	if err != nil && proxyPort > 0 {
		// Use a fresh context so the direct fallback is never poisoned by an expired proxy timeout.
		directCtx, directCancel := context.WithTimeout(context.Background(), 15*time.Second)
		res, err = parser.FetchSubscriptionForGroup(directCtx, rawURL, 0, userAgent, allowFullConfig, requirePolicies)
		directCancel()
	}
	return res, err
}

func (s *Server) importSubscriptionURLWithOptions(
	rawURL, customName, importMode, userAgent string,
	autoUpdate bool,
	autoUpdateIntervalHr int,
) (any, error) {
	return s.addSubscription(rawURL, customName, importMode, userAgent, autoUpdate, autoUpdateIntervalHr, subscriptionConfirmation{})
}

func (s *Server) addSubscription(
	rawURL, customName, importMode, userAgent string, autoUpdate bool, autoUpdateIntervalHr int, confirmed subscriptionConfirmation,
) (any, error) {
	if unwrapped, ok := parser.ExtractSubscriptionURL(rawURL); ok {
		rawURL = unwrapped
	}
	settings := s.store.Settings()
	proxyPort := 0
	if s.engine.IsRunning() && !strings.EqualFold(settings.OutboundMode, "DIRECT") {
		proxyPort = settings.MixedPort
	}
	mode := normalizeImportMode(importMode)
	cleanUA := parser.NormalizeStoredUserAgent(userAgent)
	if autoUpdateIntervalHr < 1 {
		autoUpdateIntervalHr = 24
	} else if autoUpdateIntervalHr > 720 {
		autoUpdateIntervalHr = 720
	}

	res, err := s.fetchSubscriptionWithFallback(rawURL, proxyPort, cleanUA, mode == "FULL_CONFIG", false)
	if err != nil {
		return nil, err
	}

	name := strings.TrimSpace(customName)
	if name == "" {
		name = res.Title
	}
	grp := model.ProxyGroup{
		Name:                 name,
		Type:                 model.GroupSubscription,
		SubscriptionUrl:      strings.TrimSpace(rawURL),
		UserAgent:            cleanUA,
		AutoUpdate:           autoUpdate,
		AutoUpdateIntervalHr: autoUpdateIntervalHr,
		LastUpdatedMs:        model.NowMs(),
		UploadBytes:          res.UserInfo.Upload,
		DownloadBytes:        res.UserInfo.Download,
		QuotaReported:        res.UserInfo.HasTotal, ExpiryReported: res.UserInfo.HasExpire,
		UsageReported: res.UserInfo.HasUpload && res.UserInfo.HasDownload,
		TotalBytes:    res.UserInfo.Total,
		ExpireMs:      res.UserInfo.ExpireMs,
		ImportMode:    mode,
	}

	if mode == "FULL_CONFIG" || res.HasProviders {
		applyCtx, applyCancel := context.WithTimeout(context.Background(), 20*time.Second)
		count, pgCount, ruleCount, warnings, handled, fErr := s.applyFullSubscriptionWithPublisher(applyCtx, &grp, res.RawBody, proxyPort, false, nil, nil, confirmed)
		applyCancel()
		if fErr != nil {
			return nil, fErr
		}
		if handled && count > 0 {
			grp, _ = s.store.GetGroup(grp.ID)
			_, _ = s.store.UpdateSettings(func(st *model.AppSettings) {
				st.SelectedGroupId = grp.ID
				if pgCount > 0 || ruleCount > 0 || grp.DefaultOutbound != "" {
					st.PolicyGroupsEnabled = true
				}
			})
			_ = s.store.PruneEmptyDefaultGroup()
			return map[string]any{"group": grp, "count": count, "pgCount": pgCount, "ruleCount": ruleCount, "warnings": warnings, "state": s.stateSnapshot()}, nil
		}
	}

	if len(res.Proxies) == 0 {
		return nil, fmt.Errorf("no valid proxy nodes found in subscription")
	}
	grp, err = s.store.CreateGroup(grp)
	if err != nil {
		return nil, err
	}

	profiles := make([]model.ProxyProfile, 0, len(res.Proxies))
	for _, p := range res.Proxies {
		profiles = append(profiles, model.ProxyProfile{
			GroupID:  grp.ID,
			Name:     p.Name,
			Protocol: p.Config.Protocol,
			Config:   p.Config,
		})
	}
	added, err := s.store.ReplaceGroupProfiles(grp.ID, profiles)
	if err != nil {
		_ = s.store.DeleteGroup(grp.ID)
		return nil, err
	}
	_, _ = s.store.UpdateSettings(func(st *model.AppSettings) {
		st.SelectedGroupId = grp.ID
	})
	_ = s.store.PruneEmptyDefaultGroup()
	return map[string]any{"group": grp, "count": len(added), "state": s.stateSnapshot()}, nil
}

func (s *Server) refreshSubscriptionGroup(grp model.ProxyGroup) (map[string]any, error) {
	return s.refreshSubscription(grp, false)
}

func (s *Server) refreshSubscription(grp model.ProxyGroup, automatic bool) (map[string]any, error) {
	return s.refreshConfirmedSubscription(grp, automatic, subscriptionConfirmation{})
}

func (s *Server) refreshConfirmedSubscription(grp model.ProxyGroup, automatic bool, confirmed subscriptionConfirmation) (map[string]any, error) {
	s.refreshMu.Lock()
	if s.refreshingGroups[grp.ID] {
		s.refreshMu.Unlock()
		return nil, errAlreadyRefreshing
	}
	s.refreshingGroups[grp.ID] = true
	s.refreshMu.Unlock()
	defer func() {
		s.refreshMu.Lock()
		delete(s.refreshingGroups, grp.ID)
		s.refreshMu.Unlock()
	}()

	latestAtStart, ok := s.store.GetGroup(grp.ID)
	if !ok {
		return nil, fmt.Errorf("subscription group not found")
	}
	if automatic && !isGroupDueForAutoUpdate(latestAtStart, model.NowMs(), 0) {
		return nil, fmt.Errorf("automatic subscription refresh no longer due")
	}
	grp = latestAtStart
	reqURL := strings.TrimSpace(grp.SubscriptionUrl)
	reqUA := parser.NormalizeStoredUserAgent(grp.UserAgent)
	reqMode := normalizeImportMode(grp.ImportMode)
	if reqURL == "" {
		return nil, fmt.Errorf("subscription URL is empty")
	}

	settings := s.store.Settings()
	proxyPort := 0
	if s.engine.IsRunning() && !strings.EqualFold(settings.OutboundMode, "DIRECT") {
		proxyPort = settings.MixedPort
	}
	isFullMode := reqMode == "FULL_CONFIG"

	res, err := s.fetchSubscriptionWithFallback(reqURL, proxyPort, reqUA, isFullMode, isFullMode && s.hasSubscriptionPolicies(grp))
	if err != nil {
		return nil, err
	}

	// Re-read latest group row before applying so we never overwrite a group whose URL, UA, or import mode
	// was changed (or deleted) while the network fetch was in flight.
	verifyGroupUnchanged := func(source *store.Store) (model.ProxyGroup, error) {
		latest, exists := source.GetGroup(grp.ID)
		if !exists {
			return model.ProxyGroup{}, fmt.Errorf("subscription group was deleted during refresh")
		}
		if (automatic && !isGroupDueForAutoUpdate(latest, model.NowMs(), 0)) ||
			strings.TrimSpace(latest.SubscriptionUrl) != reqURL ||
			parser.NormalizeStoredUserAgent(latest.UserAgent) != reqUA ||
			normalizeImportMode(latest.ImportMode) != reqMode {
			return model.ProxyGroup{}, fmt.Errorf("subscription settings changed during refresh; stale response discarded")
		}
		return latest, nil
	}

	latest, err := verifyGroupUnchanged(s.store)
	if err != nil {
		return nil, err
	}

	applyFreshMeta := func(view *store.Store) error {
		metaGrp, mErr := verifyGroupUnchanged(view)
		if mErr != nil {
			return mErr
		}
		metaGrp.LastUpdatedMs = model.NowMs()
		// Header values are a snapshot, never merge counters across refreshes.
		metaGrp.UploadBytes = res.UserInfo.Upload
		metaGrp.DownloadBytes = res.UserInfo.Download
		metaGrp.TotalBytes = res.UserInfo.Total
		metaGrp.ExpireMs = res.UserInfo.ExpireMs
		metaGrp.QuotaReported = res.UserInfo.HasTotal
		metaGrp.ExpiryReported = res.UserInfo.HasExpire
		metaGrp.UsageReported = res.UserInfo.HasUpload && res.UserInfo.HasDownload
		_, uErr := view.UpdateGroup(metaGrp)
		return uErr
	}

	// A successful timestamp belongs to the same transaction as the data.
	// Unchanged documents have no candidate and only need a metadata update.
	var publish subscriptionPublisher
	published := false
	if runtime.GOOS == "darwin" {
		publish = func(view *store.Store, commit func() error, remap map[int64]int64) error {
			if err := applyFreshMeta(view); err != nil {
				return err
			}
			if err := s.publishMacSubscription(view, commit, remap, automatic); err != nil {
				if errors.Is(err, errSubscriptionDeferred) {
					s.markSubscriptionDeferred(grp.ID, true)
				}
				return err
			}
			s.markSubscriptionDeferred(grp.ID, false)
			published = true
			return nil
		}
	}
	finish := func(count int) error {
		if published {
			return nil
		}
		if publish != nil {
			meta, commit := s.store.PrepareSubscription()
			if err := applyFreshMeta(meta); err != nil {
				return err
			}
			if err := commit(); err != nil {
				return err
			}
			s.markSubscriptionDeferred(grp.ID, false)
			return nil
		}
		if err := applyFreshMeta(s.store); err != nil {
			return err
		}
		if s.engine.IsRunning() {
			if _, err := s.reloadCoreIfRunningIfChanged(); err != nil {
				return fmt.Errorf("subscription updated (%d nodes), but failed to reload running core: %w", count, err)
			}
		}
		return nil
	}

	if isFullMode || res.HasProviders {
		applyCtx, applyCancel := context.WithTimeout(context.Background(), 20*time.Second)
		count, pgCount, ruleCount, warnings, handled, fErr := s.applyFullSubscriptionWithPublisher(
			applyCtx,
			&latest,
			res.RawBody,
			proxyPort,
			true,
			func() error {
				_, vErr := verifyGroupUnchanged(s.store)
				return vErr
			}, publish, confirmed,
		)
		applyCancel()
		if fErr != nil {
			return nil, fErr
		}
		if handled && (count > 0 || pgCount > 0) {
			if err := finish(count); err != nil {
				return nil, err
			}
			return map[string]any{"count": count, "pgCount": pgCount, "ruleCount": ruleCount, "warnings": warnings, "state": s.stateSnapshot()}, nil
		}
	}

	if len(res.Proxies) == 0 {
		return nil, fmt.Errorf("no valid proxy nodes found in subscription")
	}

	profiles := make([]model.ProxyProfile, 0, len(res.Proxies))
	for _, p := range res.Proxies {
		profiles = append(profiles, model.ProxyProfile{
			GroupID:  latest.ID,
			Name:     p.Name,
			Protocol: p.Config.Protocol,
			Config:   p.Config,
		})
	}
	existingProfiles := s.groupProfiles(latest.ID)
	count := len(existingProfiles)
	if !profilesContentEqual(existingProfiles, profiles) {
		candidate, commit := s.store.PrepareSubscription()
		if _, err := verifyGroupUnchanged(s.store); err != nil {
			return nil, err
		}
		added, remap, err := candidate.ReplaceGroupProfilesWithRemap(latest.ID, profiles)
		if err != nil {
			return nil, err
		}
		if err := s.repairPolicySelections(candidate, 0, nil); err != nil {
			return nil, err
		}
		if err := s.validateSubscriptionCandidate(candidate, latest.ID, added); err != nil {
			return nil, err
		}
		if publish != nil {
			err = publish(candidate, commit, remap)
		} else {
			err = s.commitSubscription(commit, remap)
		}
		if err != nil {
			return nil, err
		}
		count = len(added)
	}
	if err := finish(count); err != nil {
		return nil, err
	}
	return map[string]any{"count": count, "state": s.stateSnapshot()}, nil
}

const autoUpdateFailureBackoffMs = int64(15 * 60 * 1000)

func isGroupDueForAutoUpdate(g model.ProxyGroup, nowMs, lastAttemptMs int64) bool {
	if g.Type != model.GroupSubscription || !g.AutoUpdate || strings.TrimSpace(g.SubscriptionUrl) == "" {
		return false
	}
	if lastAttemptMs > 0 && nowMs-lastAttemptMs < autoUpdateFailureBackoffMs {
		return false
	}
	hours := g.AutoUpdateIntervalHr
	if hours < 1 {
		hours = 1
	} else if hours > 720 {
		hours = 720
	}
	intervalMs := int64(hours) * 3_600_000
	return nowMs-g.LastUpdatedMs >= intervalMs
}

func (s *Server) autoUpdateLoop() {
	initTimer := time.NewTimer(10 * time.Second)
	defer initTimer.Stop()
	select {
	case <-s.stopCh:
		return
	case <-initTimer.C:
	}

	s.checkAndAutoUpdateDueSubscriptions()

	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.checkAndAutoUpdateDueSubscriptions()
		}
	}
}

func (s *Server) checkAndAutoUpdateDueSubscriptions() int {
	nowMs := model.NowMs()
	groups := s.store.Groups()
	var due []model.ProxyGroup
	s.refreshMu.Lock()
	for _, g := range groups {
		if isGroupDueForAutoUpdate(g, nowMs, s.autoUpdateAttemptMs[g.ID]) {
			due = append(due, g)
		}
	}
	s.refreshMu.Unlock()

	updated := 0
	deferred := false
	for _, g := range due {
		select {
		case <-s.stopCh:
			return updated
		default:
		}
		s.refreshMu.Lock()
		s.autoUpdateAttemptMs[g.ID] = model.NowMs()
		s.refreshMu.Unlock()
		if _, err := s.refreshSubscription(g, true); err == nil {
			updated++
		} else if errors.Is(err, errSubscriptionDeferred) {
			deferred = true
			s.engine.LogHub().AppendSystem(2, errSubscriptionDeferred.Error())
		} else if s.engine != nil {
			s.engine.LogHub().AppendSystem(3, fmt.Sprintf("auto-update subscription #%d failed: %s", g.ID, failedRefresh(g.ID, err).Reason))
		}
	}
	if updated > 0 || deferred {
		s.broadcast("event/stateSync", s.stateSnapshot())
	}
	return updated
}

func (s *Server) runUrlTestBatch(profileIDs []int64) (any, error) {
	return s.prepareURLTest(context.Background(), urlTestRequest{ProfileIDs: profileIDs})()
}

// macOS ordinary node tests should measure the same isolated path whether
// launched from the dashboard or from the list. Preserve live sessions for
// stateful endpoints and chains which can require a fixed port or login.
func preferLiveProbe(p model.ProxyProfile) bool {
	if runtime.GOOS != "darwin" || p.Config.DetourRef != "" {
		return true
	}
	switch p.Config.Protocol {
	case model.ProtocolWireGuard, model.ProtocolOpenConnect, model.ProtocolOpenVPN, model.ProtocolChain:
		return true
	}
	return false
}

func (s *Server) setProbeDelay(id int64, delay int, original model.AppSettings) {
	if !s.engine.IsRunning() {
		return
	}
	tag := topology.NodeTag(id)
	if runtime.GOOS == "darwin" && !original.PolicyGroupsEnabled && original.SelectedProfileId == id && original.OutboundMode != "DIRECT" {
		// A single selected outbound is named proxy. A delayed result must
		// never be published as the delay of a newly selected profile.
		current := s.store.Settings()
		if !current.PolicyGroupsEnabled && current.SelectedProfileId == id && current.OutboundMode != "DIRECT" {
			tag = "proxy"
		}
	}
	s.engine.SetOutboundDelay(tag, delay)
}

func (s *Server) runUrlTestBatchWithContext(probeCtx context.Context, req urlTestRequest) (any, error) {
	profileIDs := req.ProfileIDs
	if err := probeCtx.Err(); err != nil {
		return nil, err
	}
	targets := make([]model.ProxyProfile, 0, len(profileIDs))
	eligible := make(map[int64]bool, len(profileIDs))
	byTag := make(map[string]*model.ProxyProfile)
	var tags []string
	for _, id := range profileIDs {
		if err := probeCtx.Err(); err != nil {
			return nil, err
		}
		if eligible[id] {
			continue
		}
		if prof, ok := s.store.GetProfile(id); ok && prof.Config.Protocol != model.ProtocolCustom {
			eligible[id] = true
			targets = append(targets, prof)
			tag := fmt.Sprintf("node-%d", prof.ID)
			byTag[tag] = &targets[len(targets)-1]
			tags = append(tags, tag)
		}
	}
	if len(targets) == 0 {
		return req.summary(eligible, map[int64]int{}, false), nil
	}

	settings := s.store.Settings()
	// Fast path: when testing a single node that is already compiled inside the live running core,
	// probe it directly so HistoryStorage & runtimeGroups refresh immediately with zero temporary box spin-up.
	if len(targets) == 1 && preferLiveProbe(targets[0]) && s.engine.IsRunning() {
		pid := targets[0].ID
		liveTag := topology.NodeTag(pid)
		pCtx, pCancel := context.WithTimeout(probeCtx, 6*time.Second)
		ms, found, testErr := s.engine.TestSingleOutbound(pCtx, liveTag, settings.UrlTestUrl, 5000)
		if !found && !settings.PolicyGroupsEnabled && settings.OutboundMode != "DIRECT" && pid == settings.SelectedProfileId {
			ms, found, testErr = s.engine.TestSingleOutbound(pCtx, "proxy", settings.UrlTestUrl, 5000)
		}
		pCancel()
		if probeCtx.Err() != nil {
			return nil, probeCtx.Err()
		}
		if found {
			if testErr != nil {
				ms = 0
			}
			detail := engine.SanitizeProbeError(testErr)
			if !s.publishMeasurement(targets[0], ms, req.run, req.ProbeID, detail, settings) {
				return map[string]any{"superseded": true}, nil
			}
			_ = s.store.Flush()
			s.broadcast("event/stateSync", s.stateSnapshot())
			return req.summary(eligible, map[int64]int{pid: ms}, false), nil
		}
	}

	profiles, groups := s.store.Profiles(), s.store.AllEffectivePolicyGroups()
	if err := probeCtx.Err(); err != nil {
		return nil, err
	}
	cfgJson, compileErrors, err := config.BuildBatchUrlTestConfigWithTopologyDetailed(targets, profiles, groups, settings)

	results := make(map[int64]int)
	var resMu sync.Mutex
	if len(compileErrors) > 0 {
		filteredTags := make([]string, 0, len(tags))
		for _, tag := range tags {
			if probeCtx.Err() != nil {
				break
			}
			id := byTag[tag].ID
			if cerr, failed := compileErrors[id]; failed {
				if s.publishMeasurement(*byTag[tag], 0, req.run, req.ProbeID, engine.SanitizeStageError("configuration", cerr), settings) {
					results[id] = 0
				}
				continue
			}
			filteredTags = append(filteredTags, tag)
		}
		tags = filteredTags
	}
	if err != nil {
		if len(results) > 0 {
			_ = s.store.Flush()
			s.broadcast("event/stateSync", s.stateSnapshot())
		}
		return nil, errors.New(engine.SanitizeStageError("configuration", err))
	}

	ctx, cancel := context.WithTimeout(probeCtx, 75*time.Second)
	defer cancel()

	if len(tags) > 0 {
		report := func(r engine.UrlTestBatchResult) {
			if ctx.Err() != nil {
				return
			}
			target := byTag[r.Tag]
			if target == nil || target.ID <= 0 {
				return
			}
			id := target.ID
			if s.publishMeasurement(*target, r.LatencyMs, req.run, req.ProbeID, r.Error, settings) {
				resMu.Lock()
				results[id] = r.LatencyMs
				resMu.Unlock()
			}
		}
		run := func(part []string) error {
			raw := cfgJson
			if len(part) != len(tags) {
				subset := make([]model.ProxyProfile, 0, len(part))
				for _, tag := range part {
					subset = append(subset, *byTag[tag])
				}
				var buildErr error
				raw, _, buildErr = config.BuildBatchUrlTestConfigWithTopologyDetailed(subset, profiles, groups, settings)
				if buildErr != nil {
					return buildErr
				}
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			return s.engine.UrlTestBatch(ctx, raw, part, settings.UrlTestUrl, settings.UrlTestConcurrency, 5000, report)
		}
		err = runProbePartitions(ctx, tags, run, report)
	}
	if probeCtx.Err() != nil {
		return nil, probeCtx.Err()
	}
	resMu.Lock()
	hasResults := len(results) > 0
	resMu.Unlock()
	if hasResults {
		_ = s.store.Flush()
	}
	if err != nil && ctx.Err() == nil {
		return nil, errors.New(engine.SanitizeProbeError(err))
	}
	if s.engine.IsRunning() {
		s.broadcast("event/stateSync", s.stateSnapshot())
	}
	return req.summary(eligible, results, errors.Is(ctx.Err(), context.DeadlineExceeded)), nil
}

// Split only failures raised before the first worker starts. Never repeat
// completed network probes or extend the original cancellation deadline.
func runProbePartitions(
	ctx context.Context,
	tags []string,
	run func([]string) error,
	report func(engine.UrlTestBatchResult),
) error {
	var probe func([]string) error
	probe = func(part []string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := run(part)
		var stage *engine.ProbeStageError
		if err == nil || ctx.Err() != nil || !errors.As(err, &stage) {
			return err
		}
		switch stage.Stage {
		case "configuration", "core setup", "core startup":
		default:
			return err
		}
		if len(part) == 1 {
			if len(tags) == 1 {
				return err
			}
			report(engine.UrlTestBatchResult{Tag: part[0], Error: engine.SanitizeProbeError(err)})
			return nil
		}
		mid := len(part) / 2
		if err := probe(part[:mid]); err != nil {
			return err
		}
		return probe(part[mid:])
	}
	return probe(tags)
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// findPrimarySelector resolves the compiled primary policy group (matching topology.Compile's
// first group in (OrderIndex, ID) order, NEVER skipping hidden groups) and returns it only if
// it is a selector. When runningPrimaryTag is known, it matches that exact tag.
func findPrimarySelector(effectivePGs []model.PolicyGroup, runningPrimaryTag string) *model.PolicyGroup {
	if len(effectivePGs) == 0 {
		return nil
	}
	var primary *model.PolicyGroup
	if runningPrimaryTag != "" {
		for i := range effectivePGs {
			if effectivePGs[i].Tag == runningPrimaryTag {
				primary = &effectivePGs[i]
				break
			}
		}
	} else {
		primary = &effectivePGs[0]
		for i := 1; i < len(effectivePGs); i++ {
			if effectivePGs[i].OrderIndex < primary.OrderIndex ||
				(effectivePGs[i].OrderIndex == primary.OrderIndex && effectivePGs[i].ID < primary.ID) {
				primary = &effectivePGs[i]
			}
		}
	}
	if primary == nil || !strings.EqualFold(primary.Type, "selector") {
		return nil
	}
	return primary
}

func parsePolicyNodeSelectionID(ref string) (int64, bool) {
	trimmed := strings.TrimSpace(ref)
	if strings.HasPrefix(trimmed, "node:") {
		id, err := strconv.ParseInt(strings.TrimPrefix(trimmed, "node:"), 10, 64)
		return id, err == nil && id > 0
	}
	return topology.ParseProfileIDFromTag(trimmed)
}

// repairPolicySelections resolves shared selectors in the active subscription's
// scope only. A background subscription can also own private FULL_CONFIG groups.
func (s *Server) repairPolicySelections(staged *store.Store, ownerID int64, lostSelections map[string]string) error {
	activeID := s.activeRoutingGroupIDFromStore(staged, staged.Settings())
	if ownerID > 0 && ownerID != activeID {
		if _, owned := staged.EffectivePolicyGroupsForSub(ownerID); owned {
			if err := s.repairDanglingSelectorsForGroup(staged, ownerID, lostSelections, true); err != nil {
				return err
			}
		}
		lostSelections = nil
	}
	return s.repairDanglingSelectorsForGroup(staged, activeID, lostSelections, true)
}

// repairDanglingSelectorsForGroup inspects the compiled selector topology for targetGroupID and
// repairs any selector whose explicitly persisted node:<id> (or lostSelections entry from a
// FULL_CONFIG refresh) is no longer a compiled member of that selector. Explicit "direct",
// "block", "pg:*" auto groups, initial empty selections, and still-valid node selections are
// preserved verbatim. When strict is true and a selector on an active routing chain (primary,
// final, or any enabled routing rule target, transitively through selected sub-groups) has no
// remaining selectable proxy node, an error is returned instead of silently falling back to direct.
func (s *Server) repairDanglingSelectorsForGroup(
	staged *store.Store,
	targetGroupID int64,
	lostSelections map[string]string,
	strict bool,
) error {
	st := staged.Settings()
	if len(staged.Profiles()) == 0 || (!st.PolicyGroupsEnabled && len(lostSelections) == 0) {
		return nil
	}
	effectivePGs, _ := staged.EffectivePolicyGroupsForSub(targetGroupID)
	if len(effectivePGs) == 0 {
		return nil
	}
	snap, err := config.CompilePolicyGroupTopology(
		st.SelectedProfileId,
		targetGroupID,
		staged.Profiles(),
		effectivePGs,
		staged.AllEffectivePolicyGroups(),
		st,
	)
	if err != nil {
		return err
	}
	primaryTag := snap.PrimaryTag
	groupTypes := snap.GroupTypes
	groupMembers := snap.GroupMembers

	activeGroupID := s.activeRoutingGroupIDFromStore(staged, st)
	syncGlobalSelection := targetGroupID == activeGroupID
	rules, defaultFinal := staged.EffectiveRoutingForGroup(targetGroupID, true, st.ActiveRoutingProfileID)
	protected := computeProtectedPolicyGroups(primaryTag, snap.FinalOutbound, defaultFinal, effectivePGs, rules, groupTypes, groupMembers)

	// Process the primary selector first (so any SelectedProfileId sync feeds child selectors),
	// then repair any secondary/nested selectors that also point at a deleted/lost node.
	ordered := make([]*model.PolicyGroup, 0, len(effectivePGs))
	for i := range effectivePGs {
		if effectivePGs[i].Tag == primaryTag {
			ordered = append(ordered, &effectivePGs[i])
			break
		}
	}
	for i := range effectivePGs {
		if effectivePGs[i].Tag != primaryTag {
			ordered = append(ordered, &effectivePGs[i])
		}
	}

	for _, pg := range ordered {
		if !strings.EqualFold(groupTypes[pg.Tag], topology.GroupTypeSelector) ||
			!strings.EqualFold(pg.Type, "selector") {
			continue
		}
		oldNodeID, wasNodeRef := parsePolicyNodeSelectionID(pg.Selected)
		previous, isLost := lostSelections[pg.Tag]
		if !wasNodeRef && !isLost {
			continue
		}
		members := groupMembers[pg.Tag]
		if wasNodeRef && !isLost && containsString(members, topology.NodeTag(oldNodeID)) {
			continue
		}

		curSt := staged.Settings()
		var replacementID int64
		if curSt.SelectedProfileId > 0 && containsString(members, topology.NodeTag(curSt.SelectedProfileId)) {
			if _, ok := staged.GetProfile(curSt.SelectedProfileId); ok {
				replacementID = curSt.SelectedProfileId
			}
		}
		if replacementID <= 0 {
			for _, m := range members {
				if pid, ok := topology.ParseProfileIDFromTag(m); ok {
					if prof, exists := staged.GetProfile(pid); exists {
						replacementID = prof.ID
						if pg.Tag == primaryTag && syncGlobalSelection {
							if _, err := staged.UpdateSettings(func(cur *model.AppSettings) {
								cur.SelectedProfileId = prof.ID
								cur.SelectedGroupId = prof.GroupID
								if cur.LastProfileByGroup == nil {
									cur.LastProfileByGroup = map[int64]int64{}
								}
								cur.LastProfileByGroup[prof.GroupID] = prof.ID
							}); err != nil {
								return err
							}
						}
						break
					}
				}
			}
		}
		if replacementID <= 0 {
			if strict && protected[pg.Tag] {
				return fmt.Errorf("no selectable proxy node remains in policy group %q", pg.Tag)
			}
			// Keep the original node intent on idle groups. Clearing it would
			// make a later activation indistinguishable from a first import.
			if isLost {
				if err := staged.UpdatePolicyGroupSelectionForOrigin(pg.Tag, previous, pg.OriginGroupId); err != nil {
					return err
				}
			}
			continue
		}
		if err := staged.UpdatePolicyGroupSelectionForOrigin(pg.Tag, fmt.Sprintf("node:%d", replacementID), pg.OriginGroupId); err != nil {
			return err
		}
	}
	return nil
}

// computeProtectedPolicyGroups returns the transitive set of policy group tags reachable from
// the compiled primary group, final outbound, default routing final, and enabled routing rules.
func computeProtectedPolicyGroups(
	primaryTag string,
	finalOutbound string,
	defaultFinal string,
	effectivePGs []model.PolicyGroup,
	rules []model.RoutingRule,
	groupTypes map[string]string,
	groupMembers map[string][]string,
) map[string]bool {
	protected := make(map[string]bool)
	pgByTag := make(map[string]model.PolicyGroup, len(effectivePGs))
	for _, pg := range effectivePGs {
		pgByTag[pg.Tag] = pg
	}
	queue := make([]string, 0, 8)
	enqueueRef := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		if strings.HasPrefix(trimmed, "pg:") {
			trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "pg:"))
		}
		if _, ok := groupTypes[trimmed]; ok && !protected[trimmed] {
			queue = append(queue, trimmed)
		}
	}
	enqueueRef(primaryTag)
	enqueueRef(finalOutbound)
	enqueueRef(defaultFinal)
	for _, r := range rules {
		if r.Enabled {
			enqueueRef(r.Outbound)
		}
	}
	for len(queue) > 0 {
		tag := queue[0]
		queue = queue[1:]
		if protected[tag] {
			continue
		}
		protected[tag] = true
		members := groupMembers[tag]
		if strings.EqualFold(groupTypes[tag], topology.GroupTypeSelector) {
			pg, ok := pgByTag[tag]
			if !ok {
				continue
			}
			sel := strings.TrimSpace(pg.Selected)
			if sel == "" {
				if len(members) > 0 {
					enqueueRef(members[0])
				}
				continue
			}
			target := sel
			if strings.HasPrefix(target, "pg:") {
				target = strings.TrimSpace(strings.TrimPrefix(target, "pg:"))
			}
			if _, isGroup := groupTypes[target]; isGroup && containsString(members, target) {
				enqueueRef(target)
			}
		} else {
			for _, m := range members {
				enqueueRef(m)
			}
		}
	}
	return protected
}

func liveGroupHasMember(groups []model.OutboundGroupSnapshot, groupTag, targetTag string) bool {
	for _, g := range groups {
		if g.Tag != groupTag {
			continue
		}
		for _, m := range g.All {
			if m == targetTag {
				return true
			}
		}
		return false
	}
	return false
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func (s *Server) stopRunningCoreOnlyLocked() error {
	s.macStopDeferred = false
	s.runtimeGen++
	s.clearPendingAppScanCatchup()
	if s.winBridge != nil {
		s.winBridge.Stop()
	}
	_ = s.settleTrafficSnapshot(time.Now(), true, true)
	stopErr := s.engine.Stop()
	if !model.IsMacRelease() && s.manageSysProxyInCore() {
		if err := s.disableProxy(); err != nil {
			s.engine.LogHub().AppendSystem(3, "system proxy disable warning: "+err.Error())
		}
	}
	s.publishEngineStoppedLocked(stopErr, s.engine.PendingCleanup())
	return stopErr
}

// syncPrimarySelectorToNode uses the shared topology compiler (handling sourceGroupIds=-1,
// explicit source lists, dynamicFilterName regexes, cycle skips, and overrides) to align
// the compiled primary selector with target. When forceSelect is true (explicit profile/select),
// a target excluded from the compiled primary selector is rejected instead of silently falling back.
func syncPrimarySelectorToNode(staged *store.Store, target model.ProxyProfile, forceSelect bool) error {
	st := staged.Settings()
	if !st.PolicyGroupsEnabled || target.ID <= 0 {
		return nil
	}
	effectivePGs, isFullSub := staged.EffectivePolicyGroupsForSub(target.GroupID)
	if len(effectivePGs) == 0 {
		return nil
	}
	primaryTag, groupTypes, groupMembers, err := config.CompilePolicyGroupSnapshot(
		target.ID,
		target.GroupID,
		staged.Profiles(),
		effectivePGs,
		staged.AllEffectivePolicyGroups(),
		st,
	)
	if err != nil {
		return err
	}
	if primaryTag == "" || !strings.EqualFold(groupTypes[primaryTag], topology.GroupTypeSelector) {
		return nil
	}
	nodeTag := topology.NodeTag(target.ID)
	contains := containsString(groupMembers[primaryTag], nodeTag)
	if !contains {
		if forceSelect {
			return fmt.Errorf("node %q is excluded by policy group %q and cannot be selected directly", target.Name, primaryTag)
		}
		return nil
	}
	var primary *model.PolicyGroup
	for i := range effectivePGs {
		if effectivePGs[i].Tag == primaryTag {
			primary = &effectivePGs[i]
			break
		}
	}
	if primary == nil || !strings.EqualFold(primary.Type, "selector") {
		return nil
	}
	if !forceSelect {
		// On group/activate, preserve a FULL_CONFIG subscription's own remembered selection
		// and preserve shared auto-group refs (pg:*) that dynamically track the active subscription.
		if isFullSub {
			return nil
		}
		if strings.HasPrefix(strings.TrimSpace(primary.Selected), "pg:") {
			return nil
		}
	}
	return staged.UpdatePolicyGroupSelectionForOrigin(primary.Tag, fmt.Sprintf("node:%d", target.ID), primary.OriginGroupId)
}

func (s *Server) parseScopedGroupParam(rawParams json.RawMessage) (int64, error) {
	trimmed := strings.TrimSpace(string(rawParams))
	if trimmed == "" || trimmed == "null" {
		return 0, fmt.Errorf("groupId is required")
	}
	var p struct {
		GroupID   *int64 `json:"groupId"`
		AllGroups bool   `json:"allGroups"`
	}
	if err := json.Unmarshal(rawParams, &p); err != nil {
		return 0, fmt.Errorf("invalid groupId parameter: %w", err)
	}
	if p.AllGroups {
		if p.GroupID != nil {
			return 0, fmt.Errorf("groupId and allGroups cannot be combined")
		}
		return 0, nil
	}
	if p.GroupID == nil || *p.GroupID <= 0 {
		return 0, fmt.Errorf("valid positive groupId is required")
	}
	targetID := *p.GroupID
	for _, g := range s.store.Groups() {
		if g.ID == targetID {
			return targetID, nil
		}
	}
	return 0, fmt.Errorf("group %d not found", targetID)
}
