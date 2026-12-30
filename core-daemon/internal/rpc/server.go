package rpc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/dashboard"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/operation"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/hacrubin/hacbox/core-daemon/internal/sysproxy"
	"github.com/hacrubin/hacbox/core-daemon/internal/userfile"
	"github.com/hacrubin/hacbox/core-daemon/internal/winbridge"
	"github.com/hacrubin/hacbox/core-shared/controller"
)

type sysProxyDriver struct {
	observe      func(int) string
	recoverStale func(ctx context.Context, dataDir string, fromRunOnce bool) error
	isActive     func() bool
	enable       func(host string, port int, bypass []string, userSID string) error
	disable      func(userSID string) error
	syncUser     func(ctx context.Context, target string, bypass []string, clear bool) error
}

var defaultSysProxyDriver = sysProxyDriver{
	observe:      sysproxy.AppliedState,
	recoverStale: sysproxy.RecoverStaleProxy,
	isActive:     sysproxy.IsActive,
	enable:       sysproxy.Enable,
	disable:      sysproxy.Disable,
	syncUser:     sysproxy.SyncUserProxy,
}

type Server struct {
	changes                                               changeHistory
	operations                                            operation.Registry
	requestBytes                                          atomic.Int64
	measurementMu                                         sync.Mutex
	probeCounter                                          atomic.Uint64
	undo                                                  *store.Undo // protected by opMu
	ruleSetMu                                             sync.Mutex
	ruleSetGeneration                                     uint64 // protected by ruleSetMu
	backupMu                                              sync.Mutex
	localPreview, cloudPreview, groupPreview, pushPreview backupTicket
	proxyRecoveryPending                                  atomic.Bool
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
	dashboardHandoff         *dashboard.Ticket
	controllerEpoch          uint64
	activeWinBridge          bool
	activeWinBridgeEntries   []model.PerAppEntry
	activeSysProxy           bool
	proxyChange              string
	activeSysProxyTarget     string
	connectedSinceMs         int64
	tunActive                bool
	lastError                string
	stopGen                  uint64
	selectionRecovery        bool // opMu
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

	sampler               trafficSampler
	writer                trafficWriter
	detachedTraffic       *engine.TrafficTracker
	trafficMu             sync.Mutex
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

	stopCh         chan struct{}
	shutdownDone   chan struct{}
	shutdownResult ShutdownReport
	stopOnce       sync.Once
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
