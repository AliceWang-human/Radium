package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/userfile"
	"github.com/hacrubin/hacbox/core-shared/controller"
	"github.com/hacrubin/hacbox/core-shared/outboundgroup"
	coreruntime "github.com/hacrubin/hacbox/core-shared/runtime"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	singjson "github.com/sagernet/sing/common/json"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/sagernet/sing/service/pause"
)

// Lifecycle deadlines (H1). Stop matches sing-box's own StopTimeout
// constant (5s); measured healthy stops take ~0.01-0.02s, so 5s is pure
// headroom for a wedged Close, not a normal-path cost. Start gets 20s:
// sing-box's StartTimeout monitor fires at 10s, TUN helper acknowledgement
// and rule-set loading can legitimately exceed that on a slow disk, and
// the desktop start RPC allows 35s.
const (
	engineStopTimeout  = 5 * time.Second
	engineStartTimeout = 20 * time.Second
	// After a start deadline fires we cancel the instance context and give
	// Start this long to unwind before abandoning the generation.
	engineStartGrace = 2 * time.Second
)

var (
	// ErrStopTimeout means the deadline expired, not that the listener
	// and routes have been released. PendingCleanup tracks actual completion.
	ErrStopTimeout = errors.New("core_stop_timeout: engine did not stop in time; core_restart_required")
	// ErrStartTimeout means instance.Start exceeded the deadline; the
	// generation is abandoned and the instance is closed whenever Start
	// eventually returns, so it can never publish after the caller gave up.
	ErrStartTimeout = errors.New("core_start_timeout: engine did not start in time")
	// ErrStartAbandoned means a stop arrived while start was in flight and
	// won: the started instance was closed instead of published.
	ErrStartAbandoned = errors.New("core_start_abandoned: stop arrived during start")
)

type Engine struct {
	// mu guards the fields below and is only ever held briefly (pointer
	// swap on publish/detach). box.Start/Close run outside mu so Stats,
	// IsRunning and mode switches never queue behind a wedged core.
	mu sync.Mutex
	// lifeSem serialises start vs stop operations (cap 1). Unlike mu it
	// may be held across Start/Close, so acquisition is always timed.
	lifeOnce sync.Once
	lifeSem  chan struct{}
	// gen identifies the current start attempt; abandonedGen records a
	// generation a timed-out stop/start gave up on. A start that finishes
	// after its generation was abandoned closes itself unpublished.
	gen              uint64
	abandonedThrough uint64
	// pendingCleanup is closed when an abandoned instance (timed-out
	// start/stop/close) has fully closed in the background. While it is
	// open, start/stop must not race the abandoned instance's listener
	// or TUN routes: they wait briefly, then fail core_restart_required.
	pendingCleanup chan struct{}
	// draining covers an abandoned lifecycle operation, including any
	// cleanup it starts after a concurrent Stop has timed out.
	draining   chan struct{}
	running    atomic.Bool
	tracker    atomic.Pointer[TrafficTracker]
	modes      *macModes
	workingDir string
	tempDir    string
	box        *box.Box
	ctx        context.Context
	cancel     context.CancelFunc
	tunLivePtr *atomic.Bool
	pauseMgr   pause.Manager
	trimTimer  *time.Timer
	logHub     *LogHub
	primaryTag string
	tsGen      uint64
	tsActive   bool
	tsStatus   *model.TailscaleStatusSnapshot
	tsListener func(model.TailscaleStatusSnapshot)
}

func New(workingDir, tempDir string) *Engine {
	_ = os.MkdirAll(workingDir, 0o755)
	_ = os.MkdirAll(tempDir, 0o755)
	return &Engine{
		workingDir: workingDir,
		tempDir:    tempDir,
		logHub:     NewLogHub(),
	}
}

func Version() string {
	return fmt.Sprintf("sing-box %s (%s %s/%s)", C.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

func SingBoxVersion() string {
	return C.Version
}

func (e *Engine) LogHub() *LogHub {
	return e.logHub
}

func nullLogOutput() string {
	if runtime.GOOS == "windows" {
		return `\\.\NUL`
	}
	return "/dev/null"
}

func (e *Engine) newBaseContext() context.Context {
	return e.newRoutingContext(nil)
}

func (e *Engine) newRoutingContext(modes *macModes) context.Context {
	ctx := service.ContextWithDefaultRegistry(context.Background())
	wd := e.workingDir
	td := e.tempDir
	if wd == "" {
		wd = "."
	}
	if td == "" {
		td = os.TempDir()
	}
	ctx = filemanager.WithDefault(ctx, wd, td, os.Getuid(), os.Getgid())
	ctx = pause.WithDefaultManager(ctx)
	ctx = service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
	var inbounds adapter.InboundRegistry = include.InboundRegistry()
	if modes != nil {
		ctx = service.ContextWithRegistry(ctx, &modeRegistry{service.RegistryFromContext(ctx), modes})
		inbounds = &modeInbounds{inbounds, modes}
	}
	return box.Context(
		ctx,
		inbounds,
		outboundgroup.NewOutboundRegistry(),
		outboundgroup.NewEndpointRegistry(),
		coreruntime.WrapDNSTransportRegistry(include.DNSTransportRegistry()),
		coreruntime.WrapServiceRegistry(include.ServiceRegistry()),
		include.CertificateProviderRegistry(),
	)
}

// decodeListeners is also used to inspect the mixed listener of an already
// running session. Only parseNetworkOptions may prepare a new runtime.
func decodeListeners(ctx context.Context, configJson string) (option.Options, error) {
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, []byte(configJson))
	if err != nil {
		return option.Options{}, E.Cause(err, "invalid sing-box config")
	}
	if policy := model.DesktopNetwork(); policy != nil {
		if err := validateMacListeners(opts, *policy); err != nil {
			return option.Options{}, err
		}
	}
	return opts, nil
}

func parseSingBoxOptions(ctx context.Context, configJson string) (option.Options, error) {
	// Probes and standalone config checks have no local TUN consent.
	return parseNetworkOptions(ctx, configJson, false)
}

func parseNetworkOptions(ctx context.Context, configJson string, tunEnabled bool) (option.Options, error) {
	opts, err := decodeListeners(ctx, configJson)
	if err != nil {
		return option.Options{}, err
	}
	if policy := model.DesktopNetwork(); policy != nil {
		// Raw profiles can supply log.output, bypassing the private store.
		if opts.Log != nil {
			opts.Log.Output = nullLogOutput()
		}
		if err := checkMacResources(ctx, &opts); err != nil {
			return option.Options{}, err
		}
		if err := validateMacTun(opts, *policy, tunEnabled); err != nil {
			return option.Options{}, err
		}
	}
	return opts, nil
}

func (e *Engine) CheckConfig(configJson string) error {
	return e.CheckConfigWithController(configJson, controller.Settings{})
}

// CheckConfigWithController validates configJson with the managed external controllers
// applied, including effective TCP listener conflict checks, without binding any sockets
// or leaking device-local secrets into preview outputs.
func (e *Engine) CheckConfigWithController(configJson string, external controller.Settings) error {
	return e.CheckConfigWithNetworkMode(configJson, external, false)
}

func validateControllers(configJson string, external controller.Settings) error {
	if err := model.CheckLabController(external); err != nil {
		return err
	}
	if err := external.Validate(0); err != nil {
		return err
	}
	return controller.CheckEffectiveConflicts(configJson, external)
}

// CheckConfigWithNetworkMode verifies the local setting against the final
// configuration after subscription, raw profile and override processing.
func (e *Engine) CheckConfigWithNetworkMode(configJson string, external controller.Settings, tunEnabled bool) error {
	if err := validateControllers(configJson, external); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(e.newBaseContext())
	defer cancel()

	opts, err := parseNetworkOptions(ctx, configJson, tunEnabled)
	if err != nil {
		return err
	}
	effective := external
	// Do not require offline dashboard static files to be unpacked just to validate config syntax.
	effective.Native.Dashboard = false
	if err := effective.Apply(&opts); err != nil {
		return err
	}
	instance, pendingEndpoints, err := construct(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		return err
	}
	return errors.Join(pendingEndpoints.discard(), closeBox(cancel, instance))
}

func (e *Engine) Start(configJson string) error {
	return e.StartWithController(configJson, controller.Settings{})
}

// StartWithController keeps device-local credentials out of previews and probes.
func (e *Engine) StartWithController(configJson string, external controller.Settings) error {
	return e.StartWithProfiles(configJson, external, controller.RuntimeProfiles{})
}

func (e *Engine) StartWithProfiles(configJson string, external controller.Settings, profiles controller.RuntimeProfiles) error {
	return e.StartWithNetworkMode(configJson, external, profiles, false)
}

// StartWithNetworkMode takes the device-local TUN choice separately from the
// untrusted sing-box configuration. Recheck authorization at actual startup.
func (e *Engine) StartWithNetworkMode(configJson string, external controller.Settings, profiles controller.RuntimeProfiles, tunEnabled bool) error {
	return e.startWithModes(configJson, external, profiles, tunEnabled, nil)
}

// acquireLife serialises start/stop operations with a deadline. It never
// blocks unboundedly: a wedged Start/Close holding the semaphore makes the
// waiter fail with a timeout instead of freezing every RPC behind it.
func (e *Engine) acquireLife(timeout time.Duration) (release func(), ok bool) {
	e.lifeOnce.Do(func() { e.lifeSem = make(chan struct{}, 1) })
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case e.lifeSem <- struct{}{}:
		case <-timer.C:
			return nil, false
		}
		e.mu.Lock()
		draining := e.draining
		e.mu.Unlock()
		if draining == nil {
			return func() { <-e.lifeSem }, true
		}
		// Yield to the single queued stop, never wait while holding lifeSem.
		<-e.lifeSem
		select {
		case <-draining:
		case <-timer.C:
			return nil, false
		}
	}
}

// queueStop invalidates an in-flight start and also handles the race where
// it just published but has not released lifeSem yet. In that case the
// queued stop detaches and closes the published instance.
func (e *Engine) queueStop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.draining != nil {
		return
	}
	e.abandonedThrough = e.gen
	e.running.Store(false)
	done := make(chan struct{})
	e.draining = done
	go func() {
		e.lifeSem <- struct{}{}
		defer func() { <-e.lifeSem }()
		e.mu.Lock()
		previous := e.pendingCleanup
		d := e.detachLocked()
		e.mu.Unlock()
		if previous != nil {
			<-previous
		}
		if !d.empty() {
			_ = closeDetached(d)
		}
		e.mu.Lock()
		e.draining = nil
		close(done)
		e.mu.Unlock()
	}()
}

func (e *Engine) genAbandoned(gen uint64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return gen != 0 && gen <= e.abandonedThrough
}

// registerPendingCleanup quarantines an abandoned instance until done is
// closed by its background cleanup goroutine.
func (e *Engine) registerPendingCleanup(done chan struct{}) {
	e.mu.Lock()
	e.pendingCleanup = done
	e.mu.Unlock()
}

// PendingCleanup returns a signal closed once all abandoned work has
// finished. A nil signal means no cleanup is outstanding. Never wait for
// the signal under the engine lock or the RPC operation lock.
func (e *Engine) PendingCleanup() <-chan struct{} {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.draining != nil {
		return e.draining
	}
	select {
	case <-e.pendingCleanup:
		e.pendingCleanup = nil
	default:
	}
	return e.pendingCleanup
}

// waitPendingCleanup reports whether no abandoned instance is still
// closing, waiting up to timeout for it to finish.
func (e *Engine) waitPendingCleanup(timeout time.Duration) bool {
	e.mu.Lock()
	done := e.pendingCleanup
	e.mu.Unlock()
	if done == nil {
		return true
	}
	if timeout <= 0 {
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// callWithTimeout runs fn in a goroutine and reports whether it finished
// within timeout. On timeout fn keeps running; the caller decides how to
// abandon its result (see startWithModes).
func callWithTimeout(fn func() error, timeout time.Duration) (err error, timedOut bool) {
	err, timedOut, _ = callWithTimeoutDone(fn, timeout)
	return err, timedOut
}

// callWithTimeoutDone additionally returns a channel closed when fn
// eventually returns, so a timed-out caller can quarantine the abandoned
// work until it really finishes.
func callWithTimeoutDone(fn func() error, timeout time.Duration) (err error, timedOut bool, done chan struct{}) {
	result := make(chan error, 1)
	done = make(chan struct{})
	go func() {
		defer close(done)
		result <- fn()
	}()
	if timeout <= 0 {
		select {
		case err := <-result:
			return err, false, done
		default:
			return nil, true, done
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-result:
		return err, false, done
	case <-timer.C:
		return nil, true, done
	}
}

// closeBoxBounded closes an instance on a start error path with the stop
// deadline. A wedged Close is quarantined instead of hanging the caller
// (and, via lifeSem/opMu, every other RPC) forever.
func (e *Engine) closeBoxBounded(cancel context.CancelFunc, closer io.Closer, tracker *TrafficTracker) error {
	if cancel != nil {
		cancel()
	}
	err, timedOut, done := callWithTimeoutDone(func() error {
		if tracker != nil {
			tracker.shutdown()
		}
		return closeBox(cancel, closer)
	}, engineStopTimeout)
	if timedOut {
		e.registerPendingCleanup(done)
		return ErrStopTimeout
	}
	return err
}

func (e *Engine) startWithModes(configJson string, external controller.Settings, profiles controller.RuntimeProfiles, tunEnabled bool, modes *macModes) error {
	if err := validateControllers(configJson, external); err != nil {
		return err
	}
	release, ok := e.acquireLife(engineStartTimeout)
	if !ok {
		return ErrStartTimeout
	}
	defer release()
	if !e.waitPendingCleanup(engineStopTimeout) {
		// An abandoned instance is still closing; starting now could race
		// its listener/TUN routes and its late Close could tear down the
		// new instance. Fail honestly instead.
		return ErrStopTimeout
	}
	e.mu.Lock()
	if e.draining != nil {
		e.mu.Unlock()
		return ErrStartAbandoned
	}
	e.gen++
	gen := e.gen
	e.mu.Unlock()

	ctx, cancel := context.WithCancel(e.newRoutingContext(modes))
	opts, err := parseNetworkOptions(ctx, configJson, tunEnabled)
	if err != nil {
		cancel()
		return err
	}
	if tunEnabled {
		if err := checkTunAuthorization(); err != nil {
			cancel()
			return err
		}
	}
	if err := external.Apply(&opts); err != nil {
		cancel()
		return err
	}
	// Replace any previous instance. Detach under mu, close outside it,
	// bounded: if the old instance will not close, fail this start rather
	// than racing its listener (the old error was silently discarded).
	e.mu.Lock()
	detached := e.detachLocked()
	e.mu.Unlock()
	if !detached.empty() {
		if err := e.closeDetachedWithTimeout(detached, engineStopTimeout); err != nil {
			cancel()
			return err
		}
	}
	if opts.Log == nil {
		opts.Log = &option.LogOptions{}
	}
	opts.Log.DisableColor = true
	if opts.Log.Output == "" {
		opts.Log.Output = nullLogOutput()
	}
	maxLogLevel := log.LevelInfo
	if opts.Log.Level != "" {
		if parsed, parseErr := log.ParseLevel(opts.Log.Level); parseErr == nil {
			maxLogLevel = parsed
		}
	}
	e.logHub.SetMaxLevel(maxLogLevel)

	coreruntime.EnsureImplicitCacheFile(&opts)
	if external.Enabled {
		ctx = controller.WithProfileNames(ctx, opts, profiles.Names)
	}

	// Per-instance TUN liveness: an abandoned instance closing late must
	// not flip the flag under a newer healthy instance.
	tunLive := new(atomic.Bool)
	if tunEnabled {
		ctx = withManagedTun(ctx, tunLive)
	}
	instance, pendingEndpoints, err := construct(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		cancel()
		return E.Cause(err, "create sing-box instance")
	}
	lf := service.FromContext[log.Factory](ctx)
	if lf != nil {
		lf.AttachPlatformWriter(e.logHub)
	}
	if err := coreruntime.AttachClashModeIfNeeded(ctx, opts, lf); err != nil {
		return errors.Join(E.Cause(err, "attach clash mode manager"), pendingEndpoints.discard(), e.closeBoxBounded(cancel, instance, nil))
	}

	tracker := NewTrafficTracker()
	tracker.activeProfileID = profiles.ActiveID
	instance.Router().AppendTracker(tracker)

	// instance.Start runs outside mu (Stats/IsRunning stay responsive) and
	// under a deadline. On timeout, cancel the instance context to unwind
	// it; if it still does not return, abandon the generation: whenever
	// Start eventually returns, the cleanup goroutine closes the instance
	// unpublished, so a late start can never resurrect a stopped engine
	// (in TUN mode that would re-install routes after the user stopped).
	startDone := make(chan error, 1)
	go func() { startDone <- instance.Start() }()
	var startErr error
	select {
	case startErr = <-startDone:
	case <-time.After(engineStartTimeout):
		cancel()
		select {
		case startErr = <-startDone:
			// Unwound after cancel; report the timeout, not its error.
			return errors.Join(ErrStartTimeout, e.closeBoxBounded(cancel, instance, tracker))
		case <-time.After(engineStartGrace):
		}
		e.mu.Lock()
		if gen > e.abandonedThrough {
			e.abandonedThrough = gen
		}
		e.mu.Unlock()
		done := make(chan struct{})
		e.registerPendingCleanup(done)
		go func() {
			defer close(done)
			<-startDone
			tracker.shutdown()
			_ = closeBox(cancel, instance)
		}()
		return ErrStartTimeout
	}
	if filepath.Base(e.workingDir) == "runtime" {
		_ = userfile.RestoreRuntimeOwnership(filepath.Dir(e.workingDir))
	}
	if startErr != nil {
		return errors.Join(E.Cause(startErr, "start sing-box instance"), e.closeBoxBounded(cancel, instance, tracker))
	}

	// A successful start includes the privileged route and DNS acknowledgement.
	if model.IsMacRelease() && tunEnabled && !tunLive.Load() {
		return errors.Join(fmt.Errorf("mac_tun_start_failed"), e.closeBoxBounded(cancel, instance, tracker))
	}
	e.mu.Lock()
	if gen <= e.abandonedThrough {
		// A stop timed out waiting for this start. Close unpublished.
		e.mu.Unlock()
		return errors.Join(ErrStartAbandoned, e.closeBoxBounded(cancel, instance, tracker))
	}
	e.box = instance
	if tunEnabled {
		e.tunLivePtr = tunLive
	} else {
		e.tunLivePtr = nil
	}
	e.modes = modes
	e.ctx = coreruntime.WithGroupProbeURLs(ctx, opts)
	e.cancel = cancel
	e.pauseMgr = service.FromContext[pause.Manager](ctx)
	e.tracker.Store(tracker)
	e.running.Store(true)
	e.startTailscaleWatcherLocked(ctx)
	e.trimTimer = time.AfterFunc(10*time.Second, func() {
		if ctx.Err() == nil {
			requestMemoryTrim()
		}
	})
	e.mu.Unlock()
	return nil
}

// Stop stops the engine within engineStopTimeout. See StopWithTimeout.
func (e *Engine) Stop() error {
	return e.StopWithTimeout(engineStopTimeout)
}

// StopWithTimeout detaches the current instance under mu and closes it
// outside mu, bounded by timeout overall. Callers must restore the system
// proxy BEFORE calling Stop (rpc.stopEngine does). On timeout the engine
// is detached, but the caller must not report a clean stop while
// PendingCleanup is non-nil. If proxy restore itself failed,
// the caller must not call Stop at all and must retain the engine and its
// recovery journal for retry; this function never weakens that order.
//
// On timeout ErrStopTimeout is returned, IsRunning reports false, and the
// close continues in the background. A subsequent start may fail to bind
// until the old instance finishes closing; restarting the core process is
// the reliable reclaim path (the error string carries core_restart_required
// for the desktop shell to key on).
func (e *Engine) StopWithTimeout(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	release, ok := e.acquireLife(timeout)
	if !ok {
		// A start (or another stop) is wedged holding the lifecycle
		// semaphore. Abandon its generation so a late-finishing start
		// closes itself instead of publishing after this stop.
		e.queueStop()
		return ErrStopTimeout
	}
	defer release()
	remaining := time.Until(deadline)
	if remaining < 0 {
		remaining = 0
	}
	if !e.waitPendingCleanup(remaining) {
		// A previously abandoned instance is still closing; do not report
		// a clean stop while it may hold the listener/TUN routes.
		e.running.Store(false)
		return ErrStopTimeout
	}
	e.mu.Lock()
	detached := e.detachLocked()
	e.mu.Unlock()
	remaining = time.Until(deadline)
	if remaining < 0 {
		remaining = 0
	}
	return e.closeDetachedWithTimeout(detached, remaining)
}

// closeBox tears a sing-box instance down in the order the sing-box CLI
// uses: cancel the instance context first, then Close. In-flight
// connections, sniffing and dials observe ctx.Done() and unwind instead of
// Close waiting on them until their own deadlines expire. A
// context.Canceled surfacing from Close after our own cancel is the
// expected shutdown signal, not a stop failure, so it is not reported.
func closeBox(cancel context.CancelFunc, closer io.Closer) error {
	if cancel != nil {
		cancel()
	}
	if closer == nil {
		return nil
	}
	if err := closer.Close(); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// detachedState is everything detachLocked swapped out of the engine,
// to be closed outside mu.
type detachedState struct {
	inst         *box.Box
	cancel       context.CancelFunc
	tracker      *TrafficTracker
	trimTimer    *time.Timer
	hadTailscale bool
	tsListener   func(model.TailscaleStatusSnapshot)
}

func (d detachedState) empty() bool {
	return d.inst == nil && d.cancel == nil && d.tracker == nil
}

// detachLocked swaps the live instance out of the engine. Caller holds mu.
// After it returns, IsRunning/Stats already report stopped even if the
// subsequent Close wedges.
func (e *Engine) detachLocked() detachedState {
	e.tunLivePtr = nil
	e.running.Store(false)
	d := detachedState{
		inst:         e.box,
		cancel:       e.cancel,
		tracker:      e.tracker.Swap(nil),
		trimTimer:    e.trimTimer,
		hadTailscale: e.tsActive,
		tsListener:   e.tsListener,
	}
	e.box, e.cancel, e.trimTimer = nil, nil, nil
	e.ctx = nil
	e.modes = nil
	e.pauseMgr = nil
	e.primaryTag = ""
	e.tsGen++
	e.tsActive = false
	e.tsStatus = nil
	return d
}

func closeDetached(d detachedState) error {
	// Cancel first: a wedged tracker entry closer must not delay the
	// context cancellation that unwinds routes/listener/connections.
	if d.cancel != nil {
		d.cancel()
	}
	if d.tracker != nil {
		d.tracker.shutdown()
	}
	var firstErr error
	if d.inst != nil {
		firstErr = closeBox(nil, d.inst)
	}
	if d.trimTimer != nil {
		d.trimTimer.Stop()
	}
	if d.hadTailscale && d.tsListener != nil {
		go d.tsListener(model.TailscaleStatusSnapshot{
			Running:        false,
			EndpointActive: false,
			Peers:          []model.TailscalePeerStatus{},
		})
	}
	if !d.empty() {
		requestMemoryTrim()
	}
	return firstErr
}

func (e *Engine) closeDetachedWithTimeout(d detachedState, timeout time.Duration) error {
	if d.empty() {
		// Nothing can wedge; keep the synchronous cleanup (trim timer,
		// tailscale callback) without spawning a goroutine.
		return closeDetached(d)
	}
	err, timedOut, done := callWithTimeoutDone(func() error { return closeDetached(d) }, timeout)
	if timedOut {
		e.registerPendingCleanup(done)
		return ErrStopTimeout
	}
	return err
}

func (e *Engine) ManagedTunActive() bool {
	e.mu.Lock()
	ptr := e.tunLivePtr
	e.mu.Unlock()
	return ptr != nil && ptr.Load()
}

// IsRunning is atomic: it must answer even while a start/stop is wedged,
// otherwise state queries queue behind the very operation they report on.
func (e *Engine) IsRunning() bool {
	return e.running.Load()
}

func (e *Engine) SetPrimaryTag(tag string) {
	e.mu.Lock()
	e.primaryTag = tag
	e.mu.Unlock()
}

func (e *Engine) PrimaryTag() string {
	e.mu.Lock()
	tag := e.primaryTag
	e.mu.Unlock()
	return tag
}

func (e *Engine) ApplySelections(selections map[string]string) {
	e.mu.Lock()
	inst := e.box
	e.mu.Unlock()
	coreruntime.ApplySelections(inst, selections)
}

func (e *Engine) SelectOutbound(groupTag, targetTag string) error {
	e.mu.Lock()
	inst := e.box
	e.mu.Unlock()
	return coreruntime.SelectOutbound(inst, groupTag, targetTag)
}

func (e *Engine) OutboundGroups() []model.OutboundGroupSnapshot {
	e.mu.Lock()
	inst := e.box
	ctx := e.ctx
	e.mu.Unlock()
	raw := coreruntime.SnapshotGroups(inst, ctx)
	out := make([]model.OutboundGroupSnapshot, len(raw))
	for i, s := range raw {
		out[i] = model.OutboundGroupSnapshot{
			Tag:        s.Tag,
			Type:       s.Type,
			Selected:   s.Selected,
			Resolved:   s.Resolved,
			Chain:      s.Chain,
			DelayMs:    s.DelayMs,
			Selectable: s.Selectable,
			All:        s.All,
			Delays:     s.Delays,
		}
	}
	return out
}

func (e *Engine) TestOutboundGroup(parentCtx context.Context, groupTag, testURL string, timeoutMs int) (map[string]int, error) {
	return e.TestOutboundGroupStream(parentCtx, groupTag, testURL, timeoutMs, 24, nil)
}

func (e *Engine) TestOutboundGroupStream(
	parentCtx context.Context,
	groupTag, testURL string,
	timeoutMs, concurrency int,
	onResult func(tag string, delayMs int),
) (map[string]int, error) {
	e.mu.Lock()
	inst := e.box
	boxCtx := e.ctx
	e.mu.Unlock()
	if onResult != nil {
		parentCtx = coreruntime.WithDeferredHistory(parentCtx)
	}
	return coreruntime.TestGroupWithOptions(parentCtx, boxCtx, inst, groupTag, testURL, timeoutMs, concurrency, onResult)
}

func (e *Engine) TestSingleOutbound(parentCtx context.Context, outboundTag, testURL string, timeoutMs int) (int, bool, error) {
	e.mu.Lock()
	if e.macDirectLocked() && strings.TrimSpace(outboundTag) != "direct" {
		e.mu.Unlock()
		return 0, false, nil
	}
	inst := e.box
	boxCtx := e.ctx
	e.mu.Unlock()
	return coreruntime.TestSingleOutbound(coreruntime.WithDeferredHistory(parentCtx), boxCtx, inst, outboundTag, testURL, timeoutMs)
}

func (e *Engine) SetOutboundDelay(outboundTag string, delayMs int) {
	e.mu.Lock()
	inst := e.box
	boxCtx := e.ctx
	e.mu.Unlock()
	coreruntime.SetOutboundDelay(boxCtx, inst, outboundTag, delayMs)
}

// ProxyDialer returns the active primary proxy outbound (or WireGuard endpoint) dialer so internal
// diagnostics (such as Egress IP inspection) and WinBridge UDP always traverse the true proxy exit.
func (e *Engine) ProxyDialer() N.Dialer {
	return e.DialerForTag("")
}

// DialerForTag returns the dialer for the requested outbound/policy group tag, falling back to primaryTag.
func (e *Engine) DialerForTag(preferredTag string) N.Dialer {
	dialer, _ := e.outboundForTag(preferredTag)
	return dialer
}

func (e *Engine) EgressDialer(ctx context.Context, tag string) (N.Dialer, error) {
	dialer, instance := e.outboundForTag(tag)
	if dialer == nil || instance == nil {
		return nil, nil
	}
	if err := coreruntime.WaitForEndpointWithManagers(ctx, dialer, instance.Outbound(), instance.Endpoint()); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, ErrEgressTimeout
		}
		return nil, ErrEgressUnavailable
	}
	e.mu.Lock()
	current := e.box == instance
	e.mu.Unlock()
	if !current {
		return nil, context.Canceled
	}
	return dialer, nil
}

func (e *Engine) outboundForTag(preferredTag string) (N.Dialer, *box.Box) {
	e.mu.Lock()
	// A retained proxy outbound is for existing streams only in Direct mode.
	if e.macDirectLocked() {
		e.mu.Unlock()
		return nil, nil
	}
	inst := e.box
	tag := strings.TrimSpace(preferredTag)
	if tag == "" {
		tag = e.primaryTag
	}
	e.mu.Unlock()
	if inst == nil {
		return nil, nil
	}
	if d := coreruntime.ResolveProxyDialer(inst, tag); d != nil {
		return d, inst
	}
	return lookupDialer(inst, "proxy"), inst
}

// IsOutboundDirect reports whether the requested outbound/policy group resolves to direct.
func (e *Engine) IsOutboundDirect(preferredTag string) bool {
	e.mu.Lock()
	if e.macDirectLocked() {
		e.mu.Unlock()
		return true
	}
	inst := e.box
	tag := strings.TrimSpace(preferredTag)
	if tag == "" {
		tag = e.primaryTag
	}
	e.mu.Unlock()
	return coreruntime.IsOutboundDirect(inst, tag)
}

func (e *Engine) DevicePause() {
	e.mu.Lock()
	inst := e.box
	pm := e.pauseMgr
	e.mu.Unlock()
	if inst != nil {
		inst.CloseIdleConnections()
	}
	if pm != nil {
		pm.DevicePause()
	}
	requestMemoryTrim()
}

func (e *Engine) DeviceWake() {
	e.mu.Lock()
	pm := e.pauseMgr
	e.mu.Unlock()
	if pm != nil {
		pm.DeviceWake()
	}
}

func (e *Engine) IsNetworkPaused() bool {
	e.mu.Lock()
	pm := e.pauseMgr
	e.mu.Unlock()
	return pm != nil && pm.IsNetworkPaused()
}

func (e *Engine) IsDevicePaused() bool {
	e.mu.Lock()
	pm := e.pauseMgr
	e.mu.Unlock()
	return pm != nil && pm.IsDevicePaused()
}

func (e *Engine) ResetNetwork() bool {
	e.mu.Lock()
	inst := e.box
	ctx := e.ctx
	e.mu.Unlock()
	if inst == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return false
	}
	resetCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if nm := inst.Network(); nm != nil {
		nm.ResetNetwork(resetCtx)
	} else if r := inst.Router(); r != nil {
		r.ResetNetwork()
	} else {
		return false
	}
	if dnsRouter := service.FromContext[adapter.DNSRouter](ctx); dnsRouter != nil {
		dnsRouter.ClearCache()
	}
	inst.CloseIdleConnections()
	return resetCtx.Err() == nil && e.IsRunning()
}

// TrafficSource lets the stop owner settle the exact tracker that was
// detached. The tracker owns its counters independently of the boxed core.
func (e *Engine) TrafficSource() *TrafficTracker { return e.tracker.Load() }

func (e *Engine) Stats() model.CoreStatsSnapshot {
	// Atomic reads only: the 1s monitor loop must not block on mu behind
	// a wedged start/stop. TotalsSplit itself is O(active) under the
	// tracker's read lock; that scan is retained (see NEW-VERSION.md M6)
	// because per-connection counters have no increment hook to maintain
	// exact running totals without changing the counter wiring.
	running := e.running.Load()
	tracker := e.tracker.Load()

	stats := model.CoreStatsSnapshot{
		Running:     running,
		MemoryBytes: coreruntime.ReadMemoryUsageBytes(),
		Goroutines:  runtime.NumGoroutine(),
		LogCount:    e.logHub.Count(),
	}
	if tracker != nil {
		stats.TrackerID = tracker.generation
		pu, pd, du, dd := tracker.TotalsSplit()
		stats.ProxyUplinkTotal = pu
		stats.ProxyDownlinkTotal = pd
		stats.DirectUplinkTotal = du
		stats.DirectDownlinkTotal = dd
		stats.UplinkTotal = pu + du
		stats.DownlinkTotal = pd + dd
		stats.ActiveConnections = tracker.Count()
	}
	return stats
}

func (e *Engine) Connections() []model.ActiveConnection {
	tracker := e.tracker.Load()
	if tracker == nil {
		return []model.ActiveConnection{}
	}
	return tracker.Connections()
}

// DrainTrafficDeltas returns app and domain deltas from a single tracker
// scan. Prefer it over pairing the two single-map drains below.
func (e *Engine) DrainTrafficDeltas() ([]model.AppTrafficDelta, []model.DomainTrafficDelta) {
	tracker := e.tracker.Load()
	if tracker == nil {
		return nil, nil
	}
	return tracker.DrainTrafficDeltas()
}

func (e *Engine) DrainAppTrafficDeltas() []model.AppTrafficDelta {
	tracker := e.tracker.Load()
	if tracker == nil {
		return nil
	}
	return tracker.DrainAppTrafficDeltas()
}

func (e *Engine) DrainDomainTrafficDeltas() []model.DomainTrafficDelta {
	tracker := e.tracker.Load()
	if tracker == nil {
		return nil
	}
	return tracker.DrainDomainTrafficDeltas()
}

func (e *Engine) CloseConnection(id string) bool {
	tracker := e.tracker.Load()
	if tracker == nil {
		return false
	}
	return tracker.CloseByID(id)
}

func (e *Engine) CloseAllConnections() {
	tracker := e.tracker.Load()
	if tracker != nil {
		tracker.CloseAll()
	}
}
