package engine

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"runtime"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/probehttp"
	coreruntime "github.com/hacrubin/hacbox/core-shared/runtime"
)

var errNoOutbound = E.New("no outbound found")

type UrlTestBatchResult struct {
	Timing    model.ProbeTiming `json:"timing,omitzero"`
	Tag       string            `json:"tag"`
	LatencyMs int               `json:"latencyMs"`
	Error     string            `json:"error,omitempty"`
}

func (e *Engine) UrlTestBatch(
	ctx context.Context,
	configJson string,
	tags []string,
	testUrl string,
	concurrency int,
	timeoutMs int,
	onResult func(UrlTestBatchResult),
) error {
	if len(tags) == 0 {
		return nil
	}
	if timeoutMs <= 0 {
		timeoutMs = 8000
	}
	if testUrl == "" {
		testUrl = "https://www.google.com/generate_204"
	}
	if concurrency <= 0 {
		concurrency = 20
	}
	if concurrency > 64 {
		concurrency = 64
	}

	batchCtx, cancel := context.WithCancel(e.newProbeContext())
	go func() {
		select {
		case <-ctx.Done():
			cancel()
		case <-batchCtx.Done():
		}
	}()
	defer func() {
		cancel()
		if len(tags) > 1 || runtime.GOOS != "darwin" {
			requestMemoryTrim()
		}
	}()

	start := time.Now()
	opts, err := parseSingBoxOptions(batchCtx, configJson)
	if err != nil {
		return probeFailure("configuration", err)
	}
	if opts.Route != nil {
		opts.Route.AutoDetectInterface = false
	}

	instance, pending, err := construct(box.Options{
		Context: batchCtx,
		Options: opts,
	})
	if err != nil {
		return probeFailure("core setup", err)
	}
	if err := batchCtx.Err(); err != nil {
		// Before Start the constructor still owns unregistered stacks.
		_ = pending.discard()
		_ = instance.Close()
		return err
	}
	if err := instance.Start(); err != nil {
		// sing-box closes the scope itself on a failed Start.
		return probeFailure("core startup", err)
	}
	defer instance.Close()
	startup := time.Since(start).Microseconds()

	runProbeWorkers(batchCtx, instance, tags, testUrl, concurrency, timeoutMs, startup, onResult)
	return nil
}

// Capture the exact instance while the caller still owns the selection.
// A live measurement uses the same GETs, status checks and bounded retry as
// an isolated one. It never opens a new core or changes the live route.
func (e *Engine) SelectedProbe() func(context.Context, string) UrlTestBatchResult {
	e.mu.Lock()
	defer e.mu.Unlock()
	inst := e.box
	if inst == nil || e.macDirectLocked() || lookupDialer(inst, "proxy") == nil {
		return nil
	}
	return func(ctx context.Context, link string) (result UrlTestBatchResult) {
		runProbeWorkers(ctx, inst, []string{"proxy"}, link, 1, 5000, 0, func(r UrlTestBatchResult) { result = r })
		result.Timing.Live = true
		return
	}
}

func runProbeWorkers(batchCtx context.Context, instance *box.Box, tags []string, testUrl string, concurrency, timeoutMs int, startup int64, onResult func(UrlTestBatchResult)) {
	if concurrency > len(tags) {
		concurrency = len(tags)
	}

	type failedTag struct {
		timing model.ProbeTiming
		tag    string
		err    error
	}

	var previous map[string]model.ProbeTiming // read-only during the retry pass
	runPass := func(passTags []string, workers int, passTimeoutMs int, collectRetry bool) []failedTag {
		jobs := make(chan string, len(passTags))
		for _, t := range passTags {
			jobs <- t
		}
		close(jobs)

		var retryMu sync.Mutex
		var failed []failedTag
		var wg sync.WaitGroup
		wg.Add(workers)
		for i := 0; i < workers; i++ {
			go func(idx int) {
				defer wg.Done()
				if idx > 0 {
					select {
					case <-time.After(time.Duration(idx*25) * time.Millisecond):
					case <-batchCtx.Done():
						return
					}
				}
				for tag := range jobs {
					if batchCtx.Err() != nil {
						return
					}
					dialer := lookupDialer(instance, tag)
					if dialer == nil {
						if onResult != nil {
							onResult(UrlTestBatchResult{Tag: tag, LatencyMs: 0, Error: SanitizeProbeError(errNoOutbound)})
						}
						continue
					}
					reqCtx, reqCancel := context.WithTimeout(batchCtx, time.Duration(passTimeoutMs)*time.Millisecond)
					var progress probeTrace
					since := time.Now()
					ms, testErr := measureHttpRttBounded(reqCtx, testUrl, dialer, &progress)
					timing := progress.snapshot(startup, time.Since(since).Microseconds(), previous[tag])
					reqCancel()
					if testErr != nil {
						if collectRetry && batchCtx.Err() == nil && retryProbe(testErr) {
							retryMu.Lock()
							failed = append(failed, failedTag{tag: tag, err: testErr, timing: timing})
							retryMu.Unlock()
						} else if onResult != nil && batchCtx.Err() == nil {
							onResult(UrlTestBatchResult{Tag: tag, LatencyMs: 0, Error: SanitizeProbeError(testErr), Timing: timing})
						}
					} else {
						if ms < 1 {
							ms = 1
						}
						if onResult != nil {
							onResult(UrlTestBatchResult{Tag: tag, LatencyMs: int(ms), Timing: timing})
						}
					}
				}
			}(i)
		}
		wg.Wait()
		return failed
	}

	// On macOS the same transient failure deserves the same bounded retry
	// from both entry points, including a batch filtered to just one node.
	allowRetry := len(tags) > 1 || runtime.GOOS == "darwin"
	retryList := runPass(tags, concurrency, timeoutMs, allowRetry)
	if len(retryList) > 0 && batchCtx.Err() == nil {
		// Only retry a small handful (<= 8) of potentially transient timeouts concurrently (~3.5s cap).
		// When many nodes fail simultaneously, emit timeouts right away instead of stalling 25-60s.
		if len(retryList) > 8 {
			if onResult != nil {
				for _, f := range retryList {
					onResult(UrlTestBatchResult{Tag: f.tag, LatencyMs: 0, Error: SanitizeProbeError(f.err), Timing: f.timing})
				}
			}
		} else {
			previous = make(map[string]model.ProbeTiming, len(retryList))
			retryTags := make([]string, len(retryList))
			for i, f := range retryList {
				retryTags[i] = f.tag
				previous[f.tag] = f.timing
			}
			retryTimeout := timeoutMs
			if retryTimeout > 3500 {
				retryTimeout = 3500
			}
			runPass(retryTags, len(retryTags), retryTimeout, false)
		}
	}
}

func measureHttpRttBounded(ctx context.Context, link string, detour N.Dialer, progress *probeTrace) (int32, error) {
	progress.stage.Store("test URL")
	ctx = context.WithValue(ctx, probeTraceKey{}, progress)
	type res struct {
		ms  int32
		err error
	}
	ch := make(chan res, 1)
	go func() {
		ms, err := measureHttpRtt(ctx, link, detour, progress)
		ch <- res{ms: ms, err: err}
	}()
	select {
	case r := <-ch:
		return r.ms, r.err
	case <-ctx.Done():
		if ms := progress.firstRTT.Load(); ms > 0 {
			return ms, nil
		}
		return -1, progress.failure(ctx.Err())
	}
}

func retryProbe(err error) bool {
	failure, ok := err.(*ProbeStageError)
	if !ok {
		return false
	}
	switch failure.Reason {
	case "timeout", "connection closed", "unreachable", "unexpected status 408", "unexpected status 502", "unexpected status 503", "unexpected status 504":
		return true
	}
	return false
}

func lookupDialer(instance *box.Box, outboundTag string) N.Dialer {
	if outboundTag == "" {
		return nil
	}
	if ob, loaded := instance.Outbound().Outbound(outboundTag); loaded {
		return ob
	}
	if ep, loaded := instance.Endpoint().Get(outboundTag); loaded {
		if d, ok := ep.(N.Dialer); ok {
			return d
		}
	}
	return nil
}

func measureHttpRtt(ctx context.Context, link string, detour N.Dialer, progress *probeTrace) (int32, error) {
	parsedURL, err := url.Parse(link)
	if err != nil {
		return -1, probeFailure("test URL", err)
	}
	if parsedURL.Scheme == "" {
		parsedURL.Scheme = "http"
		link = parsedURL.String()
	}

	setupStage := "proxy setup"
	if outbound, ok := detour.(adapter.Outbound); ok {
		switch outbound.Type() {
		case C.TypeHysteria, C.TypeHysteria2, C.TypeTUIC:
			setupStage = "QUIC setup"
		}
	}
	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			progress.stage.Store(setupStage)
			began := time.Now()
			defer func() { progress.setup.Add(time.Since(began).Microseconds()) }()
			dialChildCtx, dialChildCancel := context.WithCancel(ctx)
			stop := context.AfterFunc(dialCtx, dialChildCancel)
			defer stop()
			defer dialChildCancel()
			if err := coreruntime.WaitForEndpoint(dialChildCtx, detour); err != nil {
				return nil, err
			}
			return detour.DialContext(httptrace.WithClientTrace(dialChildCtx, progress.connectTrace()), network, M.ParseSocksaddr(addr))
		},
		TLSClientConfig: &tls.Config{
			Time:             ntp.TimeFuncFromContext(ctx),
			RootCAs:          adapter.RootPoolFromContext(ctx),
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		},
		TLSHandshakeTimeout:   5 * time.Second,
		DisableKeepAlives:     false,
		DisableCompression:    true,
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       15 * time.Second,
		ForceAttemptHTTP2:     false,
		ResponseHeaderTimeout: 6 * time.Second,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var (
		lastRtt    time.Duration
		haveResult bool
	)

	// NekoBox UrlTestStandard_RTT methodology:
	// Pass 1 establishes TCP/proxy/TLS; Pass 2 reuses Keep-Alive socket to measure pure 1-RTT.
	for attempt := 0; attempt < 2; attempt++ {
		attemptCtx := ctx
		var attemptCancel context.CancelFunc
		if attempt == 1 {
			attemptCtx, attemptCancel = context.WithTimeout(ctx, 3500*time.Millisecond)
		}

		var (
			traceMu      sync.Mutex
			tlsStart     time.Time
			reused       bool
			wroteHeaders time.Time
			firstByte    time.Time
			reqStart     = time.Now()
		)
		trace := &httptrace.ClientTrace{
			TLSHandshakeStart: func() { progress.stage.Store("target TLS"); traceMu.Lock(); tlsStart = time.Now(); traceMu.Unlock() },
			TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
				traceMu.Lock()
				if !tlsStart.IsZero() {
					progress.tls.Add(time.Since(tlsStart).Microseconds())
				}
				traceMu.Unlock()
			},
			GotConn: func(info httptrace.GotConnInfo) {
				traceMu.Lock()
				reused = info.Reused
				traceMu.Unlock()
				progress.stage.Store("HTTP request")
			},
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				if info.Err == nil {
					progress.stage.Store("HTTP response")
				}
			},
			WroteHeaders:         func() { traceMu.Lock(); wroteHeaders = time.Now(); traceMu.Unlock() },
			GotFirstResponseByte: func() { traceMu.Lock(); firstByte = time.Now(); traceMu.Unlock() },
		}

		req, reqErr := http.NewRequestWithContext(httptrace.WithClientTrace(attemptCtx, trace), http.MethodGet, link, nil)
		if reqErr != nil {
			if attemptCancel != nil {
				attemptCancel()
			}
			return -1, probeFailure("test URL", reqErr)
		}
		req.Header.Set("User-Agent", "curl/8.0")
		req.Header.Set("Connection", "keep-alive")

		resp, doErr := client.Do(req)
		if attemptCancel != nil {
			attemptCancel()
		}
		if doErr != nil {
			if haveResult {
				break
			}
			return -1, progress.failure(doErr)
		}

		if !probehttp.StatusOK(req.URL.Path, resp.StatusCode) {
			_ = resp.Body.Close()
			return -1, &ProbeStageError{Stage: "HTTP response", Reason: fmt.Sprintf("unexpected status %d", resp.StatusCode)}
		}
		if resp != nil && resp.Body != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}
		traceMu.Lock()
		start, end, warm := wroteHeaders, firstByte, reused
		traceMu.Unlock()
		if end.IsZero() {
			end = time.Now()
		}
		if start.IsZero() {
			start = reqStart
		}
		rtt := end.Sub(start)
		if rtt < 0 {
			rtt = time.Since(reqStart)
		}
		if attempt == 0 {
			progress.firstByte.Store(end.Sub(reqStart).Microseconds())
		} else if warm {
			progress.warm.Store(rtt.Microseconds())
		}
		lastRtt = rtt
		if !haveResult {
			ms := int32(rtt / time.Millisecond)
			if ms < 1 {
				ms = 1
			}
			progress.firstRTT.Store(ms)
		}
		haveResult = true
	}

	if !haveResult {
		return -1, &ProbeStageError{Stage: "HTTP response", Reason: "failed"}
	}
	return int32(lastRtt / time.Millisecond), nil
}
