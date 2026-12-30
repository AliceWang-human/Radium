package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

type probeTraceKey struct{}

var errProbeDNS = errors.New("probe DNS lookup failed")

// ProbeStageError carries only fixed stage + fixed reason labels, never raw domains, IPs, URLs, or node tags.
type ProbeStageError struct {
	Stage  string
	Reason string
}

func (e *ProbeStageError) Error() string {
	return e.Stage + ": " + e.Reason
}

type probeTrace struct {
	dns, setup, tls, firstByte, warm atomic.Int64
	stage                            atomic.Value // string
	lookups                          atomic.Int32
	firstRTT                         atomic.Int32
}

func (p *probeTrace) failure(err error) error {
	stage, _ := p.stage.Load().(string)
	if stage == "" {
		stage = "probe"
	}
	if p.lookups.Load() > 0 {
		stage = "DNS lookup"
	}
	return probeFailure(stage, err)
}

func probeFailure(stage string, err error) error {
	if stage == "" {
		stage = "probe"
	}
	if err == nil {
		return nil
	}
	var stageErr *ProbeStageError
	if errors.As(err, &stageErr) {
		return stageErr
	}

	reason := "failed"
	var dnsErr *net.DNSError
	if errors.Is(err, errProbeDNS) || errors.As(err, &dnsErr) {
		stage = "DNS lookup"
	}
	var (
		netErr         net.Error
		certErr        *tls.CertificateVerificationError
		unknownAuthErr x509.UnknownAuthorityError
		hostnameErr    x509.HostnameError
		certInvalidErr x509.CertificateInvalidError
		systemRootsErr x509.SystemRootsError
	)
	switch {
	case errors.Is(err, errNoOutbound):
		stage = "outbound selection"
		reason = "not found"
	case errors.Is(err, context.Canceled):
		reason = "cancelled"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		reason = "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		reason = "connection refused"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		reason = "unreachable"
	case errors.As(err, &certErr),
		errors.As(err, &unknownAuthErr),
		errors.As(err, &hostnameErr),
		errors.As(err, &certInvalidErr),
		errors.As(err, &systemRootsErr):
		reason = "certificate rejected"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		reason = "connection closed"
	default:
		if stage == "configuration" {
			low := strings.ToLower(err.Error())
			switch {
			case strings.Contains(low, "cycle detected") || strings.Contains(low, "circular outbound dependency"):
				reason = "circular dependency"
			case strings.Contains(low, "not found") || strings.Contains(low, "no available entry node"):
				reason = "missing detour target"
			case strings.Contains(low, "invalid include regex") || strings.Contains(low, "invalid exclude regex"):
				reason = "invalid filter"
			case strings.Contains(low, "has no hops") || strings.Contains(low, "invalid hop"):
				reason = "invalid chain"
			}
		}
	}
	return &ProbeStageError{Stage: stage, Reason: reason}
}

// SanitizeProbeError converts any URLTest error into a fixed "<stage>: <reason>" label so
// outbound IPC events and RPC error responses never leak target domains, proxy IPs, URLs, or node names.
func SanitizeProbeError(err error) string {
	return SanitizeStageError("probe", err)
}

// SanitizeStageError converts any error under a fixed stage label into "<stage>: <reason>".
func SanitizeStageError(stage string, err error) string {
	if err == nil {
		return ""
	}
	return probeFailure(stage, err).Error()
}

func (p *probeTrace) connectTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		ConnectStart: func(network, _ string) {
			if strings.HasPrefix(network, "tcp") && p.lookups.Load() == 0 {
				p.stage.Store("proxy connection")
			}
		},
		ConnectDone: func(network, _ string, err error) {
			if err == nil && strings.HasPrefix(network, "tcp") && p.lookups.Load() == 0 {
				p.stage.Store("proxy handshake")
			}
		},
	}
}

// sing-box resolves node names through its own DNS router, outside net/http's DNS trace.
type probeRegistry struct{ service.Registry }

func (e *Engine) newProbeContext() context.Context {
	ctx := e.newBaseContext()
	return service.ContextWithRegistry(ctx, probeRegistry{service.RegistryFromContext(ctx)})
}

func (r probeRegistry) Register(key, value any) any {
	if _, ok := key.(*adapter.DNSRouter); ok {
		if router, valid := value.(adapter.DNSRouter); valid && router != nil {
			value = probeDNSRouter{router}
		}
	}
	return r.Registry.Register(key, value)
}

type probeDNSRouter struct{ adapter.DNSRouter }

func (r probeDNSRouter) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	p, _ := ctx.Value(probeTraceKey{}).(*probeTrace)
	if p != nil {
		p.lookups.Add(1)
		defer p.lookups.Add(-1)
		start := time.Now()
		defer func() { p.dns.Add(time.Since(start).Microseconds()) }()
	}
	addresses, err := r.DNSRouter.Lookup(ctx, domain, options)
	if err != nil {
		if p != nil {
			p.stage.Store("DNS lookup")
		}
		return nil, errors.Join(errProbeDNS, err)
	}
	return addresses, nil
}

func (p *probeTrace) snapshot(startup, elapsed int64, prior model.ProbeTiming) model.ProbeTiming {
	t := model.ProbeTiming{Startup: startup, DNS: p.dns.Load(), Setup: p.setup.Load(), TLS: p.tls.Load(), FirstByte: p.firstByte.Load(), ReusedRTT: p.warm.Load(), Total: startup + elapsed}
	if prior.Total > 0 {
		t.Total = prior.Total + elapsed
		t.Retry = elapsed
	}
	return t
}
