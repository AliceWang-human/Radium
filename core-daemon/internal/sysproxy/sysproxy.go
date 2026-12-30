package sysproxy

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
)

const maxCustomBypassEntries = 64 + 24*2 + 8 // manual rules, suffix/apex pairs and private prefixes

// Cross-session helpers cannot inherit stderr. Return only the failure class
// or a Win32 error number, never command-line arguments or bypass domains.
const (
	ProxyChangedExitCode          = 3
	proxyUnavailableExit          = 4
	proxyNotAppliedExit           = 5
	ProxyRecoveryDeferredExitCode = 6
	win32ExitBase                 = 1 << 16
)

var (
	ErrProxyChanged          = errors.New("another proxy configuration is active")
	errProxyUnavailable      = errors.New("local proxy listener is unavailable")
	errProxyNotApplied       = errors.New("system proxy did not take effect after wake")
	ErrProxyRecoveryDeferred = errors.New("system proxy recovery deferred while core state settles")
)

func HelperExitCode(err error) int {
	var errno syscall.Errno
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ErrProxyChanged):
		return ProxyChangedExitCode
	case errors.Is(err, errProxyUnavailable):
		return proxyUnavailableExit
	case errors.Is(err, errProxyNotApplied):
		return proxyNotAppliedExit
	case errors.Is(err, ErrProxyRecoveryDeferred):
		return ProxyRecoveryDeferredExitCode
	case errors.As(err, &errno) && errno > 0 && errno < win32ExitBase:
		return win32ExitBase + int(errno)
	default:
		return 1
	}
}

func HelperError(code uint32) error {
	switch code {
	case 0:
		return nil
	case ProxyChangedExitCode:
		return ErrProxyChanged
	case proxyUnavailableExit:
		return errProxyUnavailable
	case proxyNotAppliedExit:
		return errProxyNotApplied
	case ProxyRecoveryDeferredExitCode:
		return ErrProxyRecoveryDeferred
	}
	if code > win32ExitBase && code < 2*win32ExitBase {
		return fmt.Errorf("proxy helper Win32 error %d: %w", code-win32ExitBase, syscall.Errno(code-win32ExitBase))
	}
	return fmt.Errorf("desktop proxy helper exited with code %d", code)
}

var DefaultBypassDomains = []string{
	"*jd.com",
	"*360buyimg.com",
	"*zhihu.com",
	"*zhimg.com",
	"100ime-iat-api.xfyun.cn",
	"localhost",
	"127.*",
	"::1",
	"169.254.*",
	"10.*",
	"172.16.*",
	"172.17.*",
	"172.18.*",
	"172.19.*",
	"172.20.*",
	"172.21.*",
	"172.22.*",
	"172.23.*",
	"172.24.*",
	"172.25.*",
	"172.26.*",
	"172.27.*",
	"172.28.*",
	"172.29.*",
	"172.30.*",
	"172.31.*",
	"192.168.*",
	"*.local",
	"<local>",
}

// MergeBypassDomains returns DefaultBypassDomains merged with deduplicated extra entries.
func MergeBypassDomains(extra []string) []string {
	out := make([]string, 0, len(DefaultBypassDomains)+len(extra))
	seen := make(map[string]bool, len(DefaultBypassDomains)+len(extra))
	add := func(raw string) bool {
		t := strings.TrimSpace(raw)
		if t == "" {
			return false
		}
		key := strings.ToLower(t)
		if seen[key] {
			return false
		}
		seen[key] = true
		out = append(out, t)
		return true
	}
	for _, d := range DefaultBypassDomains {
		add(d)
	}
	added := 0
	for _, d := range extra {
		if added >= maxCustomBypassEntries {
			break
		}
		if add(d) {
			added++
		}
	}
	return out
}

// SplitBypassArg splits a semicolon/comma-separated CLI bypass argument.
func SplitBypassArg(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ';' || r == ',' || r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
