package cloudsync

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func DeviceName() string {
	if runtime.GOOS == "darwin" {
		return model.MacProductName
	}
	h, err := os.Hostname()
	if err != nil || strings.TrimSpace(h) == "" {
		return "HacBox-" + runtime.GOOS
	}
	return strings.TrimSpace(h)
}

// NewHTTPClient creates an HTTP client that optionally dials via sing-box's proxy outbound.
func NewHTTPClient(proxyDialer N.Dialer, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 25 * time.Second
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   12 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	}
	if proxyDialer != nil {
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return proxyDialer.DialContext(ctx, network, M.ParseSocksaddr(addr))
		}
	}
	client := &http.Client{Transport: tr, Timeout: timeout}
	if runtime.GOOS == "darwin" {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return client
}

func cloneList[T any](in []T) []T { return append([]T{}, in...) }

func platformSnapshot(settings model.AppSettings) json.RawMessage {
	bypassEntries := cloneList(settings.PerAppBypassEntries)
	proxyEntries := cloneList(settings.PerAppProxyEntries)
	bypassBundles := cloneList(settings.TunBypassBundles)
	proxyBundles := cloneList(settings.TunProxyBundles)

	deskSnap := DesktopPlatformSnapshot{
		PerAppEnabled:       settings.PerAppEnabled,
		PerAppBypassMode:    settings.PerAppBypassMode,
		PerAppEntries:       cloneList(settings.PerAppEntries),
		PerAppBypassEntries: &bypassEntries,
		PerAppProxyEntries:  &proxyEntries,
		TunAppBundles:       cloneList(settings.TunAppBundles),
		TunBypassBundles:    &bypassBundles,
		TunProxyBundles:     &proxyBundles,
	}
	if runtime.GOOS == "windows" {
		wbBundles := cloneList(settings.WinBridgeBundles)
		wbEntries := cloneList(settings.WinBridgeEntries)
		deskSnap.WinBridgeBundles = &wbBundles
		deskSnap.WinBridgeEntries = &wbEntries
	}

	raw, _ := json.Marshal(deskSnap)
	return raw
}

func BuildPayload(
	settings model.AppSettings,
	groups []model.ProxyGroup,
	profiles []model.ProxyProfile,
	rules []model.RoutingRule,
	existingSnapshots map[string]json.RawMessage,
	policyGroups ...[]model.PolicyGroup,
) SyncPayload {
	if runtime.GOOS == "darwin" {
		settings = model.MergeMacPortableSettings(model.AppSettings{}, settings)
	}
	var pgs []model.PolicyGroup
	if len(policyGroups) > 0 && len(policyGroups[0]) > 0 {
		pgs = append([]model.PolicyGroup(nil), policyGroups[0]...)
	}
	stripEmojis := settings.StripGroupEmojis
	snaps := make(map[string]json.RawMessage, len(existingSnapshots)+1)
	for k, v := range existingSnapshots {
		if len(v) > 0 && !(runtime.GOOS == "darwin" && strings.EqualFold(k, "darwin")) {
			snaps[k] = v
		}
	}
	if runtime.GOOS != "darwin" {
		snaps[runtime.GOOS] = platformSnapshot(settings)
	}
	return SyncPayload{
		SchemaVersion: SchemaVersion,
		UpdatedAtMs:   model.NowMs(),
		DeviceName:    DeviceName(),
		Platform:      runtime.GOOS,
		Groups:        append([]model.ProxyGroup(nil), groups...),
		Profiles:      append([]model.ProxyProfile(nil), profiles...),
		Rules:         append([]model.RoutingRule{}, rules...),
		PolicyGroups:  pgs,
		SharedSettings: SharedSettings{
			OutboundMode:         settings.OutboundMode,
			AllowLan:             settings.AllowLan,
			StrictRoute:          settings.StrictRoute,
			Ipv6Mode:             settings.Ipv6Mode,
			TunMtu:               settings.TunMtu,
			TunStack:             settings.TunStack,
			SniffEnabled:         settings.SniffEnabled,
			ResolveDestination:   settings.ResolveDestination,
			BypassLan:            settings.BypassLan,
			BypassLanInCore:      settings.BypassLanInCore,
			RuleSetSource:        settings.RuleSetSource,
			RemoteDns:            settings.RemoteDns,
			RemoteDnsStrategy:    settings.RemoteDnsStrategy,
			DirectDns:            settings.DirectDns,
			DirectDnsStrategy:    settings.DirectDnsStrategy,
			ServerDomainStrategy: settings.ServerDomainStrategy,
			EnableDnsRouting:     settings.EnableDnsRouting,
			SkipDirectDnsProbe:   &settings.SkipDirectDnsProbe,
			EnableFakeDns:        settings.EnableFakeDns,
			UrlTestUrl:           settings.UrlTestUrl,
			UrlTestConcurrency:   settings.UrlTestConcurrency,
			ThemeMode:            settings.ThemeMode,
			PureBlackDark:        settings.PureBlackDark,
			SeedColorIndex:       settings.SeedColorIndex,
			Language:             settings.Language,
			ProxyViewMode:        settings.ProxyViewMode, ProxyViewModeChosen: settings.ProxyViewModeChosen,
			ProxySortMode:          settings.ProxySortMode,
			PolicyGroupsEnabled:    settings.PolicyGroupsEnabled,
			StripGroupEmojis:       &stripEmojis,
			OverrideJson:           settings.OverrideJson,
			ActiveRoutingProfileID: settings.ActiveRoutingProfileID,
		},
		PlatformSnapshots: snaps,
	}
}

// MergePayloadIntoSettings applies portable shared settings and the current OS's platform snapshot
// while keeping machine-local transport modes, ports, startup prefs, and sync credentials untouched.
func MergePayloadIntoSettings(local model.AppSettings, payload *SyncPayload) model.AppSettings {
	merged := local
	s := payload.SharedSettings
	if s.OutboundMode != "" {
		merged.OutboundMode = s.OutboundMode
	}
	if runtime.GOOS != "darwin" {
		merged.AllowLan = s.AllowLan
	}
	merged.StrictRoute = s.StrictRoute
	if s.Ipv6Mode != "" {
		merged.Ipv6Mode = s.Ipv6Mode
	}
	if s.TunMtu >= 1280 && s.TunMtu <= 9000 {
		merged.TunMtu = s.TunMtu
	}
	if s.TunStack != "" {
		merged.TunStack = s.TunStack
	}
	merged.SniffEnabled = s.SniffEnabled
	merged.ResolveDestination = s.ResolveDestination
	merged.BypassLan = s.BypassLan
	merged.BypassLanInCore = s.BypassLanInCore
	if s.RuleSetSource != "" {
		merged.RuleSetSource = s.RuleSetSource
	}
	if s.RemoteDns != "" {
		merged.RemoteDns = s.RemoteDns
	}
	if s.RemoteDnsStrategy != "" {
		merged.RemoteDnsStrategy = s.RemoteDnsStrategy
	}
	if s.DirectDns != "" {
		merged.DirectDns = s.DirectDns
	}
	if s.DirectDnsStrategy != "" {
		merged.DirectDnsStrategy = s.DirectDnsStrategy
	}
	if s.ServerDomainStrategy != "" {
		merged.ServerDomainStrategy = s.ServerDomainStrategy
	}
	merged.EnableDnsRouting = s.EnableDnsRouting
	if s.SkipDirectDnsProbe != nil {
		merged.SkipDirectDnsProbe = *s.SkipDirectDnsProbe
	}
	merged.EnableFakeDns = s.EnableFakeDns
	if s.UrlTestUrl != "" {
		merged.UrlTestUrl = s.UrlTestUrl
	}
	if s.UrlTestConcurrency > 0 {
		merged.UrlTestConcurrency = s.UrlTestConcurrency
	}
	if s.ThemeMode != "" {
		merged.ThemeMode = s.ThemeMode
	}
	merged.PureBlackDark = s.PureBlackDark
	merged.SeedColorIndex = s.SeedColorIndex
	if s.Language != "" {
		merged.Language = s.Language
	}
	if s.ProxyViewModeChosen && (s.ProxyViewMode == "NODES" || s.ProxyViewMode == "POLICY") {
		merged.ProxyViewMode = s.ProxyViewMode
		merged.ProxyViewModeChosen = true
	}
	if s.ProxySortMode != "" {
		merged.ProxySortMode = s.ProxySortMode
	}
	if runtime.GOOS == "darwin" || len(payload.PolicyGroups) > 0 || s.PolicyGroupsEnabled {
		merged.PolicyGroupsEnabled = s.PolicyGroupsEnabled
	}
	if s.StripGroupEmojis != nil {
		merged.StripGroupEmojis = *s.StripGroupEmojis
	}
	if runtime.GOOS == "darwin" || s.OverrideJson != "" {
		merged.OverrideJson = s.OverrideJson
	}
	if runtime.GOOS == "darwin" || strings.TrimSpace(s.ActiveRoutingProfileID) != "" {
		merged.ActiveRoutingProfileID = strings.TrimSpace(s.ActiveRoutingProfileID)
	}

	if runtime.GOOS == "darwin" {
		merged = model.MergeMacPortableSettings(local, merged)
	} else if raw, ok := payload.PlatformSnapshots[runtime.GOOS]; ok && len(raw) > 0 {
		var ds DesktopPlatformSnapshot
		if err := json.Unmarshal(raw, &ds); err == nil {
			if !merged.PerAppDualInit {
				if merged.PerAppBypassMode {
					if len(merged.PerAppBypassEntries) == 0 && len(merged.PerAppEntries) > 0 {
						merged.PerAppBypassEntries = cloneList(merged.PerAppEntries)
					}
					if len(merged.TunBypassBundles) == 0 && len(merged.TunAppBundles) > 0 {
						merged.TunBypassBundles = cloneList(merged.TunAppBundles)
					}
				} else {
					if len(merged.PerAppProxyEntries) == 0 && len(merged.PerAppEntries) > 0 {
						merged.PerAppProxyEntries = cloneList(merged.PerAppEntries)
					}
					if len(merged.TunProxyBundles) == 0 && len(merged.TunAppBundles) > 0 {
						merged.TunProxyBundles = cloneList(merged.TunAppBundles)
					}
				}
			}
			merged.PerAppEnabled = ds.PerAppEnabled
			merged.PerAppBypassMode = ds.PerAppBypassMode
			if ds.PerAppBypassEntries != nil {
				merged.PerAppBypassEntries = cloneList(*ds.PerAppBypassEntries)
			} else if ds.PerAppBypassMode && ds.PerAppEntries != nil {
				merged.PerAppBypassEntries = cloneList(ds.PerAppEntries)
			}
			if ds.PerAppProxyEntries != nil {
				merged.PerAppProxyEntries = cloneList(*ds.PerAppProxyEntries)
			} else if !ds.PerAppBypassMode && ds.PerAppEntries != nil {
				merged.PerAppProxyEntries = cloneList(ds.PerAppEntries)
			}
			// Always project active PerAppEntries from the target mode's slot so switching
			// directions under legacy/null snapshots can never leak the opposite mode's list.
			if merged.PerAppBypassMode {
				merged.PerAppEntries = cloneList(merged.PerAppBypassEntries)
			} else {
				merged.PerAppEntries = cloneList(merged.PerAppProxyEntries)
			}

			if ds.TunBypassBundles != nil {
				merged.TunBypassBundles = cloneList(*ds.TunBypassBundles)
			} else if ds.PerAppBypassMode && ds.TunAppBundles != nil {
				merged.TunBypassBundles = cloneList(ds.TunAppBundles)
			}
			if ds.TunProxyBundles != nil {
				merged.TunProxyBundles = cloneList(*ds.TunProxyBundles)
			} else if !ds.PerAppBypassMode && ds.TunAppBundles != nil {
				merged.TunProxyBundles = cloneList(ds.TunAppBundles)
			}
			if merged.PerAppBypassMode {
				merged.TunAppBundles = cloneList(merged.TunBypassBundles)
			} else {
				merged.TunAppBundles = cloneList(merged.TunProxyBundles)
			}

			merged.PerAppDualInit = true
			if runtime.GOOS == "windows" {
				if ds.WinBridgeBundles != nil {
					merged.WinBridgeBundles = cloneList(*ds.WinBridgeBundles)
				}
				if ds.WinBridgeEntries != nil {
					merged.WinBridgeEntries = cloneList(*ds.WinBridgeEntries)
				}
			}
		}
	}

	merged.SyncLastAtMs = model.NowMs()
	merged.SyncLastDevice = payload.DeviceName
	return merged
}

// Use one immutable target for direct and proxied attempts. Only retry
// transport failures. A missing file, rejected login or failed precondition
// must reach the caller without a second write or credential submission.
func withWebDAV[T any](ctx context.Context, settings *model.AppSettings, proxy N.Dialer, timeout time.Duration, run func(*http.Client, WebDAVConfig, bool) (T, error)) (T, error) {
	if strings.TrimSpace(settings.WebdavUrl) == "" {
		var empty T
		return empty, errors.New("configure a WebDAV server first")
	}
	cfg := WebDAVConfig{BaseURL: settings.WebdavUrl, Username: settings.WebdavUsername, Password: settings.WebdavPassword, FileName: settings.SyncFileName}
	attempt := func(d N.Dialer) (T, error) {
		limit := timeout
		if d != nil && limit < 25*time.Second {
			limit += 5 * time.Second
		}
		c := NewHTTPClient(d, limit)
		defer c.CloseIdleConnections()
		return run(c, cfg, d != nil)
	}
	result, err := attempt(nil)
	var transportErr *url.Error
	if proxy == nil || ctx.Err() != nil || !errors.As(err, &transportErr) {
		return result, err
	}
	return attempt(proxy)
}

func DownloadRaw(ctx context.Context, settings *model.AppSettings, proxyDialer N.Dialer, validator ...*string) ([]byte, error) {
	return withWebDAV(ctx, settings, proxyDialer, 20*time.Second, func(client *http.Client, cfg WebDAVConfig, _ bool) ([]byte, error) {
		return WebDAVDownload(ctx, client, cfg, validator...)
	})
}

func UploadRaw(ctx context.Context, settings *model.AppSettings, proxyDialer N.Dialer, data []byte, match ...string) error {
	_, err := withWebDAV(ctx, settings, proxyDialer, 25*time.Second, func(client *http.Client, cfg WebDAVConfig, _ bool) (struct{}, error) {
		return struct{}{}, WebDAVUpload(ctx, client, cfg, data, match...)
	})
	return err
}

func TestProvider(ctx context.Context, settings *model.AppSettings, proxyDialer N.Dialer) (string, error) {
	return withWebDAV(ctx, settings, proxyDialer, 15*time.Second, func(client *http.Client, cfg WebDAVConfig, viaProxy bool) (string, error) {
		if err := WebDAVTest(ctx, client, cfg); err != nil {
			return "", err
		}
		if viaProxy {
			return "WebDAV OK (via proxy)", nil
		}
		return "WebDAV OK", nil
	})
}
