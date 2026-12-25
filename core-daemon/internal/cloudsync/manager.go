package cloudsync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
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
	nonNilEntries := func(in []model.PerAppEntry) []model.PerAppEntry {
		if len(in) == 0 {
			return []model.PerAppEntry{}
		}
		return append([]model.PerAppEntry(nil), in...)
	}
	nonNilStrings := func(in []string) []string {
		if len(in) == 0 {
			return []string{}
		}
		return append([]string(nil), in...)
	}
	bypassEntries := nonNilEntries(settings.PerAppBypassEntries)
	proxyEntries := nonNilEntries(settings.PerAppProxyEntries)
	bypassBundles := nonNilStrings(settings.TunBypassBundles)
	proxyBundles := nonNilStrings(settings.TunProxyBundles)
	plat := runtime.GOOS
	deskSnap := DesktopPlatformSnapshot{
		PerAppEnabled:       settings.PerAppEnabled,
		PerAppBypassMode:    settings.PerAppBypassMode,
		PerAppEntries:       nonNilEntries(settings.PerAppEntries),
		PerAppBypassEntries: &bypassEntries,
		PerAppProxyEntries:  &proxyEntries,
		TunAppBundles:       nonNilStrings(settings.TunAppBundles),
		TunBypassBundles:    &bypassBundles,
		TunProxyBundles:     &proxyBundles,
	}
	if plat == "windows" {
		wbBundles := nonNilStrings(settings.WinBridgeBundles)
		wbEntries := nonNilEntries(settings.WinBridgeEntries)
		deskSnap.WinBridgeBundles = &wbBundles
		deskSnap.WinBridgeEntries = &wbEntries
	}
	if raw, err := json.Marshal(deskSnap); plat != "darwin" && err == nil {
		snaps[plat] = raw
	}

	return SyncPayload{
		SchemaVersion: SchemaVersion,
		UpdatedAtMs:   model.NowMs(),
		DeviceName:    DeviceName(),
		Platform:      plat,
		Groups:        append([]model.ProxyGroup(nil), groups...),
		Profiles:      append([]model.ProxyProfile(nil), profiles...),
		Rules:         append([]model.RoutingRule{}, rules...),
		PolicyGroups:  pgs,
		SharedSettings: SharedSettings{
			OutboundMode:           settings.OutboundMode,
			AllowLan:               settings.AllowLan,
			StrictRoute:            settings.StrictRoute,
			Ipv6Mode:               settings.Ipv6Mode,
			TunMtu:                 settings.TunMtu,
			TunStack:               settings.TunStack,
			SniffEnabled:           settings.SniffEnabled,
			ResolveDestination:     settings.ResolveDestination,
			BypassLan:              settings.BypassLan,
			BypassLanInCore:        settings.BypassLanInCore,
			RuleSetSource:          settings.RuleSetSource,
			RemoteDns:              settings.RemoteDns,
			RemoteDnsStrategy:      settings.RemoteDnsStrategy,
			DirectDns:              settings.DirectDns,
			DirectDnsStrategy:      settings.DirectDnsStrategy,
			ServerDomainStrategy:   settings.ServerDomainStrategy,
			EnableDnsRouting:       settings.EnableDnsRouting,
			EnableFakeDns:          settings.EnableFakeDns,
			UrlTestUrl:             settings.UrlTestUrl,
			UrlTestConcurrency:     settings.UrlTestConcurrency,
			ThemeMode:              settings.ThemeMode,
			PureBlackDark:          settings.PureBlackDark,
			SeedColorIndex:         settings.SeedColorIndex,
			Language:               settings.Language,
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
	if s.ProxySortMode != "" {
		merged.ProxySortMode = s.ProxySortMode
	}
	if len(payload.PolicyGroups) > 0 || s.PolicyGroupsEnabled {
		merged.PolicyGroupsEnabled = s.PolicyGroupsEnabled
	}
	if s.StripGroupEmojis != nil {
		merged.StripGroupEmojis = *s.StripGroupEmojis
	}
	if s.OverrideJson != "" {
		merged.OverrideJson = s.OverrideJson
	}
	if strings.TrimSpace(s.ActiveRoutingProfileID) != "" {
		merged.ActiveRoutingProfileID = strings.TrimSpace(s.ActiveRoutingProfileID)
	}

	if runtime.GOOS == "darwin" {
		// The imported dataset replaces these optional references as a unit.
		// Omitted fields must not leave an override pointing at unrelated nodes.
		merged.OverrideJson = s.OverrideJson
		merged.PolicyGroupsEnabled = s.PolicyGroupsEnabled
		merged.ActiveRoutingProfileID = strings.TrimSpace(s.ActiveRoutingProfileID)
		merged = model.MergeMacPortableSettings(local, merged)
		merged.SyncLastAtMs = model.NowMs()
		merged.SyncLastDevice = payload.DeviceName
		return merged
	}

	// Restore per-app lists only if snapshot matches current OS
	if raw, ok := payload.PlatformSnapshots[runtime.GOOS]; ok && len(raw) > 0 {
		var ds DesktopPlatformSnapshot
		if err := json.Unmarshal(raw, &ds); err == nil {
			cloneEntries := func(in []model.PerAppEntry) []model.PerAppEntry {
				if len(in) == 0 {
					return []model.PerAppEntry{}
				}
				return append([]model.PerAppEntry(nil), in...)
			}
			cloneStrings := func(in []string) []string {
				if len(in) == 0 {
					return []string{}
				}
				return append([]string(nil), in...)
			}
			if !merged.PerAppDualInit {
				if merged.PerAppBypassMode {
					if len(merged.PerAppBypassEntries) == 0 && len(merged.PerAppEntries) > 0 {
						merged.PerAppBypassEntries = cloneEntries(merged.PerAppEntries)
					}
					if len(merged.TunBypassBundles) == 0 && len(merged.TunAppBundles) > 0 {
						merged.TunBypassBundles = cloneStrings(merged.TunAppBundles)
					}
				} else {
					if len(merged.PerAppProxyEntries) == 0 && len(merged.PerAppEntries) > 0 {
						merged.PerAppProxyEntries = cloneEntries(merged.PerAppEntries)
					}
					if len(merged.TunProxyBundles) == 0 && len(merged.TunAppBundles) > 0 {
						merged.TunProxyBundles = cloneStrings(merged.TunAppBundles)
					}
				}
			}
			merged.PerAppEnabled = ds.PerAppEnabled
			merged.PerAppBypassMode = ds.PerAppBypassMode
			if ds.PerAppBypassEntries != nil {
				merged.PerAppBypassEntries = cloneEntries(*ds.PerAppBypassEntries)
			} else if ds.PerAppBypassMode && ds.PerAppEntries != nil {
				merged.PerAppBypassEntries = cloneEntries(ds.PerAppEntries)
			}
			if ds.PerAppProxyEntries != nil {
				merged.PerAppProxyEntries = cloneEntries(*ds.PerAppProxyEntries)
			} else if !ds.PerAppBypassMode && ds.PerAppEntries != nil {
				merged.PerAppProxyEntries = cloneEntries(ds.PerAppEntries)
			}
			// Always project active PerAppEntries from the target mode's slot so switching
			// directions under legacy/null snapshots can never leak the opposite mode's list.
			if merged.PerAppBypassMode {
				merged.PerAppEntries = cloneEntries(merged.PerAppBypassEntries)
			} else {
				merged.PerAppEntries = cloneEntries(merged.PerAppProxyEntries)
			}

			if ds.TunBypassBundles != nil {
				merged.TunBypassBundles = cloneStrings(*ds.TunBypassBundles)
			} else if ds.PerAppBypassMode && ds.TunAppBundles != nil {
				merged.TunBypassBundles = cloneStrings(ds.TunAppBundles)
			}
			if ds.TunProxyBundles != nil {
				merged.TunProxyBundles = cloneStrings(*ds.TunProxyBundles)
			} else if !ds.PerAppBypassMode && ds.TunAppBundles != nil {
				merged.TunProxyBundles = cloneStrings(ds.TunAppBundles)
			}
			if merged.PerAppBypassMode {
				merged.TunAppBundles = cloneStrings(merged.TunBypassBundles)
			} else {
				merged.TunAppBundles = cloneStrings(merged.TunProxyBundles)
			}

			merged.PerAppDualInit = true
			if runtime.GOOS == "windows" {
				if ds.WinBridgeBundles != nil {
					merged.WinBridgeBundles = cloneStrings(*ds.WinBridgeBundles)
				}
				if ds.WinBridgeEntries != nil {
					merged.WinBridgeEntries = cloneEntries(*ds.WinBridgeEntries)
				}
			}
		}
	}

	merged.SyncLastAtMs = model.NowMs()
	merged.SyncLastDevice = payload.DeviceName
	return merged
}

// DownloadRaw fetches the raw envelope bytes from WebDAV.
func DownloadRaw(
	ctx context.Context,
	settings *model.AppSettings,
	proxyDialer N.Dialer,
	validator ...*string,
) ([]byte, error) {
	if strings.TrimSpace(settings.WebdavUrl) == "" {
		return nil, fmt.Errorf("configure a WebDAV server first")
	}
	cfg := WebDAVConfig{
		BaseURL:  settings.WebdavUrl,
		Username: settings.WebdavUsername,
		Password: settings.WebdavPassword,
		FileName: settings.SyncFileName,
	}
	directClient := NewHTTPClient(nil, 20*time.Second)
	raw, err := WebDAVDownload(ctx, directClient, cfg, validator...)
	if err != nil && !errors.Is(err, ErrRemoteNotFound) && proxyDialer != nil {
		proxyClient := NewHTTPClient(proxyDialer, 25*time.Second)
		if raw2, err2 := WebDAVDownload(ctx, proxyClient, cfg, validator...); err2 == nil || errors.Is(err2, ErrRemoteNotFound) {
			return raw2, err2
		}
	}
	return raw, err
}

func UploadRaw(
	ctx context.Context,
	settings *model.AppSettings,
	proxyDialer N.Dialer,
	data []byte,
	match ...string,
) error {
	if strings.TrimSpace(settings.WebdavUrl) == "" {
		return fmt.Errorf("configure a WebDAV server first")
	}
	cfg := WebDAVConfig{
		BaseURL:  settings.WebdavUrl,
		Username: settings.WebdavUsername,
		Password: settings.WebdavPassword,
		FileName: settings.SyncFileName,
	}
	directClient := NewHTTPClient(nil, 25*time.Second)
	err := WebDAVUpload(ctx, directClient, cfg, data, match...)
	if errors.Is(err, ErrRemoteConflict) || errors.Is(err, ErrNoValidator) {
		return err
	}
	if err != nil && proxyDialer != nil {
		proxyClient := NewHTTPClient(proxyDialer, 25*time.Second)
		if err2 := WebDAVUpload(ctx, proxyClient, cfg, data, match...); errors.Is(err2, ErrRemoteConflict) || errors.Is(err2, ErrNoValidator) {
			return err2
		} else if err2 == nil {
			return nil
		}
	}
	return err
}

func TestProvider(
	ctx context.Context,
	settings *model.AppSettings,
	proxyDialer N.Dialer,
) (string, error) {
	if strings.TrimSpace(settings.WebdavUrl) == "" {
		return "", fmt.Errorf("configure a WebDAV server first")
	}
	cfg := WebDAVConfig{
		BaseURL:  settings.WebdavUrl,
		Username: settings.WebdavUsername,
		Password: settings.WebdavPassword,
		FileName: settings.SyncFileName,
	}
	directClient := NewHTTPClient(nil, 15*time.Second)
	err := WebDAVTest(ctx, directClient, cfg)
	if err != nil && proxyDialer != nil {
		proxyClient := NewHTTPClient(proxyDialer, 20*time.Second)
		if err2 := WebDAVTest(ctx, proxyClient, cfg); err2 == nil {
			return "WebDAV OK (via proxy)", nil
		}
	}
	if err != nil {
		return "", err
	}
	return "WebDAV OK", nil
}
