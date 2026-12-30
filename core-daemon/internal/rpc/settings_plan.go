package rpc

import (
	"encoding/json"
	"errors"
	"runtime"
	"slices"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/controller"
)

var errInvalidMixedPort = errors.New("local port must be between 1024 and 65535")

type settingsUpdate struct {
	Settings        model.AppSettings `json:"settings"`
	Fields          []string          `json:"fields,omitempty"`
	TailscaleFields []string          `json:"tailscaleFields,omitempty"`
	ReloadIfRun     bool              `json:"reloadIfRunning"`
}

// Immutable after validation. The planner does no network, disk or service I/O.
// A nil plan means that the request was a no-op.
type settingsPlan struct {
	candidate                                                                                       model.AppSettings
	reload, controllerChanged, clashChanged, nativeChanged, overrideOrPolicyChanged, runtimeChanged bool
}

func (p settingsUpdate) plan(prev model.AppSettings, rawParams json.RawMessage) (*settingsPlan, error) {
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
	candidate.Tailscale = config.NormalizeTailscaleConfig(candidate.Tailscale)
	// The desktop snapshot contains only a presence flag. Never clear a
	// hidden key on an unrelated edit, or pass it to another control server.
	if runtime.GOOS == "darwin" && !slices.Contains(p.TailscaleFields, "authKey") {
		if prev.Tailscale.AuthKey != "" && config.NormalizeTailscaleConfig(prev.Tailscale).ControlUrl != candidate.Tailscale.ControlUrl {
			return nil, errors.New("tailscale_control_changed")
		}
		if prev.Tailscale.AuthKey != "" || !slices.Contains(p.Fields, "tailscale") {
			candidate.Tailscale.AuthKey = prev.Tailscale.AuthKey
		}
	}
	// Ignore repeated button / tray events even from an older renderer.
	if runtime.GOOS == "darwin" && len(p.Fields) == 1 && p.Fields[0] == "outboundMode" && len(p.TailscaleFields) == 0 && candidate.OutboundMode == prev.OutboundMode {
		return nil, nil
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

	if candidate.ProxyViewModeChosen && candidate.ProxyViewMode != "NODES" && candidate.ProxyViewMode != "POLICY" {
		return nil, errors.New("invalid node view preference")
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
	localOptionsChanged := candidate.IntranetBypass != prev.IntranetBypass || candidate.BypassLan != prev.BypassLan || candidate.BypassLanInCore != prev.BypassLanInCore || candidate.LowOverheadMode != prev.LowOverheadMode ||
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

	return &settingsPlan{candidate: candidate, reload: p.ReloadIfRun, controllerChanged: ctrlChanged, clashChanged: clashChanged, nativeChanged: nativeChanged, overrideOrPolicyChanged: overrideOrPolicyChanged, runtimeChanged: runtimeRelevantChange}, nil
}
