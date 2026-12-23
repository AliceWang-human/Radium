package rpc

import (
	"reflect"
	"slices"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

// In particular, do not instantiate an idle proxy when starting in Direct.
// Custom profiles, endpoints, selectors, TUN and external controllers keep
// their own lifecycle and must never be rewritten as standard mixed traffic.
func (s *Server) macModesForStart(source *store.Store, settings model.AppSettings, profileID int64, built *config.RuntimeBuildOutput) map[string]string {
	if !model.IsMacRelease() || profileID <= 0 || settings.TunEnabled || settings.PolicyGroupsEnabled ||
		settings.Tailscale.Enabled || settings.ExternalController.Enabled || settings.ExternalController.Native.Enabled ||
		settings.OutboundMode != "RULE" && settings.OutboundMode != "GLOBAL" {
		return nil
	}
	profile, ok := source.GetProfile(profileID)
	if !ok {
		return nil
	}
	switch profile.Config.Protocol {
	case model.ProtocolVLESS, model.ProtocolVMESS, model.ProtocolShadowsocks, model.ProtocolTrojan, model.ProtocolHTTP, model.ProtocolSOCKS5:
	default:
		return nil
	}
	selected := settings.OutboundMode
	raw := map[string]string{selected: built.ConfigJSON}
	for _, mode := range []string{"RULE", "GLOBAL", "DIRECT"} {
		if mode == selected {
			continue
		}
		settings.OutboundMode = mode
		id := profileID
		if mode == "DIRECT" {
			id = -1
		}
		other, err := s.buildRuntimeFromStore(source, id, settings, settings.OverrideJson)
		if err != nil {
			return nil
		}
		raw[mode] = other.ConfigJSON
	}
	return raw
}

// Called with opMu held. The new setting was saved and validated before this
// point. Never use a plan from an older subscription or skip an OS bypass edit.
func (s *Server) switchMacModeLocked(previous, next model.AppSettings) bool {
	if !model.IsMacRelease() || previous.OutboundMode == next.OutboundMode ||
		s.macStopDeferred || s.macStops.Load() != 0 || s.proxyRecoveryPending.Load() ||
		s.tunActive || next.TunEnabled || s.activeSysProxy != next.SystemProxyEnabled {
		return false
	}
	if s.activeSysProxy && !slices.Equal(s.effectiveSysProxyBypassDomains(previous), s.effectiveSysProxyBypassDomains(next)) {
		return false
	}
	oldMode := previous.OutboundMode
	previous.OutboundMode = next.OutboundMode
	if !reflect.DeepEqual(previous, next) {
		return false
	}
	profile, ok := s.store.GetProfile(next.SelectedProfileId)
	if !ok {
		return false
	}
	candidate, _, err := s.buildCandidateRuntimeConfig(next, next.OverrideJson)
	if err != nil || !s.engine.SwitchMacMode(oldMode, next.OutboundMode, s.activeConfigJSON, candidate.ConfigJSON, profile.ID) {
		return false
	}
	s.activeProfileID, s.activeProfile = profile.ID, profile.Name
	if next.OutboundMode == "DIRECT" {
		s.activeProfileID, s.activeProfile = -1, "Direct"
	}
	s.activeBuilt, s.activeConfigJSON = candidate, candidate.ConfigJSON
	s.engine.SetPrimaryTag(candidate.PrimaryTag)
	s.activeProfiles = runtimeProfiles(s.store, candidate, s.activeProfileID, false)
	s.broadcastStatus(s.commitStatusLocked())
	return true
}
