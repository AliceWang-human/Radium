package rpc

import (
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/hacrubin/hacbox/core-daemon/internal/sysproxy"
)

func (s *Server) activeRoutingGroupID(settings model.AppSettings) int64 {
	return s.activeRoutingGroupIDFromStore(s.store, settings)
}

func (s *Server) activeRoutingGroupIDFromStore(source *store.Store, settings model.AppSettings) int64 {
	if source == nil {
		return 0
	}
	return s.routingGroupID(source, settings)
}
func (s *Server) routingGroupID(source store.RoutingSource, settings model.AppSettings) int64 {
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
	if source == nil {
		return []string{}
	}
	return s.bypassExtras(source, settings)
}
func (s *Server) bypassExtras(source store.RoutingSource, settings model.AppSettings) []string {
	if source == nil || !strings.EqualFold(strings.TrimSpace(settings.OutboundMode), "RULE") {
		return []string{}
	}
	activeGroupID := s.routingGroupID(source, settings)
	effectiveRules, _ := source.EffectiveRoutingForGroup(activeGroupID, settings.PolicyGroupsEnabled, settings.ActiveRoutingProfileID)
	intranet, _ := settings.IntranetRules()
	extras := append(intranet.Exceptions(), sysproxy.ExtractManualDirectBypassDomains(effectiveRules)...)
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
