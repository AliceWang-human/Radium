package store

import "github.com/hacrubin/hacbox/core-daemon/internal/model"

// RoutingSource is the read-only subset used for bypass and group resolution.
type RoutingSource interface {
	GetGroup(int64) (model.ProxyGroup, bool)
	GetProfile(int64) (model.ProxyProfile, bool)
	Groups() []model.ProxyGroup
	EffectiveRoutingForGroup(int64, bool, string) ([]model.RoutingRule, string)
}

func (ss *StoreSnapshot) RoutingSource() RoutingSource {
	return &Store{staged: true, data: persistedData{
		Groups: ss.Groups, Profiles: ss.Profiles, Rules: ss.Rules, RoutingProfiles: ss.RoutingProfiles,
	}}
}
