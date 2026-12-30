package store

import (
	"sort"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// SwapRuleOrder changes just one routing scope. Older backups can contain
// equal order indices, so normalize the scope in the same order as Rules().
func (s *Store) SwapRuleOrder(first, second int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var a, b *model.RoutingRule
	for i := range s.data.Rules {
		r := &s.data.Rules[i]
		switch r.ID {
		case first:
			a = r
		case second:
			b = r
		}
	}
	if a == nil || b == nil || first <= 0 || second <= 0 {
		return ErrStagedRevisionConflict
	}
	sameScope := func(r *model.RoutingRule) bool {
		return a.OriginGroupId == r.OriginGroupId && (a.OriginGroupId != 0 || effectiveRuleProfileID(*a) == effectiveRuleProfileID(*r))
	}
	if !sameScope(b) {
		return ErrStagedRevisionConflict
	}
	var scope []*model.RoutingRule
	for i := range s.data.Rules {
		if r := &s.data.Rules[i]; sameScope(r) {
			scope = append(scope, r)
		}
	}
	sort.Slice(scope, func(i, j int) bool {
		x, y := scope[i], scope[j]
		if x.OrderIndex != y.OrderIndex {
			return x.OrderIndex < y.OrderIndex
		}
		return x.ID < y.ID
	})
	prev := clonePersistedData(s.data)
	for i, r := range scope {
		r.OrderIndex = i
	}
	a.OrderIndex, b.OrderIndex = b.OrderIndex, a.OrderIndex
	return s.commitLocked(prev)
}
