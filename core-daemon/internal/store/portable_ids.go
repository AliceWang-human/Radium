package store

import (
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

// Rebase a validated export, keeping portable and compiled tag spelling.
type nodeIDs map[int64]int64

func (ids nodeIDs) ref(raw string) string {
	if id, ok := portableNodeID(raw); ok && strings.HasPrefix(strings.TrimSpace(raw), "node_") {
		return topology.NodeTag(ids[id])
	}
	value, _ := remapNodeRefString(raw, ids)
	return value
}
func (ids nodeIDs) rebaseNode(p *model.ProxyProfile, gid int64) {
	p.ID, p.GroupID = ids[p.ID], gid
	p.Config.DetourRef = ids.ref(p.Config.DetourRef)
	for j, ref := range p.Config.ChainHops {
		p.Config.ChainHops[j] = ids.ref(ref)
	}
}
func (ids nodeIDs) rebasePolicy(pg *model.PolicyGroup, groups map[int64]int64) {
	pg.OriginGroupId = groups[pg.OriginGroupId]
	for i, id := range pg.SourceGroupIds {
		if id > 0 {
			pg.SourceGroupIds[i] = groups[id]
		}
	}
	pg.Selected = ids.ref(pg.Selected)
	for j, ref := range pg.MemberRefs {
		pg.MemberRefs[j] = ids.ref(ref)
	}
}
