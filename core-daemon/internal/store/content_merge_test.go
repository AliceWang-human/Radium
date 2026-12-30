package store

import (
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacRoutingKeepsUnrelatedManualNodes(t *testing.T) {
	local := model.ProxyGroup{ID: 1, Name: "Local", Type: model.GroupManual}
	feed := model.ProxyGroup{ID: 2, Name: "Feed", Type: model.GroupSubscription, SubscriptionUrl: "https://example.invalid/feed", ProxyOnly: true}
	node := func(id, group int64, port int) model.ProxyProfile {
		return model.ProxyProfile{ID: id, GroupID: group, Name: "Same", Protocol: model.ProtocolSOCKS5, Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "127.0.0.1", ServerPort: port}}
	}
	d := persistedData{Groups: []model.ProxyGroup{local, feed}, Profiles: []model.ProxyProfile{node(1, 1, 11001), node(2, 2, 11002)}, NextProfileID: 3, NextGroupID: 3}
	local.ID, feed.ID, feed.ProxyOnly = 21, 22, false
	p := cloudsync.SyncPayload{Content: cloudsync.Routing, Groups: []model.ProxyGroup{local, feed}, Profiles: []model.ProxyProfile{node(10, 21, 11003), node(11, 22, 11004)}}
	for i := 0; i < 2; i++ {
		g, err := matchCloudGroups(&d, &p)
		if err != nil {
			t.Fatal(err)
		}
		ids := mergeCloudNodes(&d, &p, g)
		// A feed using the same display name for a different endpoint
		// receives a fresh identity. Repeating the pull must reuse that ID.
		byID := profilesByID(d.Profiles)
		if byID[2] != nil || byID[ids[11]] == nil || byID[ids[11]].Config.ServerPort != 11004 || byID[ids[11]].GroupID != 2 {
			t.Fatal("feed replacement reused a stale identity or changed group")
		}
		if len(d.Profiles) != 3 || ids[10] != 3 || ids[11] != 4 || d.Profiles[0].ID != 1 || d.Profiles[0].Config.ServerPort != 11001 || !d.Groups[1].ProxyOnly {
			t.Fatal("dependency replaced an unrelated local node, weakened the feed policy or duplicated a pull", ids)
		}
	}
}
