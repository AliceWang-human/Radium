package store

import (
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacInactiveSubscriptionRemembersEndpoint(t *testing.T) {
	node := func(name, host string) model.ProxyProfile {
		return model.ProxyProfile{Name: name, Protocol: model.ProtocolVLESS, Config: model.ProxyConfig{Protocol: model.ProtocolVLESS, Server: host, ServerPort: 443, UUID: "11111111-1111-1111-1111-111111111111"}}
	}
	one, two, extra := node("B1", "one.invalid"), node("B2", "two.invalid"), node("B3", "added.invalid")
	rotated := two
	rotated.Config.UUID = "22222222-2222-2222-2222-222222222222"
	for _, tc := range []struct {
		name string
		next []model.ProxyProfile
		want int
	}{
		{"added", []model.ProxyProfile{one, two, extra}, 1},
		{"reordered", []model.ProxyProfile{extra, one, two}, 2},
		{"renamed", []model.ProxyProfile{one, node("New", "two.invalid")}, 1},
		{"deleted", []model.ProxyProfile{one, extra}, -1},
		{"reused name", []model.ProxyProfile{one, node("B2", "different.invalid")}, -1},
		{"other account", []model.ProxyProfile{one, rotated}, -1},
		{"empty", nil, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			st, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			a := st.Groups()[0]
			b, err := st.CreateGroup(model.ProxyGroup{Name: "B", Type: model.GroupSubscription, ImportMode: "NODES_ONLY"})
			if err != nil {
				t.Fatal(err)
			}
			active, err := st.AddProfiles(a.ID, []model.ProxyProfile{node("A", "active.invalid")})
			if err != nil {
				t.Fatal(err)
			}
			nodes, err := st.AddProfiles(b.ID, []model.ProxyProfile{one, two})
			if err != nil {
				t.Fatal(err)
			}
			if err := st.SelectProfileAndPolicySelection(nodes[1].ID, b.ID, "", "", 0); err != nil {
				t.Fatal(err)
			}
			if _, _, ok, err := st.ActivateGroup(a.ID); err != nil || !ok {
				t.Fatalf("activate A: %v", err)
			}
			view, commit := st.PrepareSubscription()
			added, _, err := view.ReplaceGroupProfilesWithRemap(b.ID, tc.next)
			if err != nil {
				t.Fatal(err)
			}
			if got := st.Settings().LastProfileByGroup[b.ID]; got != nodes[1].ID {
				t.Fatal("staged replacement leaked")
			}
			if err := commit(); err != nil {
				t.Fatal(err)
			}
			restored, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			settings := restored.Settings()
			if settings.SelectedProfileId != active[0].ID || settings.LastProfileByGroup[a.ID] != active[0].ID {
				t.Fatal("background refresh changed active selection")
			}
			got, exists := settings.LastProfileByGroup[b.ID]
			if tc.want < 0 {
				if exists {
					t.Fatalf("stale or unrelated endpoint retained: %d", got)
				}
			} else if got != added[tc.want].ID {
				t.Fatalf("remembered %d want %d", got, added[tc.want].ID)
			}
			if len(added) > 0 {
				chosen, _, ok, err := restored.ActivateGroup(b.ID)
				if err != nil || !ok || chosen.ID != added[max(0, tc.want)].ID {
					t.Fatalf("reactivation selected %d: %v", chosen.ID, err)
				}
			}
		})
	}
}
