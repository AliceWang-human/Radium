package rpc

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/operation"
)

func TestFastSelectionFailureMatrix(t *testing.T) {
	first, second, third := errors.New("save"), errors.New("apply"), errors.New("compensation")
	for _, key := range []string{"profile/select", "policy/select"} {
		for _, tc := range []struct {
			name, want                     string
			save, apply, restore, expected error
		}{
			{"first", "S", first, nil, nil, first},
			{"live", "SAR", nil, second, nil, second},
			{"both", "SAR", nil, second, third, errSelectionRecovery},
			{"ok", "SA", nil, nil, nil, nil},
		} {
			t.Run(key+"/"+tc.name, func(t *testing.T) {
				seen := ""
				fn := func(k string, err error) func() error { return func() error { seen += k; return err } }
				err := applySelection(fn("S", tc.save), fn("A", tc.apply), fn("R", tc.restore))
				if !errors.Is(err, tc.expected) || seen != tc.want {
					t.Fatal(err, seen)
				}
				if tc.restore != nil && (!errors.Is(err, second) || !errors.Is(err, third) || err.Error() != errSelectionRecovery.Error()) {
					t.Fatal("lost cause or exposed raw detail")
				}
			})
		}
	}
}
func TestStreamRegistrationAndBatchCancellation(t *testing.T) {
	s := newTestRPCServer(t)
	s.instanceID = "current"
	ids := []int64{}
	for _, name := range []string{"A", "B", "C"} {
		group, e := s.store.CreateGroup(model.ProxyGroup{Name: name, Type: model.GroupSubscription, SubscriptionUrl: "https://unreachable.invalid"})
		if e != nil {
			t.Fatal(e)
		}
		ids = append(ids, group.ID)
	}
	owner := new(clientConn)
	id := strings.Repeat("c", 32)
	raw, _ := json.Marshal(map[string]any{"operationId": id, "operationInstance": s.instanceID, "groupIds": ids})
	schedule := func(method string) action { return s.scheduleRequest(owner, Request{Method: method, Params: raw}) }
	run := schedule("subscription/refreshAll")
	if _, err := schedule("core/freezeWrites")(); !errors.Is(err, operation.ErrBusy) {
		t.Fatal("queued batch not registered")
	}
	if _, err := schedule("operation/cancel")(); err != nil {
		t.Fatal(err)
	}
	report, err := run()
	if err != nil {
		t.Fatal(err)
	}
	rows := report.(map[string]any)["results"].([]refreshGroupResult)
	if len(rows) != 3 {
		t.Fatal(len(rows))
	}
	for _, row := range rows {
		if row.Status != "skipped" || row.ReasonCode != "cancelled" {
			t.Fatal(row.Status, row.ReasonCode)
		}
	}
	result, _ := schedule("operation/get")()
	status := result.(operation.Status)
	if !status.Finished || status.Done != 3 || status.Total != 3 || strings.Contains(string(status.Result), "unreachable") || strings.Contains(string(status.Result), "settings") {
		t.Fatal("incomplete or sensitive result")
	}
	if _, err := schedule("subscription/refreshAll")(); err == nil || err.Error() != "operation_registered" {
		t.Fatal("duplicate execution")
	}
	if _, err := schedule("core/freezeWrites")(); err != nil {
		t.Fatal(err)
	}
	if _, err := schedule("settings/update")(); !errors.Is(err, operation.ErrBusy) {
		t.Fatal("mutation during handoff")
	}
	_, _ = schedule("core/thawWrites")()
}
