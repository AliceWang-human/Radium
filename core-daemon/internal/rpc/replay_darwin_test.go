package rpc

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func readCases(t *testing.T, name string) [][]any {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var cases [][]any
	if err = json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

func TestWriteContractReplay(t *testing.T) {
	for i, row := range readCases(t, "write_cases") {
		w := writeSchemas[row[0].(string)]
		got := w.Params.matches(row[2])
		if row[1].(bool) {
			got = slices.ContainsFunc(w.Results, func(s shape) bool { return s.matches(row[2]) })
		}
		if got != row[3] {
			t.Errorf("write case %d", i)
		}
	}
}

// Generate the shared stream with the real producer. A status notification
// and full snapshot captured at the same cut must carry the same revision.
func TestProducerOrderReplay(t *testing.T) {
	s := backupTestServer(t)
	var current string
	var latest uint64
	for i, row := range readCases(t, "state_order") {
		kind, id, n := row[0].(string), strings.Repeat(row[1].(string), 32), uint64(row[2].(float64))
		if kind == "init" {
			current = id
			latest = 0
		}
		s.instanceID = id
		s.stateRev.Store(n)
		var status model.CoreStatus
		if kind == "status" {
			status = s.currentStatus()
		} else {
			snap := s.stateSnapshot()
			status = snap.Status
			if snap.SnapshotRevision != n || snap.ServerInstanceId != id {
				t.Fatalf("snapshot %d", i)
			}
		}
		if status.ServerInstanceId != id || status.StatusRevision != n {
			t.Fatalf("status %d", i)
		}
		accepted := id == current && n >= latest && n < 1<<53
		if accepted != row[3] {
			t.Errorf("event %d", i)
		}
		if accepted {
			latest = n
		}
	}
}
