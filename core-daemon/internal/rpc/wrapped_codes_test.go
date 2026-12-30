package rpc

import (
	"errors"
	"fmt"
	"testing"
)

func TestWrappedPublicCodes(t *testing.T) {
	cases := []struct {
		label string
		err   error
		want  string
	}{
		{"ordinary-egress", errors.New("failed to inspect egress IP from all providers"), "operation_failed"},
		{"idle-egress", errors.New("mac_egress_limited"), "mac_egress_limited"},
		{"port-short", errors.New("local_port_not_ready"), "local_port_not_ready"},
		{"port-wrapped", fmt.Errorf("internal: %w", errLocalPortNotReady), "local_port_not_ready"},
		{"port-detail", errors.New("local_port_not_ready: confirm the active local port again"), "operation_failed"},
		{"cancel", errMacStartCancelled, "mac_start_cancelled"},
		{"wrap-cancel", fmt.Errorf("stopped: %w", errMacStartCancelled), "mac_start_cancelled"},
		{"cancel-first", fmt.Errorf("%w: stopped", errMacStartCancelled), "mac_start_cancelled"},
		{"raw-join", errors.Join(errUploadReceipt, errors.New("local")), "sync_remote_written_local_pending"},
		{"mac-sync-normalized", macSyncError(errors.Join(errUploadReceipt, errors.New("local"))), "sync_remote_written_local_pending"},
	}
	for _, tc := range cases {
		got := publicProblem(tc.err)
		t.Log(tc.label, got.Code)
		if got.Code != tc.want {
			t.Errorf("want %s", tc.want)
		}
	}
}
