package rpc

import (
	"context"
	"errors"
	"fmt"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"testing"
)

func TestWrappedPublicCodes(t *testing.T) {
	cases := []struct {
		label string
		err   error
		want  string
	}{
		{"dashboard", errors.New("dashboard_unavailable"), "dashboard_unavailable"},
		{"profile", errors.New("profile_no_timeouts"), "profile_no_timeouts"},
		{"revision", fmt.Errorf("editing: %w", store.ErrStagedRevisionConflict), "configuration_changed"},
		{"rules", ruleConflict(), "rule_set_stale"},
		{"timeout", fmt.Errorf("request: %w", context.DeadlineExceeded), "operation_timeout"},
		{"cancelled", context.Canceled, "operation_cancelled"},
		{"write-before-timeout", errors.Join(errUploadReceipt, context.DeadlineExceeded), "sync_remote_written_local_pending"},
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
		if _, code := operationResult(nil, tc.err); code != got.Code {
			t.Fatalf("%s: immediate=%s recovered=%s", tc.label, got.Code, code)
		}
		t.Log(tc.label, got.Code)
		if got.Code != tc.want {
			t.Errorf("want %s", tc.want)
		}
	}
}
