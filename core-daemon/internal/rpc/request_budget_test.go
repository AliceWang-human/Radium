package rpc

import "testing"

func TestRequestBudgetLeavesStopAvailable(t *testing.T) {
	var s Server
	a, ok := s.reserveRequest("backup/import", 65<<20)
	if !ok {
		t.Fatal("valid backup rejected")
	}
	b, ok := s.reserveRequest("state/get", 1024)
	if !ok {
		t.Fatal("status blocked")
	}
	if _, ok := s.reserveRequest("backup/import", 8<<20); ok {
		t.Fatal("second large write admitted")
	}
	for _, m := range []string{"core/stop", "operation/cancel", "core/freezeWrites", "urltest/cancel"} {
		if cost, ok := s.reserveRequest(m, 512); !ok || cost != 0 {
			t.Fatalf("control blocked %s", m)
		}
	}
	if _, ok := s.reserveRequest("core/stop", 1<<20); ok {
		t.Fatal("large body bypassed budget")
	}
	if s.requestBytes.Add(-a-b) != 0 {
		t.Fatal("request budget leaked")
	}
}
