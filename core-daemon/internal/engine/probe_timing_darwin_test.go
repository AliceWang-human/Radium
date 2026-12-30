package engine

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMacProbeStageTiming(t *testing.T) {
	var count atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if count.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		time.Sleep(2 * time.Millisecond)
		w.WriteHeader(204)
	}))
	defer origin.Close()
	e := New(t.TempDir(), t.TempDir())
	defer e.Stop()
	var cold, warm, setup []int64
	for i := 0; i < 12; i++ {
		var row UrlTestBatchResult
		err := e.UrlTestBatch(t.Context(), `{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"only"}]}`, []string{"only"}, origin.URL+"/private-path", 1, 2000, func(r UrlTestBatchResult) { row = r })
		st := row.Timing
		if err != nil || row.LatencyMs < 1 || st.Startup == 0 || st.FirstByte == 0 || st.Setup == 0 || st.ReusedRTT == 0 || st.Total < st.FirstByte+st.ReusedRTT || (i == 0) != (st.Retry > 0) {
			t.Fatalf("run %d: %+v err=%v", i, row, err)
		}
		raw, _ := json.Marshal(st)
		if strings.Contains(string(raw), "private") || strings.Contains(string(raw), "127.0.") {
			t.Fatal("trace contains target")
		}
		cold = append(cold, st.FirstByte)
		warm = append(warm, st.ReusedRTT)
		setup = append(setup, st.Startup)
	}
	if count.Load() != 25 {
		t.Fatalf("unexpected additional traffic: %d", count.Load())
	}
	for name, values := range map[string][]int64{"startup": setup, "cold": cold, "warm": warm} {
		slices.Sort(values)
		t.Logf("local %s n=%d p50=%d us p95=%d us", name, len(values), values[5], values[11])
	}
}
