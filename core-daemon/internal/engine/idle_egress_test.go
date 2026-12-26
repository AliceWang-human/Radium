package engine

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type idleEgressRoundTrip func(*http.Request) (*http.Response, error)

func (rt idleEgressRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	return rt(req)
}

func TestMacIdleEgressOneHTTPSRequest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		ok     bool
	}{
		{"address and organization", 200, `{"ip":"192.0.2.31","isp":{"org":"Example Network"}}`, true},
		{"no redirects", 302, "", false},
		{"no retries", 429, "", false},
		{"invalid IP", 200, `{"ip":"not a valid address"}`, false},
		{"malformed", 200, "{}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			rt := idleEgressRoundTrip(func(req *http.Request) (*http.Response, error) {
				calls.Add(1)
				if req.Method != http.MethodGet || req.URL.String() != "https://api.ipquery.io/?format=json" || req.Body != nil {
					t.Error("unexpected direct request")
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Location": {"https://other.invalid"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			info, err := inspectIdleEgressIP(context.Background(), rt)
			if calls.Load() != 1 || (err == nil) != tc.ok {
				t.Fatalf("calls=%d err=%v", calls.Load(), err)
			}
			if tc.ok && (info.IP != "192.0.2.31" || info.Org != "Example Network" || !info.IsDirect || info.Source != "ipquery.io") {
				t.Fatalf("missing IP or organization: %+v", info)
			}
		})
	}
}

func TestMacIdleEgressColdStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			wait   time.Duration
			parent time.Duration
			want   string
		}{
			{8 * time.Second, 30 * time.Second, ""},
			{20 * time.Second, 30 * time.Second, "mac_egress_timeout"},
			{10 * time.Second, 2 * time.Second, context.DeadlineExceeded.Error()},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), tc.parent)
			calls := 0
			start := time.Now()
			rt := idleEgressRoundTrip(func(req *http.Request) (*http.Response, error) {
				calls++
				select {
				case <-time.After(tc.wait):
					return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{\"ip\":\"192.0.2.31\",\"isp\":{\"org\":\"Slow Network\"}}"))}, nil
				case <-req.Context().Done():
					return nil, req.Context().Err()
				}
			})
			info, err := inspectIdleEgressIP(ctx, rt)
			cancel()
			if elapsed := time.Since(start); calls != 1 || elapsed != min(tc.wait, tc.parent, 15*time.Second) {
				t.Fatalf("requests=%d elapsed=%v", calls, elapsed)
			}
			if tc.want == "" {
				if err != nil || info == nil || info.Org != "Slow Network" || !info.IsDirect {
					t.Fatalf("slow direct response was lost: %v", err)
				}
			} else if err == nil || err.Error() != tc.want || info != nil {
				t.Fatalf("want %s got %v", tc.want, err)
			}
		}
	})
}

func TestMacIdleEgressSafeErrors(t *testing.T) {
	for _, tc := range []struct {
		status     int
		body, code string
	}{
		{429, "private provider information", "mac_egress_limited"},
		{502, "private upstream failure", "mac_egress_unavailable"},
		{200, "{\"ip\":\"bad\"}", "mac_egress_unavailable"},
		{200, "{\"ip\":\"192.0.2.31\"}" + strings.Repeat(" ", 256*1024), "mac_egress_unavailable"},
	} {
		rt := idleEgressRoundTrip(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})
		info, err := inspectIdleEgressIP(context.Background(), rt)
		if info != nil || err == nil || err.Error() != tc.code {
			t.Fatalf("status %d: want %s, got %v", tc.status, tc.code, err)
		}
	}
}
