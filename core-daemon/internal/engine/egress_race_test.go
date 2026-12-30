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

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestProviderRaceEgress(t *testing.T) {
	for _, tc := range []struct{ risk, typ, quality string }{
		{`{}`, "UNKNOWN", "UNKNOWN"}, {`{"risk_score":12}`, "UNKNOWN", "CLEAN"}, {`{"is_datacenter":true}`, "DATACENTER", "UNKNOWN"},
		{`{"is_mobile":false,"is_datacenter":false,"is_proxy":false,"is_vpn":false,"is_tor":false}`, "RESIDENTIAL", "UNKNOWN"},
	} {
		x := parseIpQuery([]byte(`{"ip":"192.0.2.31","isp":{"org":"Example Data"},"risk":`+tc.risk+`}`), true, 1)
		if x == nil || x.Org != "Example Data" || x.IpType != tc.typ || x.Quality != tc.quality {
			t.Fatalf("got %+v", x)
		}
		t.Logf("org=%s type=%s quality=%s", x.Org, x.IpType, x.Quality)
	}
	synctest.Test(t, func(t *testing.T) {
		c := &http.Client{Transport: idleEgressRoundTrip(func(req *http.Request) (*http.Response, error) {
			time.Sleep(25 * time.Millisecond)
			return &http.Response{StatusCode: 429, Body: io.NopCloser(strings.NewReader(""))}, nil
		})}
		start := time.Now()
		result, err := raceEgressEndpoints(context.Background(), c, primaryEgressEndpoints, false, nil)
		elapsed := time.Since(start)
		t.Logf("all three return 429 after 25ms: total %v in virtual time", elapsed)
		if elapsed != 25*time.Millisecond || result != nil || err != ErrEgressLimited {
			t.Fail()
		}
	})
	synctest.Test(t, func(t *testing.T) {
		c := &http.Client{Transport: idleEgressRoundTrip(func(req *http.Request) (*http.Response, error) {
			if req.URL.Hostname() == "api.ipquery.io" {
				time.Sleep(10 * time.Millisecond)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ip":"192.0.2.1"}`))}, nil
			}
			select {
			case <-time.After(100 * time.Millisecond):
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ip":"192.0.2.1","isp":{"org":"Example"}}`))}, nil
		})}
		eps := []egressEndpoint{ipQueryEndpoint, {id: "alt", url: "https://demo.invalid/", parser: parseIpQuery}}
		x, err := raceEgressEndpoints(context.Background(), c, eps, false, nil)
		if err != nil || x == nil || x.Org != "Example" || x.Source != "alt" {
			t.Fatalf("winner %+v", x)
		}
		synctest.Wait()
		t.Log("complete answer for the same IP within the grace period")
	})
}

func TestProviderRaceNeverMixesAddressesOrWaitsForSlowResponse(t *testing.T) {
	for _, test := range []struct {
		delay   time.Duration
		ip      string
		elapsed time.Duration
	}{
		{80 * time.Millisecond, "192.0.2.22", 80 * time.Millisecond},
		{3 * time.Second, "192.0.2.1", 1510 * time.Millisecond},
	} {
		synctest.Test(t, func(t *testing.T) {
			client := &http.Client{Transport: idleEgressRoundTrip(func(req *http.Request) (*http.Response, error) {
				body := `{"ip":"192.0.2.1"}`
				if req.URL.Hostname() == "api.ipquery.io" {
					time.Sleep(10 * time.Millisecond)
				} else {
					select {
					case <-time.After(test.delay):
					case <-req.Context().Done():
						return nil, req.Context().Err()
					}
					body = `{"ip":"` + test.ip + `","isp":{"org":"Other"}}`
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			start := time.Now()
			result, err := raceEgressEndpoints(t.Context(), client, []egressEndpoint{ipQueryEndpoint, {id: "second", url: "https://else.invalid/", parser: parseIpQuery}}, false, nil)
			if err != nil || result == nil || result.IP != "192.0.2.1" || result.Org != "" || time.Since(start) != test.elapsed {
				t.Fatal(result, err, time.Since(start))
			}
		})
	}
}

// A dual-stack exit can have one very fast, IPv4-only answer and a
// different IPv6 result before the matching organization is available.
func TestProviderSlowOrganizationForSameAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var requests atomic.Int32
		c := &http.Client{Transport: idleEgressRoundTrip(func(req *http.Request) (*http.Response, error) {
			requests.Add(1)
			var body string
			var elapsed time.Duration
			switch req.URL.Hostname() {
			case "api.ipapi.is":
				elapsed = 210 * time.Millisecond
				body = `{"ip":"192.0.2.15"}`
			case "iplocate.io":
				elapsed = 535 * time.Millisecond
				body = `{"ip":"2001:db8::7","company":{"name":"Example IPv6"}}`
			case "api.ipquery.io":
				elapsed = 1220 * time.Millisecond
				body = `{"ip":"192.0.2.15","isp":{"org":"Example IPv4"}}`
			default:
				t.Errorf("unexpected lookup %s", req.URL.Hostname())
			}
			select {
			case <-req.Context().Done():
				return nil, req.Context().Err()
			case <-time.After(elapsed):
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		start := time.Now()
		var previews int
		got, err := raceEgressEndpoints(t.Context(), c, primaryEgressEndpoints, false, func(info model.EgressIpInfo) {
			previews++
			if info.IP != "192.0.2.15" || info.Org != "" || info.Source != "ipapi.is" || info.IsDirect || time.Since(start) != 210*time.Millisecond {
				t.Fatalf("preview=%+v elapsed=%s", info, time.Since(start))
			}
			t.Logf("first IP at %v", time.Since(start))
		})
		if previews != 1 || int(requests.Load()) != len(primaryEgressEndpoints) {
			t.Fatalf("previews=%d requests=%d", previews, requests.Load())
		}
		t.Logf("organization at %v from the same %d requests", time.Since(start), requests.Load())
		if err != nil || got == nil || got.IP != "192.0.2.15" || got.Org != "Example IPv4" || got.Source != "ipquery.io" || time.Since(start) != 1220*time.Millisecond {
			t.Fatalf("winner=%+v error=%v elapsed=%s", got, err, time.Since(start))
		}
	})
}
