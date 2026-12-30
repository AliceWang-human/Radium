package engine

import (
	"context"
	"golang.org/x/net/publicsuffix"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

type auditTransport string

func (v auditTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(v))), Header: http.Header{}, Request: r}, nil
}
func TestReviewV105A09Address(t *testing.T) {
	for _, tc := range []struct {
		name, ip string
		valid    bool
	}{{"ipv4", "192.0.2.1", true}, {"ipv6", "2001:db8::1", true}, {"no_address", "unavailable", false}} {
		t.Run(tc.name, func(t *testing.T) {
			tr := auditTransport(`{"ip":"` + tc.ip + `","isp":{"org":"Example"}}`)
			idle, _ := inspectIdleEgressIP(context.Background(), tr)
			active, _ := raceEgressEndpoints(context.Background(), &http.Client{Transport: tr}, []egressEndpoint{ipQueryEndpoint}, false, nil)
			t.Logf("AUDIT A09 address=%s idle_accepted=%t regular_accepted=%t", tc.name, idle != nil, active != nil)
			if (idle != nil) != tc.valid || tc.valid != (net.ParseIP(tc.ip) != nil) {
				t.Fatal("invalid idle control")
			}
			if (active != nil) != tc.valid {
				t.Error("regular query accepted invalid address")
			}
		})
	}
}
func TestReviewV105A09Quality(t *testing.T) {
	for _, tc := range []struct{ name, raw string }{{"missing", `{"ip":"192.0.2.1"}`}, {"present", `{"ip":"192.0.2.1","risk":{"risk_score":88,"is_datacenter":true}}`}} {
		t.Run(tc.name, func(t *testing.T) {
			got := parseIpQuery([]byte(tc.raw), false, 1)
			if got == nil {
				t.Fatal("missing result")
			}
			t.Logf("AUDIT A09 risk=%s quality=%s type=%s", tc.name, got.Quality, got.IpType)
			if tc.name == "missing" && (got.Quality == "CLEAN" || got.IpType == "RESIDENTIAL") {
				t.Error("unknown risk/type rendered as a positive classification")
			}
			if tc.name == "present" && (got.Quality != "RISKY" || got.IpType != "DATACENTER") {
				t.Error("positive control failed")
			}
		})
	}
}
func TestReviewV105A12RootDomains(t *testing.T) {
	for _, suffix := range []string{"co.uk", "co.nz", "com.au", "github.io"} {
		t.Run(suffix, func(t *testing.T) {
			a := normalizeRootDomain("news.example." + suffix)
			b := normalizeRootDomain("static.test." + suffix)
			expected, err := publicsuffix.EffectiveTLDPlusOne("news.example." + suffix)
			second, err2 := publicsuffix.EffectiveTLDPlusOne("static.test." + suffix)
			if err != nil || err2 != nil || expected == second {
				t.Fatal("offline reference failed")
			}
			t.Logf("AUDIT A12 suffix=%s same=%t root=%s offline=%s", suffix, a == b, a, expected)
			if a == b || a != expected || b != second || normalizeRootDomain("localhost") != "" || normalizeRootDomain("") != "" {
				t.Error("separate registrants merged")
			}
			if a != normalizeRootDomain("static.example."+suffix) || normalizeRootDomain("192.0.2.4") != "" {
				t.Error("control failed")
			}
		})
	}
}
