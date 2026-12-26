package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type egressEndpoint struct {
	id     string
	url    string
	parser func(body []byte, isDirect bool, ts int64) *model.EgressIpInfo
}

var (
	leadingAsnRe  = regexp.MustCompile(`(?i)^AS\d+\s+`)
	scoreNumberRe = regexp.MustCompile(`(\d+(?:\.\d+)?)`)

	ipQueryEndpoint        = egressEndpoint{id: "ipquery.io", url: "https://api.ipquery.io/?format=json", parser: parseIpQuery}
	primaryEgressEndpoints = []egressEndpoint{
		{id: "ip-api.com", url: "http://ip-api.com/json/?fields=status,countryCode,country,city,isp,org,as,asname,mobile,proxy,hosting,query", parser: parseIpApiCom},
		ipQueryEndpoint,
		{id: "iplocate.io", url: "https://iplocate.io/api/lookup", parser: parseIpLocate},
		{id: "ipapi.is", url: "https://api.ipapi.is/", parser: parseIpApiIs},
	}
	fallbackEgressEndpoints = []egressEndpoint{
		{id: "ipwho.is", url: "https://ipwho.is/", parser: parseIpWhoIs},
		{id: "ip.sb", url: "https://api.ip.sb/geoip", parser: parseIpSb},
		{id: "ipinfo.io", url: "https://ipinfo.io/json", parser: parseIpInfo},
	}
)

// InspectIdleEgressIP is the optional startup/disconnect check. A single
// HTTPS response supplies both the address and the network organization.
// Do not race providers, follow redirects, use environment proxies or retry.
func InspectIdleEgressIP(ctx context.Context) (*model.EgressIpInfo, error) {
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	return inspectIdleEgressIP(ctx, tr)
}

// Cold DNS and TLS can outlast the short multi-provider race. Give the
// single direct lookup its own budget, still bounded by the caller and
// cancelled immediately when a network session starts.
const idleEgressBudget = 15 * time.Second

func inspectIdleEgressIP(parent context.Context, transport http.RoundTripper) (*model.EgressIpInfo, error) {
	ctx, cancel := context.WithTimeout(parent, idleEgressBudget)
	defer cancel()
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	info, code := queryEgressEndpoint(ctx, client, ipQueryEndpoint, true)
	switch {
	case parent.Err() != nil:
		return nil, parent.Err()
	case ctx.Err() == context.DeadlineExceeded:
		return nil, fmt.Errorf("mac_egress_timeout")
	case code == http.StatusTooManyRequests:
		return nil, fmt.Errorf("mac_egress_limited")
	case info == nil || net.ParseIP(info.IP) == nil:
		return nil, fmt.Errorf("mac_egress_unavailable")
	}
	return info, nil
}

func InspectEgressIP(ctx context.Context, proxyPort int, proxyDialer N.Dialer) (*model.EgressIpInfo, error) {
	isDirect := proxyDialer == nil && proxyPort <= 0
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}
	if proxyDialer != nil {
		tr.DialContext = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			return proxyDialer.DialContext(dialCtx, network, M.ParseSocksaddr(addr))
		}
	} else if proxyPort > 0 {
		if pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPort)); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   6 * time.Second,
	}
	defer tr.CloseIdleConnections()

	if info := raceEgressEndpoints(ctx, client, primaryEgressEndpoints, isDirect); info != nil {
		return info, nil
	}
	if info := raceEgressEndpoints(ctx, client, fallbackEgressEndpoints, isDirect); info != nil {
		return info, nil
	}
	return nil, fmt.Errorf("failed to inspect egress IP from all providers")
}

// Never propagate a URL, error body or provider response in an RPC error.
func queryEgressEndpoint(ctx context.Context, client *http.Client, ep egressEndpoint, direct bool) (*model.EgressIpInfo, int) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.url, nil)
	if err != nil {
		return nil, 0
	}
	if model.IsMacRelease() {
		req.Header.Set("User-Agent", "Radium")
	} else {
		req.Header.Set("User-Agent", "HacBox/0.2.4")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode
	}
	const maxBody = 256 * 1024
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(raw) > maxBody || ctx.Err() != nil {
		return nil, resp.StatusCode
	}
	info := ep.parser(raw, direct, time.Now().UnixMilli())
	if info != nil && info.IP != "" {
		info.Source = ep.id
	}
	return info, resp.StatusCode
}

func raceEgressEndpoints(ctx context.Context, client *http.Client, endpoints []egressEndpoint, isDirect bool) *model.EgressIpInfo {
	raceCtx, cancel := context.WithTimeout(ctx, 6200*time.Millisecond)
	defer cancel()

	ch := make(chan *model.EgressIpInfo, len(endpoints))
	for _, ep := range endpoints {
		go func(e egressEndpoint) {
			info, _ := queryEgressEndpoint(raceCtx, client, e, isDirect)
			ch <- info
		}(ep)
	}

	for i := 0; i < len(endpoints); i++ {
		select {
		case res := <-ch:
			if res != nil && res.IP != "" {
				cancel()
				return res
			}
		case <-raceCtx.Done():
			return nil
		}
	}
	return nil
}

func parseIpApiCom(raw []byte, isDirect bool, ts int64) *model.EgressIpInfo {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || fmtStr(m["status"]) != "success" {
		return nil
	}
	ip := fmtStr(m["query"])
	if ip == "" {
		return nil
	}
	hosting := fmtBool(m["hosting"])
	mobile := fmtBool(m["mobile"])
	proxy := fmtBool(m["proxy"])
	org := cleanOrgName(firstStr(fmtStr(m["org"]), fmtStr(m["asname"]), fmtStr(m["isp"])))
	asn := extractASN(fmtStr(m["as"]))
	ipType := "RESIDENTIAL"
	orgLower := strings.ToLower(org + " " + fmtStr(m["isp"]))
	if mobile {
		ipType = "MOBILE"
	} else if hosting {
		ipType = "DATACENTER"
	} else if strings.Contains(orgLower, "university") || strings.Contains(orgLower, "college") || strings.Contains(orgLower, "cernet") || strings.Contains(orgLower, "education") || strings.Contains(orgLower, "academic") {
		ipType = "EDUCATION"
	}
	quality := "CLEAN"
	if proxy {
		quality = "MODERATE"
	} else if hosting {
		quality = "GOOD"
	}
	return &model.EgressIpInfo{
		IP:           ip,
		CountryCode:  strings.ToUpper(fmtStr(m["countryCode"])),
		Country:      fmtStr(m["country"]),
		City:         fmtStr(m["city"]),
		Org:          org,
		ASN:          asn,
		IpType:       ipType,
		Quality:      quality,
		IsProxyOrVpn: proxy,
		IsDirect:     isDirect,
		CheckedAtMs:  ts,
	}
}

func parseIpQuery(raw []byte, isDirect bool, ts int64) *model.EgressIpInfo {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	ip := fmtStr(m["ip"])
	if ip == "" {
		return nil
	}
	isp, _ := m["isp"].(map[string]any)
	loc, _ := m["location"].(map[string]any)
	risk, _ := m["risk"].(map[string]any)
	isMobile := fmtBool(risk["is_mobile"])
	isDC := fmtBool(risk["is_datacenter"])
	isProxy := fmtBool(risk["is_proxy"]) || fmtBool(risk["is_vpn"]) || fmtBool(risk["is_tor"])
	ipType := "RESIDENTIAL"
	if isMobile {
		ipType = "MOBILE"
	} else if isDC {
		ipType = "DATACENTER"
	}
	var scorePtr *float64
	quality := "CLEAN"
	if s := fmtStr(risk["risk_score"]); s != "" {
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			scorePtr = &f
			switch {
			case f <= 15:
				quality = "CLEAN"
			case f <= 35:
				quality = "GOOD"
			case f <= 65:
				quality = "MODERATE"
			default:
				quality = "RISKY"
			}
		}
	} else if isProxy {
		quality = "MODERATE"
	}
	return &model.EgressIpInfo{
		IP:           ip,
		CountryCode:  strings.ToUpper(fmtStr(loc["country_code"])),
		Country:      fmtStr(loc["country"]),
		City:         fmtStr(loc["city"]),
		Org:          cleanOrgName(firstStr(fmtStr(isp["org"]), fmtStr(isp["isp"]))),
		ASN:          extractASN(fmtStr(isp["asn"])),
		IpType:       ipType,
		Quality:      quality,
		AbuserScore:  scorePtr,
		IsProxyOrVpn: isProxy,
		IsDirect:     isDirect,
		CheckedAtMs:  ts,
	}
}

func parseIpLocate(raw []byte, isDirect bool, ts int64) *model.EgressIpInfo {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	ip := fmtStr(m["ip"])
	if ip == "" {
		return nil
	}
	asnObj, _ := m["asn"].(map[string]any)
	compObj, _ := m["company"].(map[string]any)
	privObj, _ := m["privacy"].(map[string]any)
	ipType := mapIpType(firstStr(fmtStr(compObj["type"]), fmtStr(asnObj["type"])))
	isProxy := fmtBool(privObj["is_vpn"]) || fmtBool(privObj["is_proxy"]) || fmtBool(privObj["is_tor"])
	quality := "CLEAN"
	if fmtBool(privObj["is_abuser"]) {
		quality = "RISKY"
	} else if isProxy {
		quality = "MODERATE"
	} else if ipType == "DATACENTER" {
		quality = "GOOD"
	}
	return &model.EgressIpInfo{
		IP:           ip,
		CountryCode:  strings.ToUpper(fmtStr(m["country_code"])),
		Country:      fmtStr(m["country"]),
		City:         fmtStr(m["city"]),
		Org:          cleanOrgName(firstStr(fmtStr(compObj["name"]), fmtStr(asnObj["name"]), fmtStr(m["org"]))),
		ASN:          extractASN(fmtStr(asnObj["asn"])),
		IpType:       ipType,
		Quality:      quality,
		IsProxyOrVpn: isProxy,
		IsDirect:     isDirect,
		CheckedAtMs:  ts,
	}
}

func parseIpApiIs(raw []byte, isDirect bool, ts int64) *model.EgressIpInfo {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	ip := fmtStr(m["ip"])
	if ip == "" {
		return nil
	}
	loc, _ := m["location"].(map[string]any)
	asnObj, _ := m["asn"].(map[string]any)
	compObj, _ := m["company"].(map[string]any)
	ipType := mapIpType(firstStr(fmtStr(compObj["type"]), fmtStr(asnObj["type"])))
	if fmtBool(m["is_mobile"]) {
		ipType = "MOBILE"
	} else if fmtBool(m["is_datacenter"]) && ipType == "UNKNOWN" {
		ipType = "DATACENTER"
	}
	isProxy := fmtBool(m["is_vpn"]) || fmtBool(m["is_proxy"]) || fmtBool(m["is_tor"])
	var scorePtr *float64
	quality := "CLEAN"
	if s := firstStr(fmtStr(compObj["abuser_score"]), fmtStr(asnObj["abuser_score"])); s != "" {
		if match := scoreNumberRe.FindStringSubmatch(s); len(match) == 2 {
			if f, err := strconv.ParseFloat(match[1], 64); err == nil {
				pct := f
				if pct <= 1.0 {
					pct *= 100
				}
				scorePtr = &pct
				switch {
				case pct <= 1.5:
					quality = "CLEAN"
				case pct <= 5.0:
					quality = "GOOD"
				case pct <= 20.0:
					quality = "MODERATE"
				default:
					quality = "RISKY"
				}
			}
		}
	} else if fmtBool(m["is_abuser"]) {
		quality = "RISKY"
	} else if isProxy {
		quality = "MODERATE"
	}
	asnStr := fmtStr(asnObj["asn"])
	if asnStr != "" && !strings.HasPrefix(strings.ToUpper(asnStr), "AS") {
		asnStr = "AS" + asnStr
	}
	return &model.EgressIpInfo{
		IP:           ip,
		CountryCode:  strings.ToUpper(fmtStr(loc["country_code"])),
		Country:      fmtStr(loc["country"]),
		City:         fmtStr(loc["city"]),
		Org:          cleanOrgName(firstStr(fmtStr(compObj["name"]), fmtStr(asnObj["org"]))),
		ASN:          asnStr,
		IpType:       ipType,
		Quality:      quality,
		AbuserScore:  scorePtr,
		IsProxyOrVpn: isProxy,
		IsDirect:     isDirect,
		CheckedAtMs:  ts,
	}
}

func parseIpWhoIs(raw []byte, isDirect bool, ts int64) *model.EgressIpInfo {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || !fmtBool(m["success"]) {
		return nil
	}
	ip := fmtStr(m["ip"])
	if ip == "" {
		return nil
	}
	conn, _ := m["connection"].(map[string]any)
	asnStr := fmtStr(conn["asn"])
	if asnStr != "" && !strings.HasPrefix(strings.ToUpper(asnStr), "AS") {
		asnStr = "AS" + asnStr
	}
	return &model.EgressIpInfo{
		IP:          ip,
		CountryCode: strings.ToUpper(fmtStr(m["country_code"])),
		Country:     fmtStr(m["country"]),
		City:        fmtStr(m["city"]),
		Org:         cleanOrgName(firstStr(fmtStr(conn["org"]), fmtStr(conn["isp"]))),
		ASN:         asnStr,
		IpType:      "UNKNOWN",
		Quality:     "UNKNOWN",
		IsDirect:    isDirect,
		CheckedAtMs: ts,
	}
}

func parseIpSb(raw []byte, isDirect bool, ts int64) *model.EgressIpInfo {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	ip := fmtStr(m["ip"])
	if ip == "" {
		return nil
	}
	asnStr := fmtStr(m["asn"])
	if asnStr != "" && !strings.HasPrefix(strings.ToUpper(asnStr), "AS") {
		asnStr = "AS" + asnStr
	}
	return &model.EgressIpInfo{
		IP:          ip,
		CountryCode: strings.ToUpper(fmtStr(m["country_code"])),
		Country:     fmtStr(m["country"]),
		City:        fmtStr(m["city"]),
		Org:         cleanOrgName(firstStr(fmtStr(m["organization"]), fmtStr(m["isp"]))),
		ASN:         asnStr,
		IpType:      "UNKNOWN",
		Quality:     "UNKNOWN",
		IsDirect:    isDirect,
		CheckedAtMs: ts,
	}
}

func parseIpInfo(raw []byte, isDirect bool, ts int64) *model.EgressIpInfo {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	ip := fmtStr(m["ip"])
	if ip == "" {
		return nil
	}
	rawOrg := fmtStr(m["org"])
	return &model.EgressIpInfo{
		IP:          ip,
		CountryCode: strings.ToUpper(fmtStr(m["country"])),
		City:        fmtStr(m["city"]),
		Org:         cleanOrgName(rawOrg),
		ASN:         extractASN(rawOrg),
		IpType:      "UNKNOWN",
		Quality:     "UNKNOWN",
		IsDirect:    isDirect,
		CheckedAtMs: ts,
	}
}

func mapIpType(token string) string {
	switch strings.ToLower(strings.TrimSpace(token)) {
	case "isp", "residential":
		return "RESIDENTIAL"
	case "mobile", "cellular":
		return "MOBILE"
	case "hosting", "datacenter", "cloud":
		return "DATACENTER"
	case "business", "corporate":
		return "BUSINESS"
	case "education", "government":
		return "EDUCATION"
	default:
		return "UNKNOWN"
	}
}

func cleanOrgName(s string) string {
	s = strings.TrimSpace(leadingAsnRe.ReplaceAllString(strings.TrimSpace(s), ""))
	return s
}

func extractASN(s string) string {
	for _, f := range strings.Fields(s) {
		if strings.HasPrefix(strings.ToUpper(f), "AS") {
			return strings.ToUpper(f)
		}
	}
	return ""
}

func firstStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func fmtStr(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

func fmtBool(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}
