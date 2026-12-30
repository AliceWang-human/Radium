package xhttp

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
)

const (
	TransportTypeXHTTP     = "xhttp"
	TransportTypeSplitHTTP = "splithttp"

	ModeAuto      = "auto"
	ModePacketUp  = "packet-up"
	ModeStreamUp  = "stream-up"
	ModeStreamOne = "stream-one"

	defaultMaxEachPostBytes = 1000000
	defaultMinPostsInterval = 30
	defaultPaddingMin       = 100
	defaultPaddingMax       = 1000
	maxPaddingBytes         = 64 << 10
	maxPostBytes            = 8 << 20
	maxIntervalMs           = 60_000
)

// IntRange parses either a single JSON integer ("1000000" or 1000000) or a hyphen range ("100-1000").
type IntRange struct {
	From int
	To   int
}

func (r *IntRange) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, "\"") {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		parsed, err := ParseIntRange(s)
		if err != nil {
			return err
		}
		*r = parsed
		return nil
	}
	var n int
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	r.From = n
	r.To = n
	return nil
}

func (r IntRange) MarshalJSON() ([]byte, error) {
	if r.From == 0 && r.To == 0 {
		return []byte("null"), nil
	}
	if r.From == r.To {
		return json.Marshal(r.From)
	}
	return json.Marshal(fmt.Sprintf("%d-%d", r.From, r.To))
}

func ParseIntRange(raw string) (IntRange, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return IntRange{}, nil
	}
	if !strings.HasPrefix(s, "-") {
		if left, right, ok := strings.Cut(s, "-"); ok {
			a, err := strconv.Atoi(strings.TrimSpace(left))
			if err != nil {
				return IntRange{}, err
			}
			b, err := strconv.Atoi(strings.TrimSpace(right))
			if err != nil {
				return IntRange{}, err
			}
			if b < a {
				return IntRange{}, fmt.Errorf("XHTTP: reversed integer range")
			}
			return IntRange{From: a, To: b}, nil
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return IntRange{}, err
	}
	return IntRange{From: n, To: n}, nil
}

func (r IntRange) Rand() int {
	if r.From < 0 || r.To <= r.From || r.To > 1<<31-1 {
		return r.From
	}
	return r.From + int(mrand.Int64N(int64(r.To)-int64(r.From)+1))
}

// Options configures the XHTTP (Xray SplitHTTP) client transport.
// Supports both snake_case (sing-box style) and camelCase (Xray extra JSON style) keys.
type Options struct {
	Download           *DownloadSettings    `json:"downloadSettings,omitempty"`
	Xmux               *XmuxOptions         `json:"xmux,omitempty"`
	Type               string               `json:"type,omitempty"`
	Host               string               `json:"host,omitempty"`
	Path               string               `json:"path,omitempty"`
	Mode               string               `json:"mode,omitempty"`
	Headers            badoption.HTTPHeader `json:"headers,omitempty"`
	XPaddingBytes      *IntRange            `json:"x_padding_bytes,omitempty"`
	NoGRPCHeader       bool                 `json:"no_grpc_header,omitempty"`
	ScMaxEachPostBytes *IntRange            `json:"sc_max_each_post_bytes,omitempty"`
	ScMinPostsInterval *IntRange            `json:"sc_min_posts_interval_ms,omitempty"`
	XPaddingObfsMode   bool                 `json:"x_padding_obfs_mode,omitempty"`
	XPaddingPlacement  string               `json:"x_padding_placement,omitempty"`
	XPaddingKey        string               `json:"x_padding_key,omitempty"`
	XPaddingHeader     string               `json:"x_padding_header,omitempty"`
	UplinkHTTPMethod   string               `json:"uplink_http_method,omitempty"`
	Extra              json.RawMessage      `json:"extra,omitempty"`
}

type extraCamelOptions struct {
	Download           *DownloadSettings    `json:"downloadSettings,omitempty"`
	Xmux               *XmuxOptions         `json:"xmux,omitempty"`
	Mode               string               `json:"mode,omitempty"`
	Headers            badoption.HTTPHeader `json:"headers,omitempty"`
	XPaddingBytes      *IntRange            `json:"xPaddingBytes,omitempty"`
	NoGRPCHeader       *bool                `json:"noGRPCHeader,omitempty"`
	ScMaxEachPostBytes *IntRange            `json:"scMaxEachPostBytes,omitempty"`
	ScMinPostsInterval *IntRange            `json:"scMinPostsIntervalMs,omitempty"`
	XPaddingObfsMode   *bool                `json:"xPaddingObfsMode,omitempty"`
	XPaddingPlacement  string               `json:"xPaddingPlacement,omitempty"`
	XPaddingKey        string               `json:"xPaddingKey,omitempty"`
	XPaddingHeader     string               `json:"xPaddingHeader,omitempty"`
	UplinkHTTPMethod   string               `json:"uplinkHTTPMethod,omitempty"`
}

// Bound both merged and directly constructed options before selecting a
// random size. -1 is the documented legacy way to disable padding.
func (o *Options) validate() error {
	for _, item := range []struct {
		field string
		value *IntRange
		max   int
	}{
		{"x_padding_bytes", o.XPaddingBytes, maxPaddingBytes},
		{"sc_max_each_post_bytes", o.ScMaxEachPostBytes, maxPostBytes},
		{"sc_min_posts_interval_ms", o.ScMinPostsInterval, maxIntervalMs},
	} {
		r := item.value
		if r == nil || (item.field == "x_padding_bytes" && r.From == -1 && r.To == -1) {
			continue
		}
		if r.From < 0 || r.To < r.From || r.To > item.max {
			return fmt.Errorf("XHTTP: invalid %s range (0..%d)", item.field, item.max)
		}
	}
	return o.Xmux.validate()
}

// ApplyExtra merges Xray's `extra` JSON (or camelCase fields) onto Options without overwriting explicit fields.
func (o *Options) ApplyExtra() error {
	raw := bytes.TrimSpace(o.Extra)
	if len(raw) == 0 {
		return o.validate()
	}
	// Unwrap stringified JSON objects (e.g. extra: "{\"xPaddingBytes\":\"100-500\"}")
	if raw[0] == '"' {
		var unwrapped string
		if err := json.Unmarshal(raw, &unwrapped); err == nil {
			raw = bytes.TrimSpace([]byte(unwrapped))
		}
	}
	var ex extraCamelOptions
	if err := singjson.Unmarshal(raw, &ex); err != nil {
		return err
	}
	if o.Download == nil {
		o.Download = ex.Download
	}
	if o.Xmux == nil {
		o.Xmux = ex.Xmux
	}
	if strings.TrimSpace(o.Mode) == "" && strings.TrimSpace(ex.Mode) != "" {
		o.Mode = strings.TrimSpace(ex.Mode)
	}
	if len(ex.Headers) > 0 {
		if o.Headers == nil {
			o.Headers = make(badoption.HTTPHeader)
		}
		for k, vals := range ex.Headers {
			if _, exists := o.Headers[k]; !exists {
				o.Headers[k] = vals
			}
		}
	}
	if o.XPaddingBytes == nil && ex.XPaddingBytes != nil {
		o.XPaddingBytes = ex.XPaddingBytes
	}
	if !o.NoGRPCHeader && ex.NoGRPCHeader != nil {
		o.NoGRPCHeader = *ex.NoGRPCHeader
	}
	if o.ScMaxEachPostBytes == nil && ex.ScMaxEachPostBytes != nil {
		o.ScMaxEachPostBytes = ex.ScMaxEachPostBytes
	}
	if o.ScMinPostsInterval == nil && ex.ScMinPostsInterval != nil {
		o.ScMinPostsInterval = ex.ScMinPostsInterval
	}
	if !o.XPaddingObfsMode && ex.XPaddingObfsMode != nil {
		o.XPaddingObfsMode = *ex.XPaddingObfsMode
	}
	if o.XPaddingPlacement == "" && ex.XPaddingPlacement != "" {
		o.XPaddingPlacement = ex.XPaddingPlacement
	}
	if o.XPaddingKey == "" && ex.XPaddingKey != "" {
		o.XPaddingKey = ex.XPaddingKey
	}
	if o.XPaddingHeader == "" && ex.XPaddingHeader != "" {
		o.XPaddingHeader = ex.XPaddingHeader
	}
	if o.UplinkHTTPMethod == "" && ex.UplinkHTTPMethod != "" {
		o.UplinkHTTPMethod = ex.UplinkHTTPMethod
	}
	return o.validate()
}

func (o *Options) NormalizedPath() string {
	path, _, _ := strings.Cut(strings.TrimSpace(o.Path), "?")
	if path == "" || path[0] != '/' {
		path = "/" + path
	}
	if path[len(path)-1] != '/' {
		path += "/"
	}
	return path
}

func (o *Options) NormalizedQuery() string {
	_, query, ok := strings.Cut(strings.TrimSpace(o.Path), "?")
	if !ok {
		return ""
	}
	return query
}

func (o *Options) NormalizedMode(hasReality bool) string {
	switch strings.ToLower(strings.TrimSpace(o.Mode)) {
	case ModePacketUp:
		return ModePacketUp
	case ModeStreamUp:
		return ModeStreamUp
	case ModeStreamOne:
		return ModeStreamOne
	default:
		if hasReality {
			if o.Download != nil {
				return ModeStreamUp
			}
			return ModeStreamOne
		}
		return ModePacketUp
	}
}

func (o *Options) NormalizedUplinkMethod() string {
	m := strings.ToUpper(strings.TrimSpace(o.UplinkHTTPMethod))
	if m == "" {
		return http.MethodPost
	}
	return m
}

func (o *Options) NormalizedPaddingRange() IntRange {
	if o.XPaddingBytes == nil || (o.XPaddingBytes.From == 0 && o.XPaddingBytes.To == 0) {
		return IntRange{From: defaultPaddingMin, To: defaultPaddingMax}
	}
	if o.XPaddingBytes.From < 0 {
		return IntRange{From: 0, To: 0}
	}
	return *o.XPaddingBytes
}

func (o *Options) NormalizedMaxEachPostBytes() int {
	if o.ScMaxEachPostBytes == nil || o.ScMaxEachPostBytes.To <= 0 {
		return defaultMaxEachPostBytes
	}
	v := o.ScMaxEachPostBytes.Rand()
	if v < 1024 {
		return 1024
	}
	return v
}

func (o *Options) NormalizedMinPostsIntervalMs() IntRange {
	if o.ScMinPostsInterval == nil || o.ScMinPostsInterval.To <= 0 {
		return IntRange{From: defaultMinPostsInterval, To: defaultMinPostsInterval}
	}
	return *o.ScMinPostsInterval
}

func (o *Options) BuildHeaders() http.Header {
	h := make(http.Header)
	if o.Headers != nil {
		for k, vals := range o.Headers.Build() {
			for _, v := range vals {
				h.Add(k, v)
			}
		}
	}
	if h.Get("User-Agent") == "" {
		h.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	}
	return h
}

func (o *Options) ApplyPadding(req *http.Request) {
	padLen := o.NormalizedPaddingRange().Rand()
	if padLen <= 0 || padLen > maxPaddingBytes {
		return
	}
	padVal := strings.Repeat("X", padLen)
	placement := "queryInHeader"
	key := "x_padding"
	headerName := "Referer"
	if o.XPaddingObfsMode {
		if o.XPaddingPlacement != "" {
			placement = o.XPaddingPlacement
		}
		if o.XPaddingKey != "" {
			key = o.XPaddingKey
		}
		if o.XPaddingHeader != "" {
			headerName = o.XPaddingHeader
		}
	}
	switch placement {
	case "query":
		q := req.URL.Query()
		q.Set(key, padVal)
		req.URL.RawQuery = q.Encode()
	case "header":
		req.Header.Set(headerName, padVal)
	case "cookie":
		req.AddCookie(&http.Cookie{Name: key, Value: padVal})
	default: // queryInHeader (Xray default: Referer: <url>?x_padding=XXXX...)
		refURL := *req.URL
		q := refURL.Query()
		q.Set(key, padVal)
		refURL.RawQuery = q.Encode()
		req.Header.Set(headerName, refURL.String())
	}
}

func GenerateSessionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func JoinSessionPath(basePath, sessionID, seq string) string {
	p := basePath
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	if sessionID != "" {
		p += url.PathEscape(sessionID)
		if seq != "" {
			p += "/" + url.PathEscape(seq)
		}
	}
	return p
}
