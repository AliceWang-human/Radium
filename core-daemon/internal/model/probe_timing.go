package model

// ProbeTiming uses microseconds. The stages can overlap (DNS is included in
// setup). Zero means unavailable. It contains no target, URL or server name.
type ProbeTiming struct {
	Live      bool  `json:"live,omitempty"`
	Startup   int64 `json:"startup,omitempty"`
	DNS       int64 `json:"dns,omitempty"`
	Setup     int64 `json:"setup,omitempty"`
	TLS       int64 `json:"tls,omitempty"`
	FirstByte int64 `json:"firstByte,omitempty"`
	ReusedRTT int64 `json:"reusedRTT,omitempty"`
	Retry     int64 `json:"retry,omitempty"`
	Total     int64 `json:"total"`
}
