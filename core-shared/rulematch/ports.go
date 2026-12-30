// Package rulematch holds the matcher semantics shared by import, editing and compilation.
package rulematch

import (
	"fmt"
	"strconv"
	"strings"
)

type Span struct{ Low, High int }
type Ports []Span

func port(s string) int {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
	if err != nil {
		return 0
	}
	return int(n)
}

// ParsePorts accepts the editor's lists, Clash ranges, and sing-box ranges.
// A bad entry invalidates the whole constraint rather than widening the rule.
func ParsePorts(raw string) (Ports, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.FieldsFunc(raw, func(c rune) bool { return c == ',' || c == ';' || c == '\n' || c == '\r' || c == '/' })
	if len(parts) == 0 {
		return nil, fmt.Errorf("empty port list")
	}
	ports := make(Ports, 0, len(parts))
	for i, part := range parts {
		lo, hi := 0, 0
		if cut := strings.IndexAny(part, "-:"); cut >= 0 {
			lo, hi = port(part[:cut]), port(part[cut+1:])
		} else {
			lo = port(part)
			hi = lo
		}
		if lo == 0 || hi < lo {
			return nil, fmt.Errorf("invalid port or range at item %d (expected 1–65535, in ascending order)", i+1)
		}
		ports = append(ports, Span{lo, hi})
	}
	return ports, nil
}

func (ps Ports) Apply(m map[string]any) {
	var single []int
	var ranges []string
	for _, p := range ps {
		if p.Low == p.High {
			single = append(single, p.Low)
		} else {
			ranges = append(ranges, strconv.Itoa(p.Low)+":"+strconv.Itoa(p.High))
		}
	}
	if len(single) > 0 {
		m["port"] = single
	}
	if len(ranges) > 0 {
		m["port_range"] = ranges
	}
}

func (ps Ports) Contains(n int) bool {
	for _, p := range ps {
		if p.Low <= n && n <= p.High {
			return true
		}
	}
	return false
}

func (ps Ports) Overlaps(other Ports) bool {
	for _, p := range ps {
		for _, q := range other {
			if p.Low <= q.High && q.Low <= p.High {
				return true
			}
		}
	}
	return false
}
