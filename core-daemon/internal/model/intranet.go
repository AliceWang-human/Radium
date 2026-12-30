package model

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/tunpolicy"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

type Intranet struct{ Suffixes, Prefixes []string }

func ParseIntranet(raw string) (Intranet, error) {
	var out Intranet
	seen := map[string]bool{}
	entries := strings.Fields(strings.NewReplacer(",", " ", "，", " ", ";", " ").Replace(raw))
	for i, text := range entries {
		if ip, err := netip.ParseAddr(text); err == nil && ip.Zone() == "" {
			text = netip.PrefixFrom(ip, ip.BitLen()).String()
		}
		if strings.Contains(text, "/") {
			p, err := netip.ParsePrefix(text)
			if err != nil || !tunpolicy.Private(p) {
				return Intranet{}, fmt.Errorf("invalid intranet prefix at item %d", i+1)
			}
			key := p.String()
			if !seen[key] {
				out.Prefixes = append(out.Prefixes, key)
				seen[key] = true
			}
		} else {
			suffix := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(text, "*."), "."), ".")
			name, err := idna.Lookup.ToASCII(suffix)
			name = strings.ToLower(name)
			zone, _ := publicsuffix.PublicSuffix(name)
			_, ipErr := netip.ParseAddr(name)
			if err != nil || ipErr == nil || name == zone || len(name) > 253 || strings.Contains(name, "..") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || !strings.Contains(name, ".") {
				return Intranet{}, fmt.Errorf("invalid intranet suffix at item %d", i+1)
			}
			if !seen[name] {
				out.Suffixes = append(out.Suffixes, name)
				seen[name] = true
			}
		}
	}
	if len(out.Prefixes) > tunpolicy.MaxExtra || len(out.Suffixes) > 24 {
		return Intranet{}, fmt.Errorf("too many intranet entries")
	}
	return out, nil
}

func (s AppSettings) IntranetRules() (Intranet, error) {
	if !strings.EqualFold(s.OutboundMode, "RULE") || s.IntranetBypass == "" {
		return Intranet{}, nil
	}
	return ParseIntranet(s.IntranetBypass)
}

func (p Intranet) Exceptions() []string {
	var result []string
	for _, name := range p.Suffixes {
		result = append(result, name, "*."+name)
	}
	return append(result, p.Prefixes...)
}
