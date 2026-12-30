package parser

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Report schema fields only. A map nested under a field can contain header
// names, addresses or credentials and must never be used as a diagnostic.
func ShareLinkDetails(name string, c model.ProxyConfig) (string, []string) {
	switch {
	case c.Protocol == model.ProtocolChain:
		return "", []string{"chain"}
	case strings.TrimSpace(c.DetourRef) != "":
		return "", []string{"detourRef"}
	case c.Protocol == model.ProtocolCustom:
		return c.RawSingBoxJson, nil
	}
	link := strings.TrimSpace(exportShareLinkRaw(name, c))
	if link == "" || strings.ContainsAny(link, "\r\n") {
		return "", []string{"protocol"}
	}
	p, ok := ParseShareLink(link)
	if !ok {
		return "", []string{"protocol"}
	}
	if configsRoundTripEquivalent(c, p.Config) {
		return link, nil
	}
	before, after := normalizedFields(c), normalizedFields(p.Config)
	var changed []string
	for k, v := range before {
		if !bytes.Equal(v, after[k]) {
			changed = append(changed, k)
		}
	}
	for k := range after {
		if _, ok := before[k]; !ok {
			changed = append(changed, k)
		}
	}
	if len(changed) == 0 {
		changed = []string{"protocol"}
	}
	slices.Sort(changed)
	return "", changed
}

func normalizedFields(c model.ProxyConfig) map[string]json.RawMessage {
	raw, _ := json.Marshal(normalizeConfigForRoundTrip(c))
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	return fields
}

func GroupShareDetails(profiles []model.ProxyProfile) (string, int, int, []string) {
	lines := make([]string, 0, len(profiles))
	fields := make(map[string]bool)
	for _, p := range profiles {
		if p.Config.Protocol == model.ProtocolCustom {
			fields["rawSingBoxJson"] = true
			continue
		}
		link, skipped := ShareLinkDetails(p.Name, p.Config)
		if link != "" {
			lines = append(lines, link)
			continue
		}
		for _, field := range skipped {
			fields[field] = true
		}
	}
	var missing []string
	for field := range fields {
		missing = append(missing, field)
	}
	slices.Sort(missing)
	return strings.Join(lines, "\n"), len(lines), len(profiles) - len(lines), missing
}
