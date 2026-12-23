package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/option"
)

// RuntimeProfiles is local to one box. Neither node names nor database IDs
// need to be injected into exported configurations or used as outbound tags.
type RuntimeProfiles struct {
	ActiveID int64
	Names    map[string]string
}

type profileNamesKey struct{}

type profileNames struct {
	display map[string]string
	tags    map[string]string
}

func WithProfileNames(ctx context.Context, opts option.Options, names map[string]string) context.Context {
	if len(names) == 0 {
		return ctx
	}
	tags := make([]string, 0, len(opts.Outbounds)+len(opts.Endpoints))
	for _, ob := range opts.Outbounds {
		tags = append(tags, ob.Tag)
	}
	for _, ep := range opts.Endpoints {
		tags = append(tags, ep.Tag)
	}
	return context.WithValue(ctx, profileNamesKey{}, newProfileNames(tags, names))
}

func newProfileNames(tags []string, names map[string]string) *profileNames {
	p := &profileNames{display: make(map[string]string), tags: make(map[string]string)}
	// Reserve raw tags as well as panel keys so both old and new clients can
	// select a node unambiguously, even across subscriptions with duplicate names.
	reserved := map[string]bool{
		"GLOBAL": true, "DIRECT": true, "REJECT": true, "direct": true, "block": true,
		"__proto__": true, "constructor": true, "prototype": true,
	}
	for _, tag := range tags {
		reserved[tag] = true
	}
	slices.Sort(tags)
	next := make(map[string]int)
	for _, tag := range tags {
		base := strings.TrimSpace(names[tag])
		if base == "" || tag == "" {
			continue
		}
		label := base
		for reserved[label] {
			next[base]++
			label = fmt.Sprintf("%s (%d)", base, next[base]+1)
		}
		reserved[label] = true
		p.display[tag] = label
		p.tags[label] = tag
	}
	return p
}

func DisplayName(ctx context.Context, tag string) string {
	if p, ok := ctx.Value(profileNamesKey{}).(*profileNames); ok {
		if name, found := p.display[tag]; found {
			return name
		}
	}
	return tag
}

func OutboundTag(ctx context.Context, name string) string {
	if p, ok := ctx.Value(profileNamesKey{}).(*profileNames); ok {
		if tag, found := p.tags[name]; found {
			return tag
		}
	}
	return name
}

func DisplayNames(ctx context.Context, tags []string) []string {
	labels := slices.Clone(tags)
	for i, tag := range labels {
		labels[i] = DisplayName(ctx, tag)
	}
	return labels
}

// DisplayRuleAction changes only the target of route(tag,options...) and
// bypass(tag,options...). Rule payloads and other action text stay untouched.
func DisplayRuleAction(ctx context.Context, action string) string {
	kind, args, ok := strings.Cut(action, "(")
	if !ok || (kind != "route" && kind != "bypass") {
		return action
	}
	end := strings.IndexAny(args, ",)")
	if end <= 0 {
		return action
	}
	return kind + "(" + DisplayName(ctx, args[:end]) + args[end:]
}

func DisplayDelays(ctx context.Context, delays map[string]uint16) map[string]uint16 {
	labels := make(map[string]uint16, len(delays))
	for tag, ms := range delays {
		labels[DisplayName(ctx, tag)] = ms
	}
	return labels
}
