package rpc

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/routeplan"
)

type routePreview struct {
	routeplan.Result
	Observed []observedRoute `json:"observed,omitempty"`
}
type observedRoute struct {
	Rule     string `json:"rule"`
	Outbound string `json:"outbound"`
}

// Take a snapshot under the lifecycle lock. Release it before parsing
// rules or opening local files, just like core/previewConfig.
func (s *Server) explainRoute(ctx context.Context, raw json.RawMessage) (any, error) {
	var in routeplan.Input
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, routeplan.ErrInput
	}
	rev := s.store.ConfigRevision()
	settings := s.store.Settings()
	s.opMu.Lock()
	running := s.state == model.StateRunning && s.activeBuilt != nil
	built, generation := s.activeBuilt, s.runtimeGen
	tun := settings.TunEnabled
	if running {
		tun = s.tunActive
	}
	s.opMu.Unlock()
	if in.Inbound == "" {
		in.Inbound = "mixed-in"
		if tun {
			in.Inbound = "tun-in"
		}
	}

	reply, err := s.readRoutePlan(ctx, in, settings, built, running)
	if err != nil {
		return nil, err
	}
	s.opMu.Lock()
	changed := generation != s.runtimeGen || (running && built != s.activeBuilt)
	s.opMu.Unlock()
	if changed || rev != s.store.ConfigRevision() {
		return nil, ruleConflict()
	}
	return reply, nil
}

func (s *Server) readRoutePlan(ctx context.Context, in routeplan.Input, settings model.AppSettings, built *config.RuntimeBuildOutput, running bool) (any, error) {
	s.ruleSetMu.Lock()
	defer s.ruleSetMu.Unlock()
	snapshot := routeplan.Snapshot{Source: "preview", Selected: map[string]string{}, Names: map[string]string{}, Read: s.rules.LocalRules}
	if !running {
		var err error
		built, _, err = s.buildCandidateRuntimeConfig(settings, settings.OverrideJson)
		if err != nil {
			return nil, err
		}
	}
	snapshot.Config = built.ConfigJSON
	for k, v := range built.DesiredSelections {
		snapshot.Selected[k] = v
	}
	if running {
		snapshot.Source = "running"
		for _, g := range s.engine.OutboundGroups() {
			snapshot.Selected[g.Tag] = g.Selected
		}
	}
	names := map[int64]string{}
	for _, p := range s.store.Profiles() {
		names[p.ID] = p.Name
	}
	for tag, id := range built.TagToProfileID {
		snapshot.Names[tag] = names[id]
	}
	if !built.MultiGroupMode {
		snapshot.Names["proxy"] = names[settings.SelectedProfileId]
	}
	result, err := routeplan.Explain(ctx, in, snapshot)
	if err != nil {
		return nil, err
	}
	reply := routePreview{Result: result}
	if running {
		reply.Observed = observations(s.engine.Connections(), in)
	}
	return reply, nil
}

// The user may have multiple live connections to the same target. Return
// distinct observed paths only, never a fabricated match from history.
func observations(rows []model.ActiveConnection, in routeplan.Input) []observedRoute {
	var out []observedRoute
	seen := map[observedRoute]bool{}
	target := strings.TrimSuffix(strings.TrimSpace(in.Host), ".")
	ip, err := netip.ParseAddr(target)
	for _, c := range rows {
		host, port, e := net.SplitHostPort(c.Destination)
		if e != nil || port != strconv.Itoa(int(in.Port)) || !strings.EqualFold(c.Network, in.Network) {
			continue
		}
		if err == nil {
			addr, e := netip.ParseAddr(host)
			if e != nil || addr.Unmap() != ip.Unmap() {
				continue
			}
		} else if !strings.EqualFold(strings.TrimSuffix(c.Domain, "."), target) && !strings.EqualFold(host, target) {
			continue
		}
		if in.Process != "" && in.Process != c.Process && in.Process != c.ProcessName {
			continue
		}
		row := observedRoute{Rule: c.Rule, Outbound: c.Outbound}
		if !seen[row] {
			out = append(out, row)
			seen[row] = true
		}
	}
	return out
}
