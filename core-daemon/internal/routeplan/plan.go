// Package routeplan explains a local configuration without dialing, looking
// up a hostname, measuring latency or changing selection.
package routeplan

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/idna"
)

type Input struct {
	Host       string `json:"host"`
	Port       uint16 `json:"port"`
	Network    string `json:"network"`
	Process    string `json:"process,omitempty"`
	Inbound    string `json:"inbound,omitempty"`
	ResolvedIP string `json:"resolvedIP,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
}

type Result struct {
	Source      string   `json:"source"`
	Rule        int      `json:"rule"` // 1-based index in route.rules. Zero denotes route.final.
	Fields      []string `json:"fields,omitempty"`
	Action      string   `json:"action"`
	Path        []string `json:"path,omitempty"`
	Node        string   `json:"node,omitempty"`
	Earlier     int      `json:"earlier,omitempty"`
	Limitations []string `json:"limitations,omitempty"`
}

type LocalRules func(context.Context, string, string, string) ([]option.HeadlessRule, error)
type Snapshot struct {
	Config   string
	Source   string
	Selected map[string]string
	Names    map[string]string
	Read     LocalRules
}
type outbound struct {
	Type, Tag, Default, Detour string
	Outbounds                  []string
}
type definition struct{ Type, Tag, Format, Path string }
type ruleMap = map[string]any
type document struct {
	Route struct {
		Rules []ruleMap
		Final string
		Sets  []definition `json:"rule_set"`
	}
	Outbounds []outbound
	Endpoints []outbound
}

var ErrInput = errors.New("invalid route preview target")

func (q Input) metadata() (adapter.InboundContext, error) {
	var md adapter.InboundContext
	if q.Port == 0 || (q.Network != "tcp" && q.Network != "udp") || len(q.Process) > 4096 {
		return md, ErrInput
	}
	host := strings.TrimSuffix(strings.TrimSpace(q.Host), ".")
	ip, err := netip.ParseAddr(host)
	if err != nil {
		host, err = idna.Lookup.ToASCII(host)
		if err != nil || host == "" || len(host) > 253 || strings.Contains(host, "..") || strings.HasPrefix(host, ".") {
			return md, ErrInput
		}
		host = strings.ToLower(host)
		md.Domain = host
		if q.ResolvedIP != "" {
			ip, err = netip.ParseAddr(q.ResolvedIP)
			if err != nil {
				return md, ErrInput
			}
			md.DestinationAddresses = []netip.Addr{ip.Unmap()}
		}
	} else if q.ResolvedIP != "" {
		return md, ErrInput
	}
	if ip.IsValid() {
		md.IPVersion = 6
		if ip.Unmap().Is4() {
			md.IPVersion = 4
		}
	}
	md.Network = q.Network
	md.Destination = M.ParseSocksaddrHostPort(host, q.Port)
	md.Inbound = q.Inbound
	md.Protocol = q.Protocol
	if q.Process != "" {
		md.ProcessInfo = &adapter.ConnectionOwner{ProcessPath: q.Process}
	}
	return md, nil
}

func Explain(ctx context.Context, q Input, s Snapshot) (Result, error) {
	r := Result{Source: s.Source}
	md, err := q.metadata()
	if err != nil {
		return r, err
	}
	var doc document
	if err = json.Unmarshal([]byte(s.Config), &doc); err != nil {
		return r, errors.New("invalid route configuration")
	}
	e := evaluator{ctx: ctx, md: md, sets: doc.Route.Sets, read: s.Read, cache: map[string]previewSet{},
		resolving: q.Inbound == "tun-in" && md.Domain != "" && len(md.DestinationAddresses) == 0}
	defer e.close()
	tag := doc.Route.Final
	r.Action = "route"
	for i, item := range doc.Route.Rules {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		action, _ := item["action"].(string)
		if action == "sniff" {
			if q.Protocol == "" {
				r.note("sniff")
			}
			continue
		}
		match := e.match(item)
		if match == no {
			continue
		}
		if action == "resolve" {
			if md.Domain != "" && len(md.DestinationAddresses) == 0 {
				e.resolving = true
			}
			continue
		}
		if match != yes {
			if r.Earlier == 0 {
				r.Earlier = i + 1
			}
			r.note(string(match))
			continue
		}
		if action == "" {
			action = "route"
		}
		if action != "route" && action != "reject" && action != "hijack-dns" {
			r.note("action")
			if r.Earlier == 0 {
				r.Earlier = i + 1
			}
			continue
		}
		r.Rule = i + 1
		r.Action = action
		for k := range item {
			switch k {
			case "action", "outbound", "type", "mode", "no_drop", "method":
			default:
				r.Fields = append(r.Fields, k)
			}
		}
		slices.Sort(r.Fields)
		tag, _ = item["outbound"].(string)
		if action != "route" {
			return r, nil
		}
		break
	}
	if tag == "" && r.Rule == 0 && len(doc.Outbounds) > 0 {
		tag = doc.Outbounds[0].Tag
	}
	routes := make(map[string]outbound)
	for _, ob := range append(doc.Outbounds, doc.Endpoints...) {
		routes[ob.Tag] = ob
	}
	for tag != "" {
		if slices.Contains(r.Path, tag) {
			r.note("cycle")
			break
		}
		r.Path = append(r.Path, tag)
		ob, ok := routes[tag]
		if !ok {
			if tag != "direct" && tag != "block" {
				r.note("outbound")
			}
			break
		}
		if len(ob.Outbounds) > 0 {
			chosen := s.Selected[tag]
			if chosen == "" && ob.Type == "selector" {
				chosen = ob.Default
				if chosen == "" {
					chosen = ob.Outbounds[0]
				}
			}
			if !slices.Contains(ob.Outbounds, chosen) {
				r.note("selection")
				break
			}
			tag = chosen
			continue
		}
		if r.Node == "" {
			r.Node = s.Names[tag]
		}
		tag = ob.Detour
	}
	if len(r.Path) == 0 {
		r.note("outbound")
	}
	return r, nil
}
func (r *Result) note(s string) {
	if !slices.Contains(r.Limitations, s) {
		r.Limitations = append(r.Limitations, s)
	}
}
