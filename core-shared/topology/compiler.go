package topology

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/hacrubin/hacbox/core-shared/transportopt"
)

const (
	GroupTypeSelector = "selector"
	GroupTypeURLTest  = "urltest"
	GroupTypeFallback = "fallback"

	DefaultInfoExcludeRegex = `(?i)剩余|流量|到期|过期|重置|官网|网址|订阅|通知|公告|客服|群组|expire|traffic|reset`
)

// ProxyProtocol keeps the wire format as a string while allowing the daemon
// and importer to type-check assignments against the same configuration.
type ProxyProtocol string

// ProxyConfig is the single portable node schema used by the desktop store,
// subscription parsers and topology compiler. Preserve JSON names on upgrade.
type ProxyConfig struct {
	Protocol                 ProxyProtocol       `json:"protocol"`
	Server                   string              `json:"server"`
	ServerPort               int                 `json:"serverPort"`
	UUID                     string              `json:"uuid,omitempty"`
	Password                 string              `json:"password,omitempty"`
	Username                 string              `json:"username,omitempty"`
	Method                   string              `json:"method,omitempty"`
	AlterID                  int                 `json:"alterId,omitempty"`
	Security                 string              `json:"security,omitempty"`
	Flow                     string              `json:"flow,omitempty"`
	PacketEncoding           string              `json:"packetEncoding,omitempty"`
	Plugin                   string              `json:"plugin,omitempty"`
	PluginOpts               string              `json:"pluginOpts,omitempty"`
	SsUotVersion             int                 `json:"ssUotVersion,omitempty"`
	TCPOnly                  bool                `json:"tcpOnly,omitempty"`
	Transport                string              `json:"transport,omitempty"`
	TransportHeaders         map[string][]string `json:"transportHeaders,omitempty"`
	HttpMethod               string              `json:"httpMethod,omitempty"`
	TransportPath            string              `json:"transportPath,omitempty"`
	TransportHost            string              `json:"transportHost,omitempty"`
	GrpcServiceName          string              `json:"grpcServiceName,omitempty"`
	XhttpMode                string              `json:"xhttpMode,omitempty"`
	XhttpExtra               string              `json:"xhttpExtra,omitempty"`
	VlessEncryption          string              `json:"vlessEncryption,omitempty"`
	WsEarlyData              int                 `json:"wsEarlyData,omitempty"`
	WsEarlyDataHeader        string              `json:"wsEarlyDataHeader,omitempty"`
	WgAmnezia                map[string]string   `json:"wgAmnezia,omitempty"`
	RealmUrl                 string              `json:"realmUrl,omitempty"`
	RealmId                  string              `json:"realmId,omitempty"`
	RealmToken               string              `json:"realmToken,omitempty"`
	RealmStun                []string            `json:"realmStun,omitempty"`
	RealmIpVersion           int                 `json:"realmIpVersion,omitempty"`
	OcFlavor                 string              `json:"ocFlavor,omitempty"`
	OcPath                   string              `json:"ocPath,omitempty"`
	OcAuthGroup              string              `json:"ocAuthGroup,omitempty"`
	OcCookie                 string              `json:"ocCookie,omitempty"`
	OcNoUdp                  bool                `json:"ocNoUdp,omitempty"`
	OcFingerprint            string              `json:"ocFingerprint,omitempty"`
	OcCa                     string              `json:"ocCa,omitempty"`
	OcCertificate            string              `json:"ocCertificate,omitempty"`
	OcKey                    string              `json:"ocKey,omitempty"`
	TlsEnabled               bool                `json:"tlsEnabled,omitempty"`
	Sni                      string              `json:"sni,omitempty"`
	Alpn                     []string            `json:"alpn,omitempty"`
	AllowInsecure            bool                `json:"allowInsecure,omitempty"`
	TlsCertificate           string              `json:"tlsCertificate,omitempty"`
	UtlsFingerprint          string              `json:"utlsFingerprint,omitempty"`
	RealityEnabled           bool                `json:"realityEnabled,omitempty"`
	RealityPublicKey         string              `json:"realityPublicKey,omitempty"`
	RealityShortId           string              `json:"realityShortId,omitempty"`
	EchEnabled               bool                `json:"echEnabled,omitempty"`
	EchConfig                string              `json:"echConfig,omitempty"`
	EchQueryServerName       string              `json:"echQueryServerName,omitempty"`
	MuxEnabled               bool                `json:"muxEnabled,omitempty"`
	MuxProtocol              string              `json:"muxProtocol,omitempty"`
	MuxMaxConnections        int                 `json:"muxMaxConnections,omitempty"`
	MuxMinStreams            int                 `json:"muxMinStreams,omitempty"`
	MuxMaxStreams            int                 `json:"muxMaxStreams,omitempty"`
	MuxPadding               bool                `json:"muxPadding,omitempty"`
	NaiveQuic                bool                `json:"naiveQuic,omitempty"`
	NaiveUot                 bool                `json:"naiveUot,omitempty"`
	NaiveUotVersion          int                 `json:"naiveUotVersion,omitempty"`
	NaiveInsecureConcurrency int                 `json:"naiveInsecureConcurrency,omitempty"`
	SocksVersion             string              `json:"socksVersion,omitempty"`
	// Hysteria2 / Hysteria v1 port hopping & obfs
	UpMbps       int      `json:"upMbps,omitempty"`
	DownMbps     int      `json:"downMbps,omitempty"`
	ObfsType     string   `json:"obfsType,omitempty"`
	ObfsPassword string   `json:"obfsPassword,omitempty"`
	ServerPorts  []string `json:"serverPorts,omitempty"`
	HopInterval  string   `json:"hopInterval,omitempty"`
	// AnyTLS
	IdleSessionCheckInterval string `json:"idleSessionCheckInterval,omitempty"`
	IdleSessionTimeout       string `json:"idleSessionTimeout,omitempty"`
	MinIdleSession           int    `json:"minIdleSession,omitempty"`
	// ShadowTLS (1/2/3) & Snell (4/6)
	ProtocolVersion int `json:"protocolVersion,omitempty"`
	// SSH
	SshPrivateKey           string   `json:"sshPrivateKey,omitempty"`
	SshPrivateKeyPassphrase string   `json:"sshPrivateKeyPassphrase,omitempty"`
	SshHostKey              []string `json:"sshHostKey,omitempty"`
	SshClientVersion        string   `json:"sshClientVersion,omitempty"`
	// Snell
	SnellUserKey          string          `json:"snellUserKey,omitempty"`
	SnellReuse            bool            `json:"snellReuse,omitempty"`
	SnellMode             string          `json:"snellMode,omitempty"`
	CongestionControl     string          `json:"congestionControl,omitempty"`
	UdpRelayMode          string          `json:"udpRelayMode,omitempty"`
	ZeroRttHandshake      bool            `json:"zeroRttHandshake,omitempty"`
	WgPrivateKey          string          `json:"wgPrivateKey,omitempty"`
	WgPeerPublicKey       string          `json:"wgPeerPublicKey,omitempty"`
	WgPreSharedKey        string          `json:"wgPreSharedKey,omitempty"`
	WgLocalAddresses      []string        `json:"wgLocalAddresses,omitempty"`
	WgReserved            []int           `json:"wgReserved,omitempty"`
	WgAllowedIPs          []string        `json:"wgAllowedIPs,omitempty"`
	WgPersistentKeepalive uint16          `json:"wgPersistentKeepalive,omitempty"`
	WgAdditionalPeers     []WireGuardPeer `json:"wgAdditionalPeers,omitempty"`
	WgMtu                 int             `json:"wgMtu,omitempty"`
	// ShadowsocksR (SSR)
	SsrProtocol      string `json:"ssrProtocol,omitempty"`
	SsrProtocolParam string `json:"ssrProtocolParam,omitempty"`
	SsrObfs          string `json:"ssrObfs,omitempty"`
	SsrObfsParam     string `json:"ssrObfsParam,omitempty"`
	// Juicity
	JuicityPinnedCertSha256 string `json:"juicityPinnedCertSha256,omitempty"`
	// Mieru
	MieruPortRange          string `json:"mieruPortRange,omitempty"`
	MieruTransport          string `json:"mieruTransport,omitempty"`
	MieruMultiplexing       string `json:"mieruMultiplexing,omitempty"`
	MieruHandshakeMode      string `json:"mieruHandshakeMode,omitempty"`
	MieruTrafficPattern     string `json:"mieruTrafficPattern,omitempty"`
	MieruMtu                int    `json:"mieruMtu,omitempty"`
	MieruDialerProtocol     string `json:"mieruDialerProtocol,omitempty"`
	MieruDialerHost         string `json:"mieruDialerHost,omitempty"`
	MieruDialerPort         int    `json:"mieruDialerPort,omitempty"`
	MieruDialerUdpAssociate bool   `json:"mieruDialerUdpAssociate,omitempty"`
	MieruDialerUsername     string `json:"mieruDialerUsername,omitempty"`
	MieruDialerPassword     string `json:"mieruDialerPassword,omitempty"`
	// TrustTunnel
	TrustTunnelQuic        bool `json:"trustTunnelQuic,omitempty"`
	TrustTunnelHealthCheck bool `json:"trustTunnelHealthCheck,omitempty"`
	// MASQUE (RFC 9484 CONNECT-IP)
	MasquePrivateKey     string   `json:"masquePrivateKey,omitempty"`
	MasquePublicKey      string   `json:"masquePublicKey,omitempty"`
	MasqueLocalAddresses []string `json:"masqueLocalAddresses,omitempty"`
	MasqueUri            string   `json:"masqueUri,omitempty"`
	MasqueMtu            int      `json:"masqueMtu,omitempty"`
	MasqueNetwork        string   `json:"masqueNetwork,omitempty"`
	// OpenVPN (pure-Go openvpn-client endpoint)
	OvpnMode             string   `json:"ovpnMode,omitempty"`
	OvpnNetwork          string   `json:"ovpnNetwork,omitempty"`
	OvpnCaCert           string   `json:"ovpnCaCert,omitempty"`
	OvpnPeerFingerprints []string `json:"ovpnPeerFingerprints,omitempty"`
	OvpnClientCert       string   `json:"ovpnClientCert,omitempty"`
	OvpnClientKey        string   `json:"ovpnClientKey,omitempty"`
	OvpnStaticKey        string   `json:"ovpnStaticKey,omitempty"`
	OvpnTlsCryptType     string   `json:"ovpnTlsCryptType,omitempty"`
	OvpnTlsCryptKey      string   `json:"ovpnTlsCryptKey,omitempty"`
	OvpnKeyDirection     string   `json:"ovpnKeyDirection,omitempty"`
	OvpnCipher           string   `json:"ovpnCipher,omitempty"`
	OvpnDataCiphers      []string `json:"ovpnDataCiphers,omitempty"`
	OvpnAuth             string   `json:"ovpnAuth,omitempty"`
	OvpnLocalAddresses   []string `json:"ovpnLocalAddresses,omitempty"`
	OvpnMtu              int      `json:"ovpnMtu,omitempty"`
	ServerDns            string   `json:"serverDns,omitempty"`
	ServerDnsFallbacks   []string `json:"serverDnsFallbacks,omitempty"`
	RawSingBoxJson       string   `json:"rawSingBoxJson,omitempty"`
	// Phase 1: Per-node upstream proxy (Clash dialer-proxy compatible) and multi-hop CHAIN profiles.
	// Refs use canonical format: "node:<id>", "pg:<tag>", or raw group tag.
	DetourRef      string   `json:"detourRef,omitempty"`
	ChainHops      []string `json:"chainHops,omitempty"`
	SourceProvider string   `json:"sourceProvider,omitempty"`
	SourceName     string   `json:"sourceName,omitempty"`
}

// NodeDefaults returns an independent set of protocol-neutral node defaults.
// Importers choose the protocol from the source before emitting a node.
func NodeDefaults() ProxyConfig {
	return ProxyConfig{
		ServerPort:        443,
		Method:            "aes-256-gcm",
		Security:          "auto",
		PacketEncoding:    "xudp",
		Transport:         "tcp",
		CongestionControl: "bbr",
		UdpRelayMode:      "native",
		WgLocalAddresses:  []string{"10.0.0.2/32"},
		WgMtu:             1280,
	}
}

// ProfileInput represents a single persisted node or CHAIN profile.
type ProfileInput struct {
	ID         int64         `json:"id"`
	GroupID    int64         `json:"groupId"`
	Name       string        `json:"name"`
	Protocol   ProxyProtocol `json:"protocol"`
	Config     ProxyConfig   `json:"config"`
	OrderIndex int           `json:"orderIndex"`
}

// PolicyGroupInput represents a user-defined or imported outbound policy group.
type PolicyGroupInput struct {
	ID                        int64    `json:"id"`
	Tag                       string   `json:"tag"`
	Type                      string   `json:"type"` // selector | urltest | fallback
	Selected                  string   `json:"selected,omitempty"`
	MemberRefs                []string `json:"memberRefs,omitempty"`     // "direct", "block", "pg:<tag>", "node:<id>"
	SourceGroupIds            []int64  `json:"sourceGroupIds,omitempty"` // [] + IncludeAllNodes=true => active/all groups
	IncludeAllNodes           bool     `json:"includeAllNodes,omitempty"`
	IncludeRegex              string   `json:"includeRegex,omitempty"`
	ExcludeRegex              string   `json:"excludeRegex,omitempty"`
	URL                       string   `json:"url,omitempty"`
	IntervalSec               int      `json:"intervalSec,omitempty"`
	ToleranceMs               int      `json:"toleranceMs,omitempty"`
	IdleTimeoutSec            int      `json:"idleTimeoutSec,omitempty"`
	InterruptExistConnections bool     `json:"interruptExistConnections,omitempty"`
	Hidden                    bool     `json:"hidden,omitempty"`
	OrderIndex                int      `json:"orderIndex,omitempty"`
	OriginGroupID             int64    `json:"originGroupId,omitempty"`
}

// CompileRequest carries all inputs needed to compile outbounds, WireGuard endpoints,
// per-node DNS resolvers, policy groups, chain expansions, and routing rule outbound mappings.
type CompileRequest struct {
	ActiveProfileID      int64              `json:"activeProfileId"`
	ActiveGroupID        int64              `json:"activeGroupId"`
	Profiles             []ProfileInput     `json:"profiles"`
	PolicyGroups         []PolicyGroupInput `json:"policyGroups,omitempty"`
	AllPolicyGroups      []PolicyGroupInput `json:"allPolicyGroups,omitempty"`
	PolicyGroupsEnabled  bool               `json:"policyGroupsEnabled"`
	RuleOutbounds        []string           `json:"ruleOutbounds,omitempty"`
	ServerDomainStrategy string             `json:"serverDomainStrategy,omitempty"`
	DefaultUrlTestUrl    string             `json:"defaultUrlTestUrl,omitempty"`
	OutboundMode         string             `json:"outboundMode"` // RULE | GLOBAL | DIRECT
}

// CompileResult is the unified output consumed identically by libcore (Android) and core-daemon (Desktop).
type CompileResult struct {
	Outbounds             []map[string]any    `json:"outbounds"`
	Endpoints             []map[string]any    `json:"endpoints,omitempty"`
	NodeDnsServers        map[string][]string `json:"nodeDnsServers,omitempty"`
	PrimaryTag            string              `json:"primaryTag"`
	FinalOutbound         string              `json:"finalOutbound"`
	RuleOutboundMap       map[string]string   `json:"ruleOutboundMap,omitempty"`
	TagToProfileID        map[string]int64    `json:"tagToProfileId,omitempty"`
	DesiredSelections     map[string]string   `json:"desiredSelections,omitempty"`
	DefaultResolverServer string              `json:"defaultResolverServer"`
	NeedsBlock            bool                `json:"needsBlock"`
	MultiGroupMode        bool                `json:"multiGroupMode"`
	Warnings              []string            `json:"warnings,omitempty"`
}

// NodeTag returns the deterministic compiled sing-box outbound tag for a profile ID.
func NodeTag(profileID int64) string {
	return fmt.Sprintf("node_%d", profileID)
}

// ParseProfileIDFromTag parses "node_<id>" back to its profile ID (returns 0, false if not a node tag).
func ParseProfileIDFromTag(tag string) (int64, bool) {
	if !strings.HasPrefix(tag, "node_") {
		return 0, false
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(tag, "node_"), 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// DefaultPolicyGroups builds HacBox's clean, zero-Emoji starter template localized by language.
func DefaultPolicyGroups(language string) []PolicyGroupInput {
	lang := strings.ToUpper(strings.TrimSpace(language))
	isEn := lang == "EN"
	isTw := lang == "ZH_TW"

	tagMain, tagAuto, tagServices := "主选择", "自动优选", "对话服务"
	if isTw {
		tagMain, tagAuto, tagServices = "主選擇", "自動優選", "對話服務"
	} else if isEn {
		tagMain, tagAuto, tagServices = "Proxy", "Auto", "Chat services"
	}

	return []PolicyGroupInput{
		{
			Tag:             tagMain,
			Type:            GroupTypeSelector,
			Selected:        "pg:" + tagAuto,
			MemberRefs:      []string{"pg:" + tagAuto, "direct"},
			SourceGroupIds:  []int64{-1},
			IncludeAllNodes: true,
			ExcludeRegex:    DefaultInfoExcludeRegex,
			OrderIndex:      0,
		},
		{
			Tag:             tagAuto,
			Type:            GroupTypeURLTest,
			SourceGroupIds:  []int64{-1},
			IncludeAllNodes: true,
			ExcludeRegex:    DefaultInfoExcludeRegex,
			IntervalSec:     600,
			ToleranceMs:     50,
			IdleTimeoutSec:  1800,
			OrderIndex:      1,
		},
		{
			Tag:             tagServices,
			Type:            GroupTypeSelector,
			Selected:        "pg:" + tagMain,
			MemberRefs:      []string{"pg:" + tagMain, "pg:" + tagAuto},
			SourceGroupIds:  []int64{-1},
			IncludeAllNodes: true,
			ExcludeRegex:    DefaultInfoExcludeRegex,
			OrderIndex:      2,
		},
	}
}

// StripLeadingEmoji strips noisy leading emoji/flags/separators from imported group names
// for display only; callers must always retain the raw tag for routing & selection APIs.
func StripLeadingEmoji(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	runes := []rune(s)
	i := 0
	for i < len(runes) {
		r := runes[i]
		if unicode.IsSpace(r) || r == '\uFE0F' || r == '\uFE0E' || r == '\u200D' ||
			r == '|' || r == '｜' || r == '-' || r == '–' || r == '—' || r == '•' || r == '·' ||
			(r >= 0x1F1E6 && r <= 0x1F1FF) || // Regional indicators (flags)
			(r >= 0x1F300 && r <= 0x1FAFF) || // Misc symbols, pictographs, emoticons
			(r >= 0x2600 && r <= 0x27BF) || // Misc symbols & dingbats (⚡, ✨, ✈, etc.)
			(r >= 0x2300 && r <= 0x23FF) || // Misc technical
			(r >= 0x2B00 && r <= 0x2BFF) {
			i++
			continue
		}
		break
	}
	cleaned := strings.TrimSpace(string(runes[i:]))
	if cleaned == "" {
		return s
	}
	return cleaned
}

type compilerState struct {
	ctx             context.Context
	fallbackVisits  int
	dynamicIDs      map[groupScope][]int64
	req             CompileRequest
	profilesByID    map[int64]ProfileInput
	orderedProfiles []ProfileInput
	groupsByTag     map[string]PolicyGroupInput
	groupsByOrigin  map[int64]map[string]PolicyGroupInput
	orderedGroups   []PolicyGroupInput

	outbounds            []map[string]any
	endpoints            []map[string]any
	emittedTags          map[string]bool
	compiledGroupMembers map[string][]string
	groundedComputed     bool
	groundedDynamic      map[string][]int64
	groundedCache        map[int64]map[string][]int64
	groundedCacheMu      *sync.RWMutex
	nodeDnsServers       map[string][]string
	dnsByAddr            map[string]string
	tagToProfileID       map[string]int64
	desiredSelect        map[string]string
	needsBlock           bool
	warnings             []string
	cloneCounter         int
}

// Compile expands single-node, multi-hop CHAIN, per-node detourRef, and multi-selector
// PolicyGroup topologies into ready-to-embed sing-box v1.14.6 outbounds & endpoints.
// Only referenced profiles are emitted to stay within Android's 96MiB GOMEMLIMIT.
func Compile(req CompileRequest) (*CompileResult, error) {
	isDirect := strings.EqualFold(strings.TrimSpace(req.OutboundMode), "DIRECT")
	res := &CompileResult{
		Outbounds:             []map[string]any{},
		Endpoints:             []map[string]any{},
		NodeDnsServers:        map[string][]string{},
		RuleOutboundMap:       map[string]string{},
		TagToProfileID:        map[string]int64{},
		DesiredSelections:     map[string]string{},
		DefaultResolverServer: "dns-direct",
		PrimaryTag:            "proxy",
		FinalOutbound:         "proxy",
	}
	if isDirect {
		res.FinalOutbound = "direct"
		return res, nil
	}

	st := newCompilerState(req)
	multi := req.PolicyGroupsEnabled && len(st.orderedGroups) > 0
	if !multi {
		active, ok := st.profilesByID[req.ActiveProfileID]
		if !ok {
			return nil, fmt.Errorf("active profile %d not found", req.ActiveProfileID)
		}
		// Compile active profile directly under canonical tag "proxy" for 100% single-node parity.
		if err := st.compileProfileAsTag(active, "proxy", "", nil); err != nil {
			return nil, err
		}
		// Also emit any explicit node:<id> targets referenced by enabled routing rules!
		for _, rawOb := range req.RuleOutbounds {
			rawOb = strings.TrimSpace(rawOb)
			if rawOb == "" || strings.EqualFold(rawOb, "direct") || strings.EqualFold(rawOb, "block") || strings.EqualFold(rawOb, "proxy") || strings.EqualFold(rawOb, "tailscale") {
				continue
			}
			if pid, isNodeRef := parseNodeRef(rawOb); isNodeRef {
				if pid == active.ID {
					res.RuleOutboundMap[rawOb] = "proxy"
				} else if p, exists := st.profilesByID[pid]; exists && !isCustomProtocol(p) {
					tag, err := st.compileProfileCanonical(p, nil)
					if err != nil {
						return nil, err
					}
					res.RuleOutboundMap[rawOb] = tag
				} else {
					res.RuleOutboundMap[rawOb] = "proxy"
					st.warnings = append(st.warnings, fmt.Sprintf("rule target %q missing, fell back to proxy", rawOb))
				}
			} else {
				res.RuleOutboundMap[rawOb] = "proxy"
			}
		}

		res.Outbounds = st.outbounds
		res.Endpoints = st.endpoints
		res.NodeDnsServers = st.nodeDnsServers
		res.TagToProfileID = st.tagToProfileID
		res.NeedsBlock = st.needsBlock
		res.Warnings = st.warnings
		res.DefaultResolverServer = st.endpointResolver(active)
		return res, nil
	}

	// Multi-policy-group mode: validate cycles across groups, chains, and detourRefs first.
	primaryTag := st.orderedGroups[0].Tag
	res.MultiGroupMode = true
	res.PrimaryTag = primaryTag
	res.FinalOutbound = primaryTag
	for _, g := range st.orderedGroups {
		cleaned := strings.ToLower(StripLeadingEmoji(g.Tag))
		if cleaned == "final" || cleaned == "match" || cleaned == "漏网之鱼" || cleaned == "漏網之魚" {
			res.FinalOutbound = g.Tag
			break
		}
	}

	// Compile all defined policy groups (in order so SnapshotGroups reflects user order)
	// and only the nodes/chains actually referenced by them or by enabled routing rules.
	compiledGroups := make(map[string]map[string]any, len(st.orderedGroups))
	groupOrder := make([]string, 0, len(st.orderedGroups))
	for _, pg := range st.orderedGroups {
		if err := st.compilePolicyGroup(pg, nil, compiledGroups, &groupOrder); err != nil {
			return nil, err
		}
	}

	// Append compiled policy group outbounds in the user's configured orderIndex order
	// (sing-box resolves group member tags in StartStateStart, after all outbounds exist).
	for _, pg := range st.orderedGroups {
		if obj, ok := compiledGroups[pg.Tag]; ok {
			st.outbounds = append(st.outbounds, obj)
		}
	}

	// Resolve every enabled routing rule's outbound field safely.
	for _, rawOb := range req.RuleOutbounds {
		trimmed := strings.TrimSpace(rawOb)
		if trimmed == "" {
			continue
		}
		low := strings.ToLower(trimmed)
		switch low {
		case "direct":
			res.RuleOutboundMap[rawOb] = "direct"
		case "block":
			res.RuleOutboundMap[rawOb] = "block"
		case "tailscale":
			res.RuleOutboundMap[rawOb] = "tailscale"
		case "proxy":
			res.RuleOutboundMap[rawOb] = primaryTag
		default:
			if gTag, isPg := parsePolicyGroupRef(trimmed); isPg {
				if _, ok := compiledGroups[gTag]; ok {
					res.RuleOutboundMap[rawOb] = gTag
				} else {
					res.RuleOutboundMap[rawOb] = primaryTag
					st.warnings = append(st.warnings, fmt.Sprintf("rule group %q missing, fell back to %q", gTag, primaryTag))
				}
			} else if _, ok := compiledGroups[trimmed]; ok {
				res.RuleOutboundMap[rawOb] = trimmed
			} else if pid, isNode := parseNodeRef(trimmed); isNode {
				if p, exists := st.profilesByID[pid]; exists && !isCustomProtocol(p) {
					tag, err := st.compileProfileCanonical(p, nil)
					if err != nil {
						return nil, err
					}
					res.RuleOutboundMap[rawOb] = tag
				} else {
					res.RuleOutboundMap[rawOb] = primaryTag
					st.warnings = append(st.warnings, fmt.Sprintf("rule node %q missing, fell back to %q", trimmed, primaryTag))
				}
			} else {
				res.RuleOutboundMap[rawOb] = primaryTag
				st.warnings = append(st.warnings, fmt.Sprintf("rule target %q unresolved, fell back to %q", trimmed, primaryTag))
			}
		}
	}

	// If a policy group uses "block", emit block outbound cleanly.
	if st.needsBlock && !st.emittedTags["block"] {
		st.outbounds = append(st.outbounds, map[string]any{
			"type": "block",
			"tag":  "block",
		})
		st.emittedTags["block"] = true
	}

	res.Outbounds = st.outbounds
	res.Endpoints = st.endpoints
	res.NodeDnsServers = st.nodeDnsServers
	res.TagToProfileID = st.tagToProfileID
	res.DesiredSelections = st.desiredSelect
	res.NeedsBlock = st.needsBlock
	res.Warnings = st.warnings
	return res, nil
}

// BatchUrlTestCompiler pre-indexes immutable profile and policy-group snapshots once per
// URLTest batch so compiling N targets avoids O(N^2) sorting, map cloning, and redundant
// dynamic-group stratification while keeping every target's emitted tags and stack isolated.
type BatchUrlTestCompiler struct {
	orderedProfiles       []ProfileInput
	profilesByID          map[int64]ProfileInput
	groupsByOrigin        map[int64]map[string]PolicyGroupInput
	serverDomainStrategy  string
	defaultUrlTestUrl     string
	groundedMu            sync.RWMutex
	groundedByActiveGroup map[int64]map[string][]int64
}

func indexProfiles(profiles []ProfileInput) ([]ProfileInput, map[int64]ProfileInput) {
	orderedProfiles := make([]ProfileInput, len(profiles))
	copy(orderedProfiles, profiles)
	sort.SliceStable(orderedProfiles, func(i, j int) bool {
		if orderedProfiles[i].GroupID != orderedProfiles[j].GroupID {
			return orderedProfiles[i].GroupID < orderedProfiles[j].GroupID
		}
		if orderedProfiles[i].OrderIndex != orderedProfiles[j].OrderIndex {
			return orderedProfiles[i].OrderIndex < orderedProfiles[j].OrderIndex
		}
		return orderedProfiles[i].ID < orderedProfiles[j].ID
	})
	byID := make(map[int64]ProfileInput, len(orderedProfiles))
	for _, p := range orderedProfiles {
		byID[p.ID] = p
	}
	return orderedProfiles, byID
}

func indexPolicyGroups(sets ...[]PolicyGroupInput) map[int64]map[string]PolicyGroupInput {
	byOrigin := make(map[int64]map[string]PolicyGroupInput)
	for _, groups := range sets {
		for _, g := range groups {
			g.Tag = strings.TrimSpace(g.Tag)
			if g.Tag == "" || strings.EqualFold(g.Tag, "direct") || strings.EqualFold(g.Tag, "block") {
				continue
			}
			bucket := byOrigin[g.OriginGroupID]
			if bucket == nil {
				bucket = make(map[string]PolicyGroupInput)
				byOrigin[g.OriginGroupID] = bucket
			}
			if _, exists := bucket[g.Tag]; !exists {
				bucket[g.Tag] = g
			}
		}
	}
	return byOrigin
}

// NewBatchUrlTestCompiler constructs a reusable read-only snapshot for batch URLTest compilation.
func NewBatchUrlTestCompiler(
	profiles []ProfileInput,
	allPolicyGroups []PolicyGroupInput,
	serverDomainStrategy string,
	defaultUrlTestUrl string,
) *BatchUrlTestCompiler {
	orderedProfiles, byID := indexProfiles(profiles)
	byOrigin := indexPolicyGroups(allPolicyGroups)
	return &BatchUrlTestCompiler{
		orderedProfiles:       orderedProfiles,
		profilesByID:          byID,
		groupsByOrigin:        byOrigin,
		serverDomainStrategy:  serverDomainStrategy,
		defaultUrlTestUrl:     defaultUrlTestUrl,
		groundedByActiveGroup: map[int64]map[string][]int64{},
	}
}

// CompileTarget compiles a single profile under targetTag using the shared read-only snapshot.
func (b *BatchUrlTestCompiler) CompileTarget(profileID int64, targetTag string, activeGroupID int64) (*CompileResult, error) {
	return b.CompileTargetContext(context.Background(), profileID, targetTag, activeGroupID)
}

func (b *BatchUrlTestCompiler) CompileTargetContext(ctx context.Context, profileID int64, targetTag string, activeGroupID int64) (*CompileResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(targetTag) == "" {
		targetTag = "proxy"
	}
	p, ok := b.profilesByID[profileID]
	if !ok {
		return nil, fmt.Errorf("profile %d not found", profileID)
	}
	st := &compilerState{
		ctx: ctx,
		req: CompileRequest{
			ActiveProfileID:      profileID,
			ActiveGroupID:        activeGroupID,
			PolicyGroupsEnabled:  false,
			ServerDomainStrategy: b.serverDomainStrategy,
			DefaultUrlTestUrl:    b.defaultUrlTestUrl,
			OutboundMode:         "RULE",
		},
		profilesByID:         b.profilesByID,
		orderedProfiles:      b.orderedProfiles,
		groupsByOrigin:       b.groupsByOrigin,
		outbounds:            make([]map[string]any, 0, 2),
		endpoints:            []map[string]any{},
		emittedTags:          make(map[string]bool, 4),
		compiledGroupMembers: map[string][]string{},
		groundedCache:        b.groundedByActiveGroup,
		groundedCacheMu:      &b.groundedMu,
		nodeDnsServers:       map[string][]string{},
		dnsByAddr:            map[string]string{},
		tagToProfileID:       make(map[string]int64, 4),
		desiredSelect:        map[string]string{},
	}
	return st.compileTestTarget(p, targetTag)
}

// CompileForUrlTest compiles a single profile (including full CHAIN / detourRef / referenced policy group
// entry hops) under targetTag for isolated end-to-end latency testing.
func CompileForUrlTest(req CompileRequest, profileID int64, targetTag string) (*CompileResult, error) {
	if strings.TrimSpace(targetTag) == "" {
		targetTag = "proxy"
	}
	st := newCompilerState(req)
	p, ok := st.profilesByID[profileID]
	if !ok {
		return nil, fmt.Errorf("profile %d not found", profileID)
	}
	return st.compileTestTarget(p, targetTag)
}

func (st *compilerState) compileTestTarget(p ProfileInput, targetTag string) (*CompileResult, error) {
	if err := st.compileProfileAsTag(p, targetTag, "", nil); err != nil {
		return nil, err
	}
	res := &CompileResult{
		Outbounds:             st.outbounds,
		Endpoints:             st.endpoints,
		NodeDnsServers:        st.nodeDnsServers,
		PrimaryTag:            targetTag,
		FinalOutbound:         targetTag,
		TagToProfileID:        st.tagToProfileID,
		DefaultResolverServer: st.endpointResolver(p),
		NeedsBlock:            st.needsBlock,
		Warnings:              st.warnings,
	}
	return res, nil
}

func newCompilerState(req CompileRequest) *compilerState {
	orderedProfiles, byID := indexProfiles(req.Profiles)
	orderedGroups := make([]PolicyGroupInput, 0, len(req.PolicyGroups))
	seenGroupTag := make(map[string]bool, len(req.PolicyGroups))
	for _, g := range req.PolicyGroups {
		g.Tag = strings.TrimSpace(g.Tag)
		if g.Tag == "" || strings.EqualFold(g.Tag, "direct") || strings.EqualFold(g.Tag, "block") {
			continue
		}
		if seenGroupTag[g.Tag] {
			continue
		}
		seenGroupTag[g.Tag] = true
		orderedGroups = append(orderedGroups, g)
	}
	sort.SliceStable(orderedGroups, func(i, j int) bool {
		if orderedGroups[i].OrderIndex != orderedGroups[j].OrderIndex {
			return orderedGroups[i].OrderIndex < orderedGroups[j].OrderIndex
		}
		return orderedGroups[i].ID < orderedGroups[j].ID
	})
	byTag := make(map[string]PolicyGroupInput, len(orderedGroups))
	for _, g := range orderedGroups {
		byTag[g.Tag] = g
	}
	byOrigin := indexPolicyGroups(req.AllPolicyGroups, orderedGroups)
	st := &compilerState{
		req:                  req,
		profilesByID:         byID,
		orderedProfiles:      orderedProfiles,
		groupsByTag:          byTag,
		groupsByOrigin:       byOrigin,
		orderedGroups:        orderedGroups,
		outbounds:            []map[string]any{},
		endpoints:            []map[string]any{},
		emittedTags:          map[string]bool{},
		compiledGroupMembers: map[string][]string{},
		groundedDynamic:      map[string][]int64{},
		nodeDnsServers:       map[string][]string{},
		dnsByAddr:            map[string]string{},
		tagToProfileID:       map[string]int64{},
		desiredSelect:        map[string]string{},
	}
	return st
}

func dynamicFilterName(pg PolicyGroupInput, p ProfileInput) string {
	if pg.OriginGroupID > 0 {
		if raw := strings.TrimSpace(p.Config.SourceName); raw != "" {
			return raw
		}
	}
	return p.Name
}

type groupScope struct {
	origin int64
	tag    string
}

// Keep cycle detection, emitted policy groups and standalone probes on
// the same interpretation of source groups and original provider names.
func (st *compilerState) dynamicProfileIDs(pg PolicyGroupInput) ([]int64, error) {
	if !pg.IncludeAllNodes && len(pg.SourceGroupIds) == 0 {
		return nil, nil
	}
	// Source filters depend on this snapshot and group scope, not on the
	// ancestor stack. Cycle checks and the selected member still do.
	key := groupScope{pg.OriginGroupID, pg.Tag}
	if ids, ok := st.dynamicIDs[key]; ok {
		return ids, nil
	}
	compile := func(raw, kind string) (*regexp.Regexp, error) {
		if expr := strings.TrimSpace(raw); expr != "" {
			re, err := regexp.Compile(expr)
			if err != nil {
				return nil, fmt.Errorf("invalid %s regex in group %q: %w", kind, pg.Tag, err)
			}
			return re, nil
		}
		return nil, nil
	}
	include, err := compile(pg.IncludeRegex, "include")
	if err != nil {
		return nil, err
	}
	exclude, err := compile(pg.ExcludeRegex, "exclude")
	if err != nil {
		return nil, err
	}

	scope := pg.OriginGroupID
	if scope <= 0 {
		scope = st.req.ActiveGroupID
	}
	if scope <= 0 {
		scope = st.profilesByID[st.req.ActiveProfileID].GroupID
	}
	allowed := make(map[int64]bool, len(pg.SourceGroupIds))
	for _, id := range pg.SourceGroupIds {
		if id == -1 {
			id = scope
		}
		if id > 0 {
			allowed[id] = true
		}
	}
	var ids []int64
	for i := range st.orderedProfiles {
		if st.ctx != nil && st.ctx.Err() != nil {
			return nil, st.ctx.Err()
		}
		p := &st.orderedProfiles[i]
		if (len(pg.SourceGroupIds) > 0 && !allowed[p.GroupID]) || isCustomProtocol(*p) {
			continue
		}
		name := dynamicFilterName(pg, *p)
		if (include != nil && !include.MatchString(name)) || (exclude != nil && exclude.MatchString(name)) {
			continue
		}
		ids = append(ids, p.ID)
	}
	if st.dynamicIDs == nil {
		st.dynamicIDs = map[groupScope][]int64{}
	}
	st.dynamicIDs[key] = ids
	return ids, nil
}

// ensureGroundedDynamic lazily computes (or reuses from a batch cache) the well-founded dynamic
// foundation subgraph only when cycle checking actually encounters an uncompiled dynamic group.
func (st *compilerState) ensureGroundedDynamic() {
	if st.groundedComputed {
		return
	}
	st.groundedComputed = true
	if st.groundedCache != nil {
		if st.groundedCacheMu != nil {
			st.groundedCacheMu.RLock()
		}
		cached, ok := st.groundedCache[st.req.ActiveGroupID]
		if st.groundedCacheMu != nil {
			st.groundedCacheMu.RUnlock()
		}
		if ok {
			st.groundedDynamic = cached
			return
		}
	}
	st.groundedDynamic = map[string][]int64{}
	st.computeGroundedDynamic()
	if st.ctx != nil && st.ctx.Err() != nil {
		return
	}
	if st.groundedCache != nil {
		if st.groundedCacheMu != nil {
			st.groundedCacheMu.Lock()
		}
		if existing, ok := st.groundedCache[st.req.ActiveGroupID]; ok {
			st.groundedDynamic = existing
		} else {
			st.groundedCache[st.req.ActiveGroupID] = st.groundedDynamic
		}
		if st.groundedCacheMu != nil {
			st.groundedCacheMu.Unlock()
		}
	}
}

// computeGroundedDynamic computes a declaration-order-independent well-founded stratification
// (least-fixed-point acyclic rank) across profiles and policy groups, separating compilability
// (`groupRank > 0`) from having a usable non-block exit (`groupHasWorkingExit`).
// Empty or REJECT-only subgroups settle as compilable without a working exit so parent groups
// with a viable dynamic candidate still protect that working path regardless of group order.
func (st *compilerState) computeGroundedDynamic() {
	allGroups := make([]PolicyGroupInput, 0, len(st.orderedGroups))
	seenGK := make(map[string]bool)
	for _, g := range st.orderedGroups {
		gk := pgStackKey(g)
		if !seenGK[gk] {
			seenGK[gk] = true
			allGroups = append(allGroups, g)
		}
	}
	for _, bucket := range st.groupsByOrigin {
		for _, g := range bucket {
			gk := pgStackKey(g)
			if !seenGK[gk] {
				seenGK[gk] = true
				allGroups = append(allGroups, g)
			}
		}
	}
	if len(allGroups) == 0 {
		return
	}

	rawDynamic := make(map[string][]int64, len(allGroups))
	for _, pg := range allGroups {
		// Invalid filters contribute no edges. Compilation reports the
		// error if that group is actually used.
		if ids, err := st.dynamicProfileIDs(pg); err == nil && len(ids) > 0 {
			rawDynamic[pgStackKey(pg)] = ids
		}
	}

	profRank := make(map[int64]int, len(st.orderedProfiles))
	groupRank := make(map[string]int, len(allGroups))
	groupWorking := make(map[string]bool, len(allGroups))
	refRank := func(ref string, ownerGroupID int64) (rank int, grounded bool, working bool) {
		ref = strings.TrimSpace(ref)
		if ref == "" || strings.EqualFold(ref, "direct") {
			return 0, true, true
		}
		if strings.EqualFold(ref, "block") || strings.EqualFold(ref, "reject") {
			return 0, true, false
		}
		if pid, ok := parseNodeRefOrTag(ref); ok {
			if _, exists := st.profilesByID[pid]; exists {
				if r := profRank[pid]; r > 0 {
					return r, true, true
				}
			}
			return 0, false, false
		}
		gTag := ref
		if parsed, isPg := parsePolicyGroupRef(ref); isPg {
			gTag = parsed
		}
		if pg, _, found := st.lookupPolicyGroup(gTag, ownerGroupID); found {
			gk := pgStackKey(pg)
			if r := groupRank[gk]; r > 0 {
				return r, true, groupWorking[gk]
			}
		}
		return 0, false, false
	}

	evalGroupExplicit := func(pg PolicyGroupInput) (hasWorkingExplicit bool, expMax int, explicitOK bool) {
		explicitOK = true
		for _, rawRef := range pg.MemberRefs {
			ref := strings.TrimSpace(rawRef)
			if ref == "" {
				continue
			}
			if pid, isNode := parseNodeRefOrTag(ref); isNode {
				if p, exists := st.profilesByID[pid]; !exists || isCustomProtocol(p) {
					continue
				}
			} else if !strings.EqualFold(ref, "direct") && !strings.EqualFold(ref, "block") && !strings.EqualFold(ref, "reject") {
				gTag := ref
				if parsed, isPg := parsePolicyGroupRef(ref); isPg {
					gTag = parsed
				}
				if _, _, exists := st.lookupPolicyGroup(gTag, pg.OriginGroupID); !exists {
					continue
				}
			}
			r, grounded, working := refRank(ref, pg.OriginGroupID)
			if !grounded {
				return false, 0, false
			}
			if working {
				hasWorkingExplicit = true
			}
			if r > expMax {
				expMax = r
			}
		}
		return hasWorkingExplicit, expMax, true
	}

	maxIter := len(st.orderedProfiles) + len(allGroups) + 2
	for outer := 0; outer < maxIter; outer++ {
		for iter := 0; iter < maxIter; iter++ {
			changed := false
			for _, p := range st.orderedProfiles {
				if profRank[p.ID] > 0 || isCustomProtocol(p) {
					continue
				}
				maxDep := 0
				ok := true
				if effectiveProtocol(p) == "CHAIN" {
					hops := compactStrings(p.Config.ChainHops)
					if len(hops) == 0 {
						ok = false
					} else {
						for _, hopRef := range hops {
							r, grounded, _ := refRank(hopRef, p.GroupID)
							if !grounded {
								ok = false
								break
							}
							if r > maxDep {
								maxDep = r
							}
						}
					}
				}
				if ok {
					if detour := strings.TrimSpace(p.Config.DetourRef); detour != "" {
						r, grounded, _ := refRank(detour, p.GroupID)
						if !grounded {
							ok = false
						} else if r > maxDep {
							maxDep = r
						}
					}
				}
				if ok {
					profRank[p.ID] = maxDep + 1
					changed = true
				}
			}
			for _, pg := range allGroups {
				gk := pgStackKey(pg)
				if groupRank[gk] > 0 {
					continue
				}
				hasWorkingExplicit, expMax, explicitOK := evalGroupExplicit(pg)
				if !explicitOK {
					continue
				}
				cands := rawDynamic[gk]
				if len(cands) == 0 {
					// Compilable immediately (even if empty/block-only), but only marks working=true
					// when it actually has a non-block explicit exit.
					groupRank[gk] = expMax + 1
					groupWorking[gk] = hasWorkingExplicit
					changed = true
					continue
				}
				bestDyn := 0
				for _, pid := range cands {
					if r := profRank[pid]; r > 0 && (bestDyn == 0 || r < bestDyn) {
						bestDyn = r
					}
				}
				if bestDyn > 0 {
					base := expMax
					if bestDyn > base {
						base = bestDyn
					}
					groupRank[gk] = base + 1
					groupWorking[gk] = true
					changed = true
				} else if hasWorkingExplicit {
					groupRank[gk] = expMax + 1
					groupWorking[gk] = true
					changed = true
				}
			}
			if !changed {
				break
			}
		}
		// Settle any remaining dynamic group whose explicit members are all grounded but none
		// of its dynamic candidates could ground (e.g. self-cyclic dead optional subgroup).
		settledDead := false
		for _, pg := range allGroups {
			gk := pgStackKey(pg)
			if groupRank[gk] > 0 {
				continue
			}
			hasWorkingExplicit, expMax, explicitOK := evalGroupExplicit(pg)
			if explicitOK {
				groupRank[gk] = expMax + 1
				groupWorking[gk] = hasWorkingExplicit
				settledDead = true
			}
		}
		if !settledDead {
			break
		}
	}

	for _, pg := range allGroups {
		gk := pgStackKey(pg)
		gr := groupRank[gk]
		if gr <= 0 || len(rawDynamic[gk]) == 0 {
			continue
		}
		var foundation []int64
		for _, pid := range rawDynamic[gk] {
			if pr := profRank[pid]; pr > 0 && pr < gr {
				foundation = append(foundation, pid)
			}
		}
		if len(foundation) > 0 {
			st.groundedDynamic[gk] = foundation
		}
	}
}

func pgStackKey(pg PolicyGroupInput) string {
	if pg.OriginGroupID > 0 {
		return fmt.Sprintf("pg:%d:%s", pg.OriginGroupID, pg.Tag)
	}
	return "pg:" + pg.Tag
}

// lookupPolicyGroup resolves gTag within ownerGroupID's subscription scope, falling back
// to global user policy groups (OriginGroupID == 0), and only falling back to ActiveGroupID
// when ownerGroupID owns no private policy groups of its own (e.g. manual/NODES_ONLY groups).
func (st *compilerState) lookupPolicyGroup(gTag string, ownerGroupID int64) (pg PolicyGroupInput, isActiveMultiGroup bool, found bool) {
	ownerHasPrivateGroups := ownerGroupID > 0 && len(st.groupsByOrigin[ownerGroupID]) > 0
	if ownerHasPrivateGroups {
		if g, ok := st.groupsByOrigin[ownerGroupID][gTag]; ok {
			pg, found = g, true
		}
	}
	if !found {
		if bucket := st.groupsByOrigin[0]; len(bucket) > 0 {
			if g, ok := bucket[gTag]; ok {
				pg, found = g, true
			}
		}
	}
	if !found && !ownerHasPrivateGroups && st.req.ActiveGroupID > 0 {
		if bucket := st.groupsByOrigin[st.req.ActiveGroupID]; len(bucket) > 0 {
			if g, ok := bucket[gTag]; ok {
				pg, found = g, true
			}
		}
	}
	if found && st.req.PolicyGroupsEnabled {
		if activePG, ok := st.groupsByTag[gTag]; ok && activePG.OriginGroupID == pg.OriginGroupID {
			isActiveMultiGroup = true
		}
	}
	return pg, isActiveMultiGroup, found
}

// checkProfileCycleWithStack verifies whether p transitively depends on any node or policy
// group currently on stack, regardless of whether p's outbound was already emitted earlier.
func (st *compilerState) checkProfileCycleWithStack(p ProfileInput, stack []string) (string, bool) {
	if len(stack) == 0 {
		return "", false
	}
	stackSet := make(map[string]bool, len(stack))
	for _, entry := range stack {
		if strings.HasPrefix(entry, "node:") {
			if idx := strings.IndexByte(entry, '('); idx > 0 {
				stackSet[entry[:idx]] = true
			} else {
				stackSet[entry] = true
			}
		} else {
			stackSet[entry] = true
		}
	}
	visited := make(map[string]bool)
	var walkProfile func(cur ProfileInput) string
	var walkRef func(ref string, ownerGroupID int64) string

	walkRef = func(ref string, ownerGroupID int64) string {
		ref = strings.TrimSpace(ref)
		if ref == "" || strings.EqualFold(ref, "direct") || strings.EqualFold(ref, "block") || strings.EqualFold(ref, "reject") {
			return ""
		}
		if pid, ok := parseNodeRefOrTag(ref); ok {
			if nextP, exists := st.profilesByID[pid]; exists {
				return walkProfile(nextP)
			}
			return ""
		}
		gTag := ref
		if parsed, isPg := parsePolicyGroupRef(ref); isPg {
			gTag = parsed
		}
		if pg, _, found := st.lookupPolicyGroup(gTag, ownerGroupID); found {
			gk := pgStackKey(pg)
			if stackSet[gk] {
				return gk
			}
			if visited[gk] {
				return ""
			}
			visited[gk] = true
			if emittedMembers, alreadyCompiled := st.compiledGroupMembers[gk]; alreadyCompiled {
				for _, mTag := range emittedMembers {
					if hit := walkRef(mTag, pg.OriginGroupID); hit != "" {
						return hit
					}
				}
				return ""
			}
			for _, mRef := range pg.MemberRefs {
				if hit := walkRef(mRef, pg.OriginGroupID); hit != "" {
					return hit
				}
			}
			if pg.IncludeAllNodes || len(pg.SourceGroupIds) > 0 {
				st.ensureGroundedDynamic()
				for _, pid := range st.groundedDynamic[gk] {
					if cand, exists := st.profilesByID[pid]; exists {
						if hit := walkProfile(cand); hit != "" {
							return hit
						}
					}
				}
			}
		}
		return ""
	}

	walkProfile = func(cur ProfileInput) string {
		nid := fmt.Sprintf("node:%d", cur.ID)
		if stackSet[nid] {
			return nid
		}
		if visited[nid] {
			return ""
		}
		visited[nid] = true
		if effectiveProtocol(cur) == "CHAIN" {
			for _, hopRef := range compactStrings(cur.Config.ChainHops) {
				if hit := walkRef(hopRef, cur.GroupID); hit != "" {
					return hit
				}
			}
		}
		if detour := strings.TrimSpace(cur.Config.DetourRef); detour != "" {
			if hit := walkRef(detour, cur.GroupID); hit != "" {
				return hit
			}
		}
		return ""
	}

	if hit := walkProfile(p); hit != "" {
		return fmt.Sprintf("node:%d(%s) -> %s", p.ID, p.Name, hit), true
	}
	return "", false
}

func (st *compilerState) compilePolicyGroup(
	pg PolicyGroupInput,
	stack []string,
	compiled map[string]map[string]any,
	order *[]string,
) error {
	key := pgStackKey(pg)
	if idx := indexOf(stack, key); idx >= 0 {
		cycle := append(append([]string{}, stack[idx:]...), key)
		return fmt.Errorf("policy group cycle detected: %s", strings.Join(cycle, " -> "))
	}
	if _, already := compiled[pg.Tag]; already {
		return nil
	}
	nextStack := append(append([]string{}, stack...), key)

	memberTags := make([]string, 0)
	seenMember := make(map[string]bool)
	addMember := func(tag string) {
		if tag == "" || tag == pg.Tag || seenMember[tag] {
			return
		}
		seenMember[tag] = true
		memberTags = append(memberTags, tag)
	}

	// Omit only incompatible leaf candidates. Explicit routing, chain and
	// selection dependencies must fail instead of changing their destination.
	skipped := false
	addProfile := func(p ProfileInput) error {
		if err := CompatibilityError(p.Config); err != nil {
			if selected, ok := parseNodeRefOrTag(pg.Selected); ok && selected == p.ID {
				return fmt.Errorf("selected node %d: %w", p.ID, err)
			}
			skipped = true
			st.warnings = append(st.warnings, fmt.Sprintf("group %q skipped node %d: %v", pg.Tag, p.ID, err))
			return nil
		}
		tag, err := st.compileProfileCanonical(p, nextStack)
		if err != nil {
			return err
		}
		addMember(tag)
		return nil
	}

	// 1. Explicit ordered MemberRefs
	for _, ref := range pg.MemberRefs {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		low := strings.ToLower(ref)
		switch low {
		case "direct":
			addMember("direct")
		case "block", "reject":
			st.needsBlock = true
			addMember("block")
		default:
			if subTag, isPg := parsePolicyGroupRef(ref); isPg {
				if sub, ok := st.groupsByTag[subTag]; ok {
					if err := st.compilePolicyGroup(sub, nextStack, compiled, order); err != nil {
						return err
					}
					addMember(sub.Tag)
				}
			} else if sub, ok := st.groupsByTag[ref]; ok {
				if err := st.compilePolicyGroup(sub, nextStack, compiled, order); err != nil {
					return err
				}
				addMember(sub.Tag)
			} else if pid, isNode := parseNodeRef(ref); isNode {
				if p, ok := st.profilesByID[pid]; ok && !isCustomProtocol(p) {
					if err := addProfile(p); err != nil {
						return err
					}
				}
			}
		}
	}

	// 2. Dynamic members are eligible only when they cannot create a cycle.
	ids, err := st.dynamicProfileIDs(pg)
	if err != nil {
		return err
	}
	for _, id := range ids {
		p := st.profilesByID[id]
		if err := addProfile(p); err != nil {
			if strings.Contains(err.Error(), "cycle detected") {
				st.warnings = append(st.warnings, fmt.Sprintf("skipped %q from group %q to avoid cycle", p.Name, pg.Tag))
				continue
			}
			return err
		}
	}

	// 3. Ensure group is never empty (sing-box rejects empty outbounds).
	// Scoped subscription groups or explicitly filtered groups MUST fail closed to "block"
	// rather than silently substituting an unrelated ActiveProfileID or leaking via "direct".
	if len(memberTags) == 0 {
		hasPositiveSource := false
		for _, gid := range pg.SourceGroupIds {
			if gid > 0 {
				hasPositiveSource = true
				break
			}
		}
		_, selectedNode := parseNodeRefOrTag(pg.Selected)
		isScopedOrFiltered := selectedNode || skipped || pg.OriginGroupID > 0 ||
			hasPositiveSource ||
			strings.TrimSpace(pg.IncludeRegex) != "" ||
			(strings.TrimSpace(pg.ExcludeRegex) != "" && pg.ExcludeRegex != DefaultInfoExcludeRegex)
		if isScopedOrFiltered {
			st.needsBlock = true
			addMember("block")
			st.warnings = append(st.warnings, fmt.Sprintf("group %q had no matching nodes, defaulted to block", pg.Tag))
		} else {
			if active, ok := st.profilesByID[st.req.ActiveProfileID]; ok && !isCustomProtocol(active) {
				if tag, err := st.compileProfileCanonical(active, nextStack); err == nil {
					addMember(tag)
				}
			}
			if len(memberTags) == 0 {
				addMember("direct")
				st.warnings = append(st.warnings, fmt.Sprintf("group %q had no matching nodes, defaulted to direct", pg.Tag))
			}
		}
	}

	gType := strings.ToLower(strings.TrimSpace(pg.Type))
	switch gType {
	case GroupTypeURLTest:
		interval := pg.IntervalSec
		if interval <= 0 {
			interval = 600
		}
		idle := pg.IdleTimeoutSec
		if idle <= 0 {
			idle = 1800
		}
		if interval > idle {
			idle = interval * 3
		}
		tol := pg.ToleranceMs
		if tol <= 0 {
			tol = 50
		}
		probeURL := strings.TrimSpace(pg.URL)
		if probeURL == "" {
			probeURL = strings.TrimSpace(st.req.DefaultUrlTestUrl)
		}
		obj := map[string]any{
			"type":         GroupTypeURLTest,
			"tag":          pg.Tag,
			"outbounds":    memberTags,
			"interval":     fmt.Sprintf("%ds", interval),
			"tolerance":    tol,
			"idle_timeout": fmt.Sprintf("%ds", idle),
		}
		if probeURL != "" {
			obj["url"] = probeURL
		}
		if pg.InterruptExistConnections {
			obj["interrupt_exist_connections"] = true
		}
		compiled[pg.Tag] = obj

	case GroupTypeFallback:
		interval := pg.IntervalSec
		if interval <= 0 {
			interval = 600
		}
		idle := pg.IdleTimeoutSec
		if idle <= 0 {
			idle = 1800
		}
		if interval > idle {
			idle = interval * 3
		}
		probeURL := strings.TrimSpace(pg.URL)
		if probeURL == "" {
			probeURL = strings.TrimSpace(st.req.DefaultUrlTestUrl)
		}
		obj := map[string]any{
			"type":         GroupTypeFallback,
			"tag":          pg.Tag,
			"outbounds":    memberTags,
			"interval":     fmt.Sprintf("%ds", interval),
			"idle_timeout": fmt.Sprintf("%ds", idle),
		}
		if probeURL != "" {
			obj["url"] = probeURL
		}
		if pg.InterruptExistConnections {
			obj["interrupt_exist_connections"] = true
		}
		compiled[pg.Tag] = obj

	default: // selector
		defaultTag := st.resolveRefToTag(pg.Selected, memberTags)
		if _, wasNodeRef := parseNodeRefOrTag(pg.Selected); defaultTag == "" && wasNodeRef {
			defaultTag = st.pickFallbackProxyMember(pg, memberTags)
			if defaultTag == "" {
				// An empty default selects the first member, which may be direct.
				// Keep the saved node reference so a later refresh can restore it.
				st.needsBlock = true
				addMember("block")
				defaultTag = "block"
				st.warnings = append(st.warnings, fmt.Sprintf("group %q lost its selected node and has no replacement, defaulted to block", pg.Tag))
			}
		}
		obj := map[string]any{
			"type":      GroupTypeSelector,
			"tag":       pg.Tag,
			"outbounds": memberTags,
		}
		if defaultTag != "" {
			obj["default"] = defaultTag
			st.desiredSelect[pg.Tag] = defaultTag
		}
		if pg.InterruptExistConnections {
			obj["interrupt_exist_connections"] = true
		}
		compiled[pg.Tag] = obj
	}

	st.emittedTags[pg.Tag] = true
	st.compiledGroupMembers[key] = append([]string(nil), memberTags...)
	*order = append(*order, pg.Tag)
	return nil
}

// Prefer a leaf. Only substitute a nested group when every path inside it
// remains a proxy in this subscription. Children have already been compiled.
func (st *compilerState) pickFallbackProxyMember(pg PolicyGroupInput, allowed []string) string {
	if active := NodeTag(st.req.ActiveProfileID); st.req.ActiveProfileID > 0 && slices.Contains(allowed, active) {
		return active
	}
	for _, tag := range allowed {
		if _, ok := ParseProfileIDFromTag(tag); ok {
			return tag
		}
	}
	scope := pg.OriginGroupID
	if scope == 0 {
		scope = st.req.ActiveGroupID
	}
	if scope == 0 {
		scope = st.profilesByID[st.req.ActiveProfileID].GroupID
	}
	pure := map[string]bool{}
	var isProxy func(string) bool
	isProxy = func(tag string) bool {
		if id, ok := ParseProfileIDFromTag(tag); ok {
			p, exists := st.profilesByID[id]
			return exists && p.GroupID == scope
		}
		if ok, checked := pure[tag]; checked {
			return ok
		}
		sub, exists := st.groupsByTag[tag]
		if !exists || sub.OriginGroupID != pg.OriginGroupID {
			return false
		}
		children := st.compiledGroupMembers[pgStackKey(sub)]
		pure[tag] = false
		for _, child := range children {
			if !isProxy(child) {
				return false
			}
		}
		pure[tag] = len(children) > 0
		return pure[tag]
	}
	for _, tag := range allowed {
		if isProxy(tag) {
			return tag
		}
	}
	return ""
}

func (st *compilerState) resolveRefToTag(ref string, allowed []string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	candidate := ref
	if strings.EqualFold(ref, "direct") {
		candidate = "direct"
	} else if strings.EqualFold(ref, "block") || strings.EqualFold(ref, "reject") {
		candidate = "block"
	} else if gTag, isPg := parsePolicyGroupRef(ref); isPg {
		candidate = gTag
	} else if pid, isNode := parseNodeRef(ref); isNode {
		candidate = NodeTag(pid)
	}
	for _, a := range allowed {
		if a == candidate {
			return candidate
		}
	}
	return ""
}

func (st *compilerState) compileProfileCanonical(p ProfileInput, stack []string) (string, error) {
	if cycleDesc, hasCycle := st.checkProfileCycleWithStack(p, stack); hasCycle {
		return "", fmt.Errorf("proxy cycle detected: %s", cycleDesc)
	}
	tag := NodeTag(p.ID)
	if st.emittedTags[tag] {
		return tag, nil
	}
	if err := st.compileProfileAsTag(p, tag, "", stack); err != nil {
		return "", err
	}
	return tag, nil
}

// compileProfileAsTag emits profile p under exact sing-box tag outTag.
// If overrideDetourTag is non-empty, it wraps p's upstream dialer with overrideDetourTag
// (used when p appears as hop[i>0] inside a multi-hop CHAIN).
func (st *compilerState) compileProfileAsTag(
	p ProfileInput,
	outTag string,
	overrideDetourTag string,
	stack []string,
) error {
	nodeKey := fmt.Sprintf("node:%d(%s)", p.ID, p.Name)
	idKey := fmt.Sprintf("node:%d", p.ID)
	for i, s := range stack {
		if s == idKey || strings.HasPrefix(s, idKey+"(") {
			cycle := append(append([]string{}, stack[i:]...), nodeKey)
			return fmt.Errorf("proxy chain cycle detected: %s", strings.Join(cycle, " -> "))
		}
	}
	if st.emittedTags[outTag] {
		return nil
	}
	nextStack := append(append([]string{}, stack...), nodeKey)

	proto := effectiveProtocol(p)
	if err := CompatibilityError(p.Config); err != nil {
		return fmt.Errorf("node %d: %w", p.ID, err)
	}
	if proto == "CHAIN" {
		hops := compactStrings(p.Config.ChainHops)
		if len(hops) == 0 {
			return fmt.Errorf("chain profile %q has no hops", p.Name)
		}
		prevTag := overrideDetourTag
		for i, hopRef := range hops {
			isLast := i == len(hops)-1
			if isLast {
				if err := st.compileHopRef(hopRef, outTag, prevTag, nextStack); err != nil {
					return fmt.Errorf("chain %q hop %d: %w", p.Name, i+1, err)
				}
				st.tagToProfileID[outTag] = p.ID
				return nil
			}
			// Entry hop with no overrideDetourTag can reuse its canonical outbound directly!
			if prevTag == "" {
				reusedTag, err := st.resolveOrCompileDetourRef(hopRef, p.GroupID, nextStack)
				if err != nil {
					return fmt.Errorf("chain %q hop %d: %w", p.Name, i+1, err)
				}
				prevTag = reusedTag
				continue
			}
			// Intermediate hop with a predecessor needs a cloned tag to avoid detour collisions
			// when multiple chains share the same middle node with different entry hops.
			st.cloneCounter++
			cloneTag := fmt.Sprintf("ch_%d_h%d_%d", p.ID, i, st.cloneCounter)
			if err := st.compileHopRef(hopRef, cloneTag, prevTag, nextStack); err != nil {
				return fmt.Errorf("chain %q hop %d: %w", p.Name, i+1, err)
			}
			prevTag = cloneTag
		}
		return nil
	}

	if proto == "CUSTOM" {
		return fmt.Errorf("custom raw JSON profile %q cannot be embedded inside a chain or policy group", p.Name)
	}

	// Determine effective detour: explicit chain predecessor wins over per-node detourRef;
	// if both exist, attach the chain predecessor underneath the node's own detour!
	detourTag := overrideDetourTag
	if nodeDetour := strings.TrimSpace(p.Config.DetourRef); nodeDetour != "" {
		if overrideDetourTag == "" {
			resolved, err := st.resolveOrCompileDetourRef(nodeDetour, p.GroupID, nextStack)
			if err != nil {
				return fmt.Errorf("profile %q detour: %w", p.Name, err)
			}
			detourTag = resolved
		} else {
			st.cloneCounter++
			cloneTag := fmt.Sprintf("dt_%d_%d", p.ID, st.cloneCounter)
			if err := st.compileHopRef(nodeDetour, cloneTag, overrideDetourTag, nextStack); err != nil {
				return fmt.Errorf("profile %q detour: %w", p.Name, err)
			}
			detourTag = cloneTag
		}
	}

	dnsTag := st.registerNodeDns(p.Config)
	if proto == "WIREGUARD" || proto == "OPENVPN" || proto == "OPENCONNECT" {
		var ep map[string]any
		if proto == "WIREGUARD" {
			ep = BuildWireGuardEndpoint(p.Config, outTag, detourTag)
		} else if proto == "OPENCONNECT" {
			ep = BuildOpenConnectEndpoint(p.Config, outTag, detourTag)
		} else {
			ep = BuildOpenVPNEndpoint(p.Config, outTag, detourTag)
		}
		if dnsTag != "" && detourTag == "" {
			if st.req.ServerDomainStrategy != "" {
				ep["domain_resolver"] = map[string]any{
					"server":   dnsTag,
					"strategy": st.req.ServerDomainStrategy,
				}
			} else {
				ep["domain_resolver"] = dnsTag
			}
		}
		st.endpoints = append(st.endpoints, ep)
	} else {
		if proto == "VLESS" {
			enc := strings.TrimSpace(p.Config.VlessEncryption)
			isXhttp := strings.EqualFold(strings.TrimSpace(p.Config.Transport), "xhttp") ||
				strings.EqualFold(strings.TrimSpace(p.Config.Transport), "splithttp")
			if enc != "" && enc != "none" && !isXhttp && strings.TrimSpace(p.Config.Flow) != "" {
				st.warnings = append(st.warnings, fmt.Sprintf("node %q: VLESS Encryption + XTLS Vision is unsupported; ignored flow %q (servers requiring Vision will reject the connection)", p.Name, p.Config.Flow))
			}
		}
		ob := BuildProxyOutbound(p.Config, ProxyProtocol(proto), outTag, dnsTag, st.req.ServerDomainStrategy, detourTag)
		st.outbounds = append(st.outbounds, ob)
	}
	st.emittedTags[outTag] = true
	if overrideDetourTag == "" {
		st.tagToProfileID[outTag] = p.ID
	}
	return nil
}

func (st *compilerState) compileHopRef(hopRef, outTag, prevDetourTag string, stack []string) error {
	hopRef = strings.TrimSpace(hopRef)
	if pid, ok := parseNodeRef(hopRef); ok {
		p, exists := st.profilesByID[pid]
		if !exists {
			return fmt.Errorf("referenced node %d not found", pid)
		}
		return st.compileProfileAsTag(p, outTag, prevDetourTag, stack)
	}
	// Policy group can be used as entry hop (prevDetourTag == ""); as a landing/middle hop it cannot accept detour.
	if gTag, isPg := parsePolicyGroupRef(hopRef); isPg {
		if prevDetourTag != "" {
			return fmt.Errorf("policy group %q can only be used as the first (entry) hop of a chain", gTag)
		}
		return fmt.Errorf("policy group %q cannot be the final exit hop of a chain", gTag)
	}
	return fmt.Errorf("invalid hop reference %q", hopRef)
}

func (st *compilerState) resolveOrCompileDetourRef(ref string, ownerGroupID int64, stack []string) (string, error) {
	ref = strings.TrimSpace(ref)
	if strings.EqualFold(ref, "direct") {
		return "direct", nil
	}
	if pid, ok := parseNodeRef(ref); ok {
		p, exists := st.profilesByID[pid]
		if !exists {
			return "", fmt.Errorf("referenced node %d not found", pid)
		}
		return st.compileProfileCanonical(p, stack)
	}
	gTag := ref
	if parsed, isPg := parsePolicyGroupRef(ref); isPg {
		gTag = parsed
	}
	if pg, isActiveMulti, found := st.lookupPolicyGroup(gTag, ownerGroupID); found {
		if !isActiveMulti {
			// Single-node, standalone URLTest, or cross-subscription detour fallback:
			// resolve pg in its own subscription scope to its validated concrete entry node.
			return st.compileGroupFallbackNode(pg, stack)
		}
		key := pgStackKey(pg)
		if idx := indexOf(stack, key); idx >= 0 {
			cycle := append(append([]string{}, stack[idx:]...), key)
			return "", fmt.Errorf("proxy cycle detected via group: %s", strings.Join(cycle, " -> "))
		}
		return pg.Tag, nil
	}
	return "", fmt.Errorf("detour target %q not found", ref)
}

func (st *compilerState) fallbackError() error {
	if st.fallbackVisits > 65536 {
		return fmt.Errorf("policy group fallback traversal limit exceeded")
	}
	if st.ctx != nil {
		return st.ctx.Err()
	}
	return nil
}

// compileGroupFallbackNode resolves a policy group entry hop to its selected (or first) leaf profile
// when compiling outside multi-group mode (e.g. single-node connection, standalone URLTest, or
// cross-subscription routing rule/chain detour). A lost node still requires a proxy entry hop.
func (st *compilerState) compileGroupFallbackNode(pg PolicyGroupInput, stack []string) (string, error) {
	// Failed alternatives can share subgroups, but their eligibility changes
	// with the current ancestors. Bound traversal per compilation, not globally.
	st.fallbackVisits++
	if err := st.fallbackError(); err != nil {
		return "", err
	}
	key := pgStackKey(pg)
	if idx := indexOf(stack, key); idx >= 0 {
		cycle := append(append([]string{}, stack[idx:]...), key)
		return "", fmt.Errorf("proxy cycle detected via group: %s", strings.Join(cycle, " -> "))
	}
	nextStack := append(append([]string{}, stack...), key)

	// 1. Validate before considering any explicit fallbacks.
	ids, err := st.dynamicProfileIDs(pg)
	if err != nil {
		return "", err
	}

	// 2. Compute the group's current effective explicit & dynamic candidate sets.
	validExplicit := make(map[string]bool, len(pg.MemberRefs))
	explicitCandidates := make([]string, 0, len(pg.MemberRefs))
	for _, rawRef := range pg.MemberRefs {
		ref := strings.TrimSpace(rawRef)
		if ref == "" || strings.EqualFold(ref, "block") || strings.EqualFold(ref, "reject") {
			continue
		}
		if strings.EqualFold(ref, "direct") {
			if !validExplicit["direct"] {
				validExplicit["direct"] = true
				explicitCandidates = append(explicitCandidates, "direct")
			}
			continue
		}
		if pid, ok := parseNodeRef(ref); ok {
			if p, exists := st.profilesByID[pid]; exists && !isCustomProtocol(p) {
				norm := fmt.Sprintf("node:%d", pid)
				if !validExplicit[norm] {
					validExplicit[norm] = true
					explicitCandidates = append(explicitCandidates, norm)
				}
			}
			continue
		}
		subTag := ref
		if parsed, isPg := parsePolicyGroupRef(ref); isPg {
			subTag = parsed
		}
		if _, _, found := st.lookupPolicyGroup(subTag, pg.OriginGroupID); found {
			norm := "pg:" + subTag
			if !validExplicit[norm] {
				validExplicit[norm] = true
				explicitCandidates = append(explicitCandidates, norm)
			}
		}
	}

	validDynamic := make(map[int64]bool, len(ids))
	for _, id := range ids {
		if _, cycle := st.checkProfileCycleWithStack(st.profilesByID[id], nextStack); !cycle {
			validDynamic[id] = true
		}
	}

	// 3. Honor pg.Selected ONLY if it still belongs to pg's current effective member set.
	tried := ""
	if sel := strings.TrimSpace(pg.Selected); sel != "" {
		switch {
		case strings.EqualFold(sel, "direct"):
			if validExplicit["direct"] {
				return "direct", nil
			}
		default:
			if pid, ok := parseNodeRefOrTag(sel); ok {
				norm := fmt.Sprintf("node:%d", pid)
				if validExplicit[norm] || validDynamic[pid] {
					if err := CompatibilityError(st.profilesByID[pid].Config); err != nil {
						return "", fmt.Errorf("selected node %d: %w", pid, err)
					}
					tried = norm
					if tag, err := st.resolveOrCompileDetourRef(norm, pg.OriginGroupID, nextStack); err == nil {
						return tag, nil
					}
				}
			} else {
				subTag := sel
				if parsed, isPg := parsePolicyGroupRef(sel); isPg {
					subTag = parsed
				}
				norm := "pg:" + subTag
				if validExplicit[norm] {
					tried = norm
					if tag, err := st.resolveOrCompileDetourRef(norm, pg.OriginGroupID, nextStack); err == nil {
						return tag, nil
					}
				}
			}
		}
	}

	// A direct detour omits the entry hop entirely. Only a concrete node can
	// replace a saved node when this group has no live selector.
	_, selectedNode := parseNodeRefOrTag(pg.Selected)
	for _, ref := range explicitCandidates {
		if err := st.fallbackError(); err != nil {
			return "", err
		}
		if ref == tried {
			continue
		}
		tag, err := st.resolveOrCompileDetourRef(ref, pg.OriginGroupID, nextStack)
		if err != nil {
			continue
		}
		if _, isNode := ParseProfileIDFromTag(tag); selectedNode && !isNode {
			continue
		}
		return tag, nil
	}
	for _, id := range ids {
		if err := st.fallbackError(); err != nil {
			return "", err
		}
		if !validDynamic[id] || tried != "" && tried == fmt.Sprintf("node:%d", id) {
			continue
		}
		p := st.profilesByID[id]
		if CompatibilityError(p.Config) != nil {
			continue
		}
		tag, err := st.compileProfileCanonical(p, nextStack)
		if err != nil {
			if strings.Contains(err.Error(), "cycle detected") || strings.Contains(err.Error(), "has no available entry node") {
				continue
			}
			return "", err
		}
		return tag, nil
	}
	if err := st.fallbackError(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("policy group %q has no available entry node", pg.Tag)
}

// NodeDNSResolvers preserves the legacy primary address. Only explicitly listed
// DoH alternatives may receive a node lookup, never a plaintext fallback.
func NodeDNSResolvers(primary string, backups []string) []string {
	primary = strings.TrimSpace(primary)
	if primary == "" {
		return nil
	}
	isDoH := func(addr string) bool {
		lower := strings.ToLower(addr)
		return strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "h3://")
	}
	servers := []string{primary}
	if !isDoH(primary) {
		return servers
	}
	for _, raw := range backups {
		addr := strings.TrimSpace(raw)
		if isDoH(addr) && !slices.Contains(servers, addr) {
			servers = append(servers, addr)
			if len(servers) >= 8 {
				break
			}
		}
	}
	return servers
}

// An endpoint can share the compiled graph with other hops and rule targets.
// Only its own DNS settings may replace the default direct resolver.
func (st *compilerState) endpointResolver(p ProfileInput) string {
	if isEndpointProtocol(p) {
		if tag := st.registerNodeDns(p.Config); tag != "" {
			return tag
		}
	}
	return "dns-direct"
}

func (st *compilerState) registerNodeDns(c ProxyConfig) string {
	servers := NodeDNSResolvers(c.ServerDns, c.ServerDnsFallbacks)
	if len(servers) == 0 || isIpLiteral(c.Server) {
		return ""
	}
	dnsAddr := strings.Join(servers, "\x00")
	if existing, ok := st.dnsByAddr[dnsAddr]; ok {
		return existing
	}
	tag := "dns-node"
	if len(st.dnsByAddr) > 0 {
		tag = fmt.Sprintf("dns-node-%d", len(st.dnsByAddr)+1)
	}
	st.dnsByAddr[dnsAddr] = tag
	st.nodeDnsServers[tag] = servers
	return tag
}

// WireGuardPeer stores additional peers in sing-box field order. The first
// peer uses the existing editable server and key fields, without a second
// copy that could override edits or become stale after a subscription refresh.
type WireGuardPeer struct {
	Address             string   `json:"address"`
	Port                int      `json:"port"`
	PublicKey           string   `json:"public_key"`
	PreSharedKey        string   `json:"pre_shared_key,omitempty"`
	AllowedIPs          []string `json:"allowed_ips"`
	PersistentKeepalive uint16   `json:"persistent_keepalive_interval,omitempty"`
	Reserved            []int    `json:"reserved,omitempty"`
}

func (p WireGuardPeer) endpointFields() map[string]any {
	peer := map[string]any{
		"address":     p.Address,
		"port":        p.Port,
		"public_key":  p.PublicKey,
		"allowed_ips": p.AllowedIPs,
	}
	if p.PreSharedKey != "" {
		peer["pre_shared_key"] = p.PreSharedKey
	}
	if len(p.Reserved) > 0 {
		peer["reserved"] = p.Reserved
	}
	if p.PersistentKeepalive > 0 {
		peer["persistent_keepalive_interval"] = p.PersistentKeepalive
	}
	return peer
}

// BuildWireGuardEndpoint constructs a sing-box v1.13+ WireGuard endpoint object with optional detour.
func BuildWireGuardEndpoint(c ProxyConfig, tag, detourTag string) map[string]any {
	addrs := c.WgLocalAddresses
	if len(addrs) == 0 {
		addrs = []string{"10.0.0.2/32"}
	}
	first := WireGuardPeer{
		Address: c.Server, Port: c.ServerPort,
		PublicKey: c.WgPeerPublicKey, PreSharedKey: c.WgPreSharedKey,
		AllowedIPs: c.WgAllowedIPs, Reserved: c.WgReserved,
		PersistentKeepalive: c.WgPersistentKeepalive,
	}
	// Legacy and manually created single-peer profiles have no allowlist.
	// Never synthesize default routes for any member of a multi-peer tunnel.
	if len(first.AllowedIPs) == 0 && len(c.WgAdditionalPeers) == 0 {
		first.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	peers := []any{first.endpointFields()}
	for _, peer := range c.WgAdditionalPeers {
		peers = append(peers, peer.endpointFields())
	}
	ep := map[string]any{
		"type":        "wireguard",
		"tag":         tag,
		"mtu":         clampInt(c.WgMtu, 1280, 1500),
		"address":     addrs,
		"private_key": c.WgPrivateKey,
		"peers":       peers,
	}
	if len(c.WgAmnezia) > 0 {
		ep["type"] = "amneziawg"
		ep["amnezia"] = c.WgAmnezia
	}
	if detourTag != "" && !strings.EqualFold(detourTag, "direct") {
		ep["detour"] = detourTag
	}
	return ep
}

// BuildOpenConnectEndpoint uses the userspace stack and keeps the gateway path for group login.
func BuildOpenConnectEndpoint(c ProxyConfig, tag, detourTag string) map[string]any {
	gateway := "https://" + net.JoinHostPort(c.Server, strconv.Itoa(c.ServerPort))
	if c.OcPath != "" {
		gateway += "/" + strings.TrimLeft(c.OcPath, "/")
	}
	ep := map[string]any{
		"type":       "openconnect",
		"tag":        tag,
		"server":     gateway,
		"flavor":     c.OcFlavor,
		"username":   c.Username,
		"password":   c.Password,
		"auth_group": c.OcAuthGroup,
		"cookie":     c.OcCookie,
		"no_udp":     c.OcNoUdp,
	}
	if detourTag != "" && !strings.EqualFold(detourTag, "direct") {
		ep["detour"] = detourTag
	}
	tls := map[string]any{"insecure": c.AllowInsecure, "server_name": c.Sni}
	for key, value := range map[string]string{
		"peer_fingerprint":      c.OcFingerprint,
		"certificate_authority": c.OcCa,
		"client_certificate":    c.OcCertificate,
		"client_key":            c.OcKey,
	} {
		if value != "" {
			tls[key] = value
		}
	}
	ep["tls"] = tls
	return ep
}

// BuildOpenVPNEndpoint constructs a sing-box v1.14+ openvpn-client endpoint object with optional detour.
func BuildOpenVPNEndpoint(c ProxyConfig, tag, detourTag string) map[string]any {
	mode := strings.ToLower(strings.TrimSpace(c.OvpnMode))
	if mode != "static_key" {
		mode = "tls"
	}
	network := strings.ToLower(strings.TrimSpace(c.OvpnNetwork))
	if network == "" {
		network = "udp"
	}
	port := c.ServerPort
	if port <= 0 {
		port = 1194
	}
	ep := map[string]any{
		"type":        "openvpn-client",
		"tag":         tag,
		"server":      c.Server,
		"server_port": port,
		"mode":        mode,
		"network":     network,
	}
	if c.OvpnMtu > 0 {
		ep["mtu"] = clampInt(c.OvpnMtu, 576, 9000)
	}
	if addrs := compactStrings(c.OvpnLocalAddresses); len(addrs) > 0 {
		ep["address"] = addrs
	}
	if c.Username != "" {
		ep["username"] = c.Username
	}
	if c.Password != "" {
		ep["password"] = c.Password
	}
	if cipher := strings.TrimSpace(c.OvpnCipher); cipher != "" {
		ep["cipher"] = cipher
	}
	if dcs := compactStrings(c.OvpnDataCiphers); len(dcs) > 0 {
		ep["data_ciphers"] = dcs
	}
	if auth := strings.TrimSpace(c.OvpnAuth); auth != "" {
		ep["auth"] = auth
	}
	if mode == "static_key" {
		if sk := strings.TrimSpace(c.OvpnStaticKey); sk != "" {
			ep["static_key"] = []string{sk}
		}
		if kd := strings.ToLower(strings.TrimSpace(c.OvpnKeyDirection)); kd == "server" || kd == "client" {
			ep["key_direction"] = kd
		}
	} else {
		tlsObj := map[string]any{}
		if sni := strings.TrimSpace(c.Sni); sni != "" {
			tlsObj["server_name"] = sni
		}
		if ca := strings.TrimSpace(c.OvpnCaCert); ca != "" {
			tlsObj["certificate"] = []string{ca}
		}
		if fps := NormalizeOpenVPNPeerFingerprints(c.OvpnPeerFingerprints); len(fps) > 0 {
			tlsObj["peer_fingerprint"] = fps
		}
		if cc := strings.TrimSpace(c.OvpnClientCert); cc != "" {
			tlsObj["client_certificate"] = []string{cc}
		}
		if ck := strings.TrimSpace(c.OvpnClientKey); ck != "" {
			tlsObj["client_key"] = []string{ck}
		}
		if c.AllowInsecure {
			tlsObj["certificate_profile"] = "insecure"
		}
		if wrapKey := strings.TrimSpace(c.OvpnTlsCryptKey); wrapKey != "" {
			wrapType := strings.ToLower(strings.TrimSpace(c.OvpnTlsCryptType))
			if wrapType == "" {
				wrapType = "tls_crypt"
			}
			cw := map[string]any{
				"type": wrapType,
				"key":  []string{wrapKey},
			}
			if kd := strings.ToLower(strings.TrimSpace(c.OvpnKeyDirection)); kd == "server" || kd == "client" {
				cw["direction"] = kd
			}
			tlsObj["control_wrap"] = cw
		}
		ep["tls"] = tlsObj
	}
	if detourTag != "" && !strings.EqualFold(detourTag, "direct") {
		ep["detour"] = detourTag
	}
	return ep
}

// BuildProxyOutbound constructs a sing-box v1.14.6 outbound map matching HacBox's existing builder 1:1.
func BuildProxyOutbound(c ProxyConfig, protocol ProxyProtocol, tag, domainResolverTag, domainResolverStrategy, detourTag string) map[string]any {
	proto := strings.ToUpper(strings.TrimSpace(string(protocol)))
	ob := map[string]any{"tag": tag}
	// The outbound network limits payloads, independently of the transport
	// to the server (e.g. WebSocket or QUIC).
	if c.TCPOnly {
		switch proto {
		case "VLESS", "VMESS", "SHADOWSOCKS", "SHADOWSOCKSR", "TROJAN", "SOCKS5", "HYSTERIA", "HYSTERIA2", "TUIC":
			ob["network"] = "tcp"
		}
	}
	if detourTag != "" && !strings.EqualFold(detourTag, "direct") {
		ob["detour"] = detourTag
	}
	if domainResolverTag != "" && detourTag == "" {
		if domainResolverStrategy != "" {
			ob["domain_resolver"] = map[string]any{
				"server":   domainResolverTag,
				"strategy": domainResolverStrategy,
			}
		} else {
			ob["domain_resolver"] = domainResolverTag
		}
	}

	switch proto {
	case "VLESS":
		ob["type"] = "vless"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		ob["uuid"] = c.UUID
		enc := strings.TrimSpace(c.VlessEncryption)
		hasEnc := enc != "" && enc != "none"
		if hasEnc {
			ob["encryption"] = enc
		}
		if c.Flow != "" && !hasEnc && !strings.EqualFold(strings.TrimSpace(c.Transport), "xhttp") && !strings.EqualFold(strings.TrimSpace(c.Transport), "splithttp") {
			ob["flow"] = c.Flow
		}
		if c.PacketEncoding != "" {
			ob["packet_encoding"] = c.PacketEncoding
		}
		putTlsIfEnabled(ob, c, false)
		putTransportIfNeeded(ob, c)
		if ob["flow"] == nil {
			putMultiplexIfEnabled(ob, c)
		}
	case "VMESS":
		ob["type"] = "vmess"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		ob["uuid"] = c.UUID
		sec := c.Security
		if sec == "" {
			sec = "auto"
		}
		ob["security"] = sec
		ob["alter_id"] = c.AlterID
		putTlsIfEnabled(ob, c, false)
		putTransportIfNeeded(ob, c)
		putMultiplexIfEnabled(ob, c)
	case "SHADOWSOCKS":
		ob["type"] = "shadowsocks"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		ob["method"] = SSCipher(c.Method)
		ob["password"] = c.Password
		if plugin := SSPlugin(c.Plugin); plugin != "" {
			ob["plugin"] = plugin
			if c.PluginOpts != "" {
				ob["plugin_opts"] = SSPluginOptions(plugin, c.PluginOpts)
			}
		}
		if c.SsUotVersion > 0 {
			ob["udp_over_tcp"] = map[string]any{"enabled": true, "version": c.SsUotVersion}
		} else {
			// sing-box gives UDP over TCP precedence over outbound multiplexing.
			putMultiplexIfEnabled(ob, c)
		}
	case "TROJAN":
		ob["type"] = "trojan"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		ob["password"] = c.Password
		putTlsIfEnabled(ob, c, true)
		putTransportIfNeeded(ob, c)
		putMultiplexIfEnabled(ob, c)
	case "HYSTERIA2":
		ob["type"] = "hysteria2"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		ob["password"] = c.Password
		if ports := normalizeHysteriaPorts(c.ServerPorts); len(ports) > 0 {
			ob["server_ports"] = ports
		}
		if hop, upper, err := hopIntervals(c.HopInterval); err != nil {
			ob["hop_interval"] = c.HopInterval
		} else if hop != "" {
			ob["hop_interval"] = hop
			if upper != "" {
				ob["hop_interval_max"] = upper
			}
		}
		if c.UpMbps > 0 {
			ob["up_mbps"] = c.UpMbps
		}
		if c.DownMbps > 0 {
			ob["down_mbps"] = c.DownMbps
		}
		if kind := Hysteria2Obfs(c.ObfsType); kind != "" {
			ob["obfs"] = map[string]any{
				"type":     kind,
				"password": c.ObfsPassword,
			}
		}
		if c.RealmUrl != "" || c.RealmId != "" {
			// Realm discovers the peer dynamically and conflicts with a fixed server.
			delete(ob, "server")
			delete(ob, "server_port")
			delete(ob, "server_ports")
			delete(ob, "hop_interval")
			delete(ob, "hop_interval_max")
			stun := c.RealmStun
			if len(stun) == 0 {
				// The official Realm URI makes STUN optional, but sing-box requires an explicit list.
				stun = []string{"stun.nextcloud.com:3478", "stun.sip.us:3478", "global.stun.twilio.com:3478"}
			}
			serverURL := ""
			if normURL, host, ok := NormalizeRealmURL(c.RealmUrl); ok {
				serverURL = normURL
				if host != "" {
					c.Server = host
				}
			}
			ob["realm"] = map[string]any{
				"server_url":   serverURL,
				"realm_id":     c.RealmId,
				"token":        c.RealmToken,
				"stun_servers": stun,
				"ip_version":   c.RealmIpVersion,
			}
		}
		// Hysteria2 uses QUIC TLS. A TCP uTLS fingerprint prevents the handshake.
		putTlsIfEnabled(ob, c, true, true)
	case "HYSTERIA":
		ob["type"] = "hysteria"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		if ports := normalizeHysteriaPorts(c.ServerPorts); len(ports) > 0 {
			ob["server_ports"] = ports
		}
		if hop, upper, err := hopIntervals(c.HopInterval); err != nil {
			ob["hop_interval"] = c.HopInterval
		} else if hop != "" {
			ob["hop_interval"] = hop
			if upper != "" {
				ob["hop_interval_max"] = upper
			}
		}
		up := c.UpMbps
		if up <= 0 {
			up = 50
		}
		down := c.DownMbps
		if down <= 0 {
			down = 100
		}
		ob["up_mbps"] = up
		ob["down_mbps"] = down
		if c.Password != "" {
			ob["auth_str"] = c.Password
		}
		obfsPw := strings.TrimSpace(c.ObfsPassword)
		if obfsPw == "" {
			ot := strings.TrimSpace(c.ObfsType)
			if ot != "" && !strings.EqualFold(ot, "xplus") && !strings.EqualFold(ot, "none") {
				obfsPw = ot
			}
		}
		if obfsPw != "" {
			ob["obfs"] = obfsPw
		}
		putTlsIfEnabled(ob, c, true)
	case "ANYTLS":
		ob["type"] = "anytls"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		ob["password"] = c.Password
		if iv := normalizeDurationString(c.IdleSessionCheckInterval); iv != "" {
			ob["idle_session_check_interval"] = iv
		}
		if to := normalizeDurationString(c.IdleSessionTimeout); to != "" {
			ob["idle_session_timeout"] = to
		}
		if c.MinIdleSession > 0 {
			ob["min_idle_session"] = c.MinIdleSession
		}
		putTlsIfEnabled(ob, c, true)
	case "SHADOWTLS":
		ob["type"] = "shadowtls"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		ver := c.ProtocolVersion
		if ver < 1 || ver > 3 {
			ver = 3
		}
		ob["version"] = ver
		if ver >= 2 && c.Password != "" {
			ob["password"] = c.Password
		}
		putTlsIfEnabled(ob, c, true)
	case "SSH":
		ob["type"] = "ssh"
		ob["server"] = c.Server
		port := c.ServerPort
		if port <= 0 {
			port = 22
		}
		ob["server_port"] = port
		user := strings.TrimSpace(c.Username)
		if user == "" {
			user = "root"
		}
		ob["user"] = user
		if c.Password != "" {
			ob["password"] = c.Password
		}
		if pk := strings.TrimSpace(c.SshPrivateKey); pk != "" {
			ob["private_key"] = []string{pk}
		}
		if c.SshPrivateKeyPassphrase != "" {
			ob["private_key_passphrase"] = c.SshPrivateKeyPassphrase
		}
		if hks := compactStrings(c.SshHostKey); len(hks) > 0 {
			ob["host_key"] = hks
		}
		if cv := strings.TrimSpace(c.SshClientVersion); cv != "" {
			ob["client_version"] = cv
		}
	case "SNELL":
		ob["type"] = "snell"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		ver := 4
		if c.ProtocolVersion == 6 {
			ver = 6
		}
		ob["version"] = ver
		ob["psk"] = c.Password
		if uk := strings.TrimSpace(c.SnellUserKey); uk != "" {
			ob["userkey"] = uk
		}
		if c.SnellReuse {
			ob["reuse"] = true
		}
		if ver == 4 {
			switch strings.ToLower(strings.TrimSpace(c.ObfsType)) {
			case "none", "http", "tls":
				ob["obfs_mode"] = strings.ToLower(strings.TrimSpace(c.ObfsType))
			}
			if oh := strings.TrimSpace(c.TransportHost); oh != "" {
				ob["obfs_host"] = oh
			}
		} else {
			switch strings.ToLower(strings.TrimSpace(c.SnellMode)) {
			case "default", "unshaped", "unsafe-raw":
				ob["mode"] = strings.ToLower(strings.TrimSpace(c.SnellMode))
			}
		}
	case "TUIC":
		ob["type"] = "tuic"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		ob["uuid"] = c.UUID
		ob["password"] = c.Password
		cc := c.CongestionControl
		if cc == "" {
			cc = "bbr"
		}
		ob["congestion_control"] = cc
		rm := c.UdpRelayMode
		if rm == "" {
			rm = "native"
		}
		ob["udp_relay_mode"] = rm
		if c.ZeroRttHandshake {
			ob["zero_rtt_handshake"] = true
		}
		putTlsIfEnabled(ob, c, true)
	case "NAIVE":
		ob["type"] = "naive"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		if c.Username != "" {
			ob["username"] = c.Username
		}
		if c.Password != "" {
			ob["password"] = c.Password
		}
		if c.NaiveQuic {
			ob["quic"] = true
		}
		if c.NaiveInsecureConcurrency > 0 {
			ob["insecure_concurrency"] = c.NaiveInsecureConcurrency
		}
		if c.NaiveUot {
			version := c.NaiveUotVersion
			if version == 0 {
				version = 2
			} // old Radium profiles used sing-box defaults
			ob["udp_over_tcp"] = map[string]any{"enabled": true, "version": version}
		}
		putTlsIfEnabled(ob, c, true)
	case "SHADOWSOCKSR":
		ob["type"] = "shadowsocksr"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		method := strings.TrimSpace(c.Method)
		if method == "" {
			method = "aes-256-cfb"
		}
		ob["method"] = method
		ob["password"] = c.Password
		protoName := strings.TrimSpace(c.SsrProtocol)
		if protoName == "" {
			protoName = "origin"
		}
		ob["protocol"] = protoName
		if pp := strings.TrimSpace(c.SsrProtocolParam); pp != "" {
			ob["protocol_param"] = pp
		}
		obfsName := strings.TrimSpace(c.SsrObfs)
		if obfsName == "" {
			obfsName = "plain"
		}
		ob["obfs"] = obfsName
		if op := strings.TrimSpace(c.SsrObfsParam); op != "" {
			ob["obfs_param"] = op
		}
	case "JUICITY":
		ob["type"] = "juicity"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		ob["uuid"] = c.UUID
		ob["password"] = c.Password
		cc := strings.TrimSpace(c.CongestionControl)
		if cc == "" {
			cc = "bbr"
		}
		ob["congestion_control"] = cc
		if pin := strings.TrimSpace(c.JuicityPinnedCertSha256); pin != "" {
			ob["pinned_certchain_sha256"] = pin
		}
		putTlsIfEnabled(ob, c, true, true)
	case "MIERU":
		ob["type"] = "mieru"
		ob["server"] = c.Server
		if pr := strings.TrimSpace(c.MieruPortRange); pr != "" {
			ob["port_range"] = pr
		} else {
			ob["server_port"] = c.ServerPort
		}
		tr := strings.ToUpper(strings.TrimSpace(c.MieruTransport))
		if tr != "UDP" {
			tr = "TCP"
		}
		ob["transport"] = tr
		ob["username"] = c.Username
		ob["password"] = c.Password
		if mux := strings.TrimSpace(c.MieruMultiplexing); mux != "" {
			ob["multiplexing"] = mux
		}
		if hs := strings.TrimSpace(c.MieruHandshakeMode); hs != "" {
			ob["handshake_mode"] = hs
		}
		if tp := strings.TrimSpace(c.MieruTrafficPattern); tp != "" {
			ob["traffic_pattern"] = tp
		}
		if c.MieruMtu > 0 {
			ob["mtu"] = clampInt(c.MieruMtu, 576, 1500)
		}
		if strings.TrimSpace(c.MieruDialerProtocol) != "" || strings.TrimSpace(c.MieruDialerHost) != "" || c.MieruDialerPort > 0 {
			dialerObj := map[string]any{
				"protocol": strings.ToLower(strings.TrimSpace(c.MieruDialerProtocol)),
				"host":     strings.TrimSpace(c.MieruDialerHost),
				"port":     c.MieruDialerPort,
			}
			if c.MieruDialerUdpAssociate {
				dialerObj["socks5_udp_associate"] = true
			}
			if c.MieruDialerUsername != "" {
				dialerObj["username"] = c.MieruDialerUsername
			}
			if c.MieruDialerPassword != "" {
				dialerObj["password"] = c.MieruDialerPassword
			}
			ob["dialer"] = dialerObj
		}
	case "TRUSTTUNNEL":
		ob["type"] = "trusttunnel"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		if c.Username != "" {
			ob["username"] = c.Username
		}
		if c.Password != "" {
			ob["password"] = c.Password
		}
		if c.TrustTunnelQuic {
			ob["quic"] = true
			if cc := strings.TrimSpace(c.CongestionControl); cc != "" {
				ob["congestion_control"] = cc
			}
		}
		if c.TrustTunnelHealthCheck {
			ob["health_check"] = true
		}
		putTlsIfEnabled(ob, c, true, c.TrustTunnelQuic)
	case "MASQUE":
		ob["type"] = "masque"
		if c.MasqueNetwork != "" {
			ob["transport"] = transportopt.Masque(c.MasqueNetwork)
		}
		ob["server"] = c.Server
		port := c.ServerPort
		if port <= 0 {
			port = 2408
		}
		ob["server_port"] = port
		if pk := strings.TrimSpace(c.MasquePrivateKey); pk != "" {
			ob["private_key"] = pk
		}
		if pub := strings.TrimSpace(c.MasquePublicKey); pub != "" {
			ob["public_key"] = pub
		}
		if addrs := compactStrings(c.MasqueLocalAddresses); len(addrs) > 0 {
			ob["local_address"] = addrs
		}
		if u := strings.TrimSpace(c.MasqueUri); u != "" {
			ob["uri"] = u
		}
		if c.MasqueMtu > 0 {
			ob["mtu"] = clampInt(c.MasqueMtu, 1200, 1500)
		}
		if cc := strings.TrimSpace(c.CongestionControl); cc != "" {
			ob["congestion_control"] = cc
		}
		putTlsIfEnabled(ob, c, true, true)
	case "SOCKS5":
		ob["type"] = "socks"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		ver := strings.ToLower(strings.TrimSpace(c.SocksVersion))
		if ver != "4" && ver != "4a" {
			ver = "5"
		}
		ob["version"] = ver
		if c.Username != "" {
			ob["username"] = c.Username
		}
		if c.Password != "" {
			ob["password"] = c.Password
		}
	case "HTTP":
		ob["type"] = "http"
		ob["server"] = c.Server
		ob["server_port"] = c.ServerPort
		if c.Username != "" {
			ob["username"] = c.Username
		}
		if c.Password != "" {
			ob["password"] = c.Password
		}
		putTlsIfEnabled(ob, c, false)
	default:
		ob["type"] = "direct"
	}
	return ob
}

func putTlsIfEnabled(ob map[string]any, c ProxyConfig, forceTls bool, disableUtls ...bool) {
	if !forceTls && !c.TlsEnabled && !c.RealityEnabled {
		return
	}
	noUtls := len(disableUtls) > 0 && disableUtls[0]
	tlsObj := map[string]any{"enabled": true}
	sni := strings.TrimSpace(c.Sni)
	if sni == "" {
		sni = c.Server
	}
	if sni != "" {
		tlsObj["server_name"] = sni
	}
	if c.AllowInsecure {
		tlsObj["insecure"] = true
	}
	if cert := strings.TrimSpace(c.TlsCertificate); cert != "" {
		tlsObj["certificate"] = []string{cert}
	}
	if len(c.Alpn) > 0 {
		tlsObj["alpn"] = c.Alpn
	}
	if !noUtls {
		fp := strings.TrimSpace(c.UtlsFingerprint)
		if fp == "" && c.RealityEnabled {
			fp = "chrome"
		}
		if fp != "" {
			tlsObj["utls"] = map[string]any{
				"enabled":     true,
				"fingerprint": fp,
			}
		}
	}
	if c.RealityEnabled && c.RealityPublicKey != "" {
		realObj := map[string]any{
			"enabled":    true,
			"public_key": c.RealityPublicKey,
		}
		if c.RealityShortId != "" {
			realObj["short_id"] = c.RealityShortId
		}
		tlsObj["reality"] = realObj
	}
	if c.EchEnabled {
		echObj := map[string]any{"enabled": true}
		if cfg := strings.TrimSpace(c.EchConfig); cfg != "" {
			echObj["config"] = []string{cfg}
		}
		if qsn := strings.TrimSpace(c.EchQueryServerName); qsn != "" {
			echObj["query_server_name"] = qsn
		}
		tlsObj["ech"] = echObj
	}
	ob["tls"] = tlsObj
}

func NormalizeOpenVPNPeerFingerprint(raw string) string {
	s := strings.TrimSpace(strings.Trim(strings.TrimSpace(raw), "\"'"))
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{"sha256:", "sha-256:", "sha256=", "sha-256="} {
		if strings.HasPrefix(lower, prefix) {
			s = strings.TrimSpace(s[len(prefix):])
			break
		}
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == ':' || ch == '-' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			continue
		}
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func NormalizeOpenVPNPeerFingerprints(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		norm := NormalizeOpenVPNPeerFingerprint(item)
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

// maxMuxField bounds imported mux numbers. Anything larger is a corrupt or
// hostile subscription value, not a real connection budget.
const maxMuxField = 1024

func clampMuxField(v int) int {
	if v > maxMuxField {
		return maxMuxField
	}
	return v
}

func putMultiplexIfEnabled(ob map[string]any, c ProxyConfig) {
	if !c.MuxEnabled {
		return
	}
	proto := strings.ToLower(strings.TrimSpace(c.MuxProtocol))
	switch proto {
	case "h2mux", "smux", "yamux":
	default:
		proto = "h2mux"
	}
	muxObj := map[string]any{
		"enabled":  true,
		"protocol": proto,
	}
	// sing-box documents max_connections and min_streams as conflicting
	// with max_streams. Imported Clash smux / sing-box nodes can carry all
	// three (mihomo gives them coexisting meanings), so emitting them
	// verbatim produces a config outside the documented contract.
	// sing-mux in sing-box 1.14.6 does not reject the combination; its
	// selectSession simply ignores max_streams whenever max_connections
	// is set, and ignores min_streams when only max_streams is set.
	// Normalise to the documented form while preserving exactly that
	// effective behaviour: drop the field sing-mux would have ignored.
	maxConnections := clampMuxField(c.MuxMaxConnections)
	minStreams := clampMuxField(c.MuxMinStreams)
	maxStreams := clampMuxField(c.MuxMaxStreams)
	switch {
	case maxConnections > 0:
		muxObj["max_connections"] = maxConnections
		if minStreams > 0 {
			muxObj["min_streams"] = minStreams
		}
		// max_streams dropped: conflicting, and ignored by sing-mux here.
	case maxStreams > 0:
		muxObj["max_streams"] = maxStreams
		// min_streams dropped: conflicting, and ignored by sing-mux here.
	case minStreams > 0:
		muxObj["min_streams"] = minStreams
	}
	if c.MuxPadding {
		muxObj["padding"] = true
	}
	ob["multiplex"] = muxObj
}

// WebSocketEarlyData translates Xray's path query without re-encoding unrelated signed parameters.
func WebSocketEarlyData(path string, size int, header string) (string, int, string) {
	base, query, ok := strings.Cut(path, "?")
	if ok {
		var keep []string
		for _, item := range strings.Split(query, "&") {
			if raw, found := strings.CutPrefix(item, "ed="); found {
				if n, err := strconv.ParseUint(raw, 10, 32); err == nil && n > 0 && n <= 1<<20 {
					if size <= 0 {
						size = int(n)
					}
					if header == "" {
						header = "Sec-WebSocket-Protocol"
					}
					continue
				}
			}
			keep = append(keep, item)
		}
		path = base
		if len(keep) > 0 {
			path += "?" + strings.Join(keep, "&")
		}
	}
	return path, size, header
}

func putTransportIfNeeded(ob map[string]any, c ProxyConfig) {
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "ws":
		tr := map[string]any{"type": "ws"}
		path, size, header := WebSocketEarlyData(c.TransportPath, c.WsEarlyData, c.WsEarlyDataHeader)
		if path != "" {
			tr["path"] = path
		}
		if size > 0 {
			tr["max_early_data"] = size
			tr["early_data_header_name"] = header
		}
		if c.TransportHost != "" || len(c.TransportHeaders) > 0 {
			headers := make(map[string]any)
			for k, v := range c.TransportHeaders {
				headers[k] = v
			}
			if c.TransportHost != "" {
				headers["Host"] = c.TransportHost
			}
			tr["headers"] = headers
		}
		ob["transport"] = tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if c.GrpcServiceName != "" {
			tr["service_name"] = c.GrpcServiceName
		}
		ob["transport"] = tr
	case "http", "h2":
		tr := map[string]any{"type": "http"}
		if c.HttpMethod != "" {
			tr["method"] = c.HttpMethod
		}
		if len(c.TransportHeaders) > 0 {
			tr["headers"] = c.TransportHeaders
		}
		if c.TransportPath != "" {
			tr["path"] = c.TransportPath
		}
		if c.TransportHost != "" {
			tr["host"] = []string{c.TransportHost}
		}
		ob["transport"] = tr
	case "httpupgrade":
		tr := map[string]any{"type": "httpupgrade"}
		if c.TransportPath != "" {
			tr["path"] = c.TransportPath
		}
		if c.TransportHost != "" {
			tr["host"] = c.TransportHost
		}
		ob["transport"] = tr
	case "quic":
		ob["transport"] = map[string]any{"type": "quic"}
	case "xhttp", "splithttp":
		tr := map[string]any{"type": "xhttp"}
		if c.TransportPath != "" {
			tr["path"] = c.TransportPath
		}
		if c.TransportHost != "" {
			tr["host"] = c.TransportHost
		}
		if m := strings.TrimSpace(c.XhttpMode); m != "" {
			tr["mode"] = m
		}
		if ex := strings.TrimSpace(c.XhttpExtra); ex != "" {
			var parsed any
			if err := json.Unmarshal([]byte(ex), &parsed); err == nil {
				tr["extra"] = parsed
			}
		}
		ob["transport"] = tr
	}
}

func effectiveProtocol(p ProfileInput) string {
	pr := strings.ToUpper(strings.TrimSpace(string(p.Protocol)))
	if pr == "" {
		pr = strings.ToUpper(strings.TrimSpace(string(p.Config.Protocol)))
	}
	return pr
}

func isCustomProtocol(p ProfileInput) bool {
	return effectiveProtocol(p) == "CUSTOM"
}

func isEndpointProtocol(p ProfileInput) bool {
	pr := effectiveProtocol(p)
	return pr == "WIREGUARD" || pr == "OPENVPN" || pr == "OPENCONNECT"
}

func parseNodeRef(ref string) (int64, bool) {
	if !strings.HasPrefix(ref, "node:") {
		return 0, false
	}
	id, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(ref, "node:")), 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

func parseNodeRefOrTag(ref string) (int64, bool) {
	ref = strings.TrimSpace(ref)
	if id, ok := parseNodeRef(ref); ok {
		return id, true
	}
	return ParseProfileIDFromTag(ref)
}

func parsePolicyGroupRef(ref string) (string, bool) {
	if !strings.HasPrefix(ref, "pg:") {
		return "", false
	}
	tag := strings.TrimSpace(strings.TrimPrefix(ref, "pg:"))
	if tag == "" {
		return "", false
	}
	return tag, true
}

func compactStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func indexOf(slice []string, target string) int {
	for i, s := range slice {
		if s == target {
			return i
		}
	}
	return -1
}

func isIpLiteral(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return false
	}
	_, err := netip.ParseAddr(h)
	return err == nil
}

func normalizeHysteriaPorts(raw []string) []string {
	var out []string
	for _, entry := range raw {
		for _, part := range strings.FieldsFunc(entry, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == ';' }) {
			tok := strings.TrimSpace(part)
			if tok == "" {
				continue
			}
			tok = strings.ReplaceAll(tok, "-", ":")
			if strings.Contains(tok, ":") {
				out = append(out, tok)
			} else if p, err := strconv.Atoi(tok); err == nil && p > 0 && p <= 65535 {
				out = append(out, fmt.Sprintf("%d:%d", p, p))
			}
		}
	}
	return out
}

func normalizeDurationString(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return fmt.Sprintf("%ds", n)
	}
	return s
}

// NormalizeRealmURL validates and canonicalizes a Hysteria2 Realm gateway URL.
// It prepends "https://" when the scheme is omitted, allows only http/https,
// rejects embedded userinfo, validates host/port, and formats IPv6 brackets cleanly.
func NormalizeRealmURL(raw string) (normalizedURL, host string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", false
	}
	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "https://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", false
	}
	if u.User != nil {
		return "", "", false
	}
	hostname := strings.TrimSpace(u.Hostname())
	if hostname == "" || strings.ContainsAny(hostname, " \t\r\n") {
		return "", "", false
	}
	portStr := u.Port()
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", "", false
		}
	}
	var authority string
	if portStr != "" {
		authority = net.JoinHostPort(hostname, portStr)
	} else if strings.Contains(hostname, ":") {
		authority = "[" + hostname + "]"
	} else {
		authority = hostname
	}
	return scheme + "://" + authority + u.EscapedPath(), hostname, true
}

func clampInt(v, minV, maxV int) int {
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}
