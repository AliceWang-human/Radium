package model

import (
	"runtime"
	"time"

	"github.com/hacrubin/hacbox/core-shared/controller"
)

type ProxyProtocol string

const (
	ProtocolVLESS        ProxyProtocol = "VLESS"
	ProtocolVMESS        ProxyProtocol = "VMESS"
	ProtocolShadowsocks  ProxyProtocol = "SHADOWSOCKS"
	ProtocolTrojan       ProxyProtocol = "TROJAN"
	ProtocolHysteria2    ProxyProtocol = "HYSTERIA2"
	ProtocolHysteria     ProxyProtocol = "HYSTERIA"
	ProtocolTUIC         ProxyProtocol = "TUIC"
	ProtocolAnyTLS       ProxyProtocol = "ANYTLS"
	ProtocolShadowTLS    ProxyProtocol = "SHADOWTLS"
	ProtocolSSH          ProxyProtocol = "SSH"
	ProtocolSnell        ProxyProtocol = "SNELL"
	ProtocolWireGuard    ProxyProtocol = "WIREGUARD"
	ProtocolNaive        ProxyProtocol = "NAIVE"
	ProtocolShadowsocksR ProxyProtocol = "SHADOWSOCKSR"
	ProtocolJuicity      ProxyProtocol = "JUICITY"
	ProtocolMieru        ProxyProtocol = "MIERU"
	ProtocolTrustTunnel  ProxyProtocol = "TRUSTTUNNEL"
	ProtocolMasque       ProxyProtocol = "MASQUE"
	ProtocolOpenVPN      ProxyProtocol = "OPENVPN"
	ProtocolOpenConnect  ProxyProtocol = "OPENCONNECT"
	ProtocolSOCKS5       ProxyProtocol = "SOCKS5"
	ProtocolHTTP         ProxyProtocol = "HTTP"
	ProtocolChain        ProxyProtocol = "CHAIN"
	ProtocolCustom       ProxyProtocol = "CUSTOM"
)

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
	NaiveInsecureConcurrency int                 `json:"naiveInsecureConcurrency,omitempty"`
	SocksVersion             string              `json:"socksVersion,omitempty"`
	UpMbps                   int                 `json:"upMbps,omitempty"`
	DownMbps                 int                 `json:"downMbps,omitempty"`
	ObfsType                 string              `json:"obfsType,omitempty"`
	ObfsPassword             string              `json:"obfsPassword,omitempty"`
	ServerPorts              []string            `json:"serverPorts,omitempty"`
	HopInterval              string              `json:"hopInterval,omitempty"`
	IdleSessionCheckInterval string              `json:"idleSessionCheckInterval,omitempty"`
	IdleSessionTimeout       string              `json:"idleSessionTimeout,omitempty"`
	MinIdleSession           int                 `json:"minIdleSession,omitempty"`
	ProtocolVersion          int                 `json:"protocolVersion,omitempty"`
	SshPrivateKey            string              `json:"sshPrivateKey,omitempty"`
	SshPrivateKeyPassphrase  string              `json:"sshPrivateKeyPassphrase,omitempty"`
	SshHostKey               []string            `json:"sshHostKey,omitempty"`
	SshClientVersion         string              `json:"sshClientVersion,omitempty"`
	SnellUserKey             string              `json:"snellUserKey,omitempty"`
	SnellReuse               bool                `json:"snellReuse,omitempty"`
	SnellMode                string              `json:"snellMode,omitempty"`
	CongestionControl        string              `json:"congestionControl,omitempty"`
	UdpRelayMode             string              `json:"udpRelayMode,omitempty"`
	ZeroRttHandshake         bool                `json:"zeroRttHandshake,omitempty"`
	WgPrivateKey             string              `json:"wgPrivateKey,omitempty"`
	WgPeerPublicKey          string              `json:"wgPeerPublicKey,omitempty"`
	WgPreSharedKey           string              `json:"wgPreSharedKey,omitempty"`
	WgLocalAddresses         []string            `json:"wgLocalAddresses,omitempty"`
	WgReserved               []int               `json:"wgReserved,omitempty"`
	WgAllowedIPs             []string            `json:"wgAllowedIPs,omitempty"`
	WgPersistentKeepalive    uint16              `json:"wgPersistentKeepalive,omitempty"`
	WgAdditionalPeers        []WireGuardPeer     `json:"wgAdditionalPeers,omitempty"`
	WgMtu                    int                 `json:"wgMtu,omitempty"`
	SsrProtocol              string              `json:"ssrProtocol,omitempty"`
	SsrProtocolParam         string              `json:"ssrProtocolParam,omitempty"`
	SsrObfs                  string              `json:"ssrObfs,omitempty"`
	SsrObfsParam             string              `json:"ssrObfsParam,omitempty"`
	JuicityPinnedCertSha256  string              `json:"juicityPinnedCertSha256,omitempty"`
	MieruPortRange           string              `json:"mieruPortRange,omitempty"`
	MieruTransport           string              `json:"mieruTransport,omitempty"`
	MieruMultiplexing        string              `json:"mieruMultiplexing,omitempty"`
	MieruHandshakeMode       string              `json:"mieruHandshakeMode,omitempty"`
	MieruTrafficPattern      string              `json:"mieruTrafficPattern,omitempty"`
	MieruMtu                 int                 `json:"mieruMtu,omitempty"`
	MieruDialerProtocol      string              `json:"mieruDialerProtocol,omitempty"`
	MieruDialerHost          string              `json:"mieruDialerHost,omitempty"`
	MieruDialerPort          int                 `json:"mieruDialerPort,omitempty"`
	MieruDialerUdpAssociate  bool                `json:"mieruDialerUdpAssociate,omitempty"`
	MieruDialerUsername      string              `json:"mieruDialerUsername,omitempty"`
	MieruDialerPassword      string              `json:"mieruDialerPassword,omitempty"`
	TrustTunnelQuic          bool                `json:"trustTunnelQuic,omitempty"`
	TrustTunnelHealthCheck   bool                `json:"trustTunnelHealthCheck,omitempty"`
	MasquePrivateKey         string              `json:"masquePrivateKey,omitempty"`
	MasquePublicKey          string              `json:"masquePublicKey,omitempty"`
	MasqueLocalAddresses     []string            `json:"masqueLocalAddresses,omitempty"`
	MasqueUri                string              `json:"masqueUri,omitempty"`
	MasqueMtu                int                 `json:"masqueMtu,omitempty"`
	OvpnMode                 string              `json:"ovpnMode,omitempty"`
	OvpnNetwork              string              `json:"ovpnNetwork,omitempty"`
	OvpnCaCert               string              `json:"ovpnCaCert,omitempty"`
	OvpnPeerFingerprints     []string            `json:"ovpnPeerFingerprints,omitempty"`
	OvpnClientCert           string              `json:"ovpnClientCert,omitempty"`
	OvpnClientKey            string              `json:"ovpnClientKey,omitempty"`
	OvpnStaticKey            string              `json:"ovpnStaticKey,omitempty"`
	OvpnTlsCryptType         string              `json:"ovpnTlsCryptType,omitempty"`
	OvpnTlsCryptKey          string              `json:"ovpnTlsCryptKey,omitempty"`
	OvpnKeyDirection         string              `json:"ovpnKeyDirection,omitempty"`
	OvpnCipher               string              `json:"ovpnCipher,omitempty"`
	OvpnDataCiphers          []string            `json:"ovpnDataCiphers,omitempty"`
	OvpnAuth                 string              `json:"ovpnAuth,omitempty"`
	OvpnLocalAddresses       []string            `json:"ovpnLocalAddresses,omitempty"`
	OvpnMtu                  int                 `json:"ovpnMtu,omitempty"`
	ServerDns                string              `json:"serverDns,omitempty"`
	ServerDnsFallbacks       []string            `json:"serverDnsFallbacks,omitempty"`
	RawSingBoxJson           string              `json:"rawSingBoxJson,omitempty"`
	DetourRef                string              `json:"detourRef,omitempty"`
	ChainHops                []string            `json:"chainHops,omitempty"`
	SourceProvider           string              `json:"sourceProvider,omitempty"`
	SourceName               string              `json:"sourceName,omitempty"`
}

func DefaultProxyConfig() ProxyConfig {
	return ProxyConfig{
		Protocol:          ProtocolVLESS,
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

type GroupType string

const (
	GroupManual       GroupType = "MANUAL"
	GroupSubscription GroupType = "SUBSCRIPTION"
)

type ProxyGroup struct {
	QuotaReported        bool      `json:"quotaReported,omitempty"`
	ExpiryReported       bool      `json:"expiryReported,omitempty"`
	UsageReported        bool      `json:"usageReported,omitempty"`
	EditRevision         string    `json:"editRevision,omitempty"` // RPC projection only
	ID                   int64     `json:"id"`
	Name                 string    `json:"name"`
	Type                 GroupType `json:"type"`
	SubscriptionUrl      string    `json:"subscriptionUrl,omitempty"`
	UserAgent            string    `json:"userAgent,omitempty"`
	AutoUpdate           bool      `json:"autoUpdate"`
	AutoUpdateIntervalHr int       `json:"autoUpdateIntervalHr"`
	LastUpdatedMs        int64     `json:"lastUpdatedMs"`
	UploadBytes          int64     `json:"uploadBytes"`
	DownloadBytes        int64     `json:"downloadBytes"`
	TotalBytes           int64     `json:"totalBytes"`
	ExpireMs             int64     `json:"expireMs"`
	OrderIndex           int       `json:"orderIndex"`
	ImportMode           string    `json:"importMode,omitempty"`      // "NODES_ONLY" (default) | "FULL_CONFIG"
	DefaultOutbound      string    `json:"defaultOutbound,omitempty"` // FULL_CONFIG: direct, block, pg:<tag>, node:<id>. Empty uses legacy inference.
	HostsJson            string    `json:"hostsJson,omitempty"`       // Static DNS hosts imported from FULL_CONFIG subscription
	RoutingProfileID     string    `json:"routingProfileId,omitempty"`
}

// Measurement describes the most recent completed probe, independent of the legacy latency sentinel.
type Measurement struct {
	Run         string `json:"run,omitempty"`
	At          int64  `json:"at"`
	Reason      string `json:"reason,omitempty"`
	LastSuccess int    `json:"lastSuccess,omitempty"`
}

type ProxyProfile struct {
	Measurement Measurement   `json:"measurement,omitzero"`
	ID          int64         `json:"id"`
	GroupID     int64         `json:"groupId"`
	Name        string        `json:"name"`
	Protocol    ProxyProtocol `json:"protocol"`
	Config      ProxyConfig   `json:"config"`
	LatencyMs   int           `json:"latencyMs"`
	OrderIndex  int           `json:"orderIndex"`
	CreatedAt   int64         `json:"createdAt"`
	TxBytes     int64         `json:"txBytes"`
	RxBytes     int64         `json:"rxBytes"`
}

type RoutingRule struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	Enabled            bool   `json:"enabled"`
	OrderIndex         int    `json:"orderIndex"`
	Domains            string `json:"domains"`
	DomainSuffixes     string `json:"domainSuffixes"`
	DomainKeywords     string `json:"domainKeywords"`
	IpCidrs            string `json:"ipCidrs"`
	RuleSets           string `json:"ruleSets"`
	Ports              string `json:"ports"`
	Packages           string `json:"packages,omitempty"` // Preserved for Android cross-platform sync
	Network            string `json:"network"`
	ProcessNames       string `json:"processNames"`
	ProcessPaths       string `json:"processPaths"`
	ProcessPathRegexes string `json:"processPathRegexes"`
	Invert             bool   `json:"invert,omitempty"`
	AllowDrop          bool   `json:"allowDrop,omitempty"` // Native reject defaults to allowing drops. Legacy rules use no_drop.
	RejectMethod       string `json:"rejectMethod,omitempty"`
	Outbound           string `json:"outbound"` // "direct" | "proxy" | "block" | "pg:<tag>" | "node:<id>"
	OriginGroupId      int64  `json:"originGroupId,omitempty"`
	ProfileID          string `json:"profileId,omitempty"`
	UserManaged        bool   `json:"userManaged,omitempty"`
}

const DefaultRoutingProfileID = "default"

type RoutingProfile struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	DefaultOutbound string `json:"defaultOutbound"` // "proxy" | "direct"
	OrderIndex      int    `json:"orderIndex"`
	OriginGroupId   int64  `json:"originGroupId,omitempty"`
}

type PolicyGroup struct {
	UserManaged bool   `json:"userManaged,omitempty"`
	ID          int64  `json:"id"`
	Tag         string `json:"tag"`
	Type        string `json:"type"` // "selector" | "urltest" | "fallback"
	Selected    string `json:"selected"`
	// Previously stored selections have no marker and are treated as user choices.
	SelectedByDefault         bool     `json:"selectedByDefault,omitempty"`
	MemberRefs                []string `json:"memberRefs"`
	SourceGroupIds            []int64  `json:"sourceGroupIds"`
	IncludeAllNodes           bool     `json:"includeAllNodes"`
	IncludeRegex              string   `json:"includeRegex"`
	ExcludeRegex              string   `json:"excludeRegex"`
	URL                       string   `json:"url"`
	IntervalSec               int      `json:"intervalSec"`
	ToleranceMs               int      `json:"toleranceMs"`
	IdleTimeoutSec            int      `json:"idleTimeoutSec"`
	InterruptExistConnections bool     `json:"interruptExistConnections"`
	Hidden                    bool     `json:"hidden"`
	OrderIndex                int      `json:"orderIndex"`
	OriginGroupId             int64    `json:"originGroupId,omitempty"`
}

type OutboundGroupSnapshot struct {
	Tag        string         `json:"tag"`
	Type       string         `json:"type"`
	Selected   string         `json:"selected"`
	Resolved   string         `json:"resolved"`
	Chain      []string       `json:"chain"`
	DelayMs    int            `json:"delayMs"`
	Selectable bool           `json:"selectable"`
	All        []string       `json:"all"`
	Delays     map[string]int `json:"delays,omitempty"`
}

type PerAppMatchMode string

const (
	MatchModeDirPrefix    PerAppMatchMode = "dir_prefix"
	MatchModeBundlePrefix PerAppMatchMode = "bundle_prefix"
	MatchModeExactPath    PerAppMatchMode = "exact_path"
	MatchModeProcessName  PerAppMatchMode = "process_name"
	MatchModeRegex        PerAppMatchMode = "regex"
)

type PerAppEntry struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	ExecPath  string          `json:"execPath"`
	MatchMode PerAppMatchMode `json:"matchMode"`
	Pattern   string          `json:"pattern"`
	IconPath  string          `json:"iconPath,omitempty"`
	Enabled   bool            `json:"enabled"`
}

type AppSettings struct {
	OutboundMode            string          `json:"outboundMode" mac:"portable"` // RULE | GLOBAL | DIRECT
	SystemProxyEnabled      bool            `json:"systemProxyEnabled"`
	TunEnabled              bool            `json:"tunEnabled"`
	WinBridgeEnabled        bool            `json:"winBridgeEnabled"` // Windows non-TUN transparent per-app proxy (WinDivert)
	MixedPort               int             `json:"mixedPort"`
	AllowLan                bool            `json:"allowLan"`
	StrictRoute             bool            `json:"strictRoute"`
	Ipv6Mode                string          `json:"ipv6Mode" mac:"portable"` // DISABLE | ENABLE | PREFER | ONLY
	TunMtu                  int             `json:"tunMtu"`
	TunStack                string          `json:"tunStack"` // gvisor | system | mixed
	SniffEnabled            bool            `json:"sniffEnabled" mac:"portable"`
	LowOverheadMode         bool            `json:"lowOverheadMode"`
	CampusBootstrapEnabled  bool            `json:"campusBootstrapEnabled"`
	ResolveDestination      bool            `json:"resolveDestination" mac:"portable"`
	BypassLan               bool            `json:"bypassLan" mac:"portable"`
	BypassLanInCore         bool            `json:"bypassLanInCore" mac:"portable"`
	RuleSetSource           string          `json:"ruleSetSource" mac:"portable"` // JSDELIVR_FIRST | GITHUB_FIRST
	RemoteDns               string          `json:"remoteDns" mac:"portable"`
	RemoteDnsStrategy       string          `json:"remoteDnsStrategy" mac:"portable"` // AUTO | PREFER_IPV4 | PREFER_IPV6 | IPV4_ONLY | IPV6_ONLY
	DirectDns               string          `json:"directDns" mac:"portable"`
	DirectDnsStrategy       string          `json:"directDnsStrategy" mac:"portable"`
	ServerDomainStrategy    string          `json:"serverDomainStrategy" mac:"portable"`
	EnableDnsRouting        bool            `json:"enableDnsRouting" mac:"portable"`
	EnableFakeDns           bool            `json:"enableFakeDns" mac:"portable"`
	PerAppEnabled           bool            `json:"perAppEnabled"`
	PerAppBypassMode        bool            `json:"perAppBypassMode"` // TUN 分应用方向：true=绕过已选, false=仅代理已选
	PerAppEntries           []PerAppEntry   `json:"perAppEntries"`    // TUN 当前激活模式的自定义/已选应用规则
	PerAppBypassEntries     []PerAppEntry   `json:"perAppBypassEntries,omitempty"`
	PerAppProxyEntries      []PerAppEntry   `json:"perAppProxyEntries,omitempty"`
	TunAppBundles           []string        `json:"tunAppBundles"` // TUN 当前激活模式的常用应用套件 ID
	TunBypassBundles        []string        `json:"tunBypassBundles,omitempty"`
	TunProxyBundles         []string        `json:"tunProxyBundles,omitempty"`
	PerAppDualInit          bool            `json:"perAppDualInit,omitempty"`
	WinBridgeBundles        []string        `json:"winBridgeBundles"` // Windows 无 TUN 透明代理（固定白名单）常用应用套件 ID
	WinBridgeEntries        []PerAppEntry   `json:"winBridgeEntries"` // Windows 无 TUN 透明代理（固定白名单）自定义应用规则
	UrlTestUrl              string          `json:"urlTestUrl" mac:"portable"`
	UrlTestConcurrency      int             `json:"urlTestConcurrency" mac:"portable"`
	ThemeMode               string          `json:"themeMode" mac:"portable"` // SYSTEM | LIGHT | DARK
	PureBlackDark           bool            `json:"pureBlackDark" mac:"portable"`
	SeedColorIndex          int             `json:"seedColorIndex" mac:"portable"`
	Language                string          `json:"language" mac:"portable"` // SYSTEM | ZH_CN | ZH_TW | EN
	SelectedProfileId       int64           `json:"selectedProfileId" mac:"portable"`
	SelectedGroupId         int64           `json:"selectedGroupId" mac:"portable"`
	ActiveRoutingProfileID  string          `json:"activeRoutingProfileId,omitempty" mac:"portable"`
	ResolvedDefaultOutbound string          `json:"-"` // Runtime-only fallback action or scoped target reference
	LastProfileByGroup      map[int64]int64 `json:"lastProfileByGroup,omitempty" mac:"portable"`
	ProxyGridColumns        int             `json:"proxyGridColumns" mac:"portable"`
	ProxySortMode           string          `json:"proxySortMode" mac:"portable"` // DEFAULT | LATENCY_ASC | NAME_ASC
	PolicyGroupsEnabled     bool            `json:"policyGroupsEnabled" mac:"portable"`
	ProxyViewMode           string          `json:"proxyViewMode" mac:"portable"`
	StripGroupEmojis        bool            `json:"stripGroupEmojis" mac:"portable"`       // default true (UI display only)
	OverrideJson            string          `json:"overrideJson,omitempty" mac:"portable"` // Portable override.Config JSON surviving subscription updates
	LaunchAtLogin           bool            `json:"launchAtLogin"`
	StartMinimized          bool            `json:"startMinimized"`
	AutoLightweight         bool            `json:"autoLightweight"`
	LightweightMode         string          `json:"lightweightMode"` // TRAY | CORE
	LightweightDelaySec     int             `json:"lightweightDelaySec"`
	CloseToTray             bool            `json:"closeToTray"`
	AutoConnect             bool            `json:"autoConnect"`
	AutoCheckUpdate         bool            `json:"autoCheckUpdate"`
	DismissedUpdateVersion  string          `json:"dismissedUpdateVersion,omitempty"`
	SyncProvider            string          `json:"syncProvider"` // NONE | WEBDAV
	SyncFileName            string          `json:"syncFileName"`
	SyncEncryptionPassword  string          `json:"syncEncryptionPassword"`
	SyncLastAtMs            int64           `json:"syncLastAtMs"`
	SyncLastDevice          string          `json:"syncLastDevice"`
	WebdavUrl               string          `json:"webdavUrl"`
	WebdavUsername          string          `json:"webdavUsername"`
	WebdavPassword          string          `json:"webdavPassword"`

	ExternalController controller.Settings `json:"externalController"`
	Tailscale          TailscaleConfig     `json:"tailscale"`
}

// TailscaleConfig stores device-local Tailscale mesh networking settings.
// AuthKey is a local secret and must remain excluded from cloud sync payloads.
type TailscaleConfig struct {
	Enabled                bool   `json:"enabled"`
	Hostname               string `json:"hostname,omitempty"`
	ControlUrl             string `json:"controlUrl,omitempty"`
	AuthKey                string `json:"authKey,omitempty"`
	Ephemeral              bool   `json:"ephemeral,omitempty"`
	AcceptRoutes           bool   `json:"acceptRoutes,omitempty"`
	ExitNode               string `json:"exitNode,omitempty"`
	ExitNodeAllowLanAccess bool   `json:"exitNodeAllowLanAccess,omitempty"`
	DetourMode             string `json:"detourMode,omitempty"` // DIRECT | PROXY
}

func DefaultTailscaleConfig() TailscaleConfig {
	return TailscaleConfig{
		DetourMode: "DIRECT",
	}
}

type TailscalePeerStatus struct {
	StableID       string   `json:"stableId"`
	HostName       string   `json:"hostName"`
	DNSName        string   `json:"dnsName"`
	OS             string   `json:"os,omitempty"`
	TailscaleIPs   []string `json:"tailscaleIps"`
	Online         bool     `json:"online"`
	ExitNode       bool     `json:"exitNode"`
	ExitNodeOption bool     `json:"exitNodeOption"`
	Expired        bool     `json:"expired"`
	Active         bool     `json:"active"`
	RxBytes        int64    `json:"rxBytes,omitempty"`
	TxBytes        int64    `json:"txBytes,omitempty"`
	LastSeen       int64    `json:"lastSeen,omitempty"`
	KeyExpiry      int64    `json:"keyExpiry,omitempty"`
}

type TailscaleStatusSnapshot struct {
	Running        bool                  `json:"running"`
	EndpointActive bool                  `json:"endpointActive"`
	BackendState   string                `json:"backendState"`
	AuthURL        string                `json:"authUrl,omitempty"`
	NetworkName    string                `json:"networkName,omitempty"`
	MagicDNSSuffix string                `json:"magicDnsSuffix,omitempty"`
	KeyAuth        bool                  `json:"keyAuth,omitempty"`
	Self           *TailscalePeerStatus  `json:"self,omitempty"`
	ExitNode       *TailscalePeerStatus  `json:"exitNode,omitempty"`
	Peers          []TailscalePeerStatus `json:"peers"`
	Error          string                `json:"error,omitempty"`
}

type TailscalePingResult struct {
	LatencyMs      float64 `json:"latencyMs"`
	IsDirect       bool    `json:"isDirect"`
	Endpoint       string  `json:"endpoint,omitempty"`
	PeerRelay      string  `json:"peerRelay,omitempty"`
	DERPRegionID   int32   `json:"derpRegionId,omitempty"`
	DERPRegionCode string  `json:"derpRegionCode,omitempty"`
	Error          string  `json:"error,omitempty"`
}

func DefaultTunMTU() int {
	if runtime.GOOS == "darwin" {
		return 1500
	}
	return 9000
}

func DefaultMixedPort() int {
	if runtime.GOOS == "darwin" {
		return macDefaultPort
	}
	return 2080
}

func DefaultSyncFileName() string {
	if runtime.GOOS == "darwin" {
		return macSyncFile
	}
	return "hacbox-sync-v1.json"
}

func DefaultAppSettings() AppSettings {
	return AppSettings{
		OutboundMode:           "RULE",
		SystemProxyEnabled:     runtime.GOOS != "darwin",
		TunEnabled:             false,
		MixedPort:              DefaultMixedPort(),
		ExternalController:     controller.Defaults(),
		Tailscale:              DefaultTailscaleConfig(),
		AllowLan:               false,
		StrictRoute:            true,
		Ipv6Mode:               "ENABLE",
		TunMtu:                 DefaultTunMTU(),
		TunStack:               "gvisor",
		SniffEnabled:           true,
		ResolveDestination:     false,
		BypassLan:              true,
		BypassLanInCore:        true,
		RuleSetSource:          "JSDELIVR_FIRST",
		RemoteDns:              "https://1.1.1.1/dns-query",
		RemoteDnsStrategy:      "AUTO",
		DirectDns:              "https://223.5.5.5/dns-query",
		DirectDnsStrategy:      "AUTO",
		ServerDomainStrategy:   "AUTO",
		EnableDnsRouting:       true,
		EnableFakeDns:          true,
		PerAppEnabled:          false,
		PerAppBypassMode:       true,
		PerAppEntries:          []PerAppEntry{},
		PerAppBypassEntries:    []PerAppEntry{},
		PerAppProxyEntries:     []PerAppEntry{},
		TunAppBundles:          []string{},
		TunBypassBundles:       []string{},
		TunProxyBundles:        []string{},
		PerAppDualInit:         true,
		WinBridgeBundles:       []string{},
		WinBridgeEntries:       []PerAppEntry{},
		UrlTestUrl:             "https://www.google.com/generate_204",
		UrlTestConcurrency:     20,
		ThemeMode:              "SYSTEM",
		PureBlackDark:          false,
		SeedColorIndex:         0,
		Language:               "ZH_CN",
		SelectedProfileId:      -1,
		SelectedGroupId:        1,
		ActiveRoutingProfileID: DefaultRoutingProfileID,
		ProxyGridColumns:       3,
		ProxySortMode:          "DEFAULT",
		PolicyGroupsEnabled:    false,
		ProxyViewMode:          "NODES",
		StripGroupEmojis:       true,
		LaunchAtLogin:          false,
		StartMinimized:         false,
		LightweightMode:        "TRAY",
		LightweightDelaySec:    60,
		CloseToTray:            true,
		AutoConnect:            false,
		AutoCheckUpdate:        runtime.GOOS != "darwin",
		SyncProvider:           "NONE",
		SyncFileName:           DefaultSyncFileName(),
	}
}

type CoreState string

const (
	StateStopped  CoreState = "STOPPED"
	StateStarting CoreState = "STARTING"
	StateRunning  CoreState = "RUNNING"
	StateStopping CoreState = "STOPPING"
)

type WinBridgeState string

const (
	WinBridgeStateOff            WinBridgeState = "OFF"
	WinBridgeStateStandby        WinBridgeState = "STANDBY"
	WinBridgeStateActive         WinBridgeState = "ACTIVE"
	WinBridgeStateWaitingNetwork WinBridgeState = "WAITING_NETWORK"
	WinBridgeStateRecovering     WinBridgeState = "RECOVERING"
	WinBridgeStateFailed         WinBridgeState = "FAILED"
)

type CoreStatus struct {
	MacNetwork           *MacNetwork    `json:"macNetwork,omitempty"`
	ProxyRecoveryPending bool           `json:"proxyRecoveryPending,omitempty"`
	MacStopDeferred      bool           `json:"macStopDeferred,omitempty"`
	CoreCleanupPending   bool           `json:"coreCleanupPending"`
	State                CoreState      `json:"state"`
	StatusRevision       uint64         `json:"statusRevision"`
	ServerInstanceId     string         `json:"serverInstanceId,omitempty"`
	ActiveProfileId      int64          `json:"activeProfileId"`
	ActiveProfileName    string         `json:"activeProfileName"`
	ConnectedSinceMs     int64          `json:"connectedSinceMs"`
	SystemProxyActive    bool           `json:"systemProxyActive"`
	SystemProxyWaiting   bool           `json:"systemProxyWaiting,omitempty"`
	TunActive            bool           `json:"tunActive"`
	WinBridgeActive      bool           `json:"winBridgeActive"`
	WinBridgeState       WinBridgeState `json:"winBridgeState"`
	WinBridgeMessage     string         `json:"winBridgeMessage,omitempty"`
	MixedPort            int            `json:"mixedPort"`
	LastError            string         `json:"lastError,omitempty"`
	CoreVersion          string         `json:"coreVersion"`
	SingBoxVersion       string         `json:"singBoxVersion"`
	RunningAsService     bool           `json:"runningAsService"`
	PrivilegeAvailable   bool           `json:"privilegeAvailable"`
	ActiveClashHost      string         `json:"activeClashHost,omitempty"`
	ActiveClashPort      int            `json:"activeClashPort,omitempty"`
	ActiveNativePort     int            `json:"activeNativePort,omitempty"`
	NativeDashboardReady bool           `json:"nativeDashboardReady,omitempty"`
	ControllerEpoch      uint64         `json:"controllerEpoch,omitempty"`
}

type CoreStatsSnapshot struct {
	Running             bool  `json:"running"`
	UplinkTotal         int64 `json:"uplinkTotal"`
	DownlinkTotal       int64 `json:"downlinkTotal"`
	ProxyUplinkTotal    int64 `json:"proxyUplinkTotal"`
	ProxyDownlinkTotal  int64 `json:"proxyDownlinkTotal"`
	DirectUplinkTotal   int64 `json:"directUplinkTotal"`
	DirectDownlinkTotal int64 `json:"directDownlinkTotal"`
	UplinkRate          int64 `json:"uplinkRate"`
	DownlinkRate        int64 `json:"downlinkRate"`
	ProxyUpRate         int64 `json:"proxyUpRate"`
	ProxyDownRate       int64 `json:"proxyDownRate"`
	DirectUpRate        int64 `json:"directUpRate"`
	DirectDownRate      int64 `json:"directDownRate"`
	ActiveConnections   int   `json:"activeConnections"`
	MemoryBytes         int64 `json:"memoryBytes"`
	Goroutines          int   `json:"goroutines"`
	LogCount            int   `json:"logCount"`
}

type ActiveConnection struct {
	ID          string `json:"id"`
	Network     string `json:"network"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Domain      string `json:"domain"`
	Protocol    string `json:"protocol"`
	Outbound    string `json:"outbound"`
	Direct      bool   `json:"direct"`
	Rule        string `json:"rule"`
	Process     string `json:"process"`
	ProcessName string `json:"processName"`
	StartTimeMs int64  `json:"startTimeMs"`
	Upload      int64  `json:"upload"`
	Download    int64  `json:"download"`
}

type AppTrafficDelta struct {
	ProfileID   int64  `json:"profileId,omitempty"`
	App         string `json:"app"`
	ProcessPath string `json:"processPath,omitempty"`
	ProxyUp     int64  `json:"proxyUp"`
	ProxyDown   int64  `json:"proxyDown"`
	DirectUp    int64  `json:"directUp"`
	DirectDown  int64  `json:"directDown"`
}

type DomainTrafficDelta struct {
	Domain     string `json:"domain"`
	ProxyUp    int64  `json:"proxyUp"`
	ProxyDown  int64  `json:"proxyDown"`
	DirectUp   int64  `json:"directUp"`
	DirectDown int64  `json:"directDown"`
}

type DomainTrafficRankItem struct {
	Domain     string `json:"domain"`
	ProxyUp    int64  `json:"proxyUp"`
	ProxyDown  int64  `json:"proxyDown"`
	DirectUp   int64  `json:"directUp"`
	DirectDown int64  `json:"directDown"`
	TotalBytes int64  `json:"totalBytes"`
}

type TrafficTimeBucket struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	ProxyBytes  int64  `json:"proxyBytes"`
	DirectBytes int64  `json:"directBytes"`
	TotalBytes  int64  `json:"totalBytes"`
}

type AppTrafficRankItem struct {
	AppID       string `json:"appId"`
	Label       string `json:"label"`
	ProcessPath string `json:"processPath,omitempty"`
	ProxyUp     int64  `json:"proxyUp"`
	ProxyDown   int64  `json:"proxyDown"`
	DirectUp    int64  `json:"directUp"`
	DirectDown  int64  `json:"directDown"`
	TotalBytes  int64  `json:"totalBytes"`
}

type NodeTrafficTotal struct {
	TxBytes int64 `json:"txBytes"`
	RxBytes int64 `json:"rxBytes"`
}

type TrafficStatsResponse struct {
	Range      string                     `json:"range"` // "day" | "week" | "month"
	TotalBytes int64                      `json:"totalBytes"`
	ProxyUp    int64                      `json:"proxyUp"`
	ProxyDown  int64                      `json:"proxyDown"`
	DirectUp   int64                      `json:"directUp"`
	DirectDown int64                      `json:"directDown"`
	Buckets    []TrafficTimeBucket        `json:"buckets"`
	Apps       []AppTrafficRankItem       `json:"apps"`
	Domains    []DomainTrafficRankItem    `json:"domains"`
	Nodes      map[int64]NodeTrafficTotal `json:"nodes"`
}

type RuleSetEntry struct {
	Tag                  string `json:"tag"`
	Name                 string `json:"name"`
	SourceType           string `json:"sourceType"` // "BUNDLED" | "CATALOG" | "REMOTE_URL"
	Format               string `json:"format"`     // "binary" | "source"
	URL                  string `json:"url,omitempty"`
	MirrorAware          bool   `json:"mirrorAware"`
	AutoUpdateIntervalHr int    `json:"autoUpdateIntervalHr"`
	FileSizeBytes        int64  `json:"fileSizeBytes"`
	LastUpdatedMs        int64  `json:"lastUpdatedMs"`
	LastError            string `json:"lastError,omitempty"`
	Ready                bool   `json:"ready"`
}

type CoreLogEntry struct {
	ID          int64  `json:"id"`
	TimestampMs int64  `json:"timestampMs"`
	Level       int    `json:"level"`
	Message     string `json:"message"`
}

type EgressIpInfo struct {
	IP           string   `json:"ip"`
	CountryCode  string   `json:"countryCode"`
	Country      string   `json:"country"`
	City         string   `json:"city"`
	Org          string   `json:"org"`
	ASN          string   `json:"asn"`
	IpType       string   `json:"ipType"`  // RESIDENTIAL | MOBILE | DATACENTER | BUSINESS | EDUCATION | UNKNOWN
	Quality      string   `json:"quality"` // CLEAN | GOOD | MODERATE | RISKY | UNKNOWN
	AbuserScore  *float64 `json:"abuserScore,omitempty"`
	IsProxyOrVpn bool     `json:"isProxyOrVpn"`
	IsDirect     bool     `json:"isDirect"`
	Source       string   `json:"source"`
	CheckedAtMs  int64    `json:"checkedAtMs"`
}

type InstalledAppInfo struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	ExecPath   string `json:"execPath"`
	InstallDir string `json:"installDir"`
	BundleID   string `json:"bundleId,omitempty"`
	IconData   string `json:"iconData,omitempty"` // data:image/png;base64,...
	Platform   string `json:"platform"`
}

type RunningProcessInfo struct {
	PID      uint32 `json:"pid"`
	Name     string `json:"name"`
	ExecPath string `json:"execPath"`
	Dir      string `json:"dir"`
	IconData string `json:"iconData,omitempty"`
}

type AppBundleInfo struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Category      string   `json:"category"` // ai_ide | dev_tools | chat_media | browser | gaming
	Installed     bool     `json:"installed"`
	Enabled       bool     `json:"enabled"`
	ProcessHints  []string `json:"processHints"`
	DetectedPaths []string `json:"detectedPaths"`
	IconData      string   `json:"iconData,omitempty"`
	SupportsSync  bool     `json:"supportsSync"`
	SyncActive    bool     `json:"syncActive"`
	SyncTarget    string   `json:"syncTarget,omitempty"`
}

type PrivilegeStatus struct {
	Platform           string `json:"platform"`
	IsElevated         bool   `json:"isElevated"`
	ServiceInstalled   bool   `json:"serviceInstalled"`
	ServiceRunning     bool   `json:"serviceRunning"`
	MacSetuidGranted   bool   `json:"macSetuidGranted"`
	TunReady           bool   `json:"tunReady"`
	WinBridgeAvailable bool   `json:"winBridgeAvailable"`
	CoreExecutablePath string `json:"coreExecutablePath"`
	Message            string `json:"message,omitempty"`
}

type StateSnapshot struct {
	ConfigRevision            uint64                  `json:"configRevision"`
	UndoToken                 string                  `json:"undoToken,omitempty"`
	UndoKind                  string                  `json:"undoKind,omitempty"`
	SyncEncryptionPasswordSet bool                    `json:"syncEncryptionPasswordSet,omitempty"`
	WebdavPasswordSet         bool                    `json:"webdavPasswordSet,omitempty"`
	DeferredSubscriptionIDs   []int64                 `json:"deferredSubscriptionIds,omitempty"`
	ToolSyncWarning           bool                    `json:"toolSyncWarning,omitempty"`
	SnapshotRevision          uint64                  `json:"snapshotRevision"`
	ServerInstanceId          string                  `json:"serverInstanceId,omitempty"`
	Settings                  AppSettings             `json:"settings"`
	Groups                    []ProxyGroup            `json:"groups"`
	Profiles                  []ProxyProfile          `json:"profiles"`
	Rules                     []RoutingRule           `json:"rules"`
	RoutingProfiles           []RoutingProfile        `json:"routingProfiles,omitempty"`
	EffectiveSysProxyBypass   []string                `json:"effectiveSysProxyBypass"`
	PolicyGroups              []PolicyGroup           `json:"policyGroups"`
	RuntimeGroups             []OutboundGroupSnapshot `json:"runtimeGroups"`
	Status                    CoreStatus              `json:"status"`
	TailscaleStatus           TailscaleStatusSnapshot `json:"tailscaleStatus"`
	Privilege                 PrivilegeStatus         `json:"privilege"`
	Timestamp                 int64                   `json:"timestamp"`
}

func NowMs() int64 {
	return time.Now().UnixMilli()
}
