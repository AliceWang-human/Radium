export type ProxyProtocol =
  | 'VLESS'
  | 'VMESS'
  | 'SHADOWSOCKS'
  | 'TROJAN'
  | 'HYSTERIA2'
  | 'HYSTERIA'
  | 'TUIC'
  | 'ANYTLS'
  | 'SHADOWTLS'
  | 'SSH'
  | 'SNELL'
  | 'WIREGUARD'
  | 'NAIVE'
  | 'SHADOWSOCKSR'
  | 'JUICITY'
  | 'MIERU'
  | 'TRUSTTUNNEL'
  | 'MASQUE'
  | 'OPENVPN'
  | 'OPENCONNECT'
  | 'SOCKS5'
  | 'HTTP'
  | 'CHAIN'
  | 'CUSTOM'

export interface ProxyConfig {
  protocol: ProxyProtocol
  server: string
  serverPort: number
  uuid?: string
  password?: string
  username?: string
  method?: string
  alterId?: number
  security?: string
  flow?: string
  packetEncoding?: string
  plugin?: string
  pluginOpts?: string
  ssUotVersion?: number
  tcpOnly?: boolean
  transport?: string
  transportHeaders?: Record<string, string[]>
  httpMethod?: string
  transportPath?: string
  transportHost?: string
  grpcServiceName?: string
  xhttpMode?: string
  xhttpExtra?: string
  vlessEncryption?: string
  wsEarlyData?: number
  wsEarlyDataHeader?: string
  wgAmnezia?: Record<string, string>
  realmUrl?: string
  realmId?: string
  realmToken?: string
  realmStun?: string[]
  realmIpVersion?: number
  ocFlavor?: string
  ocPath?: string
  ocAuthGroup?: string
  ocCookie?: string
  ocNoUdp?: boolean
  ocFingerprint?: string
  ocCa?: string
  ocCertificate?: string
  ocKey?: string
  tlsEnabled?: boolean
  sni?: string
  alpn?: string[]
  allowInsecure?: boolean
  tlsCertificate?: string
  utlsFingerprint?: string
  realityEnabled?: boolean
  realityPublicKey?: string
  realityShortId?: string
  echEnabled?: boolean
  echConfig?: string
  echQueryServerName?: string
  muxEnabled?: boolean
  muxProtocol?: string
  muxMaxConnections?: number
  muxMinStreams?: number
  muxMaxStreams?: number
  muxPadding?: boolean
  naiveQuic?: boolean
  naiveUot?: boolean
  naiveUotVersion?: number
  naiveInsecureConcurrency?: number
  socksVersion?: string
  upMbps?: number
  downMbps?: number
  obfsType?: string
  obfsPassword?: string
  serverPorts?: string[]
  hopInterval?: string
  idleSessionCheckInterval?: string
  idleSessionTimeout?: string
  minIdleSession?: number
  protocolVersion?: number
  sshPrivateKey?: string
  sshPrivateKeyPassphrase?: string
  sshHostKey?: string[]
  sshClientVersion?: string
  snellUserKey?: string
  snellReuse?: boolean
  snellMode?: string
  congestionControl?: string
  udpRelayMode?: string
  zeroRttHandshake?: boolean
  wgPrivateKey?: string
  wgPeerPublicKey?: string
  wgPreSharedKey?: string
  wgLocalAddresses?: string[]
  wgReserved?: number[]
  wgAllowedIPs?: string[]
  wgPersistentKeepalive?: number
  wgAdditionalPeers?: {
    address: string
    port: number
    public_key: string
    pre_shared_key?: string
    allowed_ips: string[]
    persistent_keepalive_interval?: number
    reserved?: number[]
  }[]
  wgMtu?: number
  ssrProtocol?: string
  ssrProtocolParam?: string
  ssrObfs?: string
  ssrObfsParam?: string
  juicityPinnedCertSha256?: string
  mieruPortRange?: string
  mieruTransport?: string
  mieruMultiplexing?: string
  mieruHandshakeMode?: string
  mieruTrafficPattern?: string
  mieruMtu?: number
  mieruDialerProtocol?: string
  mieruDialerHost?: string
  mieruDialerPort?: number
  mieruDialerUdpAssociate?: boolean
  mieruDialerUsername?: string
  mieruDialerPassword?: string
  trustTunnelQuic?: boolean
  trustTunnelHealthCheck?: boolean
  masquePrivateKey?: string
  masquePublicKey?: string
  masqueLocalAddresses?: string[]
  masqueUri?: string
  masqueMtu?: number
  masqueNetwork?: string
  ovpnMode?: string
  ovpnNetwork?: string
  ovpnCaCert?: string
  ovpnPeerFingerprints?: string[]
  ovpnClientCert?: string
  ovpnClientKey?: string
  ovpnStaticKey?: string
  ovpnTlsCryptType?: string
  ovpnTlsCryptKey?: string
  ovpnKeyDirection?: string
  ovpnCipher?: string
  ovpnDataCiphers?: string[]
  ovpnAuth?: string
  ovpnLocalAddresses?: string[]
  ovpnMtu?: number
  serverDns?: string
  serverDnsFallbacks?: string[]
  rawSingBoxJson?: string
  detourRef?: string
  chainHops?: string[]
  sourceProvider?: string
  sourceName?: string
}

export interface PolicyGroup {
  userManaged?: boolean
  id: number
  tag: string
  type: 'selector' | 'urltest' | 'fallback' | string
  selected: string
  selectedByDefault?: boolean
  memberRefs: string[]
  sourceGroupIds: number[]
  includeAllNodes: boolean
  includeRegex: string
  excludeRegex: string
  url: string
  intervalSec: number
  toleranceMs: number
  idleTimeoutSec: number
  interruptExistConnections: boolean
  hidden: boolean
  orderIndex: number
  originGroupId?: number
}

export interface OutboundGroupSnapshot {
  tag: string
  type: string
  selected: string
  resolved: string
  chain: string[]
  delayMs: number
  selectable: boolean
  all: string[]
  delays?: Record<string, number>
}

export function manualDestination(groups: ProxyGroup[], profiles: ProxyProfile[], settings: AppSettings | null, requested = 0) {
  for (const id of [requested, profiles.find(p => p.id === settings?.selectedProfileId)?.groupId, settings?.selectedGroupId]) {
    const match = groups.find(group => group.id === id && group.type === 'MANUAL')
    if (match) return match
  }
  return groups.find(group => group.type === 'MANUAL')
}

export type GroupType = 'MANUAL' | 'SUBSCRIPTION'

export interface ProxyGroup {
  sourcePending?: boolean
  editRevision?: string
  id: number
  name: string
  type: GroupType
  subscriptionUrl?: string
  userAgent?: string
  proxyOnly?: boolean
  autoUpdate: boolean
  autoUpdateIntervalHr: number
  lastUpdatedMs: number
  uploadBytes: number
  downloadBytes: number
  quotaReported?: boolean
  expiryReported?: boolean
  usageReported?: boolean
  totalBytes: number
  expireMs: number
  orderIndex: number
  importMode?: 'NODES_ONLY' | 'FULL_CONFIG' | string
  defaultOutbound?: string
  hostsJson?: string
  routingProfileId?: string
}

export interface ProbeTiming {
  live?: boolean
  startup?: number
  dns?: number
  setup?: number
  tls?: number
  firstByte?: number
  reusedRTT?: number
  retry?: number
  total: number
}

export interface ProxyProfile {
  measurement?: { run?: string; at: number; reason?: string; lastSuccess?: number; timing?: ProbeTiming }
  id: number
  groupId: number
  name: string
  protocol: ProxyProtocol
  config: ProxyConfig
  latencyMs: number
  orderIndex: number
  createdAt: number
  txBytes: number
  rxBytes: number
}

export interface RoutingRule {
  userManaged?: boolean
  id: number
  name: string
  enabled: boolean
  orderIndex: number
  domains: string
  domainSuffixes: string
  domainKeywords: string
  domainRegexes?: string
  ipCidrs: string
  ruleSets: string
  ports: string
  packages?: string
  network: string
  processNames: string
  processPaths: string
  processPathRegexes: string
  invert?: boolean
  allowDrop?: boolean
  rejectMethod?: string
  outbound: 'direct' | 'proxy' | 'block' | string
  originGroupId?: number
  profileId?: string
}

// Editor feedback only. The core parses and normalizes the saved constraint.
export function validRulePorts(value: string): boolean {
  if (!value.trim()) return true
  const items = value.split(/[,;\r\n/]/).filter(Boolean)
  return items.length > 0 && items.every(item => {
    const range = item.trim().match(/^(\d+)(?:\s*[-:]\s*(\d+))?$/)
    if (!range) return false
    const low = Number(range[1]), high = Number(range[2] ?? range[1])
    return 1 <= low && low <= high && high <= 65535
  })
}

// Scope, identity and ordering belong to the daemon, never to an edit.
const editableRuleFields = [
  'name', 'enabled', 'domains', 'domainSuffixes', 'domainKeywords', 'domainRegexes', 'ipCidrs', 'ruleSets', 'ports',
  'packages', 'network', 'processNames', 'processPaths', 'processPathRegexes', 'invert',
  'allowDrop', 'rejectMethod', 'outbound'
] as const satisfies readonly (keyof RoutingRule)[]

export function ruleDelta(base: RoutingRule, draft: RoutingRule, latest?: RoutingRule) {
  const dirty = editableRuleFields.filter(key => draft[key] !== base[key])
  const changes: Partial<RoutingRule> = Object.fromEntries(dirty.map(key => [key, draft[key]]))
  const conflicts = latest ? dirty.filter(key => latest[key] !== base[key] && latest[key] !== draft[key]) : []
  return { changes, conflicts }
}

// An explicit MATCH/final owns the routing scope even without individual
// rules. An empty array means the policy is complete. Null means inherit.
export function subscriptionRules(group: ProxyGroup | undefined | null, rules: RoutingRule[]): RoutingRule[] | null {
  if (!group || group.importMode?.toUpperCase() !== 'FULL_CONFIG') return null
  const owned = rules.filter(r => r.originGroupId === group.id)
  return group.defaultOutbound || owned.length > 0 ? owned : null
}

export interface RoutingProfile {
  id: string
  name: string
  defaultOutbound: 'proxy' | 'direct' | string
  orderIndex: number
  originGroupId?: number
}

export function scopedPolicies(active: ProxyGroup | undefined | null, groups: PolicyGroup[]) {
  const origin = active?.importMode === 'FULL_CONFIG' && groups.some(g => g.originGroupId === active.id) ? active.id : 0
  return groups.filter(g => (g.originGroupId || 0) === origin)
}

export function resolveActiveGroupId(
  groups: ProxyGroup[],
  profiles: ProxyProfile[],
  settings: AppSettings | null
): number {
  const selectedProfile = profiles.find((p) => p.id === settings?.selectedProfileId) || null
  if (selectedProfile && groups.some((g) => g.id === selectedProfile.groupId)) {
    return selectedProfile.groupId
  }
  if (settings?.selectedGroupId && groups.some((g) => g.id === settings.selectedGroupId)) {
    return settings.selectedGroupId
  }
  return groups[0]?.id ?? -1
}

// An explicit final action can own an empty subscription scope. Never
// substitute the global rules for that empty list.
export function routingScope(
  settings: AppSettings | null, groups: ProxyGroup[] = [], profiles: ProxyProfile[] = [],
  routingProfiles: RoutingProfile[] = [], allRules: RoutingRule[] = [], viewedId?: string | null
) {
  const activeGroupId = resolveActiveGroupId(groups, profiles, settings)
  const activeGroup = groups.find(g => g.id === activeGroupId) ?? null
  const policyMode = Boolean(settings?.policyGroupsEnabled)
  const isFullSub = policyMode && activeGroup?.importMode?.toUpperCase() === 'FULL_CONFIG'
  const effectiveProfiles = routingProfiles.length ? routingProfiles :
    [{ id: 'default', name: '', defaultOutbound: 'proxy', orderIndex: 0 }]
  const activeRoutingProfileId = settings?.activeRoutingProfileId?.trim() || 'default'
  const boundId = activeGroup?.routingProfileId?.trim()
  const boundRoutingProfile = effectiveProfiles.find(p => p.id === boundId) ?? null
  const target = viewedId || boundRoutingProfile?.id || activeRoutingProfileId
  const currentProfile = effectiveProfiles.find(p => p.id === target) ??
    effectiveProfiles.find(p => p.id === 'default') ?? effectiveProfiles[0]
  const owned = policyMode ? subscriptionRules(activeGroup, allRules) : null
  const rules = owned ?? allRules.filter(r => !r.originGroupId && (r.profileId || 'default') === currentProfile.id)
  return {
    activeGroupId, activeGroup, policyMode, isFullSub, effectiveProfiles, activeRoutingProfileId,
    boundRoutingProfile, currentProfile, isFullSubOwned: owned !== null, rules,
    activeRuleOriginId: owned !== null ? activeGroupId : 0
  }
}

export interface GroupNodeAppend {
  targetGroupTag: string
  memberRefs: string[]
}

export interface OverrideConfig {
  enabled: boolean
  prependRules?: string[]
  appendRules?: string[]
  hosts?: Record<string, string[]>
  directDns?: string
  remoteDns?: string
  appendNodeGroups?: GroupNodeAppend[]
  jsonMergePatch?: string
}

export type PerAppMatchMode = 'dir_prefix' | 'bundle_prefix' | 'exact_path' | 'process_name' | 'regex'

export interface PerAppEntry {
  id: string
  name: string
  execPath: string
  matchMode: PerAppMatchMode
  pattern: string
  iconPath?: string
  enabled: boolean
}

export type LoginItemState = 'disabled' | 'enabled' | 'approval' | 'missing' | 'signature' | 'unavailable'

export type OutboundMode = 'RULE' | 'GLOBAL' | 'DIRECT'
export type ThemeMode = 'SYSTEM' | 'LIGHT' | 'DARK'
export type AppLanguage = 'SYSTEM' | 'ZH_CN' | 'ZH_TW' | 'EN'

export interface ControllerEndpoint {
  enabled: boolean
  port: number
  secret: string
}

export interface ExternalControllerSettings extends ControllerEndpoint {
  host?: string
  native: ControllerEndpoint & { dashboard: boolean }
  panelUrl: string
}

export interface AppSettings {
  outboundMode: OutboundMode
  systemProxyEnabled: boolean
  tunEnabled: boolean
  winBridgeEnabled: boolean
  mixedPort: number
  externalController: ExternalControllerSettings
  tailscale?: TailscaleConfig
  allowLan: boolean
  strictRoute: boolean
  ipv6Mode: 'DISABLE' | 'ENABLE' | 'PREFER' | 'ONLY'
  tunMtu: number
  tunStack: 'gvisor' | 'system' | 'mixed'
  sniffEnabled: boolean
  lowOverheadMode: boolean
  campusBootstrapEnabled: boolean
  resolveDestination: boolean
  bypassLan: boolean
  bypassLanInCore: boolean
  intranetBypass?: string
  ruleSetSource: 'JSDELIVR_FIRST' | 'GITHUB_FIRST'
  remoteDns: string
  remoteDnsStrategy: string
  directDns: string
  directDnsStrategy: string
  serverDomainStrategy: string
  enableDnsRouting: boolean
  skipDirectDnsProbe?: boolean
  enableFakeDns: boolean
  perAppEnabled: boolean
  perAppBypassMode: boolean
  perAppEntries: PerAppEntry[]
  perAppBypassEntries?: PerAppEntry[]
  perAppProxyEntries?: PerAppEntry[]
  tunAppBundles: string[]
  tunBypassBundles?: string[]
  tunProxyBundles?: string[]
  winBridgeBundles: string[]
  winBridgeEntries: PerAppEntry[]
  urlTestUrl: string
  urlTestConcurrency: number
  themeMode: ThemeMode
  pureBlackDark: boolean
  seedColorIndex: number
  language: AppLanguage
  selectedProfileId: number
  selectedGroupId: number
  activeRoutingProfileId?: string
  lastProfileByGroup?: Record<string, number>
  proxyGridColumns: number
  proxyViewMode?: 'NODES' | 'POLICY'
  proxyViewModeChosen?: boolean
  proxySortMode: 'DEFAULT' | 'LATENCY_ASC' | 'NAME_ASC'
  policyGroupsEnabled?: boolean
  stripGroupEmojis?: boolean
  overrideJson?: string
  launchAtLogin: boolean
  startMinimized: boolean
  autoLightweight?: boolean
  lightweightMode?: 'TRAY' | 'CORE'
  lightweightDelaySec?: number
  closeToTray: boolean
  autoConnect: boolean
  autoCheckUpdate?: boolean
  dismissedUpdateVersion?: string
  syncProvider: 'NONE' | 'WEBDAV'
  syncFileName: string
  syncEncryptionPassword: string
  syncLastAtMs: number
  syncLastDevice: string
  webdavUrl: string
  webdavUsername: string
  webdavPassword: string
}

export interface TailscaleConfig {
  enabled: boolean
  hostname?: string
  controlUrl?: string
  authKey?: string
  ephemeral?: boolean
  acceptRoutes?: boolean
  exitNode?: string
  exitNodeAllowLanAccess?: boolean
  detourMode?: 'DIRECT' | 'PROXY' | string
}

export interface TailscalePeerStatus {
  stableId: string
  hostName: string
  dnsName: string
  os?: string
  tailscaleIps: string[]
  online: boolean
  exitNode: boolean
  exitNodeOption: boolean
  expired: boolean
  active: boolean
  rxBytes?: number
  txBytes?: number
  lastSeen?: number
  keyExpiry?: number
}

export interface TailscaleStatusSnapshot {
  running: boolean
  endpointActive: boolean
  backendState: string
  authUrl?: string
  networkName?: string
  magicDnsSuffix?: string
  keyAuth?: boolean
  self?: TailscalePeerStatus
  exitNode?: TailscalePeerStatus
  peers: TailscalePeerStatus[]
  error?: string
}

export interface TailscalePingResult {
  latencyMs: number
  isDirect: boolean
  endpoint?: string
  peerRelay?: string
  derpRegionId?: number
  derpRegionCode?: string
  error?: string
}

export interface CloudRemoteMeta {
  prepared?: boolean
  localRules?: string[]
  localPolicies?: string[]
  localRoutes?: string[]
  conflicts?: string[]
  ruleSetChanges?: { added?: string[]; replaced?: string[]; removed?: string[]; retained?: string[] }
  ruleDependencies?: import('./mac-backup').RuleDependency[]
  token?: string
  exists: boolean
  encrypted: boolean
  updatedAtMs: number
  deviceName: string
  platform: string
  groupCount: number
  profileCount: number
  ruleCount: number
  sizeBytes: number
}

export interface ReleaseAssetInfo {
  assetId: string
  name: string
  size: number
  downloadUrl: string
  sha256: string
}

export interface DesktopReleaseInfo {
  latestTag: string
  latestVersion: string
  singBoxVersion: string
  publishedAt: string
  prerelease: boolean
  releaseNotes: string
  htmlUrl: string
  updateAsset: ReleaseAssetInfo | null
  installerAsset: ReleaseAssetInfo | null
}

export type DesktopUpdatePhase =
  | 'IDLE'
  | 'CHECKING'
  | 'DOWNLOADING'
  | 'PAUSED'
  | 'VERIFYING'
  | 'READY'
  | 'INSTALLING'
  | 'FAILED'

export interface DesktopUpdateState {
  /** Present only for Mac builds with an update source. */
  macAutomatic?: boolean
  /** Rust orders command replies and events from the same update session. */
  macChecking?: boolean
  macOfferedVersion?: string | null
  macPackageReplaced?: boolean
  macRevision?: number
  macResult?: 'installed' | 'rolled-back'
  macInstallStep?: 'checkingApp' | 'restoringNetwork' | 'preparingRestart' | null
  phase: DesktopUpdatePhase
  currentVersion: string
  checkedAtMs: number
  hasUpdate: boolean
  release: DesktopReleaseInfo | null
  downloadedBytes: number
  totalBytes: number
  speedBytesPerSec: number
  viaProxy?: boolean
  sha256Verified?: boolean
  readyFilePath: string
  targetVersion: string
  error: string | null
}

export type CoreState = 'STOPPED' | 'STARTING' | 'RUNNING' | 'STOPPING'

export type WinBridgeState = 'OFF' | 'STANDBY' | 'ACTIVE' | 'WAITING_NETWORK' | 'RECOVERING' | 'FAILED'

export type SystemProxyCheck = 'OFF' | 'CHECKING' | 'ACTIVE' | 'EXTERNAL' | 'FAILED'

// Both the Settings action and the native menu must follow the acknowledged
// listener, not a saved switch. The Rust owner rechecks before detaching.
export function canMacHandoff(state: {
  ready: boolean
  settings: AppSettings | null
  status: CoreStatus | null
  coreDisconnected: boolean
  macNetworkAction: string | null
  macServiceAction: string | null
}) {
  const { status, settings } = state
  return Boolean(state.ready && !state.coreDisconnected && !state.macNetworkAction && !state.macServiceAction &&
    status?.state === 'RUNNING' && status.macNetwork?.edition === 'release' && status.serverInstanceId &&
    !status.proxyRecoveryPending && !status.macStopDeferred && !status.systemProxyWaiting &&
    settings && Number.isInteger(status.mixedPort) && status.mixedPort >= 1024 && status.mixedPort <= 65535 &&
    status.mixedPort === settings.mixedPort && !status.coreCleanupPending &&
    (!settings.systemProxyEnabled || status.macNetwork.systemProxy) && (!settings.tunEnabled || status.macNetwork.tun) &&
    status.systemProxyActive === settings.systemProxyEnabled && status.tunActive === settings.tunEnabled)
}

// macEdition is supplied by the signed preload. Only an explicitly compatible
// core can offer takeover controls. Missing/old Mac snapshots stay local.
export function desktopNetwork(macEdition: string | undefined, core?: CoreStatus['macNetwork']) {
  if (macEdition === undefined) return { systemProxy: true, tun: true, perApp: true, winBridge: true, allowLan: true }
  const release = macEdition === 'release' && core?.edition === 'release'
  return {
    systemProxy: release && core?.systemProxy === true,
    tun: release && core?.tun === true,
    perApp: release && core?.tun === true && core.perApp === true,
    winBridge: false,
    allowLan: false
  }
}

export interface CoreStatus {
  macNetwork?: { edition: string; systemProxy: boolean; tun: boolean; perApp?: boolean }
  proxyRecoveryPending?: boolean
  /** An old engine still owns resources after its lifecycle deadline. */
  coreCleanupPending?: boolean
  /** The user requested a full stop. Recovery must finish that same stop. */
  macStopDeferred?: boolean
  state: CoreState
  statusRevision?: number
  serverInstanceId?: string
  selectionRecoveryPending?: boolean
  activeProfileId: number
  activeProfileName: string
  connectedSinceMs: number
  systemProxyActive: boolean
  systemProxyChange?: 'external' | 'disabled'
  systemProxyWaiting?: boolean
  tunActive: boolean
  winBridgeActive: boolean
  winBridgeState?: WinBridgeState
  winBridgeMessage?: string
  mixedPort: number
  activeClashHost?: string
  activeClashPort?: number
  activeNativePort?: number
  nativeDashboardReady?: boolean
  controllerEpoch?: number
  lastError?: string
  coreVersion: string
  singBoxVersion: string
  runningAsService: boolean
  privilegeAvailable: boolean
}

// A policy selector can resolve to the same node through an automatic group.
// Clicking that node still means "pin it", so let the core inspect the selector.
export function canSelectMacProfile(settings: AppSettings | null, status: CoreStatus | null, profileId: number): boolean {
  if (!settings || status?.selectionRecoveryPending || settings.outboundMode === 'DIRECT' ||
      (status?.state !== 'RUNNING' && status?.state !== 'STOPPED')) return false
  return settings.policyGroupsEnabled || settings.selectedProfileId !== profileId ||
    (status.state === 'RUNNING' && status.activeProfileId !== profileId)
}

// Keep the requested switch state separate from the system proxy the Mac core owns.
export function resolveMacSystemProxyCheck(
  status: CoreStatus | null | undefined,
  enabled: boolean
): SystemProxyCheck {
  if (!enabled || status?.state !== 'RUNNING') return 'OFF'
  if (status.systemProxyChange) return 'EXTERNAL'
  if (status.systemProxyWaiting) return 'CHECKING'
  return status.systemProxyActive ? 'ACTIVE' : 'FAILED'
}

export interface VersionedPayloadMeta {
  revision: number
  instanceId: string
}

export function extractStatusMeta(status: CoreStatus | null | undefined): VersionedPayloadMeta {
  const revision =
    typeof status?.statusRevision === 'number' && status.statusRevision > 0 ? status.statusRevision : 0
  const instanceId = typeof status?.serverInstanceId === 'string' ? status.serverInstanceId : ''
  return { revision, instanceId }
}

export function extractSnapshotMeta(snapshot: StateSnapshot | null | undefined): VersionedPayloadMeta {
  const snapRev =
    typeof snapshot?.snapshotRevision === 'number' && snapshot.snapshotRevision > 0
      ? snapshot.snapshotRevision
      : 0
  const statusRev =
    typeof snapshot?.status?.statusRevision === 'number' && snapshot.status.statusRevision > 0
      ? snapshot.status.statusRevision
      : 0
  const revision = Math.max(snapRev, statusRev)
  const instanceId =
    (typeof snapshot?.serverInstanceId === 'string' && snapshot.serverInstanceId) ||
    (typeof snapshot?.status?.serverInstanceId === 'string' && snapshot.status.serverInstanceId) ||
    ''
  return { revision, instanceId }
}

export class SnapshotVersionGuard {
  // The native bridge announces a new session before any new process can
  // publish events. Only reset() admits a different instance on that channel.
  constructor(private readonly pinned = false) {}
  private lastRevision = 0
  private hasSeenVersioned = false
  private lastInstanceId = ''
  private previousInstanceId = ''
  private retiredInstanceIds = new Set<string>()
  private static readonly MAX_RETIRED_INSTANCES = 32

  private retireInstance(instanceId: string): void {
    if (!instanceId) return
    this.retiredInstanceIds.add(instanceId)
    while (this.retiredInstanceIds.size > SnapshotVersionGuard.MAX_RETIRED_INSTANCES) {
      const oldest = this.retiredInstanceIds.values().next().value
      if (oldest === undefined) break
      this.retiredInstanceIds.delete(oldest)
    }
  }

  public reset(): void {
    // Do NOT permanently retire lastInstanceId across transport reconnects: the same Windows
    // background service may still be alive (including after a transient stdio fallback A -> B -> A).
    // Clear prior connection's retired set and keep only the immediately preceding instance as candidate
    // to retire once a DIFFERENT instanceId proves replacement on this new connection.
    if (this.lastInstanceId) {
      this.previousInstanceId = this.lastInstanceId
    }
    this.retiredInstanceIds.clear()
    this.lastRevision = 0
    this.hasSeenVersioned = false
    this.lastInstanceId = ''
  }

  public accept(meta: VersionedPayloadMeta): boolean {
    const { revision, instanceId } = meta
    // Never accept late snapshots or status events from a confirmed-retired daemon instance.
    if (this.pinned && (!Number.isSafeInteger(revision) ||
      (instanceId && this.lastInstanceId && instanceId !== this.lastInstanceId))) return false
    if (instanceId && this.retiredInstanceIds.has(instanceId)) {
      return false
    }
    if (instanceId && this.previousInstanceId) {
      if (instanceId !== this.previousInstanceId) {
        this.retireInstance(this.previousInstanceId)
      }
      this.previousInstanceId = ''
    }
    // A brand-new daemon serverInstanceId starts a fresh revision sequence cleanly.
    if (instanceId && this.lastInstanceId && instanceId !== this.lastInstanceId) {
      this.retireInstance(this.lastInstanceId)
      this.lastInstanceId = instanceId
      this.lastRevision = revision
      this.hasSeenVersioned = revision > 0
      return true
    }
    if (instanceId && !this.lastInstanceId) {
      this.lastInstanceId = instanceId
    }
    if (revision <= 0) {
      // Once any versioned status/snapshot has been seen for this daemon session,
      // reject unversioned/omitted-rev payloads (e.g. stale pre-transition bootstrap).
      return !this.hasSeenVersioned
    }
    if (this.hasSeenVersioned && revision < this.lastRevision) {
      return false
    }
    this.hasSeenVersioned = true
    if (revision > this.lastRevision) {
      this.lastRevision = revision
    }
    return true
  }

  public acceptStatus(status: CoreStatus | null | undefined): boolean {
    return this.accept(extractStatusMeta(status))
  }

  public acceptSnapshot(snapshot: StateSnapshot | null | undefined): boolean {
    return this.accept(extractSnapshotMeta(snapshot))
  }
}

export function isStatusRevisionStale(
  incoming: CoreStatus | null | undefined,
  lastAcceptedRevision: number
): boolean {
  if (lastAcceptedRevision <= 0) {
    return false
  }
  const rev = incoming?.statusRevision
  if (typeof rev !== 'number' || rev <= 0) {
    return true
  }
  return rev < lastAcceptedRevision
}

export function resolveWinBridgeRuntimeState(
  status: Pick<CoreStatus, 'state' | 'winBridgeActive' | 'winBridgeState'> | null | undefined,
  settings: Pick<AppSettings, 'winBridgeEnabled' | 'tunEnabled' | 'outboundMode'> | null | undefined
): WinBridgeState {
  const wantBridge = Boolean(
    settings?.winBridgeEnabled &&
      !settings?.tunEnabled &&
      (settings?.outboundMode || '').toUpperCase() !== 'DIRECT'
  )
  if (!wantBridge) return 'OFF'
  const reported = status?.winBridgeState
  if (reported && reported !== 'OFF') {
    if (reported === 'ACTIVE' && !status?.winBridgeActive) {
      return 'FAILED'
    }
    return reported
  }
  if (status?.state !== 'RUNNING') return 'OFF'
  return status.winBridgeActive ? 'ACTIVE' : 'FAILED'
}

export interface CoreStatsSnapshot {
  running: boolean
  uplinkTotal: number
  downlinkTotal: number
  proxyUplinkTotal: number
  proxyDownlinkTotal: number
  directUplinkTotal: number
  directDownlinkTotal: number
  uplinkRate: number
  downlinkRate: number
  proxyUpRate: number
  proxyDownRate: number
  directUpRate: number
  directDownRate: number
  activeConnections: number
  memoryBytes: number
  goroutines: number
  logCount?: number
}

export interface ActiveConnection {
  id: string
  network: string
  source: string
  destination: string
  domain: string
  protocol: string
  direct?: boolean
  outbound: string
  rule: string
  process: string
  processName: string
  startTimeMs: number
  upload: number
  download: number
}

export function directConnection(c: ActiveConnection) {
  return c.direct ?? (c.outbound.toLowerCase() === 'direct')
}

export function selectConnections(rows: ActiveConnection[], query: string, filter: 'all' | 'proxy' | 'direct') {
  const q = query.trim().toLowerCase()
  const reuse = !q && filter === 'all'
  const filtered: ActiveConnection[] = reuse ? rows : []
  let direct = 0
  let proxy = 0
  for (const c of rows) {
    if (q && !c.domain.toLowerCase().includes(q) && !c.destination.toLowerCase().includes(q) &&
      !c.process.toLowerCase().includes(q) && !c.processName.toLowerCase().includes(q) &&
      !c.rule.toLowerCase().includes(q)) continue
    const local = directConnection(c)
    if (local) direct++
    else proxy++
    if (!reuse && (filter === 'all' || (filter === 'direct') === local)) filtered.push(c)
  }
  return { filtered, direct, proxy }
}

export type TrafficRange = 'day' | 'week' | 'month'

export interface TrafficTimeBucket {
  key: string
  label: string
  proxyBytes: number
  directBytes: number
  totalBytes: number
}

export interface AppTrafficRankItem {
  appId: string
  label: string
  processPath?: string
  proxyUp: number
  proxyDown: number
  directUp: number
  directDown: number
  totalBytes: number
}

export interface DomainTrafficRankItem {
  domain: string
  proxyUp: number
  proxyDown: number
  directUp: number
  directDown: number
  totalBytes: number
}

export interface TrafficStatsResponse {
  persistencePending?: boolean
  nodeAttributionSinceMs?: number
  range: TrafficRange
  totalBytes: number
  proxyUp: number
  proxyDown: number
  directUp: number
  directDown: number
  buckets: TrafficTimeBucket[]
  apps: AppTrafficRankItem[]
  domains?: DomainTrafficRankItem[]
  nodes?: Record<string, { txBytes: number; rxBytes: number }>
}

export interface RuleSetEntry {
  tag: string
  name: string
  sourceType: 'BUNDLED' | 'CATALOG' | 'REMOTE_URL'
  format: 'binary' | 'source'
  url?: string
  mirrorAware: boolean
  autoUpdateIntervalHr: number
  fileSizeBytes: number
  lastUpdatedMs: number
  lastError?: string
  ready: boolean
}

export interface CatalogRuleSet {
  tag: string
  name: string
  category: string
}

export interface RuleSetsListResponse {
  entries: RuleSetEntry[]
  catalog: CatalogRuleSet[]
}

export interface CoreLogEntry {
  id: number
  timestampMs: number
  level: number
  message: string
}

/**
 * Deterministic total ordering for merged Go LogHub entries (positive monotonic IDs)
 * and Electron main-process `[core]` stderr entries (negative decrementing IDs: -1 older than -2).
 */
export function compareLogEntries(a: CoreLogEntry, b: CoreLogEntry): number {
  if (a.timestampMs !== b.timestampMs) return a.timestampMs - b.timestampMs
  if (a.id < 0 && b.id < 0) return b.id - a.id
  if (a.id >= 0 && b.id >= 0) return a.id - b.id
  return a.id >= 0 ? -1 : 1
}

export interface EgressIpInfo {
  ip: string
  countryCode: string
  country: string
  city: string
  org: string
  asn: string
  ipType: string
  quality: string
  abuserScore?: number
  isProxyOrVpn: boolean
  isDirect: boolean
  source: string
  checkedAtMs: number
}

export interface InstalledAppInfo {
  id: string
  name: string
  execPath: string
  installDir: string
  bundleId?: string
  iconData?: string
  platform: string
}

export interface RunningProcessInfo {
  pid: number
  name: string
  execPath: string
  dir: string
  iconData?: string
}

export type AppBundleCategory = 'ai_ide' | 'dev_tools' | 'chat_media' | 'browser' | 'gaming'

export interface AppBundleInfo {
  id: string
  name: string
  category: AppBundleCategory
  installed: boolean
  enabled: boolean
  processHints: string[]
  detectedPaths: string[]
  iconData?: string
  supportsSync: boolean
  syncActive: boolean
  syncTarget?: string
}

export interface PrivilegeStatus {
  platform: string
  isElevated: boolean
  serviceInstalled: boolean
  serviceRunning: boolean
  macSetuidGranted: boolean
  tunReady: boolean
  winBridgeAvailable: boolean
  coreExecutablePath: string
  message?: string
}

// The Mac core verifies one helper for both System Proxy and TUN. An old
// installation may still be present. Only tunReady confirms the grant.
// serviceRunning tracks the live lease and is normally false while idle.
export function macNetworkAuthorized(privilege?: PrivilegeStatus | null): boolean {
  return privilege?.platform === 'darwin' && privilege.serviceInstalled === true &&
    privilege.tunReady === true && !privilege.message
}

export function macGrantNeeded(edition: string | undefined, settings: AppSettings | null,
  status: CoreStatus | null, privilege: PrivilegeStatus | null,
  mode: 'systemProxy' | 'tun' = 'systemProxy'): 'systemProxy' | 'tun' | null {
  if (edition !== 'release' || !settings || macNetworkAuthorized(privilege)) return null
  return desktopNetwork(edition, status?.macNetwork)[mode] ? mode : null
}

export interface StateSnapshot {
  runtimePending?: boolean
  runtimeGeneration?: number
  operationProtocol?: number
  configRevision?: number
  undoToken?: string
  undoKind?: string
  syncEncryptionPasswordSet?: boolean
  tailscaleAuthKeySet?: boolean
  webdavPasswordSet?: boolean
  deferredSubscriptionIds?: number[]
  toolSyncWarning?: boolean
  snapshotRevision?: number
  serverInstanceId?: string
  settings: AppSettings
  groups: ProxyGroup[]
  profiles: ProxyProfile[]
  rules: RoutingRule[]
  routingProfiles?: RoutingProfile[]
  effectiveSysProxyBypass?: string[]
  policyGroups?: PolicyGroup[]
  runtimeGroups?: OutboundGroupSnapshot[]
  status: CoreStatus
  tailscaleStatus?: TailscaleStatusSnapshot
  privilege: PrivilegeStatus
  timestamp: number
}

export interface DesktopMeta {
  systemProxyCheck?: SystemProxyCheck
  appVersion: string
  platform: NodeJS.Platform
  arch: string
  dataDir: string
  isDev: boolean
}
