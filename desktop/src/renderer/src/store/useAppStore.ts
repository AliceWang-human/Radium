import { defaultMixedPort, isMacDesktop, isRustNetworkLab, macEdition } from '@/utils/identity'
import {
  canInstallMacService, canRevokeMacService, macInstallError, macRevokeError, macNetworkError, macPowerState, macProxyWarning,
  macServiceRecovering, macStateError, macText, macUpdateActions, canPrepareMacUpdate, type MacMode, type MacNetworkAction
} from '@/utils/macAccess'
import { create } from 'zustand'
import { resolveStrings } from '@/i18n/strings'
import { canSelectMacProfile, compareLogEntries, desktopNetwork, macGrantNeeded, macNetworkAuthorized, SnapshotVersionGuard } from '@shared/types'
import type {
  ActiveConnection,
  AppBundleInfo,
  AppSettings,
  CatalogRuleSet,
  CoreLogEntry,
  CoreStatsSnapshot,
  CoreStatus,
  SystemProxyCheck,
  DesktopMeta,
  DesktopUpdateState,
  EgressIpInfo,
  InstalledAppInfo,
  OutboundGroupSnapshot,
  PolicyGroup,
  ProxyGroup,
  ProxyProfile,
  PrivilegeStatus,
  RoutingProfile,
  RoutingRule,
  RuleSetEntry,
  RuleSetsListResponse,
  RunningProcessInfo,
  StateSnapshot,
  TailscaleConfig,
  TailscalePingResult,
  TailscaleStatusSnapshot,
  TrafficRange,
  TrafficStatsResponse
} from '@shared/types'

export type TopTab = 'dashboard' | 'proxies' | 'profiles' | 'tools'
export type ToolDetailKey =
  | 'traffic_stats'
  | 'connections'
  | 'logs'
  | 'singbox_dashboard'
  | 'routing'
  | 'rule_sets'
  | 'mcp'
  | 'tailscale'
  | 'win_bridge'
  | 'app_proxy'
  | 'developer_tools'
  | 'cloud_sync'
  | 'updates'
  | 'settings'
export type SubPage = null | ToolDetailKey
// Compact macOS navigation leaves the wide window's preference untouched.
export type SidebarMode = 'auto' | 'collapsed' | 'hidden'
export type PrivilegeAutoTarget = null | MacMode | 'winbridge'
type MacServiceAction = 'check' | 'install' | 'revoke'

export interface TrafficPoint {
  ts: number
  proxyDown: number
  proxyUp: number
  directDown: number
  directUp: number
}

export interface ToastItem {
  id: number
  message: string
  tone: 'info' | 'success' | 'error'
}

export interface SubscriptionReview {
  blocked: boolean
  warnings: string[]
  previewId?: string
  changed?: boolean
}

interface SubscriptionCounts {
  count: number
  pgCount: number
  ruleCount: number
}

export interface SubscriptionRefreshReport {
  updatedGroups: number
  totalNodes: number
  results?: {
    groupId: number
    status: 'success' | 'failed' | 'skipped'
    reasonCode?: 'busy' | 'failed' | 'blocked' | 'confirmation' | 'missingURL' | 'unavailable' | 'cancelled'
    warnings?: string[]
    count?: number
  }[]
}

export type TrafficReset = 'history' | 'profiles' | 'all'

interface AppStoreState {
  ready: boolean
  coreDisconnected: boolean
  macStateIssue: string | null
  macServiceAction: MacServiceAction | null
  macServiceIssue: string | null
  macNetworkAction: MacNetworkAction
  macCommandId: number
  dismissedMacRecovery: string | null
  dismissMacRecovery: (key: string) => void
  connectionEpoch: number
  activeTab: TopTab
  subPage: SubPage
  toolsDetail: ToolDetailKey
  mcpEndpoint: string | null
  mcpBusy: boolean
  mcpAction: (action: Parameters<NonNullable<Window['hacbox']['macMcp']>>[0]) => Promise<void>
  updateTab: 'app' | 'core'
  viewingGroupId: number | null
  sidebarMode: SidebarMode
  tunPromptOpen: boolean
  tunPromptTarget: PrivilegeAutoTarget
  guideOpen: boolean
  onboardingOpen: boolean
  meta: DesktopMeta | null
  systemProxyCheck?: SystemProxyCheck
  settings: AppSettings | null
  syncEncryptionPasswordSet: boolean
  webdavPasswordSet: boolean
  groups: ProxyGroup[]
  deferredSubscriptionIds: number[]
  profiles: ProxyProfile[]
  rules: RoutingRule[]
  routingProfiles: RoutingProfile[]
  ruleSetEntries: RuleSetEntry[]
  ruleSetUpdating: boolean
  ruleSetListStale: boolean
  ruleSetFailedTags: string[]
  ruleSetSkippedTags: string[]
  ruleSetCatalog: CatalogRuleSet[]
  policyGroups: PolicyGroup[]
  runtimeGroups: OutboundGroupSnapshot[]
  testingGroupTags: Record<string, boolean>
  focusedPolicyGroupTag: string | null
  egressTargetGroupTag: string | null
  status: CoreStatus | null
  tailscaleStatus: TailscaleStatusSnapshot
  privilege: PrivilegeStatus | null
  stats: CoreStatsSnapshot
  trafficHistory: TrafficPoint[]
  connections: ActiveConnection[]
  logs: CoreLogEntry[]
  logCount: number
  egressIp: EgressIpInfo | null
  egressLoading: boolean
  egressError: string | null
  refreshIdleIp: boolean
  setRefreshIdleIp: (enabled: boolean) => void
  lastDirectCountryCode: string
  testingProfileIds: Record<number, boolean>
  profileBatch: { id: number; cancelling: boolean } | null
  appBundles: AppBundleInfo[]
  bundlesLoading: boolean
  syncingBundleIds: Record<string, boolean>
  installedApps: InstalledAppInfo[]
  runningProcesses: RunningProcessInfo[]
  appsLoading: boolean
  processesLoading: boolean
  updateState: DesktopUpdateState | null
  toasts: ToastItem[]

  setTab: (tab: TopTab) => void
  setToolsDetail: (detail: ToolDetailKey) => void
  setUpdateTab: (tab: 'app' | 'core') => void
  setViewingGroupId: (groupId: number) => void
  openUpdateCenter: (tab?: 'app' | 'core', isSplit?: boolean) => void
  setSidebarMode: (mode: SidebarMode) => void
  cycleSidebarMode: (currentlyCollapsed: boolean) => void
  openTunPrompt: (target?: PrivilegeAutoTarget) => void
  closeTunPrompt: () => void
  openGuide: () => void
  closeGuide: () => void
  openOnboarding: () => void
  closeOnboarding: () => void
  openSubPage: (page: SubPage) => void
  goBack: () => void
  toast: (message: string, tone?: 'info' | 'success' | 'error') => void
  dismissToast: (id: number) => void
  configRevision?: number
  undoToken?: string
  undoKind?: string
  undoChange: () => Promise<void>
  latestProbeRun?: string
  retryProfileIds?: number[]
  applySnapshot: (snap: StateSnapshot) => void
  bootstrap: () => Promise<void>
  retryCore: () => Promise<void>
  toggleCore: (rendered?: { status: CoreStatus | null; connectionEpoch: number; macCommandId?: number; settings?: AppSettings | null; macMode?: MacMode }) => Promise<void>
  updateSettings: (
    patch: Partial<AppSettings>,
    reloadIfRunning?: boolean,
    tailscaleFields?: string[]
  ) => Promise<{
    ok: boolean
    busyPort?: boolean
    toolSyncWarning?: boolean
    hostUnavailable?: boolean
    busyKind?: 'clash' | 'native'
    busyPortNum?: number
    error?: string
  }>
  selectProfile: (profileId: number) => Promise<void>
  activateGroup: (groupId: number) => Promise<ProxyProfile | null>
  saveProfile: (profile: ProxyProfile) => Promise<boolean>
  deleteProfile: (profileId: number) => Promise<void>
  importText: (text: string, groupId?: number, groupName?: string) => Promise<number>
  addSubscription: (
    url: string,
    name?: string,
    importMode?: 'NODES_ONLY' | 'FULL_CONFIG',
    options?: { autoUpdate?: boolean; autoUpdateIntervalHr?: number; userAgent?: string; confirmed?: SubscriptionReview }
  ) => Promise<number | SubscriptionReview>
  importRawFullConfig: (
    name: string, content: string, importMode: 'NODES_ONLY' | 'FULL_CONFIG', confirmed?: SubscriptionReview
  ) => Promise<SubscriptionCounts | SubscriptionReview>
  refreshSubscription: (groupId: number, confirmed?: SubscriptionReview) => Promise<number | SubscriptionReview>
  saveGroup: (group: ProxyGroup, base?: ProxyGroup) => Promise<void>
  deleteGroup: (groupId: number) => Promise<void>
  refreshProgress?: {done: number; total: number; stopping: boolean}
  stopRefresh: () => void
  refreshAllSubscriptions: (groupIds?: number[]) => Promise<SubscriptionRefreshReport>
  clearLatencies: (groupId: number) => Promise<void>
  trafficResetBusy: boolean
  fetchTrafficStats: (range: TrafficRange) => Promise<TrafficStatsResponse>
  resetTraffic: (scope: TrafficReset) => Promise<boolean>
  deleteTimedOut: (groupId: number, profileIds: number[], run: string, revision?: number) => Promise<number>
  deduplicateProfiles: (groupId: number) => Promise<number>
  exportGroupLinks: (groupId: number) => Promise<{ links: string; exported: number; skipped: number }>
  refreshTailscaleStatus: () => Promise<TailscaleStatusSnapshot>
  setTailscaleExitNode: (stableId: string, exitNode: string) => Promise<void>
  pingTailscalePeer: (peerIp: string, timeoutMs?: number) => Promise<TailscalePingResult>
  logoutTailscale: () => Promise<void>
  testProfiles: (profileIds: number[]) => Promise<void>
  cancelProfileTests: (probeId: number) => Promise<void>
  saveRule: (rule: RoutingRule) => Promise<void>
  deleteRule: (ruleId: number) => Promise<void>
  resetDefaultRules: (profileId?: string, revision?: number) => Promise<void>
  saveRoutingProfile: (profile: RoutingProfile, seedDefaultRules?: boolean) => Promise<RoutingProfile>
  duplicateRoutingProfile: (sourceId: string, name: string) => Promise<RoutingProfile>
  deleteRoutingProfile: (id: string) => Promise<void>
  selectRoutingProfile: (id: string) => Promise<void>
  updateRuleSets: () => Promise<void>
  loadRuleSets: () => Promise<void>
  saveCustomRuleSet: (entry: Partial<RuleSetEntry> & { tag: string }) => Promise<RuleSetEntry>
  updateSingleRuleSet: (tag: string) => Promise<RuleSetEntry>
  deleteCustomRuleSet: (tag: string) => Promise<void>
  setFocusedPolicyGroupTag: (tag: string | null) => void
  setEgressTargetGroupTag: (tag: string | null) => void
  savePolicyGroup: (group: PolicyGroup, bindings?: {id: number; previous: string; target: string}[], revision?: number) => Promise<boolean>
  deletePolicyGroup: (id: number) => Promise<void>
  applyPolicyTemplate: (revision?: number) => Promise<boolean>
  selectPolicyOutbound: (groupTag: string, targetTag: string, subGroupId?: number) => Promise<void>
  testPolicyGroup: (groupTag: string) => Promise<void>
  refreshConnections: () => Promise<void>
  clearConnections: () => void
  closeConnection: (id: string) => Promise<void>
  closeAllConnections: () => Promise<void>
  subscribeLogs: () => () => void
  clearLogs: () => Promise<void>
  inspectEgressIp: (opts?: { force?: boolean; manual?: boolean; idleOnce?: boolean; delayMs?: number; retryStep?: number }) => Promise<void>
  setAppForeground: (foreground: boolean) => void
  setDashboardVisible: (visible: boolean) => void
  onHostNetworkChanged: () => void
  loadAppBundles: (refresh?: boolean, opts?: { silent?: boolean }) => Promise<void>
  toggleAppBundle: (scope: 'winbridge' | 'tun', id: string) => Promise<void>
  syncLocalTool: (id: string, name: string, enable: boolean) => Promise<void>
  loadInstalledApps: (opts?: { silent?: boolean; force?: boolean }) => Promise<void>
  loadRunningProcesses: () => Promise<void>
  manageMacService: (action: MacServiceAction) => Promise<void>
  installPrivilege: () => Promise<boolean>
  uninstallPrivilege: () => Promise<void>
  checkDesktopUpdate: () => Promise<void>
  setMacAutomatic: (enabled: boolean) => Promise<void>
  downloadDesktopUpdate: () => Promise<void>
  pauseDesktopUpdate: () => Promise<void>
  cancelDesktopUpdate: () => Promise<void>
  installPending: boolean
  installAndRestartDesktopUpdate: () => Promise<void>
}

const emptyStats: CoreStatsSnapshot = {
  running: false,
  uplinkTotal: 0,
  downlinkTotal: 0,
  proxyUplinkTotal: 0,
  proxyDownlinkTotal: 0,
  directUplinkTotal: 0,
  directDownlinkTotal: 0,
  uplinkRate: 0,
  downlinkRate: 0,
  proxyUpRate: 0,
  proxyDownRate: 0,
  directUpRate: 0,
  directDownRate: 0,
  activeConnections: 0,
  memoryBytes: 0,
  goroutines: 0,
  logCount: 0
}

const MAX_UI_LOGS = 1000
const LOG_FLUSH_INTERVAL_MS = 100

class LogRingBuffer {
  private buf: Array<CoreLogEntry | undefined> = []
  private head = 0
  private count = 0

  constructor(private readonly capacity: number) {}

  get size(): number {
    return this.count
  }

  push(entry: CoreLogEntry): void {
    if (this.capacity <= 0) return
    if (this.count < this.capacity) {
      this.buf[(this.head + this.count) % this.capacity] = entry
      this.count += 1
    } else {
      this.buf[this.head] = entry
      this.head = (this.head + 1) % this.capacity
    }
  }

  drain(): CoreLogEntry[] {
    if (this.count === 0) return []
    const out = new Array<CoreLogEntry>(this.count)
    for (let i = 0; i < this.count; i++) {
      const idx = (this.head + i) % this.capacity
      out[i] = this.buf[idx] as CoreLogEntry
      this.buf[idx] = undefined
    }
    this.head = 0
    this.count = 0
    return out
  }

  filterOut(seen: ReadonlySet<string>): void {
    if (this.count === 0 || seen.size === 0) return
    const items = this.drain()
    for (let i = 0; i < items.length; i++) {
      const item = items[i]
      if (!seen.has(`${item.id}:${item.timestampMs}`)) {
        this.push(item)
      }
    }
  }

  clear(): void {
    if (this.buf.length > 0) {
      this.buf.length = 0
    }
    this.head = 0
    this.count = 0
  }
}

// The core reports IDs only. Look up display names locally, without sending
// subscription names or addresses through error logs.
function referenceIssue(message: string, state: AppStoreState): string | null {
  if (!message.startsWith('rebind or remove dependent references first:') && !message.startsWith('policy rename would ')) return null
  const t = macText(state.settings?.language)
  const hint = message.startsWith('policy rename')
    ? t('此名称会改变已有引用，请换一个名称。', '此名稱會改變既有引用，請換一個名稱。', 'This name would redirect existing references. Choose another name.')
    : t('请先解除或重新绑定引用。', '請先解除或重新綁定引用。', 'Remove or rebind the references first.')
  const refs = new Set<string>()
  for (const [, kind, key] of message.matchAll(/(policy member|policy selection|policy source|subscription default|rule|detour|chain|override group) (\d+)/g)) {
    const id = Number(key)
    if (kind.startsWith('policy ')) {
      const g = state.policyGroups.find(g => g.id === id)
      const owner = state.groups.find(sub => sub.id === g?.originGroupId)?.name
      refs.add(t('策略组', '策略組', 'Policy group') + ' ' + (owner ? owner + ' / ' : '') + (g?.tag || key))
    } else if (kind === 'rule') {
      refs.add(t('规则', '規則', 'Rule') + ' ' + (state.rules.find(r => r.id === id)?.name || key))
    } else if (kind === 'subscription default') {
      refs.add(t('订阅默认出口', '訂閱預設出口', 'Subscription default') + ' ' + (state.groups.find(g => g.id === id)?.name || key))
    } else if (kind === 'override group') {
      refs.add(t('覆写', '覆寫', 'Override') + ' ' + key)
    } else {
      refs.add(t('节点', '節點', 'Node') + ' ' + (state.profiles.find(p => p.id === id)?.name || key))
    }
    if (refs.size >= 3) break
  }
  return [hint, ...refs].join(' ')
}

let toastSeq = 1
let eventsBound = false
let logSubscriberCount = 0
let logHydrateSeq = 0
let connectionsReqSeq = 0
const pendingLogQueue = new LogRingBuffer(MAX_UI_LOGS)
let activeHydrateTail: LogRingBuffer | null = null
let logFlushTimer: number | null = null
let logStreamReceivedDuringClear = false
const MAX_SNAPSHOT_RESYNC_ATTEMPTS = 5
let coreDisconnectNotified = false
const snapshotGuard = new SnapshotVersionGuard()
function macRouteBusy(state: AppStoreState) {
  return isMacDesktop && (state.coreDisconnected || !!state.macNetworkAction || !!state.status?.macStopDeferred ||
    state.status?.state === 'STARTING' || state.status?.state === 'STOPPING')
}

let connectionEpoch = 0
let snapshotResyncPromise: Promise<void> | null = null
let snapshotResyncNeedsRetry = false
let coreDisconnected = false
let connectionSnapshotSynced = false

function scheduleSnapshotResync(
  get: () => AppStoreState,
  expectedEpoch = connectionEpoch
): Promise<void> {
  if (snapshotResyncPromise) {
    snapshotResyncNeedsRetry = true
    return snapshotResyncPromise
  }
  const epoch = expectedEpoch
  const task = (async () => {
    for (let attempt = 0; attempt < MAX_SNAPSHOT_RESYNC_ATTEMPTS; attempt++) {
      if (epoch !== connectionEpoch) return
      snapshotResyncNeedsRetry = false
      let fresh: StateSnapshot | null = null
      try {
        fresh = await window.hacbox.rpc<StateSnapshot>('state/get')
      } catch {
        return
      }
      if (epoch !== connectionEpoch) return
      if (fresh) {
        get().applySnapshot(fresh)
      }
      if (connectionSnapshotSynced && get().ready && get().settings && !snapshotResyncNeedsRetry) {
        return
      }
    }
  })().finally(() => {
    if (snapshotResyncPromise === task) {
      snapshotResyncPromise = null
      snapshotResyncNeedsRetry = false
    }
  })
  snapshotResyncPromise = task
  return task
}

function appendCappedLogs(base: CoreLogEntry[], tail: CoreLogEntry[]): CoreLogEntry[] {
  if (tail.length >= MAX_UI_LOGS) {
    return tail.slice(-MAX_UI_LOGS)
  }
  const overflow = base.length + tail.length - MAX_UI_LOGS
  if (overflow <= 0) {
    return [...base, ...tail]
  }
  return [...base.slice(overflow), ...tail]
}

function resetPendingLogs(): void {
  pendingLogQueue.clear()
  if (activeHydrateTail !== null) {
    activeHydrateTail.clear()
    activeHydrateTail = null
  }
  if (logFlushTimer !== null) {
    window.clearTimeout(logFlushTimer)
    logFlushTimer = null
  }
}

function hydrateRecentLogs(
  set: (fn: (prev: AppStoreState) => Partial<AppStoreState>) => void
): void {
  const seq = ++logHydrateSeq
  const capturedTail = new LogRingBuffer(MAX_UI_LOGS)
  activeHydrateTail = capturedTail
  void window.hacbox
    .rpc<CoreLogEntry[]>('logs/recent')
    .then((recent) => {
      if (seq !== logHydrateSeq || logSubscriberCount <= 0) {
        capturedTail.clear()
        return
      }
      if (activeHydrateTail === capturedTail) {
        activeHydrateTail = null
      }
      // Treat server logs/recent (including CoreClient's merged [core] stderr ring) as authoritative,
      // deduplicate with live events captured while the request was in flight, sort deterministically
      // so evicted older ring entries (e.g. >200 stderr burst) never invert behind newer ones, then cap.
      const base = recent || []
      const seen = new Set<string>()
      const combined: CoreLogEntry[] = []
      for (const item of base) {
        const key = `${item.id}:${item.timestampMs}`
        if (!seen.has(key)) {
          seen.add(key)
          combined.push(item)
        }
      }
      const capturedItems = capturedTail.drain()
      capturedTail.clear()
      for (const item of capturedItems) {
        const key = `${item.id}:${item.timestampMs}`
        if (!seen.has(key)) {
          seen.add(key)
          combined.push(item)
        }
      }
      pendingLogQueue.filterOut(seen)
      combined.sort(compareLogEntries)
      const merged = combined.length > MAX_UI_LOGS ? combined.slice(-MAX_UI_LOGS) : combined
      set(() => ({ logs: merged, logCount: merged.length }))
    })
    .catch(() => {
      capturedTail.clear()
      if (activeHydrateTail === capturedTail) {
        activeHydrateTail = null
      }
    })
}

// FlClash / Android CoreController.kt aligned Egress IP probe scheduler state
const EGRESS_CONFIRM_RETRY_MS = 1200
const EGRESS_RESUME_STALE_MS = 60_000
const EGRESS_CACHE_TTL_MS = 5 * 60_000
const MAX_EGRESS_CACHE_ENTRIES = 32
const EGRESS_RECHECK_DELAYS_MS = [15_000, 45_000]

interface CachedEgressEntry {
  info: EgressIpInfo
  storedAtMs: number
}

const egressCache = new Map<string, CachedEgressEntry>()

function getFreshEgressCache(
  key: string,
  nowMs: number,
  expectedDirect: boolean
): EgressIpInfo | null {
  const entry = egressCache.get(key)
  if (!entry) return null
  if (nowMs - entry.storedAtMs > EGRESS_CACHE_TTL_MS || entry.info.isDirect !== expectedDirect) {
    egressCache.delete(key)
    return null
  }
  return entry.info
}

function putEgressCache(key: string, info: EgressIpInfo, nowMs: number): void {
  if (egressCache.size >= MAX_EGRESS_CACHE_ENTRIES && !egressCache.has(key)) {
    let oldestKey: string | null = null
    let oldestTs = Infinity
    for (const [k, v] of egressCache.entries()) {
      if (v.storedAtMs < oldestTs) {
        oldestTs = v.storedAtMs
        oldestKey = k
      }
    }
    if (oldestKey !== null) egressCache.delete(oldestKey)
  }
  egressCache.set(key, { info, storedAtMs: nowMs })
}

function hashProfileConfig(profile: ProxyProfile): string {
  const raw = JSON.stringify(profile.config || {})
  let h = 2166136261
  for (let i = 0; i < raw.length; i++) {
    h ^= raw.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  return `${profile.id}:${profile.protocol}:${profile.config?.server || ''}:${profile.config?.serverPort || 0}:${h >>> 0}`
}

function resolveDesktopEgressRoute(
  settings: AppSettings,
  useProxy: boolean,
  snaps: OutboundGroupSnapshot[],
  profiles: ProxyProfile[],
  targetGroupTag: string,
  probeHostEpoch: number
): { cacheKey: string | null; expectedDirect: boolean; resolvedLeafTag: string } {
  if (!useProxy) {
    return { cacheKey: `direct:h${probeHostEpoch}`, expectedDirect: true, resolvedLeafTag: 'direct' }
  }
  if (settings.policyGroupsEnabled) {
    const snap = targetGroupTag ? snaps.find((g) => g.tag === targetGroupTag) : snaps[0]
    const chain = snap?.chain || []
    const leafTag =
      (chain.length > 0 ? chain[chain.length - 1] : '') ||
      snap?.resolved ||
      snap?.selected ||
      ''
    if (leafTag.toLowerCase() === 'direct') {
      return { cacheKey: `direct:h${probeHostEpoch}`, expectedDirect: true, resolvedLeafTag: 'direct' }
    }
    if (leafTag.startsWith('node_')) {
      const pid = Number(leafTag.slice(5))
      const profile = Number.isFinite(pid) ? profiles.find((p) => p.id === pid) : undefined
      if (profile) {
        return {
          cacheKey: `proxy:${settings.outboundMode}:node:${hashProfileConfig(profile)}:h${probeHostEpoch}`,
          expectedDirect: false,
          resolvedLeafTag: leafTag
        }
      }
    }
    return { cacheKey: null, expectedDirect: false, resolvedLeafTag: leafTag }
  }
  const profile = profiles.find((p) => p.id === settings.selectedProfileId)
  if (!profile) {
    return { cacheKey: null, expectedDirect: false, resolvedLeafTag: '' }
  }
  return {
    cacheKey: `proxy:${settings.outboundMode}:node:${hashProfileConfig(profile)}:h${probeHostEpoch}`,
    expectedDirect: false,
    resolvedLeafTag: `node_${profile.id}`
  }
}

let egressProbeSeq = 0
let coreEpoch = 0
let hostEpoch = 0
let routeEpoch = 0
let appForeground = typeof document !== 'undefined' ? !document.hidden : true
let dashboardVisible = true
let pendingEgressResync = false
let lastEgressProbeKey: string | null = null
let inFlightProbeKey: string | null = null
let lastEgressSuccessMs = 0
let egressDelayTimer: number | null = null
let egressRetryTimer: number | null = null
let lastCommittedCoreSig: string | null = null
let lastCommittedRouteSig: string | null = null
const IDLE_IP_KEY = 'radium:refreshIdleIp'
function idleIpPreference() {
  if (!isRustNetworkLab) return false
  try { return window.localStorage.getItem(IDLE_IP_KEY) !== 'off' } catch { return false }
}

// A fresh launch and a completed live session each grant one lookup.
// Repeated snapshots, tab changes, wakeups and failed starts cannot grant more.
let idleIpDue = isRustNetworkLab
let sawLiveSession = false
function canRefreshIdleIp(s: AppStoreState) {
  const st = s.status
  return isRustNetworkLab && s.refreshIdleIp && s.ready && !s.coreDisconnected && !!s.settings &&
    !s.installPending && !s.macServiceAction && !s.macNetworkAction &&
    st?.state === 'STOPPED' && st.macNetwork?.edition === 'release' && !!st.serverInstanceId &&
    st.systemProxyActive === false && st.tunActive === false && !st.systemProxyWaiting &&
    !st.proxyRecoveryPending && !st.macStopDeferred && !st.coreCleanupPending &&
    !st.lastError?.includes('core_restart_required')
}
function refreshIdleIfDue(s: AppStoreState) {
  if (!idleIpDue || !appForeground || !canRefreshIdleIp(s)) return
  idleIpDue = false
  void s.inspectEgressIp({ idleOnce: true, force: true, delayMs: 500 })
}
let installedAppsInFlight: Promise<void> | null = null
let installedAppsReqSeq = 0
let runningProcsReqSeq = 0
let appBundlesReadSeq = 0
let toolSyncSeq = 0
let bundleSyncCommitGen = 0
const toolSyncWriteSeqById: Record<string, number> = {}
const toolSyncCommittedById: Record<
  string,
  { commitGen: number; syncActive: boolean; syncTarget?: string }
> = {}

function clearEgressTimers(): void {
  if (egressDelayTimer !== null) {
    window.clearTimeout(egressDelayTimer)
    egressDelayTimer = null
  }
  if (egressRetryTimer !== null) {
    window.clearTimeout(egressRetryTimer)
    egressRetryTimer = null
  }
}

// A node can be in a batch, a live policy group and an independent single
// test at once. Only the owning request may clear its pending indicators.
let probeSeq = Date.now() * 1000
const latestResults = new Map<number, number>()
let ruleSetRead = 0
let lastProfileProbe = 0
const pendingProbes = new Map<number, Set<number>>()
function beginProbe(ids: number[]) {
  const id = ++probeSeq
  pendingProbes.set(id, new Set(ids))
  return id
}

function testingProfiles(): Record<number, boolean> {
  const testing: Record<number, boolean> = {}
  for (const ids of pendingProbes.values()) {
    for (const id of ids) testing[id] = true
  }
  return testing
}

function macProbeCancelled(error: unknown) {
  return isMacDesktop && String(error).includes('mac_probe_cancelled')
}

function cancelMacEgress() {
  egressProbeSeq++
  clearEgressTimers()
  pendingEgressResync = false
  inFlightProbeKey = null
  lastEgressProbeKey = null
  lastEgressSuccessMs = 0
  egressCache.clear()
  return { egressIp: null, egressLoading: false, egressError: null }
}

function resetMacLiveData() {
  // Replies can arrive after the terminal status or a transport loss.
  connectionsReqSeq++
  return {
    stats: emptyStats, trafficHistory: [], connections: [], runtimeGroups: [],
    ...cancelMacEgress()
  }
}

async function closeLiveConnections(get: () => AppStoreState, id?: string) {
  const epoch = connectionEpoch
  if (isMacDesktop && (get().coreDisconnected || get().status?.state !== 'RUNNING')) return
  const seq = connectionsReqSeq
  let confirmed = false
  try {
    confirmed = id === undefined
      ? (await window.hacbox.rpc<{ ok: boolean }>('connections/closeAll')).ok
      : (await window.hacbox.rpc<{ closed: boolean }>('connections/close', { id })).closed
  } catch {
    // A lost reply does not establish that the connection was closed.
  }
  if (epoch !== connectionEpoch) return
  if (!confirmed) get().toast(macText(get().settings?.language)(
    '无法确认连接已关闭，请检查连接列表后重试。',
    '無法確認連線已關閉，請檢查連線清單後重試。',
    'Could not confirm closure. Check the connection list and retry.'
  ), 'error')
  if (seq === connectionsReqSeq) await get().refreshConnections()
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    window.setTimeout(resolve, ms)
  })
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

async function requestSubscription(
  store: AppStoreState,
  method: 'subscription/add' | 'subscription/importRaw' | 'subscription/refresh',
  params: Record<string, unknown>,
  confirmed?: SubscriptionReview
): Promise<SubscriptionCounts | SubscriptionReview> {
  const epoch = connectionEpoch
  if (confirmed?.blocked) throw new Error('Blocked subscription review')
  // Send only the identity of the preview actually shown to the user. A second
  // fetch can change the source while producing identical warning text.
  const res = await window.hacbox.rpc<
    Partial<SubscriptionCounts & SubscriptionReview> & { needsConfirmation?: boolean; state?: StateSnapshot }
  >(method, confirmed ? {
    ...params,
    confirmedWarnings: confirmed.warnings,
    ...(confirmed.previewId ? { confirmedPreviewId: confirmed.previewId } : {})
  } : params)
  if (epoch !== connectionEpoch) throw new Error('disconnected')
  if (res.blocked || res.needsConfirmation) {
    if (!res.warnings?.length) throw new Error('Missing subscription review')
    return {
      blocked: !!res.blocked,
      warnings: res.warnings,
      previewId: res.previewId,
      changed: !!confirmed && res.previewId !== confirmed.previewId
    }
  }
  if (!res.state || res.count === undefined) throw new Error('Missing subscription result')
  store.applySnapshot(res.state)
  // Older daemons can return unsanitized parser text after committing the import.
  // Only the new, uncommitted review response contains display-safe details.
  const n = res.warnings?.length
  if (n && !confirmed) {
    store.toast(macText(store.settings?.language)(
      `配置已保存，有 ${n} 项兼容性警告，请检查策略和规则。`,
      `設定已儲存，有 ${n} 項相容性警告，請檢查策略和規則。`,
      `Saved with ${n} compatibility warnings. Check policies and rules.`
    ), 'info')
  }
  return { count: res.count, pgCount: res.pgCount ?? 0, ruleCount: res.ruleCount ?? 0 }
}

const clearRuleSetStatus = (tag: string) => (prev: AppStoreState) => ({
  ruleSetFailedTags: prev.ruleSetFailedTags.filter(item => item !== tag),
  ruleSetSkippedTags: prev.ruleSetSkippedTags.filter(item => item !== tag)
})

export const useAppStore = create<AppStoreState>((set, get) => ({
  ready: false,
  coreDisconnected: false,
  macStateIssue: null,
  macServiceAction: null,
  macServiceIssue: null,
  dismissedMacRecovery: null,
  macNetworkAction: null,
  macCommandId: 0,
  dismissMacRecovery: key => set({ dismissedMacRecovery: key }),
  connectionEpoch: 0,
  activeTab: 'dashboard',
  subPage: null,
  toolsDetail: 'connections',
  mcpEndpoint: null,
  mcpBusy: false,
  mcpAction: async (action) => {
    const bridge = window.hacbox.macMcp
    if (!bridge || get().coreDisconnected || get().mcpBusy) return
    const epoch = connectionEpoch
    const current = () => connectionEpoch === epoch && !get().coreDisconnected
    const t = macText(get().settings?.language)
    set({ mcpBusy: true })
    try {
      const endpoint = await bridge(action)
      if (!current()) return
      set({ mcpEndpoint: endpoint })
      if (action === 'copy-config' || action === 'copy-token') {
        get().toast(t('已复制，请在 60 秒内粘贴。', '已複製，請在 60 秒內貼上。', 'Copied. Paste within 60 seconds.'), 'success')
      } else if (action === 'rotate') {
        get().toast(t('令牌已重置，请重新复制配置。', '權杖已重設，請重新複製設定。', 'Token reset. Copy the new configuration.'), 'success')
      }
    } catch {
      if (!current()) return
      if (action === 'status') set({ mcpEndpoint: null })
      else get().toast(t('MCP 操作失败，请刷新状态后重试。', 'MCP 操作失敗，請重新整理狀態後重試。', 'MCP request failed. Refresh the status and retry.'), 'error')
    } finally {
      if (current()) set({ mcpBusy: false })
    }
  },
  updateTab: 'app',
  viewingGroupId: null,
  sidebarMode: 'auto',
  tunPromptOpen: false,
  tunPromptTarget: null,
  guideOpen: false,
  onboardingOpen: false,
  meta: null,
  settings: null,
  syncEncryptionPasswordSet: false,
  webdavPasswordSet: false,
  groups: [],
  deferredSubscriptionIds: [],
  profiles: [],
  rules: [],
  routingProfiles: [],
  ruleSetEntries: [],
  ruleSetUpdating: false,
  ruleSetListStale: false,
  ruleSetFailedTags: [],
  ruleSetSkippedTags: [],
  ruleSetCatalog: [],
  policyGroups: [],
  runtimeGroups: [],
  testingGroupTags: {},
  focusedPolicyGroupTag: null,
  egressTargetGroupTag: null,
  status: null,
  tailscaleStatus: {
    running: false,
    endpointActive: false,
    backendState: '',
    peers: []
  },
  privilege: null,
  stats: emptyStats,
  trafficHistory: Array.from({ length: 40 }, (_, i) => ({
    ts: Date.now() - (40 - i) * 1000,
    proxyDown: 0,
    proxyUp: 0,
    directDown: 0,
    directUp: 0
  })),
  connections: [],
  logs: [],
  logCount: 0,
  egressIp: null,
  egressLoading: false,
  egressError: null,
  refreshIdleIp: idleIpPreference(),
  setRefreshIdleIp: (enabled) => {
    if (!isRustNetworkLab) return
    try { window.localStorage.setItem(IDLE_IP_KEY, enabled ? 'on' : 'off') } catch {
      get().toast(macText(get().settings?.language)('仅本次有效，无法保存设置。', '僅本次有效，無法儲存設定。',
        'Could not save this setting for the next launch.'), 'error')
    }
    set({ refreshIdleIp: enabled,
      ...(!enabled && get().status?.state === 'STOPPED' && get().egressLoading && cancelMacEgress()) })
  },
  lastDirectCountryCode: '',
  testingProfileIds: {},
  profileBatch: null,
  appBundles: [],
  bundlesLoading: false,
  syncingBundleIds: {},
  installedApps: [],
  runningProcesses: [],
  appsLoading: false,
  processesLoading: false,
  updateState: null,
  toasts: [],

  setTab: (tab) => set({ activeTab: tab, subPage: null }),
  setToolsDetail: (toolsDetail) => set({ toolsDetail }),
  setUpdateTab: (updateTab) => set({ updateTab }),
  setViewingGroupId: (viewingGroupId) => set({ viewingGroupId }),
  openUpdateCenter: (tab = 'app', isSplit = false) =>
    set((s) => ({
      updateTab: tab,
      toolsDetail: 'updates',
      subPage: isSplit ? s.subPage : 'updates'
    })),
  setSidebarMode: (sidebarMode) => set({ sidebarMode }),
  openTunPrompt: (target = null) => {
    const caps = desktopNetwork(macEdition, get().status?.macNetwork)
    if (isMacDesktop
      ? !get().coreDisconnected && (target === 'tun' || target === 'systemProxy') && caps[target]
      : caps.tun && target !== 'systemProxy') {
      set({ tunPromptOpen: true, tunPromptTarget: target })
    }
  },
  closeTunPrompt: () => set({ tunPromptOpen: false, tunPromptTarget: null }),
  openGuide: () => set({ guideOpen: true }),
  closeGuide: () => set({ guideOpen: false }),
  openOnboarding: () => set({ onboardingOpen: true }),
  closeOnboarding: () => set({ onboardingOpen: false }),
  cycleSidebarMode: (currentlyCollapsed) =>
    set((s) => {
      if (isMacDesktop || s.meta?.platform === 'darwin') {
        if (currentlyCollapsed) return s
        return { sidebarMode: s.sidebarMode === 'auto' ? 'hidden' : 'auto' }
      }
      if (s.sidebarMode === 'hidden') return { sidebarMode: 'auto' }
      if (s.sidebarMode === 'collapsed' || currentlyCollapsed) return { sidebarMode: 'hidden' }
      return { sidebarMode: 'collapsed' }
    }),
  openSubPage: (page) =>
    set((s) => ({
      subPage: page,
      toolsDetail: page ?? s.toolsDetail
    })),
  goBack: () => set({ subPage: null }),

  toast: (message, tone = 'info') => {
    const id = toastSeq++
    const cleaned = String(message || '').replace(/^Error invoking remote method '[^']+':\s*(Error:\s*)?/i, '').trim()
    const language = get().settings?.language
    const text = tone === 'error'
      ? referenceIssue(cleaned, get()) ?? macStateError(cleaned, language) ?? macNetworkError(cleaned || message, language)
      : cleaned || message
    set((s) => ({ toasts: [...s.toasts.slice(-3), { id, message: text, tone }] }))
    setTimeout(() => {
      set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }))
    }, 3200)
  },

  dismissToast: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),

  undoChange: async () => {
    const { undoToken, coreDisconnected } = get()
    if (!undoToken || coreDisconnected) return
    const epoch = connectionEpoch
    try {
      const snap = await window.hacbox.rpc<StateSnapshot>('config/undo', {token: undoToken})
      if (epoch === connectionEpoch) get().applySnapshot(snap)
    } catch {
      get().toast(macText(get().settings?.language)('无法撤销，请重新检查当前配置。','無法復原，請重新檢查目前設定。','Cannot undo. Check the current configuration.'), 'error')
    }
  },

  applySnapshot: (snap) => {
    if (!snapshotGuard.acceptSnapshot(snap)) {
      // If a newer event/coreState advanced statusRevision before the current connection's
      // full snapshot landed (both on cold boot and after reconnect), keep resyncing until synced.
      if (!get().ready || !get().settings || !connectionSnapshotSynced) {
        if (snapshotResyncPromise) {
          snapshotResyncNeedsRetry = true
        } else {
          void scheduleSnapshotResync(get, connectionEpoch)
        }
      }
      return
    }
    coreDisconnectNotified = false
    coreDisconnected = false
    connectionSnapshotSynced = true
    const effectiveStatus = snap.status

    const prevCoreSig = lastCommittedCoreSig
    const prevRouteSig = lastCommittedRouteSig
    const nextCoreSig = `${effectiveStatus.state}:${effectiveStatus.connectedSinceMs || 0}`
    const nextRouteSig = `${snap.settings.outboundMode}:${snap.settings.selectedProfileId}:${snap.settings.mixedPort}`

    lastCommittedCoreSig = nextCoreSig
    lastCommittedRouteSig = nextRouteSig

    set({
      ready: true,
      coreDisconnected: false,
      configRevision: snap.configRevision, undoToken: snap.undoToken, undoKind: snap.undoKind,
      macStateIssue: null,
      connectionEpoch,
      syncEncryptionPasswordSet: !!snap.syncEncryptionPasswordSet,
      webdavPasswordSet: !!snap.webdavPasswordSet,
      settings: isMacDesktop ? { ...snap.settings, syncEncryptionPassword: '', webdavPassword: '' } : snap.settings,
      groups: snap.groups || [],
      deferredSubscriptionIds: snap.deferredSubscriptionIds ?? [],
      profiles: snap.profiles || [],
      rules: snap.rules || [],
      routingProfiles: snap.routingProfiles ?? get().routingProfiles,
      policyGroups: snap.policyGroups ?? get().policyGroups,
      runtimeGroups: snap.runtimeGroups ?? (effectiveStatus.state === 'RUNNING' ? get().runtimeGroups : []),
      status: effectiveStatus,
      tailscaleStatus: snap.tailscaleStatus ?? get().tailscaleStatus,
      privilege: snap.privilege,
      ...(isMacDesktop && effectiveStatus.state === 'STOPPED' && get().status?.state !== 'STOPPED' && resetMacLiveData())
    })

    if (prevCoreSig === null) {
      // First snapshot at startup
      void get().inspectEgressIp({ force: false, delayMs: 0 })
      return
    }

    const coreMoved = prevCoreSig !== nextCoreSig
    const routeMoved = prevRouteSig !== nextRouteSig

    if (coreMoved && (effectiveStatus.state === 'RUNNING' || effectiveStatus.state === 'STOPPED')) {
      coreEpoch += 1
      if (routeMoved) routeEpoch += 1
      void get().inspectEgressIp({
        force: false,
        delayMs: effectiveStatus.state === 'RUNNING' ? 80 : 120
      })
    } else if (routeMoved && effectiveStatus.state !== 'STARTING' && effectiveStatus.state !== 'STOPPING') {
      routeEpoch += 1
      void get().inspectEgressIp({
        force: false,
        delayMs: effectiveStatus.state === 'RUNNING' ? 120 : 0
      })
    }
  },

  bootstrap: async () => {
    if (!eventsBound) {
      eventsBound = true
      window.hacbox.onCoreEvent((ev) => {
        if (ev.method === 'event/stateSync') {
          if (isMacDesktop && coreDisconnected) return
          get().applySnapshot(ev.params as StateSnapshot)
        } else if (ev.method === 'event/macGrantRequested') {
          const { status, privilege, settings, macNetworkAction, macServiceAction } = get()
          if (get().coreDisconnected || status?.state !== 'STOPPED' || status.proxyRecoveryPending || status.macStopDeferred ||
            status.coreCleanupPending || macNetworkAction || macServiceAction ||
            (ev.params !== 'systemProxy' && ev.params !== 'tun')) return
          const mode = macGrantNeeded(macEdition, settings, status, privilege, ev.params)
          if (mode) get().openTunPrompt(mode)
        } else if (ev.method === 'event/systemProxyCheck') {
          set({ systemProxyCheck: ev.params as SystemProxyCheck })
        } else if (ev.method === 'event/tailscaleStatus') {
          const ts = ev.params as TailscaleStatusSnapshot
          if (ts && typeof ts === 'object') {
            set({ tailscaleStatus: { ...ts, peers: ts.peers || [] } })
          }
        } else if (ev.method === 'event/coreState') {
          if (isMacDesktop && coreDisconnected) return
          const st = ev.params as CoreStatus
          if (!snapshotGuard.acceptStatus(st)) {
            return
          }
          const prevState = get().status?.state
          const nextCoreSig = `${st.state}:${st.connectedSinceMs || 0}`
          const coreMoved = lastCommittedCoreSig !== null && lastCommittedCoreSig !== nextCoreSig
          lastCommittedCoreSig = nextCoreSig
          set({
            status: st,
            ...(isMacDesktop && st.state === 'STOPPED' && prevState !== 'STOPPED' && resetMacLiveData()),
            ...(coreDisconnected ? {} : { coreDisconnected: false, connectionEpoch })
          })
          if (!isMacDesktop && st.state === 'STOPPED') {
            connectionsReqSeq += 1
            set({ stats: emptyStats, connections: [], runtimeGroups: [] })
          }
          if (coreMoved && st.state === 'RUNNING') {
            coreEpoch += 1
            void get().inspectEgressIp({ force: false, delayMs: 80 })
          } else if (coreMoved && st.state === 'STOPPED' && prevState && prevState !== 'STOPPED') {
            coreEpoch += 1
            void get().inspectEgressIp({ force: false, delayMs: 120 })
          }
        } else if (ev.method === 'event/stats') {
          if (isMacDesktop && (get().coreDisconnected || get().status?.state === 'STOPPED')) return
          coreDisconnectNotified = false
          const st = ev.params as CoreStatsSnapshot
          set((prev) => ({
            stats: st,
            logCount:
              typeof st.logCount === 'number'
                ? logSubscriberCount > 0
                  ? Math.max(st.logCount, prev.logs.length)
                  : st.logCount
                : prev.logCount,
            trafficHistory: [
              ...prev.trafficHistory.slice(-59),
              {
                ts: Date.now(),
                proxyDown: st.proxyDownRate,
                proxyUp: st.proxyUpRate,
                directDown: st.directDownRate,
                directUp: st.directUpRate
              }
            ]
          }))
        } else if (ev.method === 'event/log') {
          const entry = ev.params as CoreLogEntry
          if (logSubscriberCount <= 0) {
            if (entry && entry.id < 0) {
              set((prev) => ({ logCount: Math.min(MAX_UI_LOGS, prev.logCount + 1) }))
            }
            return
          }
          logStreamReceivedDuringClear = true
          if (activeHydrateTail !== null) {
            activeHydrateTail.push(entry)
          }
          pendingLogQueue.push(entry)
          if (logFlushTimer === null) {
            logFlushTimer = window.setTimeout(() => {
              logFlushTimer = null
              if (logSubscriberCount <= 0 || pendingLogQueue.size === 0) {
                pendingLogQueue.clear()
                return
              }
              const batch = pendingLogQueue.drain()
              set((prev) => {
                const recentWindow = prev.logs.slice(-Math.min(prev.logs.length, 64))
                const seen = new Set(recentWindow.map((item) => `${item.id}:${item.timestampMs}`))
                const fresh: CoreLogEntry[] = []
                for (const item of batch) {
                  const key = `${item.id}:${item.timestampMs}`
                  if (!seen.has(key)) {
                    seen.add(key)
                    fresh.push(item)
                  }
                }
                if (fresh.length === 0) return prev
                const combined = appendCappedLogs(prev.logs, fresh)
                return { logs: combined, logCount: combined.length }
              })
            }, LOG_FLUSH_INTERVAL_MS)
          }
        } else if (ev.method === 'event/coreDisconnected') {
          const detail = (ev.params as { message?: string } | undefined)?.message
          const macStateIssue = macStateError(detail, get().settings?.language)
          connectionEpoch += 1
          coreDisconnected = true
          connectionSnapshotSynced = false
          snapshotResyncPromise = null
          snapshotResyncNeedsRetry = false
          snapshotGuard.reset()
          if (isMacDesktop) lastCommittedCoreSig = null
          pendingProbes.clear()
          latestResults.clear()
          set((prev) => ({
            profileBatch: null,
            testingProfileIds: {},
            testingGroupTags: {},
            coreDisconnected: true,
            mcpEndpoint: null, mcpBusy: false,
            macStateIssue,
            ruleSetUpdating: false, ruleSetListStale: true, ruleSetFailedTags: [], ruleSetSkippedTags: [],
            refreshProgress: undefined, undoToken: undefined, undoKind: undefined, latestProbeRun: undefined, retryProfileIds: [],
            macNetworkAction: null,
            macServiceAction: null,
            macServiceIssue: null,
            ...(isMacDesktop && { ...resetMacLiveData(), tunPromptOpen: false, tunPromptTarget: null }),
            syncEncryptionPasswordSet: false,
            webdavPasswordSet: false,
            connectionEpoch,
            status: prev.status
              ? {
                  ...prev.status,
                  activeClashPort: 0,
                  activeNativePort: 0,
                  nativeDashboardReady: false
                }
              : null
          }))
          if (!macStateIssue && !coreDisconnectNotified) {
            coreDisconnectNotified = true
            get().toast(detail ? `Core disconnected: ${detail}` : 'Core disconnected', 'error')
          }
        } else if (ev.method === 'event/coreReconnected') {
          connectionEpoch += 1
          coreDisconnected = false
          connectionSnapshotSynced = false
          snapshotResyncPromise = null
          snapshotResyncNeedsRetry = false
          snapshotGuard.reset()
          coreDisconnectNotified = false
          // Keep coreDisconnected=true in store until the authoritative post-reconnect
          // snapshot/status lands so embedded surfaces never race ahead of main's guard.
          set({ connectionEpoch, macNetworkAction: null, mcpEndpoint: null, mcpBusy: false, ruleSetUpdating: false, refreshProgress: undefined })
          // Actively hydrate the newly connected daemon's full state even if it stays idle.
          void scheduleSnapshotResync(get, connectionEpoch)
          if (logSubscriberCount > 0) {
            hydrateRecentLogs(set)
          }
        } else if (ev.method === 'event/urlTestResult') {
          const res = ev.params as { profileId: number; latencyMs: number; probeId?: number; measurement?: ProxyProfile['measurement'] }
          if (coreDisconnected) return
          if (res.probeId) {
            pendingProbes.get(res.probeId)?.delete(res.profileId)
            if (res.probeId < (latestResults.get(res.profileId) ?? 0)) {
              set({ testingProfileIds: testingProfiles() })
              return
            }
            latestResults.set(res.profileId, res.probeId)
          } else {
            // A v1.0.5 core does not echo the request ID.
            for (const ids of pendingProbes.values()) ids.delete(res.profileId)
          }
          const nodeTag = `node_${res.profileId}`
          set((prev) => {
            const nextTesting = { ...prev.testingProfileIds }
            if (![...pendingProbes.values()].some(ids => ids.has(res.profileId))) delete nextTesting[res.profileId]
            let rgChanged = false
            const nextRuntimeGroups = prev.runtimeGroups.map((rg) => {
              const hasMember = rg.all?.includes(nodeTag)
              const hasDelay = rg.delays ? Object.prototype.hasOwnProperty.call(rg.delays, nodeTag) : false
              if (!hasMember && !hasDelay && rg.resolved !== nodeTag) return rg
              rgChanged = true
              const nextDelays = { ...(rg.delays || {}) }
              if (res.latencyMs > 0) {
                nextDelays[nodeTag] = res.latencyMs
              } else {
                delete nextDelays[nodeTag]
              }
              return {
                ...rg,
                delays: nextDelays,
                delayMs: rg.resolved === nodeTag ? (res.latencyMs > 0 ? res.latencyMs : -1) : rg.delayMs
              }
            })
            return {
              testingProfileIds: nextTesting,
              profiles: prev.profiles.map((p) =>
                p.id === res.profileId ? { ...p, latencyMs: res.latencyMs, measurement: res.measurement } : p
              ),
              ...(rgChanged ? { runtimeGroups: nextRuntimeGroups } : {})
            }
          })
        }
      })
      window.hacbox.onUpdateStateChange((u) => {
        set({ updateState: u })
      })
    }

    const bootEpoch = connectionEpoch
    const priorUpdate = get().updateState
    try {
      const [meta, snap, updateState] = await Promise.all([
        window.hacbox.getMeta(),
        window.hacbox.rpc<StateSnapshot>('state/get'),
        window.hacbox.updateGetState().catch(() => null)
      ])
      // Desktop metadata & updater state come from Electron Main and remain valid across core reconnects.
      // A restored renderer may have missed a check while hidden. A newer push wins.
      set({
        meta, updateState: get().updateState === priorUpdate ? updateState : get().updateState,
        systemProxyCheck: get().systemProxyCheck ?? meta.systemProxyCheck
      })
      if (bootEpoch !== connectionEpoch) {
        // Core disconnected/reconnected while bootstrap was in flight; discard stale backend snapshot.
        return
      }
      get().applySnapshot(snap)
      if (bootEpoch === connectionEpoch && (!get().ready || !get().settings)) {
        const active = snapshotResyncPromise || scheduleSnapshotResync(get, bootEpoch)
        await active
      }
    } catch (err) {
      if (bootEpoch !== connectionEpoch) return
      // A newly created renderer may have missed the disconnect event.
      if (isMacDesktop && !get().ready) {
        coreDisconnected = true
        const macStateIssue = macStateError((err as Error).message, get().settings?.language)
        set({ coreDisconnected: true, macStateIssue })
        if (macStateIssue) return
      }
      get().toast((err as Error).message || 'Failed to connect core', 'error')
    }
  },

  retryCore: async () => {
    if (!isMacDesktop || !get().coreDisconnected) return
    try {
      await window.hacbox.retryCore()
      await get().bootstrap()
    } catch (err) {
      if (!get().coreDisconnected) return
      const macStateIssue = macStateError((err as Error).message, get().settings?.language)
      set({ macStateIssue })
      if (!macStateIssue) get().toast((err as Error).message, 'error')
    }
  },

  toggleCore: async (rendered) => {
    const { status, settings, privilege, macNetworkAction, macCommandId } = get()
    const sameStart = macNetworkAction === 'start' && rendered?.macCommandId === macCommandId &&
      (rendered.status?.state === 'STOPPED' || rendered.status?.state === 'STARTING')
    // A delayed retry from a previous view must never start a stopped core
    // or stop a replacement listener, even when the port is reused.
    if (isMacDesktop && rendered && (
      rendered.connectionEpoch !== connectionEpoch ||
      (rendered.macCommandId !== undefined && rendered.macCommandId !== macCommandId) ||
      rendered.status?.serverInstanceId !== status?.serverInstanceId ||
      (!sameStart && (rendered.status?.state !== status?.state ||
        rendered.status?.connectedSinceMs !== status?.connectedSinceMs ||
        rendered.status?.mixedPort !== status?.mixedPort ||
        Boolean(rendered.status?.macStopDeferred) !== Boolean(status?.macStopDeferred) ||
        Boolean(rendered.status?.proxyRecoveryPending) !== Boolean(status?.proxyRecoveryPending)))
    )) return
    if (isMacDesktop && get().coreDisconnected) return get().retryCore()
    const st = status?.state
    const epoch = connectionEpoch
    // core/stop also retries recovery for a stopped Mac core with a retained record.
    const stop = st === 'RUNNING' || st === 'STARTING' || macNetworkAction === 'start' || macProxyWarning(status, settings)?.recovery
    // Each Mac start chooses its intake atomically. The power button always
    // starts System Proxy, even when the previous session also used TUN.
    const macMode = rendered?.macMode ?? 'systemProxy'
    const command = macCommandId + 1
    const current = () => epoch === connectionEpoch && (!isMacDesktop || get().macCommandId === command)
    if (isMacDesktop) {
      if (!status || (!stop && get().macServiceAction === 'revoke') || macPowerState(status, macNetworkAction).disabled) return
      // An open menu or a different window can change the next mode without
      // changing the core state. Never apply that change via a stale Start.
      if (!stop && rendered?.settings && (
        rendered.settings.systemProxyEnabled !== settings?.systemProxyEnabled ||
        rendered.settings.tunEnabled !== settings?.tunEnabled ||
        rendered.settings.mixedPort !== settings?.mixedPort ||
        rendered.settings.selectedProfileId !== settings?.selectedProfileId
      )) return
      const grant = !stop && macGrantNeeded(macEdition, settings, status, privilege, macMode)
      if (grant) return get().openTunPrompt(grant)
      set({ macCommandId: command, macNetworkAction: stop ? 'stop' : 'start', dismissedMacRecovery: null,
        ...((stop || isRustNetworkLab) && cancelMacEgress()) })
    }
    try {
      const snap = await window.hacbox.rpc<StateSnapshot>(stop ? 'core/stop' : 'core/start',
        !stop && macEdition === 'release' ? { macMode } : undefined)
      if (current()) get().applySnapshot(snap)
    } catch (err) {
      if (!current()) return
      const message = (err as Error).message
      if (isMacDesktop && message?.includes('mac_start_cancelled')) {
        get().toast(macNetworkError(message, settings?.language), 'info')
      } else {
        get().toast(message, 'error')
      }
      // A rejected stop can leave the listener up. Only a current snapshot
      // can tell us whether the next click should start or stop the core.
      await scheduleSnapshotResync(get, epoch)
    } finally {
      if (isMacDesktop && current()) set({ macCommandId: command + 1, macNetworkAction: null })
    }
  },

  updateSettings: async (patch, reloadIfRunning = false, tailscaleFields) => {
    if (coreDisconnected) return { ok: false, error: 'disconnected' }
    const startEpoch = connectionEpoch
    const perAppEdit = isMacDesktop && Object.keys(patch).some(k => k === 'tunAppBundles' || k.startsWith('perApp'))
    if (perAppEdit && (macEdition !== 'release' || !desktopNetwork(macEdition, get().status?.macNetwork).perApp)) {
      return { ok: false, error: 'mac_unsupported_mode' }
    }
    const networkEdit = perAppEdit || patch.mixedPort !== undefined || patch.systemProxyEnabled !== undefined ||
      patch.tunEnabled !== undefined || (isMacDesktop && (patch.outboundMode !== undefined ||
        patch.lowOverheadMode !== undefined || patch.campusBootstrapEnabled !== undefined))
    const previousCommand = get().macCommandId
    const command = previousCommand + 1
    // A Stop supersedes an in-flight mode update. Its acknowledgement, not
    // a late reply from the update, ends the busy state.
    const superseded = () => isMacDesktop && networkEdit && get().macCommandId !== command
    if (isMacDesktop && networkEdit && (get().macNetworkAction || get().macServiceAction === 'revoke')) return { ok: false, error: 'busy' }
    if (snapshotResyncPromise) {
      await snapshotResyncPromise
    }
    // If an earlier post-reconnect resync failed transiently, actively re-fetch the current
    // connection's authoritative snapshot on the user's next action instead of silently stalling.
    if (!connectionSnapshotSynced && !coreDisconnected && startEpoch === connectionEpoch) {
      await scheduleSnapshotResync(get, startEpoch)
    }
    if (coreDisconnected || !connectionSnapshotSynced || startEpoch !== connectionEpoch) {
      if (!coreDisconnected && startEpoch === connectionEpoch) {
        get().toast('Core state is still syncing, please retry', 'error')
      }
      return { ok: false, error: 'syncing' }
    }
    const current = get().settings
    if (!current) return { ok: false, error: 'missing settings' }
    if (isMacDesktop && (patch.outboundMode !== undefined || patch.policyGroupsEnabled !== undefined) &&
        (macRouteBusy(get()) || previousCommand !== get().macCommandId)) return { ok: false, error: 'busy' }
    const fields = Object.keys(patch).filter((k) => (patch as Record<string, unknown>)[k] !== undefined)
    const macModeOnly = isMacDesktop && fields.length === 1 && fields[0] === 'outboundMode'
    if (macModeOnly && patch.outboundMode === current.outboundMode) return { ok: true }
    let nextPatch = patch
    if (patch.tailscale && tailscaleFields && tailscaleFields.length > 0 && current.tailscale) {
      const projected: Record<string, unknown> = { ...current.tailscale }
      const incoming = patch.tailscale as unknown as Record<string, unknown>
      for (const key of tailscaleFields) {
        if (key in incoming) projected[key] = incoming[key]
      }
      nextPatch = { ...patch, tailscale: projected as unknown as TailscaleConfig }
    }
    const merged: AppSettings = { ...current, ...nextPatch }
    // Keep Mac takeover switches tied to an acknowledged configuration.
    if (isMacDesktop && networkEdit) {
      if (get().macNetworkAction || get().status?.macStopDeferred || get().macServiceAction === 'revoke' || previousCommand !== get().macCommandId ||
          get().status?.state === 'STARTING' || get().status?.state === 'STOPPING') return { ok: false, error: 'busy' }
      set({ macCommandId: command, macNetworkAction: 'mode', dismissedMacRecovery: null })
    }
    // The two sync passwords travel only in this RPC, never in optimistic
    // state, where unrelated concurrent settings edits could re-send them.
    const syncEdit = isMacDesktop && fields.some(k => k.startsWith('webdav') || k.startsWith('sync'))
    // Only snapshots acknowledge macOS preferences, including when readback fails.
    if (!isMacDesktop) set({ settings: merged })
    try {
      if (typeof patch.launchAtLogin === 'boolean') {
        await window.hacbox.setLaunchAtLogin(patch.launchAtLogin)
        if (coreDisconnected || !connectionSnapshotSynced || startEpoch !== connectionEpoch) {
          return { ok: false, error: 'disconnected' }
        }
      }
      if (superseded()) return { ok: false, error: 'cancelled' }
      const payload: Record<string, unknown> = {
        settings: merged,
        fields,
        reloadIfRunning
      }
      if (tailscaleFields && tailscaleFields.length > 0) {
        payload.tailscaleFields = tailscaleFields
      }
      const snap = await window.hacbox.rpc<StateSnapshot>('settings/update', payload)
      if (superseded()) return { ok: false, error: 'cancelled' }
      if (startEpoch === connectionEpoch) {
        get().applySnapshot(snap)
      }
      return snap.toolSyncWarning ? { ok: true, toolSyncWarning: true } : { ok: true }
    } catch (err) {
      if (superseded()) return { ok: false, error: 'cancelled' }
      if (startEpoch !== connectionEpoch) return { ok: false, error: 'disconnected' }
      const message = macStateError((err as Error).message, current.language) ?? (syncEdit
        ? macText(current.language)('无法保存同步设置，请检查地址和密码。', '無法儲存同步設定，請檢查位址和密碼。',
          'Could not save sync settings. Check the server address and passwords.')
        : (err as Error).message || '')
      const busyMatch = patch.externalController
        ? message.match(/controller_port_busy:(clash|native):(\d+)/i)
        : null
      const hostUnavailableMatch = patch.externalController
        ? message.match(/controller_host_unavailable:(clash|native):([^\s:]+(?::[^\s:]+)*)/i)
        : null
      const busy = Boolean(busyMatch) || (isMacDesktop && message.includes('local_port_busy:'))
      const hostUnavailable = Boolean(hostUnavailableMatch)
      const busyKind = busyMatch
        ? (busyMatch[1].toLowerCase() as 'clash' | 'native')
        : hostUnavailableMatch
          ? (hostUnavailableMatch[1].toLowerCase() as 'clash' | 'native')
          : undefined
      const busyPortNum = busyMatch ? Number(busyMatch[2]) : undefined
      const toastMsg = hostUnavailable
        ? resolveStrings(current.language).controllerHostUnavailable
        : busy
          ? resolveStrings(current.language).controllerBusy
          : message
      get().toast(toastMsg, 'error')
      const snap = await window.hacbox.rpc<StateSnapshot>('state/get').catch(() => null)
      if (superseded()) return { ok: false, error: 'cancelled' }
      if (startEpoch !== connectionEpoch) return { ok: false, error: 'disconnected' }
      if (snap) get().applySnapshot(snap)
      return { ok: false, busyPort: busy, hostUnavailable, busyKind, busyPortNum, error: message }
    } finally {
      if (isMacDesktop && networkEdit && startEpoch === connectionEpoch && !superseded()) {
        set({ macCommandId: command + 1, macNetworkAction: null })
      }
    }
  },

  selectProfile: async (profileId) => {
    if (isMacDesktop && (macRouteBusy(get()) || !canSelectMacProfile(get().settings, get().status, profileId))) return
    const epoch = connectionEpoch
    try {
      const snap = await window.hacbox.rpc<StateSnapshot>('profile/select', { profileId })
      if (epoch === connectionEpoch) get().applySnapshot(snap)
    } catch (err) {
      if (epoch !== connectionEpoch) return
      get().toast((err as Error).message, 'error')
      if (isMacDesktop) await scheduleSnapshotResync(get, epoch)
    }
  },

  activateGroup: async (groupId) => {
    if (macRouteBusy(get())) return null
    try {
      const res = await window.hacbox.rpc<{
        ok: boolean
        empty?: boolean
        directMode?: boolean
        profile?: ProxyProfile
        state: StateSnapshot
      }>('group/activate', { groupId })
      if (res.state) get().applySnapshot(res.state)
      if (res.empty) {
        const strings = resolveStrings(get().settings?.language || 'ZH_CN')
        get().toast(strings.noNodesYet, 'info')
        return null
      }
      if (!res.ok || !res.profile) return null
      set({ viewingGroupId: groupId })
      return res.profile
    } catch (err) {
      get().toast((err as Error).message, 'error')
      return null
    }
  },

  saveProfile: async (profile) => {
    const epoch = connectionEpoch
    try {
      const res = await window.hacbox.rpc<{ state: StateSnapshot }>('profile/save', profile)
      if (epoch !== connectionEpoch) return false
      get().applySnapshot(res.state)
      const strings = resolveStrings(get().settings?.language || 'ZH_CN')
      get().toast(strings.savedNodeMsg, 'success')
      return true
    } catch (err) {
      get().toast((err as Error).message, 'error')
      return false
    }
  },

  deleteProfile: async (profileId) => {
    try {
      const snap = await window.hacbox.rpc<StateSnapshot>('profile/delete', { profileId })
      get().applySnapshot(snap)
    } catch (err) {
      get().toast((err as Error).message, 'error')
    }
  },

  importText: async (text, groupId, groupName) => {
    const epoch = connectionEpoch
    const res = await window.hacbox.rpc<{ count: number; state: StateSnapshot }>('import/text', {
      text,
      groupId: groupId ?? 0,
      groupName: groupName || ''
    })
    if (epoch !== connectionEpoch) throw new Error("disconnected")
    get().applySnapshot(res.state)
    return res.count
  },

  addSubscription: async (url, name, importMode = 'NODES_ONLY', options) => {
    const res = await requestSubscription(get(), 'subscription/add', {
      url,
      name: name || '',
      importMode,
      ...(options?.userAgent !== undefined ? { userAgent: options.userAgent } : {}),
      ...(options?.autoUpdate !== undefined ? { autoUpdate: options.autoUpdate } : {}),
      ...(options?.autoUpdateIntervalHr !== undefined ? { autoUpdateIntervalHr: options.autoUpdateIntervalHr } : {})
    }, options?.confirmed)
    return 'count' in res ? res.count : res
  },

  importRawFullConfig: (name, content, importMode, confirmed) =>
    requestSubscription(get(), 'subscription/importRaw', { name, content, importMode }, confirmed),

  refreshSubscription: async (groupId, confirmed) => {
    const res = await requestSubscription(get(), 'subscription/refresh', { groupId }, confirmed)
    return 'count' in res ? res.count : res
  },

  saveGroup: async (group, base) => {
    if (!group.id) {
      get().applySnapshot(await window.hacbox.rpc<StateSnapshot>('group/save', group))
      return
    }
    // Never send a partial row to an older group/save handler. It would clear
    // fields omitted by the editor, including the last successful refresh.
    if (base?.id !== group.id || !base.editRevision) throw new Error('Missing group edit revision')
    const changes: Record<string, string | boolean | number> = {}
    for (const key of ['name', 'routingProfileId', 'subscriptionUrl', 'userAgent',
      'autoUpdate', 'autoUpdateIntervalHr', 'importMode'] as const) {
      const value = group[key] ?? ''
      if (value !== (base[key] ?? '')) changes[key] = value
    }
    if (!Object.keys(changes).length) return
    get().applySnapshot(await window.hacbox.rpc<StateSnapshot>('group/edit', {
      id: base.id, baseRevision: base.editRevision, changes
    }))
  },

  deleteGroup: async (groupId) => {
    try {
      const snap = await window.hacbox.rpc<StateSnapshot>('group/delete', { groupId })
      get().applySnapshot(snap)
    } catch (err) {
      get().toast((err as Error).message, 'error')
    }
  },

  stopRefresh: () => {
    const p = get().refreshProgress
    if (p) set({refreshProgress: {...p, stopping: true}})
  },
  refreshAllSubscriptions: async (groupIds) => {
    if (get().refreshProgress) throw new Error('busy')
    const epoch = connectionEpoch
    const ids = Array.from(new Set(groupIds ?? get().groups.filter(g => g.type === 'SUBSCRIPTION').map(g => g.id)))
    const total = ids.length
    const report: SubscriptionRefreshReport = {updatedGroups: 0, totalNodes: 0}
    set({ refreshProgress: {done: 0, total, stopping: false} })
    try {
      // One independent deadline per group. An explicitly empty list is a no-op.
      for (let i = 0; i < total; i++) {
        if (epoch !== connectionEpoch || get().refreshProgress?.stopping) {
          for (const groupId of ids.slice(i)) (report.results ??= []).push({groupId, status:'skipped', reasonCode: 'cancelled'})
          break
        }
        try {
          const res = await window.hacbox.rpc<SubscriptionRefreshReport & { state: StateSnapshot }>(
            'subscription/refreshAll', {groupIds: ids.slice(i, i + 1)}
          )
          if (epoch !== connectionEpoch) throw new Error('disconnected')
          get().applySnapshot(res.state)
          report.updatedGroups += res.updatedGroups
          report.totalNodes += res.totalNodes
          if (res.results) (report.results ??= []).push(...res.results)
        } catch {
          const results = report.results ??= []
          results.push({groupId: ids[i], status: 'failed', reasonCode: 'failed'})
        }
        if (epoch === connectionEpoch) set({refreshProgress:{done: i + 1, total, stopping: !!get().refreshProgress?.stopping}})
      }
      return report
    } finally {
      if (epoch === connectionEpoch) set({refreshProgress: undefined})
    }
  },

  clearLatencies: async (groupId) => {
    const snap = await window.hacbox.rpc<StateSnapshot>('profiles/clearLatencies', { groupId })
    get().applySnapshot(snap)
  },

  trafficResetBusy: false,

  fetchTrafficStats: async (range) => {
    return window.hacbox.rpc<TrafficStatsResponse>('traffic/stats', { range })
  },

  resetTraffic: async (scope) => {
    if (get().trafficResetBusy || coreDisconnected) return false
    const epoch = connectionEpoch
    const language = get().settings?.language
    const strings = resolveStrings(language || 'ZH_CN')
    const t = macText(language)
    set({ trafficResetBusy: true })
    try {
      if (scope === 'profiles') {
        const snap = await window.hacbox.rpc<StateSnapshot>('profiles/resetTraffic', {})
        if (epoch !== connectionEpoch) return false
        get().applySnapshot(snap)
      } else {
        await window.hacbox.rpc('traffic/reset', { includeProfiles: scope === 'all' })
        if (epoch !== connectionEpoch) return false
        if (scope === 'all') {
          try {
            const snap = await window.hacbox.rpc<StateSnapshot>('state/get')
            if (epoch !== connectionEpoch) return false
            get().applySnapshot(snap)
          } catch {
            if (epoch !== connectionEpoch) return false
            get().toast(t('统计已清空，节点数据刷新失败。', '統計已清空，節點資料重新整理失敗。', 'Statistics cleared. Server totals could not be refreshed.'), 'info')
            return true
          }
        }
      }
      const done = { history: strings.trafficHistoryOnlyDone, profiles: strings.trafficResetDone, all: strings.trafficClearAllDone }
      get().toast(done[scope], 'success')
      return true
    } catch {
      if (epoch === connectionEpoch) get().toast(t('流量重置未确认，请刷新后核对。', '流量重設未確認，請重新整理後核對。', 'Traffic reset could not be confirmed. Refresh to verify.'), 'error')
      return false
    } finally {
      set({ trafficResetBusy: false })
    }
  },

  deleteTimedOut: async (groupId, profileIds, run, revision) => {
    const epoch = connectionEpoch
    const res = await window.hacbox.rpc<{ removed: number; state: StateSnapshot }>('profiles/deleteTimedOut', {
      groupId, profileIds, run, revision
    })
    if (epoch !== connectionEpoch) return 0
    get().applySnapshot(res.state)
    return res.removed
  },

  deduplicateProfiles: async (groupId) => {
    if (!Number.isInteger(groupId) || groupId <= 0) {
      throw new Error('Invalid groupId')
    }
    const res = await window.hacbox.rpc<{ removed: number; state: StateSnapshot }>('profiles/deduplicate', {
      groupId
    })
    get().applySnapshot(res.state)
    return res.removed
  },

  exportGroupLinks: async (groupId) => {
    if (!Number.isInteger(groupId) || groupId <= 0) {
      throw new Error('Invalid groupId')
    }
    return window.hacbox.rpc<{ links: string; exported: number; skipped: number }>('profiles/exportLinks', {
      groupId
    })
  },

  refreshTailscaleStatus: async () => {
    const ts = await window.hacbox.rpc<TailscaleStatusSnapshot>('tailscale/status')
    const normalized = { ...ts, peers: ts?.peers || [] }
    set({ tailscaleStatus: normalized })
    return normalized
  },

  setTailscaleExitNode: async (stableId, exitNode) => {
    const epoch = connectionEpoch
    const res = await window.hacbox.rpc<{ status: TailscaleStatusSnapshot; state: StateSnapshot }>(
      'tailscale/setExitNode',
      { stableId, exitNode }
    ).catch(async err => {
      if (epoch === connectionEpoch) await get().refreshTailscaleStatus()
      throw err
    })
    if (epoch !== connectionEpoch) return
    if (res.state) get().applySnapshot(res.state)
    if (res.status) set({ tailscaleStatus: { ...res.status, peers: res.status.peers || [] } })
  },

  pingTailscalePeer: async (peerIp, timeoutMs = 8000) => {
    return window.hacbox.rpc<TailscalePingResult>('tailscale/ping', { peerIp, timeoutMs })
  },

  logoutTailscale: async () => {
    const res = await window.hacbox.rpc<{ status: TailscaleStatusSnapshot; state: StateSnapshot }>('tailscale/logout')
    if (res.state) get().applySnapshot(res.state)
    if (res.status) set({ tailscaleStatus: { ...res.status, peers: res.status.peers || [] } })
  },

  testProfiles: async (profileIds) => {
    const multi = profileIds.length > 1
    if (!profileIds.length || coreDisconnected || (multi && get().profileBatch)) return
    const probeId = beginProbe(profileIds)
    lastProfileProbe = probeId
    set({
      latestProbeRun: undefined, retryProfileIds: [],
      testingProfileIds: testingProfiles(),
      ...(multi && { profileBatch: { id: probeId, cancelling: false } })
    })
    try {
      if (!pendingProbes.has(probeId) || (multi && get().profileBatch?.cancelling)) return
      const res = await window.hacbox.rpc<{
        run?: string; tested?: number; results?: Record<number, number>; incomplete?: number[]
        total?: number; deadlineExceeded?: boolean; skipped?: number[]; failed?: number[]
      }>('urltest/batch', { profileIds, probeId })
      if (!pendingProbes.has(probeId) || (multi && get().profileBatch?.cancelling)) return
      if (res?.run && probeId === lastProfileProbe) set({ latestProbeRun: res.run })
      if (multi && res?.tested !== undefined && res.tested < (res.total ?? profileIds.length)) {
        const retryProfileIds = res.incomplete ?? profileIds.filter(id => res.results?.[id] === undefined)
        const t = macText(get().settings?.language)
        const parts = [
          res.deadlineExceeded ? t('批量测速超时','批次測速逾時','Batch timed out') : t('测速进度','測速進度','Probe progress'),
          res.tested + '/' + (res.total ?? profileIds.length)
        ]
        if (res.failed?.length) parts.push(t('失败 ', '失敗 ', 'Failed ') + res.failed.length)
        if (res.skipped?.length) parts.push(t('跳过 ', '略過 ', 'Skipped ') + res.skipped.length)
        if (retryProfileIds.length) parts.push(t('可重试剩余节点 ', '可重試剩餘節點 ', 'Retry remaining nodes ') + retryProfileIds.length)
        set({ retryProfileIds })
        get().toast(parts.join(' · '), 'info')
      }
    } catch (err) {
      if (pendingProbes.has(probeId) && !macProbeCancelled(err)) get().toast((err as Error).message, 'error')
    } finally {
      if (pendingProbes.delete(probeId)) {
        set({
          testingProfileIds: testingProfiles(),
          ...(get().profileBatch?.id === probeId && { profileBatch: null })
        })
      }
    }
  },

  cancelProfileTests: async (probeId) => {
    const batch = get().profileBatch
    if (batch?.id !== probeId || batch.cancelling) return
    set({ profileBatch: { ...batch, cancelling: true } })
    try {
      // Native IPC can deliver a quick cancel before the batch itself.
      // Retry only an explicit miss while the same request is still in flight.
      for (const delay of [0, 25, 100, 250]) {
        if (delay) await new Promise(resolve => window.setTimeout(resolve, delay))
        if (get().profileBatch?.id !== probeId) return
        const res = await window.hacbox.rpc<{ cancelled?: boolean }>('urltest/cancel', { probeId })
        if (res?.cancelled !== false || get().profileBatch?.id !== probeId) return
      }
      throw new Error('urltest_cancel_pending')
    } catch {
      if (get().profileBatch?.id !== probeId) return
      set({ profileBatch: { id: probeId, cancelling: false } })
      get().toast(macText(get().settings?.language)(
        '未能取消批量测速，请重试。', '未能取消批量測速，請重試。', 'Could not cancel the batch. Please try again.'
      ), 'error')
    }
  },

  saveRule: async (rule) => {
    try {
      const snap = await window.hacbox.rpc<StateSnapshot>('rule/save', rule)
      get().applySnapshot(snap)
    } catch (err) {
      get().toast((err as Error).message, 'error')
      throw err
    }
  },

  deleteRule: async (ruleId) => {
    try {
      const snap = await window.hacbox.rpc<StateSnapshot>('rule/delete', { ruleId })
      get().applySnapshot(snap)
    } catch (err) {
      get().toast((err as Error).message, 'error')
    }
  },

  resetDefaultRules: async (profileId, revision = get().configRevision) => {
    const epoch = connectionEpoch
    if (!profileId || !profileId.trim()) return
    try {
      const snap = await window.hacbox.rpc<StateSnapshot>('rule/resetDefaults', { profileId: profileId.trim(), revision })
      if (epoch !== connectionEpoch) return
      get().applySnapshot(snap)
      get().toast(macText(get().settings?.language)('已恢复默认路由规则','已恢復預設路由規則','Default routing rules restored'), 'success')
    } catch (err) {
      get().toast((err as Error).message, 'error')
    }
  },

  saveRoutingProfile: async (profile, seedDefaultRules = false) => {
    try {
      const res = await window.hacbox.rpc<{ profile: RoutingProfile; state: StateSnapshot }>('routingProfile/save', {
        profile,
        seedDefaultRules
      })
      get().applySnapshot(res.state)
      return res.profile
    } catch (err) {
      get().toast((err as Error).message, 'error')
      throw err
    }
  },

  duplicateRoutingProfile: async (sourceId, name) => {
    const res = await window.hacbox.rpc<{ profile: RoutingProfile; state: StateSnapshot }>('routingProfile/duplicate', {
      sourceId,
      name
    })
    get().applySnapshot(res.state)
    return res.profile
  },

  deleteRoutingProfile: async (id) => {
    try {
      const snap = await window.hacbox.rpc<StateSnapshot>('routingProfile/delete', { id })
      get().applySnapshot(snap)
    } catch (err) {
      get().toast((err as Error).message, 'error')
    }
  },

  selectRoutingProfile: async (id) => {
    try {
      const snap = await window.hacbox.rpc<StateSnapshot>('routingProfile/select', { id })
      get().applySnapshot(snap)
    } catch (err) {
      get().toast((err as Error).message, 'error')
    }
  },

  updateRuleSets: async () => {
    if (get().ruleSetUpdating || coreDisconnected) return
    const epoch = connectionEpoch
    ++ruleSetRead
    set({ ruleSetUpdating: true })
    try {
      const res = await window.hacbox.rpc<{
        updated: number; failedTags?: string[]; retainedTags?: string[]; skippedTags?: string[]
      }>('ruleset/updateAll')
      if (epoch !== connectionEpoch) return
      await get().loadRuleSets()
      if (epoch !== connectionEpoch) return
      const failed = res.failedTags ?? get().ruleSetEntries.filter(e => e.lastError).map(e => e.tag)
      const skipped = res.skippedTags ?? []
      set({ ruleSetFailedTags: failed, ruleSetSkippedTags: skipped })
      const t = macText(get().settings?.language)
      const parts = [t('已更新规则集 ', '已更新規則集 ', 'Updated rule sets ') + res.updated]
      if (failed.length) parts.push(t('失败 ', '失敗 ', 'Failed ') + failed.length + ' · ' + failed.join(', '))
      if (skipped.length) parts.push(t('未尝试 ', '未嘗試 ', 'Not attempted ') + skipped.length)
      if (res.retainedTags?.length) parts.push(t('沿用旧版 ', '沿用舊版 ', 'Kept previous files ') + res.retainedTags.length)
      get().toast(parts.join(' · '), failed.length || skipped.length ? (res.updated ? 'info' : 'error') : 'success')
    } catch (err) {
      if (epoch === connectionEpoch) get().toast((err as Error).message, 'error')
    } finally {
      if (epoch === connectionEpoch) set({ ruleSetUpdating: false })
    }
  },

  loadRuleSets: async () => {
    const seq = ++ruleSetRead
    const epoch = connectionEpoch
    try {
      const res = await window.hacbox.rpc<RuleSetsListResponse>('ruleset/list')
      if (seq !== ruleSetRead || epoch !== connectionEpoch) return
      set({ ruleSetEntries: res?.entries || [], ruleSetCatalog: res?.catalog || [], ruleSetListStale: false })
    } catch {
      if (seq === ruleSetRead && epoch === connectionEpoch) set({ ruleSetListStale: true })
    }
  },

  saveCustomRuleSet: async (entry) => {
    const epoch = connectionEpoch
    ++ruleSetRead
    const saved = await window.hacbox.rpc<RuleSetEntry>('ruleset/save', entry)
    if (epoch !== connectionEpoch) throw new Error('disconnected')
    set(clearRuleSetStatus(entry.tag))
    await get().loadRuleSets()
    return saved
  },

  updateSingleRuleSet: async (tag) => {
    const epoch = connectionEpoch
    ++ruleSetRead
    const updated = await window.hacbox.rpc<RuleSetEntry>('ruleset/update', { tag })
    if (epoch !== connectionEpoch) throw new Error('disconnected')
    set(clearRuleSetStatus(tag))
    await get().loadRuleSets()
    return updated
  },

  deleteCustomRuleSet: async (tag) => {
    const epoch = connectionEpoch
    ++ruleSetRead
    await window.hacbox.rpc('ruleset/delete', { tag })
    if (epoch !== connectionEpoch) throw new Error('disconnected')
    set(clearRuleSetStatus(tag))
    await get().loadRuleSets()
  },

  setFocusedPolicyGroupTag: (focusedPolicyGroupTag) => set({ focusedPolicyGroupTag }),

  setEgressTargetGroupTag: (tag) => {
    const clean = tag && tag.trim() ? tag.trim() : null
    if (get().egressTargetGroupTag !== clean) {
      set({ egressTargetGroupTag: clean })
      routeEpoch++
      void get().inspectEgressIp({ force: true })
    }
  },

  savePolicyGroup: async (group, bindings = [], revision = get().configRevision) => {
    const epoch = connectionEpoch
    try {
      const res = await window.hacbox.rpc<{ group: PolicyGroup; state: StateSnapshot }>('policy/save', { group: !group.id && group.originGroupId ? {...group, userManaged: true} : group, bindings, revision, enable: true })
      if (epoch !== connectionEpoch) return false
      if (res?.state) get().applySnapshot(res.state)
      return true
    } catch (err) {
      get().toast((err as Error).message, 'error')
      return false
    }
  },

  deletePolicyGroup: async (id) => {
    try {
      const snap = await window.hacbox.rpc<StateSnapshot>('policy/delete', { id })
      get().applySnapshot(snap)
    } catch (err) {
      get().toast((err as Error).message, 'error')
    }
  },

  applyPolicyTemplate: async (revision = get().configRevision) => {
    const epoch = connectionEpoch
    try {
      const lang = get().settings?.language || 'ZH_CN'
      const snap = await window.hacbox.rpc<StateSnapshot>('policy/applyTemplate', { language: lang, revision, originGroupId: 0 })
      if (epoch !== connectionEpoch) return false
      get().applySnapshot(snap)
      return true
    } catch (err) {
      get().toast((err as Error).message, 'error')
      return false
    }
  },

  selectPolicyOutbound: async (groupTag, targetTag, subGroupId) => {
    if (macRouteBusy(get())) return
    try {
      const snap = await window.hacbox.rpc<StateSnapshot>('policy/select', {
        groupTag,
        targetTag,
        ...(subGroupId ? { subGroupId } : {})
      })
      get().applySnapshot(snap)
      const snaps = snap.runtimeGroups || []
      const wanted = get().egressTargetGroupTag
      const watchedTag = (wanted && snaps.some((g) => g.tag === wanted) ? wanted : snaps[0]?.tag) || snap.policyGroups?.[0]?.tag
      const watchedSnap = snaps.find((g) => g.tag === watchedTag)
      const affectsWatched =
        Boolean(watchedTag) &&
        (groupTag === watchedTag || watchedSnap?.selected === groupTag || Boolean(watchedSnap?.chain?.includes(groupTag)))
      if (affectsWatched && snap.status?.state === 'RUNNING') {
        void get().inspectEgressIp({ force: true, delayMs: 220 })
      }
    } catch (err) {
      get().toast((err as Error).message, 'error')
    }
  },

  testPolicyGroup: async (groupTag) => {
    if (get().testingGroupTags[groupTag]) return
    // Mark reachable leaf profile IDs as testing so each card stops spinning and reveals its
    // fresh latency the instant its streamed event/urlTestResult arrives.
    const rgByTag = new Map(get().runtimeGroups.map((g) => [g.tag, g]))
    const visited = new Set<string>()
    const leafIds: number[] = []
    const collectLeaves = (tag: string) => {
      if (visited.has(tag)) return
      visited.add(tag)
      const g = rgByTag.get(tag)
      if (!g) return
      for (const m of g.all || []) {
        if (rgByTag.has(m)) {
          collectLeaves(m)
        } else if (m.startsWith('node_')) {
          const pid = Number(m.slice(5))
          if (Number.isFinite(pid) && pid > 0) leafIds.push(pid)
        }
      }
    }
    collectLeaves(groupTag)
    const probeId = beginProbe(leafIds)
    set((s) => ({
      testingGroupTags: { ...s.testingGroupTags, [groupTag]: true },
      testingProfileIds: testingProfiles()
    }))
    try {
      const res = await window.hacbox.rpc<{ state?: StateSnapshot }>('policy/testGroup', { groupTag, timeoutMs: 5000, probeId })
      if (pendingProbes.has(probeId) && res?.state) get().applySnapshot(res.state)
    } catch (err) {
      if (pendingProbes.has(probeId) && !macProbeCancelled(err)) get().toast((err as Error).message, 'error')
    } finally {
      if (pendingProbes.delete(probeId)) {
        set((s) => {
          const nextGroups = { ...s.testingGroupTags }
          delete nextGroups[groupTag]
          return { testingGroupTags: nextGroups, testingProfileIds: testingProfiles() }
        })
      }
    }
  },

  refreshConnections: async () => {
    if (isMacDesktop && (get().coreDisconnected || get().status?.state !== 'RUNNING')) return
    const seq = ++connectionsReqSeq
    try {
      const list = await window.hacbox.rpc<ActiveConnection[]>('connections/list')
      if (seq !== connectionsReqSeq) return
      set({ connections: list || [] })
    } catch {
      // ignore
    }
  },

  clearConnections: () => {
    connectionsReqSeq += 1
    set({ connections: [] })
  },

  closeConnection: (id) => closeLiveConnections(get, id),
  closeAllConnections: () => closeLiveConnections(get),

  subscribeLogs: () => {
    let active = true
    logSubscriberCount += 1
    if (logSubscriberCount === 1) {
      void window.hacbox.rpc('logs/setStream', { enabled: true }).catch(() => undefined)
      hydrateRecentLogs(set)
    }
    return () => {
      if (!active) return
      active = false
      logSubscriberCount = Math.max(0, logSubscriberCount - 1)
      if (logSubscriberCount === 0) {
        logHydrateSeq += 1
        resetPendingLogs()
        void window.hacbox.rpc('logs/setStream', { enabled: false }).catch(() => undefined)
        set({ logs: [] })
      }
    }
  },

  clearLogs: async () => {
    const seq = ++logHydrateSeq
    logStreamReceivedDuringClear = false
    resetPendingLogs()
    set({ logs: [], logCount: 0 })
    try {
      await window.hacbox.rpc('logs/clear')
    } catch (err) {
      if (logSubscriberCount > 0) {
        hydrateRecentLogs(set)
      }
      throw err
    }
    if (logSubscriberCount <= 0) {
      resetPendingLogs()
      set({ logs: [], logCount: 0 })
      return
    }
    if (seq !== logHydrateSeq || logStreamReceivedDuringClear) {
      // A foreground refresh overlapped clear, or live logs arrived while clear was in flight:
      // drop any pre-clear pending flush entries and re-fetch the authoritative post-clear snapshot
      // so stale logs never stick and post-clear logs aren't lost.
      resetPendingLogs()
      hydrateRecentLogs(set)
      return
    }
    set({ logs: [], logCount: 0 })
  },

  inspectEgressIp: async (opts) => {
    const idleOnce = !!opts?.idleOnce
    if (idleOnce && !canRefreshIdleIp(get())) return
    // Only a manual action or the single lifecycle lookup may use a stopped core.
    if (isMacDesktop) {
      const { status, coreDisconnected, macNetworkAction } = get()
      if (coreDisconnected || macNetworkAction === 'stop' || status?.macStopDeferred ||
          (status?.state !== 'RUNNING' && !(status?.state === 'STOPPED' && (opts?.manual || idleOnce)))) return
      if (status.state === 'STOPPED' && opts?.manual) idleIpDue = false
    }
    const force = Boolean(opts?.force)
    const delayMs = opts?.delayMs ?? 0
    const retryStep = opts?.retryStep ?? 0

    const settings = get().settings
    const status = get().status
    if (!settings) return

    const useProxy = status?.state === 'RUNNING' && settings.outboundMode !== 'DIRECT'
    const snaps = get().runtimeGroups
    const wantedGroup = get().egressTargetGroupTag
    const targetGroupTag =
      useProxy && settings.policyGroupsEnabled
        ? (wantedGroup && snaps.some((g) => g.tag === wantedGroup)
            ? wantedGroup
            : snaps[0]?.tag || get().policyGroups[0]?.tag || '')
        : ''
    const probeHostEpoch = hostEpoch
    const { cacheKey, expectedDirect, resolvedLeafTag } = resolveDesktopEgressRoute(
      settings,
      useProxy,
      snaps,
      get().profiles,
      targetGroupTag,
      probeHostEpoch
    )
    const probeKey = `${useProxy ? 'proxy' : 'direct'}:${settings.outboundMode}:${settings.policyGroupsEnabled ? `pg:${targetGroupTag}:${resolvedLeafTag}` : `node:${useProxy ? settings.selectedProfileId : -1}`}:${settings.mixedPort}:c${coreEpoch}:h${probeHostEpoch}:r${routeEpoch}`

    const existingInfo = get().egressIp
    const existingLoading = get().egressLoading
    const existingError = get().egressError
    const pathFlipped = existingInfo !== null && existingInfo.isDirect !== expectedDirect
    const routeChanged = lastEgressProbeKey !== null && lastEgressProbeKey !== probeKey

    // Never fire non-forced background or off-tab probes; defer until Dashboard is visible
    if (!force && (!appForeground || !dashboardVisible)) {
      pendingEgressResync = true
      if (pathFlipped) {
        set({ egressIp: null, egressLoading: false, egressError: null })
      }
      return
    }

    if (!force) {
      if (existingLoading && probeKey === inFlightProbeKey) return
      if (!existingLoading && probeKey === lastEgressProbeKey && existingInfo !== null && existingError === null) {
        return
      }
    }

    clearEgressTimers()
    const seq = ++egressProbeSeq
    inFlightProbeKey = probeKey
    pendingEgressResync = false
    const clearStaleInfo = pathFlipped || (routeChanged && useProxy)
    const cachedPreview =
      clearStaleInfo && cacheKey ? getFreshEgressCache(cacheKey, Date.now(), expectedDirect) : null
    set({
      egressIp: clearStaleInfo ? cachedPreview : existingInfo,
      egressLoading: true,
      egressError: null
    })

    const currentProbe = () => {
      if (egressProbeSeq !== seq) return false
      if (!idleOnce || (canRefreshIdleIp(get()) && hostEpoch === probeHostEpoch)) return true
      set(cancelMacEgress())
      return false
    }
    const runProbe = async () => {
      if (!currentProbe()) return
      if (idleOnce && !appForeground) {
        idleIpDue = true
        set(cancelMacEgress())
        return
      }
      try {
        const inspectParams = idleOnce ? { idleOnce: true } : targetGroupTag ? { outboundTag: targetGroupTag } : undefined
        let info: EgressIpInfo
        try {
          info = await window.hacbox.rpc<EgressIpInfo>('egress/inspect', inspectParams)
        } catch (firstErr) {
          // Two-stage failure confirmation (1:1 Android CoreController.kt):
          // transient route-settle failure right after toggle/handoff silently confirms once after 1.2s
          if (!force && !macProbeCancelled(firstErr) && retryStep === 0 && egressProbeSeq === seq) {
            await sleepMs(EGRESS_CONFIRM_RETRY_MS)
            if (egressProbeSeq !== seq) return
            info = await window.hacbox.rpc<EgressIpInfo>('egress/inspect', inspectParams)
          } else {
            throw firstErr
          }
        }
        if (!currentProbe()) return
        const nowMs = Date.now()
        lastEgressProbeKey = probeKey
        lastEgressSuccessMs = nowMs
        inFlightProbeKey = null
        let nextDirectCountry = get().lastDirectCountryCode
        if (hostEpoch === probeHostEpoch) {
          if (cacheKey && info.isDirect === expectedDirect) {
            putEgressCache(cacheKey, info, nowMs)
          }
          if (info.isDirect) {
            const cc = (info.countryCode || '').trim().toUpperCase()
            if (cc.length === 2) nextDirectCountry = cc
          }
        }
        set({
          egressIp: info,
          egressLoading: false,
          egressError: null,
          lastDirectCountryCode: nextDirectCountry
        })
      } catch (err) {
        if (!currentProbe()) return
        inFlightProbeKey = null
        if (macProbeCancelled(err)) {
          set(cancelMacEgress())
          return
        }
        if (clearStaleInfo && cacheKey) {
          egressCache.delete(cacheKey)
        }
        set((s) => ({
          egressIp: clearStaleInfo ? null : s.egressIp,
          egressLoading: false,
          egressError: (err as Error)?.message || 'Inspection failed'
        }))
        // Foreground-only backoff recheck (15s -> 45s) while Dashboard is visible
        const nextDelay = EGRESS_RECHECK_DELAYS_MS[retryStep]
        if (nextDelay && appForeground && dashboardVisible && (!isMacDesktop || get().status?.state === 'RUNNING')) {
          egressRetryTimer = window.setTimeout(() => {
            egressRetryTimer = null
            if (egressProbeSeq !== seq || !appForeground || !dashboardVisible) return
            void get().inspectEgressIp({ force: false, delayMs: 0, retryStep: retryStep + 1 })
          }, nextDelay)
        }
      }
    }

    if (delayMs > 0) {
      egressDelayTimer = window.setTimeout(() => {
        egressDelayTimer = null
        void runProbe()
      }, delayMs)
    } else {
      await runProbe()
    }
  },

  setAppForeground: (foreground) => {
    const prev = appForeground
    appForeground = foreground
    if (foreground) refreshIdleIfDue(get())
    if (!foreground) {
      if (egressRetryTimer !== null) {
        window.clearTimeout(egressRetryTimer)
        egressRetryTimer = null
      }
      return
    }
    if (!prev && logSubscriberCount > 0) {
      hydrateRecentLogs(set)
    }
    const isStale = lastEgressSuccessMs > 0 && Date.now() - lastEgressSuccessMs >= EGRESS_RESUME_STALE_MS
    if (!prev || isStale) {
      const existingInfo = get().egressIp
      const existingError = get().egressError
      if (!dashboardVisible) {
        if (isStale || existingInfo === null || existingError !== null) {
          pendingEgressResync = true
        }
        return
      }
      const wasPending = pendingEgressResync
      pendingEgressResync = false
      const forceStale = isStale || existingError !== null
      if (wasPending || existingInfo === null || forceStale) {
        void get().inspectEgressIp({ force: forceStale, delayMs: 180 })
      } else {
        void get().inspectEgressIp({ force: false, delayMs: 0 })
      }
    }
  },

  setDashboardVisible: (visible) => {
    const prev = dashboardVisible
    dashboardVisible = visible
    if (!visible) {
      if (egressRetryTimer !== null) {
        window.clearTimeout(egressRetryTimer)
        egressRetryTimer = null
      }
      return
    }
    if (!prev || pendingEgressResync) {
      const wasPending = pendingEgressResync
      pendingEgressResync = false
      const isStale = lastEgressSuccessMs > 0 && Date.now() - lastEgressSuccessMs >= EGRESS_RESUME_STALE_MS
      const existingInfo = get().egressIp
      const existingError = get().egressError
      const forceStale = (wasPending && isStale) || existingError !== null
      if (wasPending || existingInfo === null || forceStale) {
        void get().inspectEgressIp({ force: forceStale, delayMs: 0 })
      } else {
        void get().inspectEgressIp({ force: false, delayMs: 0 })
      }
    }
  },

  onHostNetworkChanged: () => {
    hostEpoch += 1
    egressCache.clear()
    set({ lastDirectCountryCode: '' })
    if (appForeground && dashboardVisible) {
      void get().inspectEgressIp({ force: false, delayMs: 600 })
    } else {
      pendingEgressResync = true
    }
  },

  loadAppBundles: async (refresh = false, opts) => {
    const silent = Boolean(opts?.silent)
    const readSeq = ++appBundlesReadSeq
    const startCommitGen = bundleSyncCommitGen
    set({ bundlesLoading: true })
    try {
      const bundles = await window.hacbox.rpc<AppBundleInfo[]>('apps/bundles', { refresh })
      if (readSeq === appBundlesReadSeq) {
        const merged = (bundles || []).map((b) => {
          const committed = toolSyncCommittedById[b.id]
          if (committed && committed.commitGen > startCommitGen) {
            return {
              ...b,
              syncActive: committed.syncActive,
              syncTarget: committed.syncTarget
            }
          }
          return b
        })
        set((s) => ({
          appBundles:
            merged.length === 0 && s.appBundles.length === 0
              ? s.appBundles
              : merged,
          bundlesLoading: false
        }))
      }
    } catch (err) {
      if (readSeq === appBundlesReadSeq) {
        set({ bundlesLoading: false })
        if (!silent) {
          get().toast((err as Error).message, 'error')
        }
      }
    }
  },

  toggleAppBundle: async (scope, id) => {
    const current = get().settings
    if (!current) return
    if (scope === 'winbridge') {
      const existing = current.winBridgeBundles || []
      const isEnabled = existing.includes(id)
      const next = isEnabled ? existing.filter((x) => x !== id) : [...existing, id]
      await get().updateSettings({ winBridgeBundles: next }, Boolean(current.winBridgeEnabled))
    } else {
      const existing = current.tunAppBundles || []
      const isEnabled = existing.includes(id)
      const next = isEnabled ? existing.filter((x) => x !== id) : [...existing, id]
      await get().updateSettings(
        {
          tunAppBundles: next,
          ...(!isMacDesktop && next.length > 0 && !current.perAppEnabled ? { perAppEnabled: true } : {})
        },
        Boolean(current.tunEnabled && (!isMacDesktop || current.perAppEnabled))
      )
    }
  },

  syncLocalTool: async (id, name, enable) => {
    const writeSeq = ++toolSyncSeq
    toolSyncWriteSeqById[id] = writeSeq
    set((s) => ({ syncingBundleIds: { ...s.syncingBundleIds, [id]: true } }))
    try {
      const bundles = await window.hacbox.rpc<AppBundleInfo[]>('apps/syncLocalTool', { id, enable })
      const updatedEntry = (bundles || []).find((b) => b.id === id)
      const nextSyncActive = updatedEntry ? Boolean(updatedEntry.syncActive) : enable
      const nextSyncTarget = updatedEntry ? updatedEntry.syncTarget : undefined
      if (toolSyncWriteSeqById[id] === writeSeq) {
        const commitGen = ++bundleSyncCommitGen
        toolSyncCommittedById[id] = {
          commitGen,
          syncActive: nextSyncActive,
          syncTarget: nextSyncTarget
        }
        set((s) => {
          // Merge ONLY this tool's syncActive + syncTarget so concurrent writes for other tools
          // and fresh loadAppBundles install metadata are preserved.
          const nextBundles =
            s.appBundles.length > 0
              ? s.appBundles.map((b) =>
                  b.id === id
                    ? { ...b, syncActive: nextSyncActive, syncTarget: nextSyncTarget }
                    : b
                )
              : bundles || []
          return { appBundles: nextBundles }
        })
      }
      const settings = get().settings
      const strings = resolveStrings(settings?.language || 'ZH_CN')
      get().toast(
        enable ? strings.syncConfigToast(name, settings?.mixedPort || defaultMixedPort) : strings.syncConfigClearedToast(name),
        'success'
      )
    } catch (err) {
      get().toast((err as Error).message, 'error')
    } finally {
      set((s) => {
        const next = { ...s.syncingBundleIds }
        delete next[id]
        return { syncingBundleIds: next }
      })
    }
  },

  loadInstalledApps: async (opts) => {
    const silent = Boolean(opts?.silent)
    const force = Boolean(opts?.force)
    if (installedAppsInFlight && !force) {
      return installedAppsInFlight
    }
    const seq = ++installedAppsReqSeq
    set({ appsLoading: true })
    const task = (async () => {
      try {
        const apps = await window.hacbox.rpc<InstalledAppInfo[]>('apps/installed', { refresh: force })
        if (seq === installedAppsReqSeq) {
          set((s) => ({
            installedApps:
              (!apps || apps.length === 0) && s.installedApps.length === 0
                ? s.installedApps
                : apps || [],
            appsLoading: false
          }))
        }
      } catch (err) {
        if (seq === installedAppsReqSeq) {
          set({ appsLoading: false })
          if (!silent) {
            get().toast((err as Error).message, 'error')
          }
        }
      } finally {
        if (seq === installedAppsReqSeq) {
          installedAppsInFlight = null
        }
      }
    })()
    installedAppsInFlight = task
    return task
  },

  loadRunningProcesses: async () => {
    const seq = ++runningProcsReqSeq
    set({ processesLoading: true })
    try {
      const procs = await window.hacbox.rpc<RunningProcessInfo[]>('apps/running')
      if (seq === runningProcsReqSeq) {
        set((s) => ({
          runningProcesses:
            (!procs || procs.length === 0) && s.runningProcesses.length === 0
              ? s.runningProcesses
              : procs || [],
          processesLoading: false
        }))
      }
    } catch {
      if (seq === runningProcsReqSeq) {
        set({ processesLoading: false })
      }
    }
  },

  // Check never prompts. Grants and revocation require separate user actions.
  manageMacService: async (action) => {
    const { status, privilege, macServiceAction, coreDisconnected } = get()
    const caps = desktopNetwork(macEdition, status?.macNetwork)
    if (macEdition !== 'release' || coreDisconnected || macServiceAction || (!caps.systemProxy && !caps.tun)) return
    const mode = caps.tun ? 'tun' : 'systemProxy'
    if (action === 'install' && !canInstallMacService(status, privilege, get().macNetworkAction)) return
    if (action === 'revoke' && !canRevokeMacService(status, privilege, get().macNetworkAction)) return
    const epoch = connectionEpoch
    const valid = () => epoch === connectionEpoch && !get().coreDisconnected &&
      get().status?.serverInstanceId === status?.serverInstanceId &&
      desktopNetwork(macEdition, get().status?.macNetwork)[mode]
    set({ macServiceAction: action, macServiceIssue: null })
    if (action === 'revoke') {
      // Refresh both saved switches and service state, even if the prompt
      // was cancelled or its reply was lost. Never infer removal from a timeout.
      let failure: unknown
      try {
        await window.hacbox.rpc<PrivilegeStatus>('privilege/uninstall')
      } catch (err) {
        failure = err
      }
      try {
        if (!valid()) return
        const snap = await window.hacbox.rpc<StateSnapshot>('state/get')
        if (!valid() || snap.status?.serverInstanceId !== status?.serverInstanceId) return
        get().applySnapshot(snap)
        const current = get().privilege
        if (failure || current?.platform !== 'darwin' || current.serviceInstalled !== false ||
          current.serviceRunning !== false || current.tunReady !== false) throw failure
        const t = macText(get().settings?.language)
        get().toast(t('已撤销系统权限', '已撤銷系統權限', 'System access revoked'), 'success')
      } catch (err) {
        if (valid()) set({ macServiceIssue: macRevokeError(String(((failure || err) as Error)?.message || ''), get().settings?.language) })
      } finally {
        if (epoch === connectionEpoch) set({ macServiceAction: null })
      }
      return
    }
    let installing = action === 'install'
    try {
      if (installing) {
        await window.hacbox.rpc<PrivilegeStatus>('privilege/install')
        if (!valid()) return
        installing = false
      }
      const previous = get().privilege
      const current = await window.hacbox.rpc<PrivilegeStatus>('privilege/status')
      if (!valid() || get().privilege !== previous) return
      if (current?.platform !== 'darwin') throw new Error('Unexpected platform')
      set({ privilege: current })
      const t = macText(get().settings?.language)
      if (macNetworkAuthorized(current)) {
        get().closeTunPrompt()
        get().toast(t('已授予网络权限', '已授予網路權限', 'Network access authorized'), 'success')
      } else if (!macServiceRecovering(current)) {
        set({ macServiceIssue: macNetworkError(current.message === 'mac_network_update_required'
          ? current.message : 'mac_network_service_required', get().settings?.language) })
      }
    } catch (err) {
      if (!valid()) return
      const language = get().settings?.language
      set({ macServiceIssue: installing ? macInstallError(String((err as Error)?.message || ''), language)
        : macText(language)('无法检查网络权限，请重试。', '無法檢查網路權限，請重試。', 'Could not check network permissions. Try again.') })
    } finally {
      if (epoch === connectionEpoch) set({ macServiceAction: null })
    }
  },

  installPrivilege: async () => {
    if (isMacDesktop) return false
    try {
      await window.hacbox.rpc<PrivilegeStatus>('privilege/install')
      // Reconnect Electron Main to the newly installed Windows Service.
      await window.hacbox.reconnectCore()
      const snap = await window.hacbox.rpc<StateSnapshot>('state/get')
      get().applySnapshot(snap)
      const strings = resolveStrings(snap.settings?.language || 'ZH_CN')
      get().toast(strings.privReadyToast, 'success')
      return true
    } catch (err) {
      get().toast((err as Error).message, 'error')
      return false
    }
  },

  uninstallPrivilege: async () => {
    if (isMacDesktop) return
    try {
      await window.hacbox.rpc<PrivilegeStatus>('privilege/uninstall')
      await window.hacbox.reconnectCore()
      const snap = await window.hacbox.rpc<StateSnapshot>('state/get')
      get().applySnapshot(snap)
      get().toast('Privileged service removed', 'info')
    } catch (err) {
      get().toast((err as Error).message, 'error')
    }
  },

  setMacAutomatic: async (enabled) => {
    if (macEdition !== 'release') return
    const previous = get().updateState
    try {
      const st = await window.hacbox.updateSetAutomatic(enabled)
      if (get().updateState === previous) set({ updateState: st })
    } catch {
      get().toast(macText(get().settings?.language)(
        '无法保存自动检查设置。', '無法儲存自動檢查設定。', 'Could not save the update preference.'
      ), 'error')
    }
  },
  checkDesktopUpdate: async () => {
    if (isMacDesktop && macEdition !== 'release') return
    const previous = get().updateState
    try {
      const st = await window.hacbox.updateCheck()
      if (!isMacDesktop || get().updateState === previous) set({ updateState: st })
    } catch {
      get().toast(macText(get().settings?.language)(
        '检查更新失败，请稍后重试。', '檢查更新失敗，請稍後重試。', 'Update check failed. Please try again later.'
      ), 'error')
    }
  },

  downloadDesktopUpdate: async () => {
    const previous = get().updateState
    if (isMacDesktop && !macUpdateActions(previous).download) return
    try {
      const st = await window.hacbox.updateDownload()
      // A late reply must never undo a cancel, retry, or verification event.
      if (!isMacDesktop || get().updateState === previous) set({ updateState: st })
    } catch {
      get().toast(macText(get().settings?.language)(
        '下载失败，请重试。', '下載失敗，請重試。', 'Download failed. Try again.'
      ), 'error')
    }
  },

  pauseDesktopUpdate: async () => {
    const previous = get().updateState
    if (isMacDesktop && !macUpdateActions(previous).pause) return
    try {
      const st = await window.hacbox.updatePause()
      if (!isMacDesktop || get().updateState === previous) set({ updateState: st })
    } catch {
      get().toast(macText(get().settings?.language)(
        '无法暂停下载，请重试。', '無法暫停下載，請重試。', 'Could not pause the download. Try again.'
      ), 'error')
    }
  },

  cancelDesktopUpdate: async () => {
    const previous = get().updateState
    if (isMacDesktop && (get().installPending || !macUpdateActions(previous).cancel)) return
    try {
      const st = await window.hacbox.updateCancel()
      if (!isMacDesktop || get().updateState === previous) set({ updateState: st })
    } catch {
      get().toast(macText(get().settings?.language)(
        '取消更新失败，请重试。', '取消更新失敗，請重試。', 'Could not cancel the update. Try again.'
      ), 'error')
    }
  },

  installPending: false,
  installAndRestartDesktopUpdate: async () => {
    const previous = get().updateState
    if (isMacDesktop && (get().installPending || !macUpdateActions(previous).ready || !canPrepareMacUpdate(get()))) return
    if (isMacDesktop) set({ installPending: true })
    try {
      await window.hacbox.updateInstallAndRestart()
    } catch (err) {
      if (!isMacDesktop) get().toast((err as Error).message, 'error')
      else if (get().updateState === previous) get().toast(macText(get().settings?.language)(
        '安装失败，请重试。', '安裝失敗，請重試。', 'Installation failed. Try again.'
      ), 'error')
    } finally {
      if (isMacDesktop) set({ installPending: false })
    }
  }
}))

if (isRustNetworkLab) {
  useAppStore.subscribe((s, prev) => {
    if (s.status === prev.status && s.coreDisconnected === prev.coreDisconnected &&
        s.macNetworkAction === prev.macNetworkAction && s.macServiceAction === prev.macServiceAction &&
        s.refreshIdleIp === prev.refreshIdleIp && s.installPending === prev.installPending &&
        s.ready === prev.ready) return
    if (s.coreDisconnected || !s.refreshIdleIp || s.installPending) {
      idleIpDue = sawLiveSession = false
      return
    }
    if (s.status?.state === 'RUNNING') {
      sawLiveSession = true
      idleIpDue = false
    } else if (s.status?.state === 'STOPPED' && sawLiveSession) {
      sawLiveSession = false
      idleIpDue = true
    }
    refreshIdleIfDue(s)
  })
}
