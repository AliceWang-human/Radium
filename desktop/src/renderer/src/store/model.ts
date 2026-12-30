import type { ToolDetailKey } from '@/pages/ToolsPage'
import type { MacMode, MacNetworkAction } from '@/utils/macAccess'
import type { ActiveConnection, AppBundleInfo, AppSettings, CatalogRuleSet, CoreLogEntry, CoreStatsSnapshot, CoreStatus, SystemProxyCheck, DesktopMeta, DesktopUpdateState, EgressIpInfo, InstalledAppInfo, OutboundGroupSnapshot, PolicyGroup, ProxyGroup, ProxyProfile, PrivilegeStatus, RoutingProfile, RoutingRule, RuleSetEntry, RunningProcessInfo, StateSnapshot, TailscalePingResult, TailscaleStatusSnapshot, TrafficRange, TrafficStatsResponse } from '@shared/types'

export type TopTab = 'dashboard' | 'proxies' | 'profiles' | 'tools'
export type { ToolDetailKey }
export type SubPage = null | ToolDetailKey
// Compact macOS navigation leaves the wide window's preference untouched.
export type SidebarMode = 'auto' | 'collapsed' | 'hidden'
export type PrivilegeAutoTarget = null | MacMode | 'winbridge'
export type MacServiceAction = 'check' | 'install' | 'revoke'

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
  firstBlock?: string
  conversion?: 'compatible' | 'confirm' | 'nodesOnly'
  blocked: boolean
  warnings: string[]
  previewId?: string
  changed?: boolean
}

export interface SubscriptionCounts {
  impact?: string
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

export interface AppStoreState {
  ready: boolean
  macTrialPending: boolean
  coreDisconnected: boolean
  runtimeSync: 'ready' | 'pending' | 'failed'
  retryRuntime: () => Promise<void>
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
  tailscaleAuthKeySet: boolean
  webdavPasswordSet: boolean
  groups: ProxyGroup[]
  deferredSubscriptionIds: number[]
  profiles: ProxyProfile[]
  rules: RoutingRule[]
  routingProfiles: RoutingProfile[]
  ruleSetEntries: RuleSetEntry[]
  coreWritePending?: boolean
  operationProtocol?: number
  ruleSetUpdating: boolean
  ruleSetListStale: boolean
  ruleSetFailedTags: string[]
  ruleSetSkippedTags: string[]
  ruleSetCatalog: CatalogRuleSet[]
  policyGroups: PolicyGroup[]
  probeChanges?: Set<number>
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
  egressPreview: EgressIpInfo | null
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
  applySnapshot: (snap: StateSnapshot) => boolean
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
    options?: { proxyOnly?: boolean; autoUpdate?: boolean; autoUpdateIntervalHr?: number; userAgent?: string; confirmed?: SubscriptionReview }
  ) => Promise<number | SubscriptionReview>
  importRawFullConfig: (
    name: string, content: string, importMode: 'NODES_ONLY' | 'FULL_CONFIG', confirmed?: SubscriptionReview
  ) => Promise<SubscriptionCounts | SubscriptionReview>
  refreshSubscription: (groupId: number, confirmed?: SubscriptionReview, onImpact?: (impact: string) => void) => Promise<number | SubscriptionReview>
  saveGroup: (group: ProxyGroup, base?: ProxyGroup, review?: { revision: number; discardCustom: boolean }) => Promise<void>
  deleteGroup: (group: ProxyGroup, revision: number) => Promise<void>
  refreshProgress?: {done: number; total: number; stopping: boolean}
  stopRefresh: () => void
  refreshAllSubscriptions: (groupIds?: number[]) => Promise<SubscriptionRefreshReport>
  clearLatencies: (groupId: number) => Promise<void>
  trafficResetBusy: boolean
  fetchTrafficStats: (range: TrafficRange) => Promise<TrafficStatsResponse>
  resetTraffic: (scope: TrafficReset) => Promise<boolean>
  deleteTimedOut: (groupId: number, profileIds: number[], run: string, revision?: number) => Promise<number>
  deduplicateProfiles: (groupId: number) => Promise<number>
  exportGroupLinks: (groupId: number) => Promise<{ links: string; exported: number; skipped: number; fields?: string[] }>
  refreshTailscaleStatus: () => Promise<TailscaleStatusSnapshot>
  setTailscaleExitNode: (stableId: string, exitNode: string) => Promise<void>
  pingTailscalePeer: (peerIp: string, timeoutMs?: number) => Promise<TailscalePingResult>
  logoutTailscale: () => Promise<void>
  testProfiles: (profileIds: number[]) => Promise<void>
  cancelProfileTests: (probeId: number) => Promise<void>
  saveRule: (rule: RoutingRule, base?: RoutingRule | null, instance?: string) => Promise<boolean>
  swapRuleOrder: (first: number, second: number, revision: number, instance: string) => Promise<void>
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
  onHostNetworkChanged: (offline?:boolean) => void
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

export type AppWrite = (update: Partial<AppStoreState> | ((previous: AppStoreState) => Partial<AppStoreState>)) => void
