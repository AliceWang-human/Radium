import type { AppLanguage, SystemProxyCheck } from '@shared/types'

export interface DesktopStrings {
  // Navigation
  navDashboard: string
  navProxies: string
  navProfiles: string
  navTools: string
  navWinBridge: string
  navAppProxy: string
  navRouting: string
  navConnections: string
  navLogs: string
  navSingBoxDashboard: string
  navCloudSync: string
  navUpdates: string
  navSettings: string
  offLabel: string

  // Status & Modes
  statusConnected: string
  statusConnecting: string
  statusDisconnecting: string
  statusDisconnected: string
  modeRule: string
  modeGlobal: string
  modeDirect: string
  systemProxy: string
  tunMode: string
  winBridgeMode: string
  winBridgeShort: string
  winBridgeReadyTag: string
  winBridgeMissingTag: string
  proxyCheckingTag: string
  proxyExternalTag: string
  proxyFailedTag: string
  winBridgeWaitingTag: string
  winBridgeRecoveringTag: string
  winBridgeFailedTag: string
  winBridgeStandbyTag: string
  winBridgeDirectMutedTag: string
  winBridgeWaitingHint: string
  winBridgeFailedHint: string
  enableWinBridgeNow: string
  tunReadyTag: string
  tunNeedAuthTag: string
  outboundMode: string
  activeNode: string
  noNodeSelected: string
  noNodeSelectedHint: string
  directModeActiveHint: string

  // Dashboard Telemetry & Egress
  networkSpeed: string
  sessionTraffic: string
  proxyTraffic: string
  directTraffic: string
  activeConnections: string
  tapToInspect: string
  coreMemory: string
  goroutinesSuffix: string
  coreIdle: string
  localProxy: string
  lanExposed: string
  localOnly: string
  egressIp: string
  egressDetecting: string
  egressTapToRetry: string
  egressDirect: string
  egressProxy: string
  orgLabel: string
  egressLocationLabel: string
  egressFullIpLabel: string
  egressSourceLabel: string
  egressTypeLabel: string
  egressDetailsLabel: string
  egressPendingOrg: string
  egressPrevious: string
  ipTypeResidential: string
  ipTypeMobile: string
  ipTypeDatacenter: string
  ipTypeBusiness: string
  ipTypeEducation: string
  ipQualityPrefix: string
  ipQualityClean: string
  ipQualityGood: string
  ipQualityModerate: string
  ipQualityRisky: string

  // Common actions
  copyIp: string
  copied: string
  refresh: string
  save: string
  cancel: string
  delete: string
  edit: string
  create: string
  done: string
  close: string
  searchPlaceholder: string

  // Proxies
  nodesCount: (n: number) => string
  testAll: string
  cancelBatch: string
  cancellingBatch: string
  testing: string
  testLatency: string
  timeout: string
  addNode: string
  editNode: string
  importClipboard: string
  importQrCode: string
  clipboardEmpty: string
  importedNodes: (n: number) => string
  copyShareLink: string
  sortDefault: string
  sortLatency: string
  sortName: string
  columnsLabel: (c: number) => string
  columnsCycleTip: (cur: number, next: number, max: number) => string
  columnsSingleOnlyTip: string
  clearTestResults: string
  exportAllNodes: string
  exportedAllNodes: (exported: number, skipped: number) => string
  exportNoNodes: string
  deduplicateNodes: string
  deduplicatedNodes: (n: number) => string
  deleteTimedOutNodes: string
  deletedTimedOut: (n: number) => string
  noNodesYet: string
  noNodesHint: string
  nodeRemarkLabel: string
  nodeProtocolLabel: string
  nodeServerLabel: string
  nodePortLabel: string
  nodeUuidLabel: string
  nodePasswordLabel: string
  nodeUsernameLabel: string
  nodeCipherLabel: string
  nodeTransportLabel: string
  nodeTransportPathLabel: string
  nodeTransportHostLabel: string
  nodeGrpcServiceLabel: string
  nodeTlsSection: string
  nodeEnableTls: string
  nodeAllowInsecure: string
  nodeEnableReality: string
  nodeRealityPbk: string
  nodeRealitySid: string
  nodeFingerprint: string
  nodeFlowLabel: string
  nodeSniLabel: string
  nodeObfsType: string
  nodeObfsPassword: string
  nodeUpMbps: string
  nodeDownMbps: string
  nodeWgPrivateKey: string
  nodeWgPeerPublicKey: string
  nodeWgLocalAddr: string
  nodeRawJsonLabel: string

  // Profiles & Subscriptions
  groupsSummary: (groups: number, nodes: number) => string
  addSubscription: string
  newLocalGroup: string
  refreshAllSubs: string
  subscriptionTag: string
  localGroupTag: string
  activeProfileBadge: string
  usedLabel: string
  remainingLabel: string
  unlimitedTraffic: string
  expirePrefix: string
  neverExpire: string
  updatedPrefix: string
  localGroupHint: string
  subUrlLabel: string
  groupNameLabel: string
  autoDetectNamePlaceholder: string
  fetchingSub: string
  subImportedMsg: (n: number) => string
  subUpdatedMsg: (n: number) => string
  subRefreshedAllMsg: (g: number, n: number) => string
  editGroupTitle: string
  autoUpdateLabel: string
  autoUpdateIntervalLabel: string
  autoUpdateIntervalHint: string
  autoUpdateEveryH: (h: number) => string
  customUserAgentLabel: string
  defaultUaPlaceholder: string
  defaultOption: string
  copySubLink: string
  pasteImportTab: string
  pasteNodesLabel: string
  pasteNodesPlaceholder: string
  pasteFromClipboard: string
  viewNodes: string
  importIntoGroup: string
  noProfilesYet: string
  noProfilesHint: string
  savedNodeMsg: string
  privUpdateWin: string
  privNeedUpdateWin: string
  privReadyToast: string
  sidebarCollapseTip: string
  sidebarHideTip: string
  sidebarShowTip: string
  tunPromptTitleWin: string
  tunPromptUpdateTitleWin: string
  tunPromptTitleMac: string
  tunPromptDescWin: string
  tunPromptUpdateDescWin: string
  tunPromptDescMac: string
  tunPromptLater: string
  tunPromptInstallNow: string

  // App Proxy (Desktop)
  winBridgePageTitle: string
  tunAppProxyTitle: string
  tunPerAppEnabled: string
  appProxyTitle: string
  appProxySubtitle: string
  appProxyEnabled: string
  appProxySelectedCount: (n: number) => string
  appProxyBypass: string
  appProxyAllowlist: string
  appProxyBypassDesc: string
  appProxyAllowlistDesc: string
  tabCommonApps: string
  tabInstalledApps: string
  tabRunningProcs: string
  tabCustomRules: string
  tabSelectedAll: string
  bundleTag: string
  bundleCatAiIde: string
  bundleCatDevTools: string
  bundleCatChatMedia: string
  bundleCatBrowser: string
  bundleCatGaming: string
  syncConfigBtn: string
  syncConfigActive: string
  syncConfigToast: (name: string, port: number) => string
  syncConfigClearedToast: (name: string) => string
  installedBadge: string
  processesCount: (n: number) => string
  onlySelectedFilter: string
  addByFile: string
  addByDir: string
  addManualRule: string
  enableTunNow: string
  authorizing: string
  privReadyWin: string
  privNeedWin: string
  privInstallWin: string
  privUninstallWin: string
  privReadyMac: string
  privNeedMac: string
  privInstallMac: string
  privUninstallMac: string
  noPerAppRulesHint: string
  matchModeDirPrefix: string
  matchModeBundlePrefix: string
  matchModeExactPath: string
  matchModeProcessName: string
  matchModeRegex: string
  manualNameLabel: string
  manualModeLabel: string
  manualPatternLabel: string
  alreadyInList: string
  addedToAppProxy: (name: string) => string
  addedToWinBridge: (name: string) => string
  addedToTunPerApp: (name: string) => string
  bundleProcessesLabel: string
  bundleInstallDirLabel: string
  bundleSyncedProxyLabel: string
  usageGuideTitle: string
  usageGuideTip: string

  // Routing
  rulesTitle: string
  rulesActiveSummary: (active: number, total: number) => string
  updateRulesets: string
  updatingRulesets: string
  resetDefaults: string
  addRule: string
  editRule: string
  ruleNameLabel: string
  ruleOutboundLabel: string
  outboundDirect: string
  outboundProxy: string
  outboundBlock: string
  ruleSetsLabel: string
  ruleSuffixesLabel: string
  ruleDomainsLabel: string
  ruleKeywordsLabel: string
  ruleCidrsLabel: string
  rulePortsLabel: string
  ruleNetworkLabel: string
  ruleNetworkAny: string
  ruleProcessNameLabel: string
  ruleProcessRegexLabel: string
  unnamedRule: string
  noMatchersHint: string
  presetRuleName: (raw: string) => string

  // Connections
  connectionsActive: (n: number) => string
  filterAll: string
  filterProxy: string
  filterDirect: string
  closeAll: string
  noActiveConnections: string
  unknownProcess: string
  rulePrefix: string
  quickAddToAppProxy: string
  quickAddToWinBridge: string
  quickAddToTunPerApp: string
  quickAddToWinBridgeTip: string
  quickAddToTunPerAppTip: string
  closeConnectionTip: string

  // Logs
  logsBuffered: (n: number) => string
  levelAll: string
  pauseLogs: string
  resumeLogs: string
  clearLogs: string
  copyLogs: string
  noLogOutput: string

  // Settings
  settingsAppearance: string
  settingsCore: string
  settingsDns: string
  settingsSystem: string
  settingsAbout: string
  themeLight: string
  themeDark: string
  themeSystem: string
  pureBlack: string
  pureBlackSub: string
  accentColor: string
  accentColorNames: string[]
  language: string
  langSystem: string
  mixedPortLabel: string
  controllerTitle: string
  controllerAddress: string
  controllerHost: string
  controllerPort: string
  controllerHostError: string
  controllerHostUnavailable: string
  controllerNonLoopbackHint: string
  controllerCopyLocalAddress: string
  deleteRuleConfirmTitle: string
  deleteRuleConfirmDesc: (name: string) => string
  controllerPanel: string
  controllerNativePanel: string
  controllerOpen: string
  controllerSaveAndOpen: string
  controllerSaveAndCopy: string
  controllerSavedPendingStart: string
  controllerSecret: string
  controllerGenerate: string
  controllerShow: string
  controllerHide: string
  controllerCopy: string
  controllerCopyAddress: string
  controllerEmpty: string
  controllerNone: string
  controllerOpenError: string
  controllerPortError: string
  controllerConflict: string
  controllerBusy: string
  controllerUrlError: string
  controllerSameUrl: string
  controllerSecretError: string
  sbDashOffTitle: string
  sbDashOffDesc: string
  sbDashStoppedTitle: string
  sbDashStoppedDesc: string
  sbDashMissingTitle: string
  sbDashMissingDesc: string
  sbDashInactiveTitle: string
  sbDashInactiveDesc: string
  sbDashTimeoutDesc: string
  sbDashLoading: string
  sbDashRetry: string
  sbDashOpenSettings: string
  sbDashConnect: string
  sbDashReload: string
  sbDashOpenBrowser: string
  sbDashRunningTag: string
  sbDashDegradedTag: string
  sbDashStoppedTag: string
  mixedPortSub: string
  allowLanLabel: string
  allowLanSub: string
  tunStackLabel: string
  tunStackSub: string
  tunMtuLabel: string
  strictRouteLabel: string
  strictRouteSub: string
  sniffLabel: string
  sniffSub: string
  bypassLanLabel: string
  bypassLanSub: string
  ipv6ModeLabel: string
  ipv6Disable: string
  ipv6Enable: string
  ipv6Prefer: string
  ipv6Only: string
  ruleSetSourceLabel: string
  ruleSetJsdelivr: string
  ruleSetGithub: string
  enableDnsRoutingLabel: string
  enableFakeDnsLabel: string
  enableFakeDnsSub: string
  remoteDnsLabel: string
  directDnsLabel: string
  urlTestUrlLabel: string
  urlTestConcurrencyLabel: string
  launchAtLoginLabel: string
  autoConnectLabel: string
  closeToTrayLabel: string
  autoLightweightLabel: string
  lightweightModeLabel: string
  lightweightTray: string
  lightweightCore: string
  lightweightDelayLabel: string
  lightweightTrayHint: string
  lightweightCoreHint: string
  lightweightDelayRange: string
  startMinimizedLabel: string
  privServiceRowLabel: string
  coreVersionLabel: string
  dataDirLabel: string
  platformLabel: string
  openDataDir: string
  previewConfigBtn: string
  previewConfigTitle: string
  exportBackupBtn: string
  importBackupBtn: string
  importBackupTitle: string
  importBackupPlaceholder: string
  restoreBtn: string
  backupCopiedMsg: string
  backupRestoredMsg: string
  deleteRuleConfirmHint: string
  trafficStatsTitle: string
  trafficSessionTitle: string
  trafficTotalLabel: string
  trafficDownloadLabel: string
  trafficUploadLabel: string
  trafficProxySplitLabel: string
  trafficDirectSplitLabel: string
  trafficLiveThroughputTitle: string
  trafficNodeHistoryTitle: string
  trafficNodeHistoryEmpty: string
  trafficResetHistoryBtn: string
  trafficResetConfirmTitle: string
  trafficResetConfirmHint: string
  trafficResetDone: string
  trafficTopConnectionsTitle: string
  trafficViewAllConnections: (n: number) => string
  localProxyDialogTitle: string
  dashboardStyleTitle: string
  dashboardStyleLandmark: string
  dashboardStyleClassic: string
  dashboardStyleFocus: string
  dashboardStyleCompact: string
  dashboardActionConnect: string
  dashboardActionDisconnect: string
  dashboardDurationLabel: string
  dashboardIntakeLabel: string
  dashboardProtocolLabel: string
  dashboardNodeRowLabel: string
  dashboardEgressRowLabel: string
  tapToConnect: string
  tapToDisconnect: string
  localProxyAddressLabel: string
  localProxyCopyHttp: string
  localProxyCopySocks: string
  localProxySaved: string
  autoCheckUpdateLabel: string
  updatePromptTitle: string
  updatePromptReadyTitle: string
  updatePromptLater: string
  updatePromptSkip: string
  updatePromptAction: string
  updatePromptInstallAction: string
  updatePromptNoNotes: string
  trafficRangeDay: string
  trafficRangeWeek: string
  trafficRangeMonth: string
  trafficRankHeader: string
  trafficTabApps: string
  trafficTabDomains: string
  trafficTabNodes: string
  trafficNodeScopeHint: string
  trafficArchivedNodes: string
  trafficOtherApps: string
  trafficAppEmpty: string
  trafficDomainEmpty: string
  trafficHistoryOnlyTitle: string
  trafficHistoryOnlyHint: string
  trafficHistoryOnlyDone: string
  trafficClearAllTitle: string
  trafficClearAllHint: string
  trafficClearAllDone: string
  routingProfileLabel: string
  routingProfileDefaultName: string
  routingProfileFollowGlobal: string
  routingProfileManageTitle: string
  routingProfileNewTitle: string
  routingProfileEditTitle: string
  routingProfileDuplicate: string
  routingProfileDefaultOutbound: string
  routingProfileDeleteTitle: string
  routingProfileDeleteHint: string
  routingProfileRuleCount: (n: number) => string
  subRoutingProfileLabel: string
  rulePickAppsBtn: string
  rulePickerTitle: string
  connRouteViaTitle: string
  connRouteViaBtn: string
  connRouteByApp: string
  connRouteByDomain: string
  connRouteTargetLabel: string
  connRouteAdded: (name: string) => string
  ruleSetsManagerTitle: string
  ruleSetsInstalledSection: string
  ruleSetsCatalogSection: string
  ruleSetsAddCustom: string
  ruleSetsBundledTag: string
  ruleSetsReadyTag: string
  ruleSetsMissingTag: string
  ruleSetsDownloadBtn: string
  ruleSetsDownloaded: (tag: string) => string
  ruleSetsDeleted: (tag: string) => string
  ruleSetsCustomTagLabel: string
  ruleSetsCustomNameLabel: string
  ruleSetsCustomUrlLabel: string
  ruleSetsCustomFormatLabel: string
  ruleSetsDeleteTitle: string
  ruleSetsDeleteHint: string
  connectionsLiveLabel: string
  connectionsIdleLabel: string
  trafficFilterProxy: string
  trafficFilterDirect: string
  trafficFilterMinTitle: string
  trafficFilterUnlimited: string
  trafficFilterCustomValue: string
  trafficFilterInvalid: string
  // Tailscale
  tailscaleTitle: string
  tailscaleTabStatus: string
  tailscaleTabSettings: string
  tailscaleOff: string
  tailscaleIdle: string
  tailscaleConnecting: string
  tailscaleNeedsLogin: string
  tailscaleNeedsApproval: string
  tailscaleConnected: string
  tailscaleFailed: string
  tailscaleEnableBtn: string
  tailscaleEnableLabel: string
  tailscaleEnableHint: string
  tailscaleStartHint: string
  tailscaleConnectingDesc: string
  tailscaleSignInTitle: string
  tailscaleSignInDesc: string
  tailscaleOpenBrowserLogin: string
  tailscaleCopyLoginLink: string
  tailscaleApprovalTitle: string
  tailscaleApprovalDesc: string
  tailscaleFailedHint: string
  tailscaleNotLoadedInConfig: string
  tailscaleNotLoadedDesc: string
  tailscaleTunOffNote: string
  tailscaleSubnetBypassNote: string
  tailscaleExitNodeLabel: string
  tailscaleExitNodeNone: string
  tailscaleExitNodeNoneAvailable: string
  tailscaleExitNodeNote: string
  tailscaleSavedExitLabel: (name: string) => string
  tailscaleCurrentExitBadge: string
  tailscaleExitOptionBadge: string
  tailscaleThisDevice: string
  tailscaleDeviceName: string
  tailscaleMagicDnsLabel: string
  tailscaleDevicesSection: string
  tailscaleOnlineSection: (n: number) => string
  tailscaleOfflineSection: (n: number) => string
  tailscaleNoPeers: string
  tailscalePeerDetailTitle: string
  tailscalePeerOsLabel: string
  tailscalePeerLastSeenLabel: string
  tailscalePeerKeyExpiryLabel: string
  tailscalePingBtn: string
  tailscalePinging: string
  tailscalePingDirect: (ms: number) => string
  tailscalePingRelayed: (via: string, ms: number) => string
  tailscaleDetourSection: string
  tailscaleDetourDirect: string
  tailscaleDetourProxy: string
  tailscaleDetourNote: string
  tailscaleHostnameLabel: string
  tailscaleHostnameHint: string
  tailscaleEphemeralLabel: string
  tailscaleRoutingSection: string
  tailscaleAcceptRoutesLabel: string
  tailscaleExitLanLabel: string
  tailscaleSignInSection: string
  tailscaleControlUrlLabel: string
  tailscaleControlUrlHint: string
  tailscaleControlUrlInvalid: string
  tailscaleAuthKeyLabel: string
  tailscaleAuthKeyHint: string
  tailscaleSaveSettings: string
  tailscaleSettingsSaved: string
  tailscaleSignOutBtn: string
  tailscaleSignOutTitle: string
  tailscaleSignOutHint: string
  tailscaleSignOutDone: string
  tailscaleOutboundLabel: string
}

const PRESET_ZH_CN: Record<string, string> = {
  'Private & LAN Direct': '局域网直连',
  'Block Ads & Trackers': '广告与追踪拦截',
  'China Direct Domains': '大陆域名直连',
  'China Direct IPs': '大陆 IP 直连',
  'Block QUIC on 443': '拦截 QUIC (UDP 443)',
  Telegram: 'Telegram',
  'Chat services': '对话服务',
  'AI Services (OpenAI / Claude / Gemini)': '对话服务',
  'Global Non-CN Domains': '海外域名代理'
}

const PRESET_ZH_TW: Record<string, string> = {
  'Private & LAN Direct': '區域網路直連',
  'Block Ads & Trackers': '廣告與追蹤封鎖',
  'China Direct Domains': '大陸網域直連',
  'China Direct IPs': '大陸 IP 直連',
  'Block QUIC on 443': '封鎖 QUIC (UDP 443)',
  Telegram: 'Telegram',
  'Chat services': '對話服務',
  'AI Services (OpenAI / Claude / Gemini)': '對話服務',
  'Global Non-CN Domains': '海外網域代理'
}

const ZH_CN: DesktopStrings = {
  navDashboard: '仪表盘',
  navProxies: '代理节点',
  navProfiles: '订阅配置',
  navTools: '工具',
  navWinBridge: '透明代理',
  navAppProxy: '分应用代理',
  navRouting: '路由',
  navConnections: '活跃连接',
  navLogs: '内核日志',
  navSingBoxDashboard: 'sing-box 仪表板',
  navCloudSync: '云端同步',
  navUpdates: '检查更新',
  navSettings: '设置',
  offLabel: '已关闭',

  statusConnected: '已连接',
  statusConnecting: '正在连接…',
  statusDisconnecting: '正在断开…',
  statusDisconnected: '未连接',
  modeRule: '规则',
  modeGlobal: '全局',
  modeDirect: '直连',
  systemProxy: '系统代理',
  tunMode: 'TUN 模式',
  winBridgeMode: '透明代理',
  winBridgeShort: '透明代理',
  winBridgeReadyTag: 'WinDivert 就绪',
  winBridgeMissingTag: '缺少驱动',
  proxyCheckingTag: '校验中',
  proxyExternalTag: '已被接管',
  proxyFailedTag: '未生效',
  winBridgeWaitingTag: '等待网络',
  winBridgeRecoveringTag: '恢复中',
  winBridgeFailedTag: '已失效',
  winBridgeStandbyTag: '待机',
  winBridgeDirectMutedTag: '直连未生效',
  winBridgeWaitingHint: '透明代理已暂停，正在等待有效网络路由恢复（暂停期间名单内应用可能直连）。',
  winBridgeFailedHint: '透明代理当前未生效，名单内应用流量可能直连，请尝试重新连接或重新开启。',
  enableWinBridgeNow: '透明代理',
  tunReadyTag: '已就绪',
  tunNeedAuthTag: '未授权',
  outboundMode: '出站模式',
  activeNode: '当前节点',
  noNodeSelected: '未选择节点',
  noNodeSelectedHint: '点击选择或导入节点',
  directModeActiveHint: '直连模式已开启',

  networkSpeed: '实时速率',
  sessionTraffic: '本次流量',
  proxyTraffic: '代理流量',
  directTraffic: '直连流量',
  activeConnections: '活跃连接',
  tapToInspect: '查看明细',
  coreMemory: '内核内存',
  goroutinesSuffix: '协程',
  coreIdle: '内核待机',
  localProxy: '本地代理',
  lanExposed: '允许局域网',
  localOnly: '仅本机 127.0.0.1',
  egressIp: '出口节点',
  egressDetecting: '正在探测出口 IP…',
  egressTapToRetry: '探测失败，点击重试',
  egressDirect: '本机直连',
  egressProxy: '代理出口',
  orgLabel: '组织',
  egressLocationLabel: '地区',
  egressFullIpLabel: '完整 IP',
  egressSourceLabel: '探测员',
  egressTypeLabel: '类型',
  egressDetailsLabel: '出口详情',
  egressPendingOrg: '正在查询组织…',
  egressPrevious: '上次结果',
  ipTypeResidential: '住宅 IP',
  ipTypeMobile: '移动网络',
  ipTypeDatacenter: '机房 IP',
  ipTypeBusiness: '商宽 IP',
  ipTypeEducation: '教育网',
  ipQualityPrefix: '纯净度 ',
  ipQualityClean: '极佳',
  ipQualityGood: '良好',
  ipQualityModerate: '一般',
  ipQualityRisky: '风险',

  copyIp: '复制 IP',
  copied: '已复制到剪贴板',
  refresh: '刷新',
  save: '保存',
  cancel: '取消',
  delete: '删除',
  edit: '编辑',
  create: '创建',
  done: '完成',
  close: '关闭',
  searchPlaceholder: '搜索名称、地址或路径…',

  nodesCount: (n) => `${n} 个节点`,
  testAll: '并发测速',
  cancelBatch: '取消批量测速',
  cancellingBatch: '正在取消…',
  testing: '测速中…',
  testLatency: '测试延迟',
  timeout: '超时',
  addNode: '新建节点',
  editNode: '编辑节点',
  importClipboard: '剪贴板导入',
  importQrCode: '二维码导入',
  clipboardEmpty: '剪贴板为空',
  importedNodes: (n) => `已导入 ${n} 个节点`,
  copyShareLink: '复制分享链接',
  sortDefault: '默认排序',
  sortLatency: '按延迟排序',
  sortName: '按名称排序',
  columnsLabel: (c) => `${c} 列`,
  columnsCycleTip: (cur, next, max) => `当前 ${cur} 列，点击切换为 ${next} 列（最多 ${max} 列）`,
  columnsSingleOnlyTip: '当前窗口宽度仅支持单列显示，拉宽窗口可切换多列',
  clearTestResults: '清除测速',
  exportAllNodes: '导出本组节点',
  exportedAllNodes: (exported, skipped) =>
    skipped > 0
      ? `已导出 ${exported} 个节点链接到剪贴板（跳过 ${skipped} 个不支持导出的节点）`
      : `已导出 ${exported} 个节点链接到剪贴板`,
  exportNoNodes: '当前分组没有可导出的节点',
  deduplicateNodes: '删除重复节点',
  deduplicatedNodes: (n) => (n > 0 ? `已删除 ${n} 个重复节点` : '没有重复节点'),
  deleteTimedOutNodes: '清理超时',
  deletedTimedOut: (n) => (n > 0 ? `已清理 ${n} 个超时节点` : '没有超时节点'),
  noNodesYet: '暂无节点',
  noNodesHint: '从剪贴板导入订阅，或手动新建节点',
  nodeRemarkLabel: '节点名称',
  nodeProtocolLabel: '代理协议',
  nodeServerLabel: '服务器地址',
  nodePortLabel: '端口',
  nodeUuidLabel: 'UUID',
  nodePasswordLabel: '密码',
  nodeUsernameLabel: '用户名',
  nodeCipherLabel: '加密方式',
  nodeTransportLabel: '传输层',
  nodeTransportPathLabel: '路径 (Path)',
  nodeTransportHostLabel: '伪装域名 (Host)',
  nodeGrpcServiceLabel: 'gRPC 服务名',
  nodeTlsSection: 'TLS 与 REALITY',
  nodeEnableTls: '启用 TLS',
  nodeAllowInsecure: '跳过证书校验',
  nodeEnableReality: '启用 REALITY',
  nodeRealityPbk: 'Public Key',
  nodeRealitySid: 'Short ID',
  nodeFingerprint: 'uTLS 指纹',
  nodeFlowLabel: 'Flow',
  nodeSniLabel: 'SNI',
  nodeObfsType: '混淆类型',
  nodeObfsPassword: '混淆密码',
  nodeUpMbps: '上行 (Mbps)',
  nodeDownMbps: '下行 (Mbps)',
  nodeWgPrivateKey: 'Private Key',
  nodeWgPeerPublicKey: 'Peer Public Key',
  nodeWgLocalAddr: 'Local CIDR',
  nodeRawJsonLabel: 'sing-box JSON',

  groupsSummary: (g, n) => `${g} 个分组，${n} 个节点`,
  addSubscription: '添加配置',
  newLocalGroup: '本地分组',
  refreshAllSubs: '全部更新',
  subscriptionTag: '订阅',
  localGroupTag: '本地',
  activeProfileBadge: '当前',
  usedLabel: '已用',
  remainingLabel: '剩余',
  unlimitedTraffic: '不限流量',
  expirePrefix: '到期 ',
  neverExpire: '长期有效',
  updatedPrefix: '更新于 ',
  localGroupHint: '本地分组',
  subUrlLabel: '订阅链接',
  groupNameLabel: '分组名称',
  autoDetectNamePlaceholder: '留空自动识别',
  fetchingSub: '拉取中…',
  subImportedMsg: (n) => `已导入 ${n} 个节点`,
  subUpdatedMsg: (n) => `已更新 ${n} 个节点`,
  subRefreshedAllMsg: (g, n) => `已更新 ${g} 个订阅（${n} 个节点）`,
  editGroupTitle: '编辑分组',
  autoUpdateLabel: '自动更新',
  autoUpdateIntervalLabel: '更新间隔（小时）',
  autoUpdateIntervalHint: '输入 1 ~ 720 小时',
  autoUpdateEveryH: (h) => (h >= 24 && h % 24 === 0 ? `每 ${h / 24} 天` : `每 ${h} 小时`),
  customUserAgentLabel: '自定义 User-Agent',
  defaultUaPlaceholder: '留空使用默认 UA（兼容 ClashMeta / Mihomo）',
  defaultOption: '默认',
  copySubLink: '复制链接',
  pasteImportTab: '粘贴内容',
  pasteNodesLabel: '节点链接 / Clash YAML / sing-box JSON',
  pasteNodesPlaceholder: '粘贴 vless:// / vmess:// / trojan:// / ss:// / hy2:// / Base64 / YAML…',
  pasteFromClipboard: '粘贴剪贴板',
  viewNodes: '查看节点',
  importIntoGroup: '剪贴板导入此分组',
  noProfilesYet: '暂无订阅配置',
  noProfilesHint: '添加订阅链接或从剪贴板导入节点开始使用',
  savedNodeMsg: '已保存节点',
  privUpdateWin: '更新并重启服务',
  privNeedUpdateWin: 'HacBoxCoreService 需重启更新',
  privReadyToast: 'TUN 系统服务已就绪',
  sidebarCollapseTip: '折叠为图标栏 (Ctrl+B)',
  sidebarHideTip: '隐藏侧边栏 (Ctrl+B)',
  sidebarShowTip: '展开侧边栏 (Ctrl+B)',
  tunPromptTitleWin: '安装 TUN 系统服务',
  tunPromptUpdateTitleWin: '更新 TUN 系统服务',
  tunPromptTitleMac: '授予 TUN 网卡权限',
  tunPromptDescWin: '安装 HacBoxCoreService 后即可启用透明代理与 TUN 模式（仅需一次 UAC 授权）。',
  tunPromptUpdateDescWin: '检测到核心已更新，重启 HacBoxCoreService 以启用最新内核与透明代理。',
  tunPromptDescMac: '授予一次管理员权限后即可免密启用 TUN 虚拟网卡与分应用代理。',
  tunPromptLater: '暂不安装',
  tunPromptInstallNow: '立即安装',

  winBridgePageTitle: '透明代理',
  tunAppProxyTitle: 'TUN 分应用',
  tunPerAppEnabled: '启用 TUN 分应用',
  appProxyTitle: '分应用代理',
  appProxySubtitle: '',
  appProxyEnabled: '启用分应用代理',
  appProxySelectedCount: (n) => `已选 ${n} 项`,
  appProxyBypass: '绕过已选',
  appProxyAllowlist: '仅代理已选',
  appProxyBypassDesc: '',
  appProxyAllowlistDesc: '未选择应用时，TUN 沿用常规路由规则。',
  tabCommonApps: '常用应用',
  tabInstalledApps: '已安装',
  tabRunningProcs: '运行中',
  tabCustomRules: '已选规则',
  tabSelectedAll: '已选',
  bundleTag: '应用套件',
  bundleCatAiIde: '开发环境',
  bundleCatDevTools: '开发工具',
  bundleCatChatMedia: '通讯协作',
  bundleCatBrowser: '浏览器',
  bundleCatGaming: '游戏平台',
  syncConfigBtn: '同步配置',
  syncConfigActive: '已同步',
  syncConfigToast: (name, port) => `已将 ${name} 本地代理同步至 127.0.0.1:${port}`,
  syncConfigClearedToast: (name) => `已清除 ${name} 本地代理配置`,
  installedBadge: '已安装',
  processesCount: (n) => `${n} 进程`,
  onlySelectedFilter: '仅看已选',
  addByFile: '选择程序',
  addByDir: '选择目录',
  addManualRule: '手动规则',
  enableTunNow: '开启 TUN',
  authorizing: '授权中…',
  privReadyWin: 'HacBoxCoreService 已就绪',
  privNeedWin: 'TUN 系统服务未安装',
  privInstallWin: '安装服务',
  privUninstallWin: '卸载服务',
  privReadyMac: 'TUN 权限已就绪',
  privNeedMac: 'TUN 权限未授予',
  privInstallMac: '授予权限',
  privUninstallMac: '撤销权限',
  noPerAppRulesHint: '暂未选择应用',
  matchModeDirPrefix: '安装目录',
  matchModeBundlePrefix: '.app 应用包',
  matchModeExactPath: '精确路径',
  matchModeProcessName: '进程名',
  matchModeRegex: '正则表达式',
  manualNameLabel: '显示名称',
  manualModeLabel: '匹配粒度',
  manualPatternLabel: '匹配内容 / 路径',
  alreadyInList: '该应用已在列表中',
  addedToAppProxy: (name) => `已将「${name}」加入列表`,
  addedToWinBridge: (name) => `已将「${name}」加入透明代理`,
  addedToTunPerApp: (name) => `已将「${name}」加入 TUN 分应用`,
  bundleProcessesLabel: '匹配进程',
  bundleInstallDirLabel: '安装路径',
  bundleSyncedProxyLabel: '同步代理',
  usageGuideTitle: '使用说明',
  usageGuideTip: '模式说明与使用指南',

  rulesTitle: '路由',
  rulesActiveSummary: (a, t) => `已启用 ${a} / ${t} 条规则`,
  updateRulesets: '更新规则集',
  updatingRulesets: '更新中…',
  resetDefaults: '恢复默认',
  addRule: '新建规则',
  editRule: '编辑规则',
  ruleNameLabel: '规则名称',
  ruleOutboundLabel: '动作 / 出站',
  outboundDirect: '直连',
  outboundProxy: '代理',
  outboundBlock: '拦截',
  ruleSetsLabel: '规则集标签 (.srs，逗号分隔)',
  ruleSuffixesLabel: '域名后缀',
  ruleDomainsLabel: '完整域名',
  ruleKeywordsLabel: '域名关键词',
  ruleCidrsLabel: 'IP CIDR 网段',
  rulePortsLabel: '目标端口',
  ruleNetworkLabel: '传输协议',
  ruleNetworkAny: '全部',
  ruleProcessNameLabel: '进程名',
  ruleProcessRegexLabel: '进程路径正则',
  unnamedRule: '未命名规则',
  noMatchersHint: '尚未配置匹配条件',
  presetRuleName: (raw) => PRESET_ZH_CN[raw] || raw,

  connectionsActive: (n) => `${n} 条活跃连接`,
  filterAll: '全部',
  filterProxy: '代理',
  filterDirect: '直连',
  closeAll: '全部断开',
  noActiveConnections: '当前无活跃连接',
  unknownProcess: '未知进程',
  rulePrefix: '命中规则：',
  quickAddToAppProxy: '加入分应用',
  quickAddToWinBridge: '加入透明代理',
  quickAddToTunPerApp: '加入 TUN 分应用',
  quickAddToWinBridgeTip: '将此进程一键加入「透明代理」名单',
  quickAddToTunPerAppTip: '将此进程一键加入「TUN 分应用」名单',
  closeConnectionTip: '断开此连接',

  logsBuffered: (n) => `已缓存 ${n} 条`,
  levelAll: '全部',
  pauseLogs: '暂停滚动',
  resumeLogs: '继续输出',
  clearLogs: '清空日志',
  copyLogs: '复制日志',
  noLogOutput: '暂无匹配的内核日志',

  settingsAppearance: '外观',
  settingsCore: '网络',
  settingsDns: 'DNS 与测速',
  settingsSystem: '系统',
  settingsAbout: '关于与备份',
  themeLight: '浅色',
  themeDark: '深色',
  themeSystem: '跟随系统',
  pureBlack: 'OLED 纯黑',
  pureBlackSub: '',
  accentColor: '主题色',
  accentColorNames: ['经典蓝', '幻紫', '玫红', '珊瑚红', '暖橙', '琥珀黄', '翡翠绿', '石墨灰'],
  language: '语言',
  langSystem: '跟随系统',
  mixedPortLabel: '混合端口',
  controllerTitle: '外部控制',
  controllerAddress: '监听地址',
  controllerHost: '监听主机',
  controllerPort: '控制端口',
  controllerHostError: '请输入有效的 IP 地址（如 127.0.0.1、0.0.0.0、::1）',
  controllerHostUnavailable: '该地址不属于本机网卡，无法监听',
  controllerNonLoopbackHint: '该地址允许其他设备访问控制接口，请妥善保管密钥。',
  controllerCopyLocalAddress: '复制本机地址',
  deleteRuleConfirmTitle: '删除路由规则',
  deleteRuleConfirmDesc: (name) => `确定要删除规则“${name}”吗？删除后无法恢复。`,
  controllerPanel: '面板网址',
  controllerNativePanel: '内嵌仪表板',
  controllerOpen: '打开',
  controllerSaveAndOpen: '保存并打开',
  controllerSaveAndCopy: '保存并复制',
  controllerSavedPendingStart: '已保存，启动核心后生效',
  controllerSecret: '访问密钥',
  controllerGenerate: '随机生成',
  controllerShow: '显示',
  controllerHide: '隐藏',
  controllerCopy: '复制',
  controllerCopyAddress: '复制地址',
  controllerEmpty: '未设置',
  controllerNone: '不使用',
  controllerOpenError: '无法打开面板',
  controllerPortError: '请输入 1024 至 65535 之间的端口',
  controllerConflict: '两个 API 和混合端口需使用不同端口',
  controllerBusy: '端口不可用，请更换端口',
  controllerUrlError: '请输入 HTTPS 网址或本机 HTTP 网址',
  controllerSameUrl: '请填写面板网址，不能使用控制端口',
  controllerSecretError: '请输入 8 至 128 位可见英文字符、数字或符号，不含空格',
  sbDashOffTitle: 'sing-box 仪表板未启用',
  sbDashOffDesc: '前往设置开启 sing-box API 与内嵌仪表板即可查看实时流量、连接与日志。',
  sbDashStoppedTitle: '内核未运行',
  sbDashStoppedDesc: '启动代理连接后，即可自动连接本地 sing-box 仪表板。',
  sbDashMissingTitle: '未找到仪表板资源',
  sbDashMissingDesc: '当前构建未内置仪表板静态文件，或本地解包资源不完整。',
  sbDashInactiveTitle: 'sing-box API 未生效',
  sbDashInactiveDesc: '当前核心未在配置端口上提供本机 sing-box 仪表板，为保护访问密钥已暂停自动连接。',
  sbDashTimeoutDesc: '仪表板页面未完成初始化，可能缺少静态脚本资源，请重试或重新安装应用。',
  sbDashLoading: '正在连接 sing-box 仪表板…',
  sbDashRetry: '重试',
  sbDashOpenSettings: '前往设置',
  sbDashConnect: '启动连接',
  sbDashReload: '刷新仪表板',
  sbDashOpenBrowser: '在浏览器打开',
  sbDashRunningTag: '已连接',
  sbDashDegradedTag: '未生效',
  sbDashStoppedTag: '未启动',
  mixedPortSub: '',
  allowLanLabel: '允许局域网连接',
  allowLanSub: '',
  tunStackLabel: 'TUN 协议栈',
  tunStackSub: '',
  tunMtuLabel: 'TUN MTU',
  strictRouteLabel: '严格路由',
  strictRouteSub: '',
  sniffLabel: '协议嗅探',
  sniffSub: '',
  bypassLanLabel: '绕过局域网',
  bypassLanSub: '',
  ipv6ModeLabel: 'IPv6 模式',
  ipv6Disable: '禁用',
  ipv6Enable: '启用',
  ipv6Prefer: '优先',
  ipv6Only: '仅 v6',
  ruleSetSourceLabel: '规则集源',
  ruleSetJsdelivr: 'jsDelivr',
  ruleSetGithub: 'GitHub',
  enableDnsRoutingLabel: 'DNS 分流',
  enableFakeDnsLabel: 'FakeIP',
  enableFakeDnsSub: '',
  remoteDnsLabel: '远程 DNS',
  directDnsLabel: '直连 DNS',
  urlTestUrlLabel: '测速地址',
  urlTestConcurrencyLabel: '测速并发',
  launchAtLoginLabel: '开机自启',
  autoConnectLabel: '启动时自动连接',
  closeToTrayLabel: '关闭时最小化到托盘',
  autoLightweightLabel: '自动进入轻量模式',
  lightweightModeLabel: '轻量模式行为',
  lightweightTray: '保留托盘',
  lightweightCore: '仅保留核心',
  lightweightDelayLabel: '启用延迟',
  lightweightTrayHint: '最小化或隐藏后释放窗口，点击托盘图标恢复。',
  lightweightCoreHint: '连接时退出界面和托盘，重新打开 HacBox 即可管理连接。未连接时保留托盘。',
  lightweightDelayRange: '请输入 1 到 3600 之间的整数秒数',
  startMinimizedLabel: '静默启动',
  privServiceRowLabel: '系统权限服务',
  coreVersionLabel: '内置核心',
  dataDirLabel: '数据目录',
  platformLabel: '运行平台',
  openDataDir: '打开数据目录',
  previewConfigBtn: '查看运行配置',
  previewConfigTitle: 'sing-box 运行配置',
  exportBackupBtn: '复制配置备份',
  importBackupBtn: '恢复配置备份',
  importBackupTitle: '恢复配置备份',
  importBackupPlaceholder: '粘贴备份 JSON…',
  restoreBtn: '恢复',
  backupCopiedMsg: '已复制备份到剪贴板',
  backupRestoredMsg: '配置已恢复',
  deleteRuleConfirmHint: '删除后无法撤销',
  trafficStatsTitle: '流量统计',
  trafficSessionTitle: '本次会话',
  trafficTotalLabel: '总流量',
  trafficDownloadLabel: '下载',
  trafficUploadLabel: '上传',
  trafficProxySplitLabel: '代理流量',
  trafficDirectSplitLabel: '直连流量',
  trafficLiveThroughputTitle: '实时速率',
  trafficNodeHistoryTitle: '节点累计流量',
  trafficNodeHistoryEmpty: '暂无节点流量记录，连接后自动统计',
  trafficResetHistoryBtn: '清空记录',
  trafficResetConfirmTitle: '仅重置节点累计流量',
  trafficResetConfirmHint: '将重置所有节点的累计流量，保留历史图表。此操作无法撤销。',
  trafficResetDone: '已重置节点累计流量',
  trafficTopConnectionsTitle: '活跃流量排行',
  trafficViewAllConnections: (n) => `查看全部连接 (${n})`,
  localProxyDialogTitle: '本地代理',
  dashboardStyleTitle: '主页样式',
  dashboardStyleLandmark: '地标全景',
  dashboardStyleClassic: '经典卡片',
  dashboardStyleFocus: '沉浸聚光',
  dashboardStyleCompact: '极简列表',
  dashboardActionConnect: '连接',
  dashboardActionDisconnect: '断开',
  dashboardDurationLabel: '连接时长',
  dashboardIntakeLabel: '接入模式',
  dashboardProtocolLabel: '协议',
  dashboardNodeRowLabel: '当前节点',
  dashboardEgressRowLabel: '出口 IP',
  tapToConnect: '点击连接',
  tapToDisconnect: '点击断开',
  localProxyAddressLabel: '代理地址',
  localProxyCopyHttp: '复制 HTTP',
  localProxyCopySocks: '复制 SOCKS5',
  localProxySaved: '本地代理设置已更新',
  autoCheckUpdateLabel: '自动检查更新',
  updatePromptTitle: '发现新版本',
  updatePromptReadyTitle: '新版本已下载就绪',
  updatePromptLater: '稍后提醒',
  updatePromptSkip: '忽略此版本',
  updatePromptAction: '立即更新',
  updatePromptInstallAction: '立即安装',
  updatePromptNoNotes: '此版本暂无更新日志。',
  trafficRangeDay: '今日',
  trafficRangeWeek: '近 7 天',
  trafficRangeMonth: '近 30 天',
  trafficRankHeader: '排行',
  trafficTabApps: '应用',
  trafficTabDomains: '域名',
  trafficTabNodes: '节点',
  trafficNodeScopeHint: '仅代理',
  trafficArchivedNodes: '已归档节点',
  trafficOtherApps: '系统与其他',
  trafficAppEmpty: '暂无该时段的应用流量记录',
  trafficDomainEmpty: '暂无该时段的域名流量记录',
  trafficHistoryOnlyTitle: '仅清空历史记录',
  trafficHistoryOnlyHint: '将清空所有时段的历史记录，保留节点累计流量。此操作无法撤销。',
  trafficHistoryOnlyDone: '已清空流量历史记录',
  trafficClearAllTitle: '清空历史记录和节点累计流量',
  trafficClearAllHint: '将清空所有时段的历史记录和所有节点的累计流量。此操作无法撤销。',
  trafficClearAllDone: '已清空全部流量统计',
  routingProfileLabel: '路由方案',
  routingProfileDefaultName: '默认',
  routingProfileFollowGlobal: '跟随全局',
  routingProfileManageTitle: '管理路由方案',
  routingProfileNewTitle: '新建路由方案',
  routingProfileEditTitle: '编辑路由方案',
  routingProfileDuplicate: '复制方案',
  routingProfileDefaultOutbound: '未命中兜底',
  routingProfileDeleteTitle: '删除路由方案',
  routingProfileDeleteHint: '将同时删除该方案下的所有规则，绑定此方案的订阅会恢复跟随全局',
  routingProfileRuleCount: (n) => `${n} 条规则`,
  subRoutingProfileLabel: '关联路由',
  rulePickAppsBtn: '选择应用',
  rulePickerTitle: '选择应用或进程',
  connRouteViaTitle: '快捷分流',
  connRouteViaBtn: '分流到…',
  connRouteByApp: '按进程',
  connRouteByDomain: '按域名',
  connRouteTargetLabel: '目标出站',
  connRouteAdded: (name) => `已添加分流规则：${name}`,
  ruleSetsManagerTitle: '规则集管理',
  ruleSetsInstalledSection: '已安装规则集',
  ruleSetsCatalogSection: '常用规则集目录',
  ruleSetsAddCustom: '添加自定义',
  ruleSetsBundledTag: '内置',
  ruleSetsReadyTag: '已就绪',
  ruleSetsMissingTag: '未下载',
  ruleSetsDownloadBtn: '下载',
  ruleSetsDownloaded: (tag) => `已下载规则集：${tag}`,
  ruleSetsDeleted: (tag) => `已删除规则集：${tag}`,
  ruleSetsCustomTagLabel: '规则集标识 (Tag)',
  ruleSetsCustomNameLabel: '显示名称（可选）',
  ruleSetsCustomUrlLabel: '远程地址 (.srs / .json)',
  ruleSetsCustomFormatLabel: '格式',
  ruleSetsDeleteTitle: '删除规则集',
  ruleSetsDeleteHint: '删除后本机缓存文件将被移除，已引用该标识的规则将失效',
  connectionsLiveLabel: '实时活跃',
  connectionsIdleLabel: '当前空闲',
  trafficFilterProxy: '统计代理流量',
  trafficFilterDirect: '统计直连流量',
  trafficFilterMinTitle: '隐藏小流量',
  trafficFilterUnlimited: '不限',
  trafficFilterCustomValue: '自定义阈值',
  trafficFilterInvalid: '请输入有效的非负数，可带小数。',
  tailscaleTitle: 'Tailscale',
  tailscaleTabStatus: '状态与设备',
  tailscaleTabSettings: '设置',
  tailscaleOff: '未开启',
  tailscaleIdle: '启动后连接',
  tailscaleConnecting: '连接中',
  tailscaleNeedsLogin: '需要登录',
  tailscaleNeedsApproval: '等待批准',
  tailscaleConnected: '已连接',
  tailscaleFailed: '连接失败',
  tailscaleEnableBtn: '启用 Tailscale',
  tailscaleEnableLabel: '启用 Tailscale',
  tailscaleEnableHint: '启用后可直连同一 Tailnet 内的设备，支持 MagicDNS、子网路由与出口节点。',
  tailscaleStartHint: '启动核心代理服务后，Tailscale 会自动连接。',
  tailscaleConnectingDesc: '正在向控制服务器获取网络信息。',
  tailscaleSignInTitle: '需要登录 Tailscale',
  tailscaleSignInDesc: '在浏览器中完成授权后，本机将自动加入网络。',
  tailscaleOpenBrowserLogin: '使用浏览器登录',
  tailscaleCopyLoginLink: '复制登录链接',
  tailscaleApprovalTitle: '等待管理员批准',
  tailscaleApprovalDesc: '已完成登录，管理员在控制台批准此设备后将自动连接。',
  tailscaleFailedHint: '请检查网络连接、前置代理或控制服务器地址。',
  tailscaleNotLoadedInConfig: '当前配置未加载',
  tailscaleNotLoadedDesc: '当前运行配置（如完整自定义 JSON）未包含 Tailscale 端点。',
  tailscaleTunOffNote: '未开启 TUN 时，仅经由本地代理的应用可访问 Tailscale 网络。',
  tailscaleSubnetBypassNote: '开启「绕过局域网」时，10.0.0.0/8 和 192.168.0.0/16 内的子网路由不经过 TUN。',
  tailscaleExitNodeLabel: '出口节点',
  tailscaleExitNodeNone: '不使用',
  tailscaleExitNodeNoneAvailable: '无可用出口设备',
  tailscaleExitNodeNote: '出口节点用于路由规则中指向 Tailscale 的流量。',
  tailscaleSavedExitLabel: (name) => `已保存的出口节点：${name}`,
  tailscaleCurrentExitBadge: '当前出口',
  tailscaleExitOptionBadge: '可作出口',
  tailscaleThisDevice: '本机',
  tailscaleDeviceName: '设备名称',
  tailscaleMagicDnsLabel: 'MagicDNS 域名',
  tailscaleDevicesSection: '网络设备',
  tailscaleOnlineSection: (n) => `在线设备 (${n})`,
  tailscaleOfflineSection: (n) => `离线设备 (${n})`,
  tailscaleNoPeers: '当前网络暂无其他设备',
  tailscalePeerDetailTitle: '设备详情',
  tailscalePeerOsLabel: '系统',
  tailscalePeerLastSeenLabel: '上次在线',
  tailscalePeerKeyExpiryLabel: '密钥过期',
  tailscalePingBtn: '延迟测试',
  tailscalePinging: '测试中…',
  tailscalePingDirect: (ms) => `直连 ${ms} ms`,
  tailscalePingRelayed: (via, ms) => (via ? `经 ${via} 中继 ${ms} ms` : `中继 ${ms} ms`),
  tailscaleDetourSection: '前置代理',
  tailscaleDetourDirect: '直连',
  tailscaleDetourProxy: '跟随当前代理',
  tailscaleDetourNote: '仅影响 Tailscale 控制面与 DERP 中继通信；受限网络环境下建议选择「跟随当前代理」。',
  tailscaleHostnameLabel: '设备主机名',
  tailscaleHostnameHint: '留空则自动使用本机系统主机名',
  tailscaleEphemeralLabel: '临时设备',
  tailscaleRoutingSection: '路由',
  tailscaleAcceptRoutesLabel: '接受子网路由',
  tailscaleExitLanLabel: '使用出口节点时允许访问局域网',
  tailscaleSignInSection: '登录与服务器',
  tailscaleControlUrlLabel: '控制服务器',
  tailscaleControlUrlHint: '留空使用 Tailscale 官方服务器，或填写自建 Headscale 地址',
  tailscaleControlUrlInvalid: '控制服务器地址必须为有效的 http:// 或 https:// 链接',
  tailscaleAuthKeyLabel: '认证密钥 (Auth Key)',
  tailscaleAuthKeyHint: '可选，仅保存在本机且不参与云同步；留空时使用浏览器登录',
  tailscaleSaveSettings: '保存设置',
  tailscaleSettingsSaved: 'Tailscale 设置已保存',
  tailscaleSignOutBtn: '退出登录',
  tailscaleSignOutTitle: '退出 Tailscale 登录？',
  tailscaleSignOutHint: '退出后本机将离开当前 Tailnet，并清除本机认证密钥，需重新登录才能连接。',
  tailscaleSignOutDone: '已退出 Tailscale 登录',
  tailscaleOutboundLabel: 'Tailscale'
}

const ZH_TW: DesktopStrings = {
  ...ZH_CN,
  egressIp: '出口節點',
  egressDetecting: '正在探測出口 IP…',
  egressTapToRetry: '探測失敗，點擊重試',
  egressDirect: '本機直連',
  egressProxy: '代理出口',
  orgLabel: '組織',
  egressLocationLabel: '地區',
  egressFullIpLabel: '完整 IP',
  egressSourceLabel: '探測員',
  egressTypeLabel: '類型',
  egressDetailsLabel: '出口詳情',
  egressPendingOrg: '正在查詢組織…',
  egressPrevious: '上次結果',
  ipTypeResidential: '住宅 IP',
  ipTypeMobile: '行動網路',
  ipTypeDatacenter: '機房 IP',
  ipTypeBusiness: '商用寬頻 IP',
  ipTypeEducation: '教育網',
  copyIp: '複製 IP',
  autoLightweightLabel: '自動進入輕量模式',
  lightweightModeLabel: '輕量模式行為',
  lightweightTray: '保留系統匣',
  lightweightCore: '僅保留核心',
  lightweightDelayLabel: '啟用延遲',
  lightweightTrayHint: '最小化或隱藏後釋放視窗，點選系統匣圖示還原。',
  lightweightCoreHint: '連線時關閉介面和系統匣，重新開啟 HacBox 即可管理連線。未連線時保留系統匣。',
  lightweightDelayRange: '請輸入 1 到 3600 之間的整數秒數',
  controllerTitle: '外部控制',
  controllerAddress: '監聽位址',
  controllerHost: '監聽主機',
  controllerPort: '控制連接埠',
  controllerHostError: '請輸入有效的 IP 位址（如 127.0.0.1、0.0.0.0、::1）',
  controllerHostUnavailable: '該位址不屬於本機網路卡，無法監聽',
  controllerNonLoopbackHint: '該位址允許其他裝置存取控制介面，請妥善保管金鑰。',
  controllerCopyLocalAddress: '複製本機位址',
  deleteRuleConfirmTitle: '刪除路由規則',
  deleteRuleConfirmDesc: (name) => `確定要刪除規則「${name}」嗎？刪除後無法還原。`,
  deleteRuleConfirmHint: '刪除後無法復原',
  trafficStatsTitle: '流量統計',
  trafficSessionTitle: '本次工作階段',
  trafficTotalLabel: '總流量',
  trafficDownloadLabel: '下載',
  trafficUploadLabel: '上傳',
  trafficProxySplitLabel: '代理流量',
  trafficDirectSplitLabel: '直連流量',
  trafficLiveThroughputTitle: '即時速率',
  trafficNodeHistoryTitle: '節點累計流量',
  trafficNodeHistoryEmpty: '暫無節點流量紀錄，連線後自動統計',
  trafficResetHistoryBtn: '清空紀錄',
  trafficResetConfirmTitle: '僅重設節點累計流量',
  trafficResetConfirmHint: '將重設所有節點的累計流量，保留歷史圖表。此操作無法復原。',
  trafficResetDone: '已重設節點累計流量',
  trafficTopConnectionsTitle: '活躍流量排行',
  trafficViewAllConnections: (n) => `檢視全部連線 (${n})`,
  localProxyDialogTitle: '本機代理',
  dashboardStyleTitle: '主頁樣式',
  dashboardStyleLandmark: '地標全景',
  dashboardStyleClassic: '經典卡片',
  dashboardStyleFocus: '沉浸聚光',
  dashboardStyleCompact: '極簡列表',
  dashboardActionConnect: '連線',
  dashboardActionDisconnect: '中斷',
  dashboardDurationLabel: '連線時長',
  dashboardIntakeLabel: '接入模式',
  dashboardProtocolLabel: '協定',
  dashboardNodeRowLabel: '目前節點',
  dashboardEgressRowLabel: '出口 IP',
  tapToConnect: '點擊連線',
  tapToDisconnect: '點擊中斷',
  localProxyAddressLabel: '代理位址',
  localProxyCopyHttp: '複製 HTTP',
  localProxyCopySocks: '複製 SOCKS5',
  localProxySaved: '本機代理設定已更新',
  autoCheckUpdateLabel: '自動檢查更新',
  updatePromptTitle: '發現新版本',
  updatePromptReadyTitle: '新版本已下載就緒',
  updatePromptLater: '稍後提醒',
  updatePromptSkip: '忽略此版本',
  updatePromptAction: '立即更新',
  updatePromptInstallAction: '立即安裝',
  updatePromptNoNotes: '此版本暫無更新日誌。',
  trafficRangeDay: '今日',
  trafficRangeWeek: '近 7 天',
  trafficRangeMonth: '近 30 天',
  trafficRankHeader: '排行',
  trafficTabApps: '應用',
  trafficTabDomains: '網域',
  trafficTabNodes: '節點',
  trafficNodeScopeHint: '僅代理',
  trafficArchivedNodes: '已封存節點',
  trafficOtherApps: '系統與其他',
  trafficAppEmpty: '暫無該時段的應用流量紀錄',
  trafficDomainEmpty: '暫無該時段的網域流量紀錄',
  trafficHistoryOnlyTitle: '僅清空歷史紀錄',
  trafficHistoryOnlyHint: '將清空所有時段的歷史紀錄，保留節點累計流量。此操作無法復原。',
  trafficHistoryOnlyDone: '已清空流量歷史紀錄',
  trafficClearAllTitle: '清空歷史紀錄和節點累計流量',
  trafficClearAllHint: '將清空所有時段的歷史紀錄和所有節點的累計流量。此操作無法復原。',
  trafficClearAllDone: '已清空所有流量統計',
  routingProfileLabel: '路由方案',
  routingProfileDefaultName: '預設',
  routingProfileFollowGlobal: '跟隨全域',
  routingProfileManageTitle: '管理路由方案',
  routingProfileNewTitle: '新增路由方案',
  routingProfileEditTitle: '編輯路由方案',
  routingProfileDuplicate: '複製方案',
  routingProfileDefaultOutbound: '未命中預設',
  routingProfileDeleteTitle: '刪除路由方案',
  routingProfileDeleteHint: '將同時刪除該方案下的所有規則，綁定此方案的訂閱將恢復跟隨全域',
  routingProfileRuleCount: (n) => `${n} 條規則`,
  subRoutingProfileLabel: '關聯路由',
  rulePickAppsBtn: '選擇應用',
  rulePickerTitle: '選擇應用或處理程序',
  connRouteViaTitle: '快捷分流',
  connRouteViaBtn: '分流至…',
  connRouteByApp: '按處理程序',
  connRouteByDomain: '按網域',
  connRouteTargetLabel: '目標出站',
  connRouteAdded: (name) => `已新增分流規則：${name}`,
  ruleSetsManagerTitle: '規則集管理',
  ruleSetsInstalledSection: '已安裝規則集',
  ruleSetsCatalogSection: '常用規則集目錄',
  ruleSetsAddCustom: '新增自訂',
  ruleSetsBundledTag: '內建',
  ruleSetsReadyTag: '已就緒',
  ruleSetsMissingTag: '未下載',
  ruleSetsDownloadBtn: '下載',
  ruleSetsDownloaded: (tag) => `已下載規則集：${tag}`,
  ruleSetsDeleted: (tag) => `已刪除規則集：${tag}`,
  ruleSetsCustomTagLabel: '規則集識別 (Tag)',
  ruleSetsCustomNameLabel: '顯示名稱（選填）',
  ruleSetsCustomUrlLabel: '遠端網址 (.srs / .json)',
  ruleSetsCustomFormatLabel: '格式',
  ruleSetsDeleteTitle: '刪除規則集',
  ruleSetsDeleteHint: '刪除後本機快取檔案將被移除，已引用該識別的規則將失效',
  connectionsLiveLabel: '即時活躍',
  connectionsIdleLabel: '目前空閒',
  trafficFilterProxy: '統計代理流量',
  trafficFilterDirect: '統計直連流量',
  trafficFilterMinTitle: '隱藏小流量',
  trafficFilterUnlimited: '不限',
  trafficFilterCustomValue: '自訂門檻',
  trafficFilterInvalid: '請輸入有效的非負數，可含小數。',
  controllerPanel: '面板網址',
  controllerNativePanel: '內嵌儀表板',
  controllerOpen: '開啟',
  controllerSaveAndOpen: '儲存並開啟',
  controllerSaveAndCopy: '儲存並複製',
  controllerSavedPendingStart: '已儲存，啟動核心後生效',
  controllerSecret: '存取金鑰',
  controllerGenerate: '隨機產生',
  controllerShow: '顯示',
  controllerHide: '隱藏',
  controllerCopy: '複製',
  controllerCopyAddress: '複製位址',
  controllerEmpty: '未設定',
  controllerNone: '不使用',
  controllerOpenError: '無法開啟面板',
  controllerPortError: '請輸入 1024 至 65535 之間的連接埠',
  controllerConflict: '兩個 API 和混合連接埠需使用不同連接埠',
  controllerBusy: '連接埠無法使用，請更換連接埠',
  controllerUrlError: '請輸入 HTTPS 網址或本機 HTTP 網址',
  controllerSameUrl: '請填入面板網址，不能使用控制連接埠',
  controllerSecretError: '請輸入 8 至 128 個可見英文字元、數字或符號，不含空白',
  sbDashOffTitle: 'sing-box 儀表板未啟用',
  sbDashOffDesc: '前往設定開啟 sing-box API 與內嵌儀表板即可查看即時流量、連線與日誌。',
  sbDashStoppedTitle: '核心未執行',
  sbDashStoppedDesc: '啟動代理連線後，即可自動連接本機 sing-box 儀表板。',
  sbDashMissingTitle: '找不到儀表板資源',
  sbDashMissingDesc: '目前版本未內建儀表板靜態檔，或本機解包資源不完整。',
  sbDashInactiveTitle: 'sing-box API 未生效',
  sbDashInactiveDesc: '目前核心未在設定連接埠上提供本機 sing-box 儀表板，為保護存取金鑰已暫停自動連線。',
  sbDashTimeoutDesc: '儀表板頁面未完成初始化，可能缺少靜態腳本資源，請重試或重新安裝應用程式。',
  sbDashLoading: '正在連線 sing-box 儀表板…',
  sbDashRetry: '重試',
  sbDashOpenSettings: '前往設定',
  sbDashConnect: '啟動連線',
  sbDashReload: '重新整理儀表板',
  sbDashOpenBrowser: '在瀏覽器開啟',
  sbDashRunningTag: '已連線',
  sbDashDegradedTag: '未生效',
  sbDashStoppedTag: '未啟動',
  navDashboard: '儀表板',
  navProxies: '代理節點',
  navProfiles: '訂閱設定',
  navTools: '工具',
  navWinBridge: '透明代理',
  navAppProxy: '分應用代理',
  navRouting: '路由',
  navConnections: '活躍連線',
  navLogs: '核心日誌',
  navSingBoxDashboard: 'sing-box 儀表板',
  navCloudSync: '雲端同步',
  navUpdates: '檢查更新',
  navSettings: '設定',
  offLabel: '已關閉',
  statusConnected: '已連線',
  statusConnecting: '正在連線…',
  statusDisconnecting: '正在中斷…',
  statusDisconnected: '未連線',
  modeRule: '規則',
  modeGlobal: '全域',
  modeDirect: '直連',
  systemProxy: '系統代理',
  tunStackLabel: 'TUN 協定堆疊',
  tunNeedAuthTag: '未授權',
  tunReadyTag: '已就緒',
  tailscaleTunOffNote: '未開啟 TUN 時，只有透過本機代理的應用程式能存取 Tailscale 網路。',
  tunMode: 'TUN 模式',
  winBridgeMode: '透明代理',
  winBridgeShort: '透明代理',
  winBridgeReadyTag: 'WinDivert 就緒',
  winBridgeMissingTag: '缺少驅動',
  proxyCheckingTag: '驗證中',
  proxyExternalTag: '已被接管',
  proxyFailedTag: '未生效',
  winBridgeWaitingTag: '等待網路',
  winBridgeRecoveringTag: '恢復中',
  winBridgeFailedTag: '已失效',
  winBridgeStandbyTag: '待機',
  winBridgeDirectMutedTag: '直連未生效',
  winBridgeWaitingHint: '透明代理已暫停，正在等待有效網路路由恢復（暫停期間名單內應用可能直連）。',
  winBridgeFailedHint: '透明代理目前未生效，名單內應用流量可能直連，請嘗試重新連線或重新開啟。',
  enableWinBridgeNow: '透明代理',
  tunPromptDescWin: '安裝 HacBoxCoreService 後即可啟用透明代理與 TUN 模式（僅需一次 UAC 授權）。',
  tunPromptUpdateDescWin: '偵測到核心已更新，重新啟動 HacBoxCoreService 以啟用最新核心與透明代理。',
  addedToWinBridge: (name) => `已將「${name}」加入透明代理`,
  addedToTunPerApp: (name) => `已將「${name}」加入 TUN 分應用`,
  quickAddToWinBridge: '加入透明代理',
  quickAddToTunPerApp: '加入 TUN 分應用',
  quickAddToWinBridgeTip: '將此處理程序一鍵加入「透明代理」名單',
  quickAddToTunPerAppTip: '將此處理程序一鍵加入「TUN 分應用」名單',
  bundleProcessesLabel: '匹配處理程序',
  bundleInstallDirLabel: '安裝路徑',
  bundleSyncedProxyLabel: '同步代理',
  usageGuideTitle: '使用說明',
  usageGuideTip: '模式說明與使用指南',
  networkSpeed: '即時速率',
  activeConnections: '活躍連線',
  coreMemory: '核心記憶體',
  goroutinesSuffix: '協程',
  localProxy: '本機代理',
  copied: '已複製到剪貼簿',
  save: '儲存',
  delete: '刪除',
  edit: '編輯',
  testAll: '並發測速',
  cancelBatch: '取消批量測速',
  cancellingBatch: '正在取消…',
  timeout: '逾時',
  importClipboard: '剪貼簿匯入',
  importQrCode: 'QR Code 匯入',
  addNode: '新增節點',
  winBridgePageTitle: '透明代理',
  tunAppProxyTitle: 'TUN 分應用',
  tunPerAppEnabled: '啟用 TUN 分應用',
  appProxyTitle: '分應用代理',
  appProxyEnabled: '啟用桌面分應用代理',
  appProxyBypass: '略過已選應用',
  appProxyAllowlist: '僅代理已選應用',
  appProxyAllowlistDesc: '尚未選取應用程式，TUN 將沿用一般路由規則。',
  tabCommonApps: '常用應用',
  tabInstalledApps: '已安裝應用',
  tabRunningProcs: '執行中處理程序',
  tabCustomRules: '已選與自訂',
  tabSelectedAll: '已選',
  bundleTag: '應用套件',
  bundleCatAiIde: '開發環境',
  bundleCatDevTools: '開發工具',
  bundleCatChatMedia: '通訊協作',
  bundleCatBrowser: '瀏覽器',
  bundleCatGaming: '遊戲平台',
  syncConfigBtn: '同步設定',
  syncConfigActive: '已同步',
  installedBadge: '已安裝',
  processesCount: (n) => `${n} 處理程序`,
  settingsAppearance: '外觀與主題',
  settingsCore: '核心與網路',
  settingsSystem: '桌面系統整合',
  settingsAbout: '關於與備份',
  privServiceRowLabel: '系統權限服務',
  themeSystem: '跟隨系統',
  pureBlack: 'OLED 純黑深色',
  accentColorNames: ['經典藍', '幻紫', '玫紅', '珊瑚紅', '暖橙', '琥珀黃', '翡翠綠', '石墨灰'],
  presetRuleName: (raw) => PRESET_ZH_TW[raw] || raw
}

const EN: DesktopStrings = {
  navDashboard: 'Dashboard',
  navProxies: 'Proxies',
  navProfiles: 'Profiles',
  navTools: 'Tools',
  navWinBridge: 'App Bridge',
  navAppProxy: 'App Proxy',
  navRouting: 'Routing',
  navConnections: 'Connections',
  navLogs: 'Logs',
  navSingBoxDashboard: 'sing-box Dashboard',
  navCloudSync: 'Cloud Sync',
  navUpdates: 'Updates',
  navSettings: 'Settings',
  offLabel: 'Off',

  statusConnected: 'Connected',
  statusConnecting: 'Connecting…',
  statusDisconnecting: 'Stopping…',
  statusDisconnected: 'Disconnected',
  modeRule: 'Rule',
  modeGlobal: 'Global',
  modeDirect: 'Direct',
  systemProxy: 'System Proxy',
  tunMode: 'TUN Mode',
  winBridgeMode: 'App Bridge',
  winBridgeShort: 'App Bridge',
  winBridgeReadyTag: 'WinDivert Ready',
  winBridgeMissingTag: 'Driver Missing',
  proxyCheckingTag: 'Checking',
  proxyExternalTag: 'Overridden',
  proxyFailedTag: 'Inactive',
  winBridgeWaitingTag: 'Waiting Net',
  winBridgeRecoveringTag: 'Recovering',
  winBridgeFailedTag: 'Inactive',
  winBridgeStandbyTag: 'Standby',
  winBridgeDirectMutedTag: 'Direct Mode',
  winBridgeWaitingHint: 'App Bridge is paused while waiting for a usable network route (listed apps may connect directly until restored).',
  winBridgeFailedHint: 'App Bridge is currently inactive; listed apps may bypass the proxy. Try reconnecting or toggling it off and on.',
  enableWinBridgeNow: 'App Bridge',
  tunReadyTag: 'Ready',
  tunNeedAuthTag: 'Needs Auth',
  outboundMode: 'Outbound Mode',
  activeNode: 'Active Node',
  noNodeSelected: 'No Node Selected',
  noNodeSelectedHint: 'No node selected — click to import or add',
  directModeActiveHint: 'Direct mode is active; all traffic bypasses proxy',

  networkSpeed: 'Network Speed',
  sessionTraffic: 'Session Traffic',
  proxyTraffic: 'Proxy Traffic',
  directTraffic: 'Direct Traffic',
  activeConnections: 'Connections',
  tapToInspect: 'Click to inspect',
  coreMemory: 'Core Memory',
  goroutinesSuffix: 'goroutines',
  coreIdle: 'Core idle',
  localProxy: 'Local Proxy',
  lanExposed: 'LAN Exposed',
  localOnly: 'Local 127.0.0.1',
  egressIp: 'Egress IP',
  egressDetecting: 'Inspecting egress IP…',
  egressTapToRetry: 'Detection failed, click to retry',
  egressDirect: 'Direct',
  egressProxy: 'Proxy',
  orgLabel: 'Org',
  egressLocationLabel: 'Region',
  egressFullIpLabel: 'Full IP',
  egressSourceLabel: 'Source',
  egressTypeLabel: 'Type',
  egressDetailsLabel: 'Egress details',
  egressPendingOrg: 'Looking up organization…',
  egressPrevious: 'Previous result',
  ipTypeResidential: 'Residential',
  ipTypeMobile: 'Mobile',
  ipTypeDatacenter: 'Datacenter',
  ipTypeBusiness: 'Business',
  ipTypeEducation: 'Education',
  ipQualityPrefix: 'Purity ',
  ipQualityClean: 'Clean',
  ipQualityGood: 'Good',
  ipQualityModerate: 'Moderate',
  ipQualityRisky: 'Risky',

  copyIp: 'Copy IP',
  copied: 'Copied to clipboard',
  refresh: 'Refresh',
  save: 'Save',
  cancel: 'Cancel',
  delete: 'Delete',
  edit: 'Edit',
  create: 'Create',
  done: 'Done',
  close: 'Close',
  searchPlaceholder: 'Search name, host, or path…',

  nodesCount: (n) => `${n} nodes`,
  testAll: 'Test All',
  cancelBatch: 'Cancel batch',
  cancellingBatch: 'Cancelling…',
  testing: 'Testing…',
  testLatency: 'Test Latency',
  timeout: 'Timeout',
  addNode: 'Add Node',
  editNode: 'Edit Node',
  importClipboard: 'Clipboard',
  importQrCode: 'Scan QR',
  clipboardEmpty: 'Clipboard is empty',
  importedNodes: (n) => `Imported ${n} node(s)`,
  copyShareLink: 'Copy Share Link',
  sortDefault: 'Default Order',
  sortLatency: 'By Latency',
  sortName: 'By Name',
  columnsLabel: (c) => `${c} Cols`,
  columnsCycleTip: (cur, next, max) => `${cur} Cols, click for ${next} (max ${max})`,
  columnsSingleOnlyTip: 'Current window width fits 1 column; widen window for multi-column',
  clearTestResults: 'Clear Tests',
  exportAllNodes: 'Export Group Nodes',
  exportedAllNodes: (exported, skipped) =>
    skipped > 0
      ? `Copied ${exported} node link(s) (${skipped} unsupported skipped)`
      : `Copied ${exported} node link(s) to clipboard`,
  exportNoNodes: 'No exportable nodes in this group',
  deduplicateNodes: 'Remove Duplicates',
  deduplicatedNodes: (n) => (n > 0 ? `Removed ${n} duplicate node(s)` : 'No duplicate nodes'),
  deleteTimedOutNodes: 'Prune Timeouts',
  deletedTimedOut: (n) => (n > 0 ? `Removed ${n} timed-out node(s)` : 'No timed-out nodes'),
  noNodesYet: 'No Proxy Nodes Yet',
  noNodesHint: 'Import a subscription or share links (VLESS / VMess / Trojan / SS / Hysteria2 / TUIC / WireGuard), or create a node manually.',
  nodeRemarkLabel: 'Remark / Name',
  nodeProtocolLabel: 'Protocol',
  nodeServerLabel: 'Server',
  nodePortLabel: 'Port',
  nodeUuidLabel: 'UUID',
  nodePasswordLabel: 'Password',
  nodeUsernameLabel: 'Username',
  nodeCipherLabel: 'Cipher',
  nodeTransportLabel: 'Transport',
  nodeTransportPathLabel: 'Path',
  nodeTransportHostLabel: 'Host',
  nodeGrpcServiceLabel: 'gRPC Service Name',
  nodeTlsSection: 'TLS & REALITY',
  nodeEnableTls: 'Enable TLS',
  nodeAllowInsecure: 'Allow Insecure',
  nodeEnableReality: 'Enable REALITY',
  nodeRealityPbk: 'REALITY Public Key',
  nodeRealitySid: 'Short ID',
  nodeFingerprint: 'uTLS Fingerprint',
  nodeFlowLabel: 'Flow',
  nodeSniLabel: 'SNI / ServerName',
  nodeObfsType: 'Obfs Type',
  nodeObfsPassword: 'Obfs Password',
  nodeUpMbps: 'Up (Mbps)',
  nodeDownMbps: 'Down (Mbps)',
  nodeWgPrivateKey: 'Private Key',
  nodeWgPeerPublicKey: 'Peer Public Key',
  nodeWgLocalAddr: 'Local CIDR',
  nodeRawJsonLabel: 'Full sing-box v1.14+ JSON',

  groupsSummary: (g, n) => `${g} groups, ${n} nodes`,
  addSubscription: 'Add Profile',
  newLocalGroup: 'New Local Group',
  refreshAllSubs: 'Update All',
  subscriptionTag: 'Subscription',
  localGroupTag: 'Local',
  activeProfileBadge: 'Active',
  usedLabel: 'Used',
  remainingLabel: 'Left',
  unlimitedTraffic: 'Unlimited',
  expirePrefix: 'Expires ',
  neverExpire: 'No Expiry',
  updatedPrefix: 'Updated ',
  localGroupHint: 'Local manual group',
  subUrlLabel: 'Subscription URL (Clash YAML / Base64 / sing-box JSON / SIP008)',
  groupNameLabel: 'Group Name',
  autoDetectNamePlaceholder: 'Leave blank to auto-detect',
  fetchingSub: 'Fetching…',
  subImportedMsg: (n) => `Subscription imported (${n} nodes)`,
  subUpdatedMsg: (n) => `Updated (${n} nodes)`,
  subRefreshedAllMsg: (g, n) => `Updated ${g} subscriptions (${n} nodes)`,
  editGroupTitle: 'Edit Profile Group',
  autoUpdateLabel: 'Auto Update',
  autoUpdateIntervalLabel: 'Interval (hours)',
  autoUpdateIntervalHint: 'Enter 1 – 720 hours',
  autoUpdateEveryH: (h) => (h >= 24 && h % 24 === 0 ? `Every ${h / 24}d` : `Every ${h}h`),
  customUserAgentLabel: 'Custom User-Agent',
  defaultUaPlaceholder: 'Leave blank for default UA (ClashMeta / Mihomo)',
  defaultOption: 'Default',
  copySubLink: 'Copy URL',
  pasteImportTab: 'Paste Text',
  pasteNodesLabel: 'Share Links / Clash YAML / sing-box JSON',
  pasteNodesPlaceholder: 'Paste vless:// / vmess:// / trojan:// / ss:// / hy2:// / Base64 / YAML…',
  pasteFromClipboard: 'Paste',
  viewNodes: 'View Nodes',
  importIntoGroup: 'Import from Clipboard',
  noProfilesYet: 'No Profiles Yet',
  noProfilesHint: 'Add a subscription URL or import nodes from clipboard',
  savedNodeMsg: 'Node saved',
  privUpdateWin: 'Restart Service',
  privNeedUpdateWin: 'HacBoxCoreService needs restart',
  privReadyToast: 'Privileged TUN service ready',
  sidebarCollapseTip: 'Collapse sidebar (Ctrl+B)',
  sidebarHideTip: 'Hide sidebar (Ctrl+B)',
  sidebarShowTip: 'Show sidebar (Ctrl+B)',
  tunPromptTitleWin: 'Install TUN Service',
  tunPromptUpdateTitleWin: 'Update TUN Service',
  tunPromptTitleMac: 'Grant TUN Permission',
  tunPromptDescWin: 'Install HacBoxCoreService (one-time UAC) to enable App Bridge and TUN mode.',
  tunPromptUpdateDescWin: 'Core binary was updated. Restart HacBoxCoreService to run on the latest version.',
  tunPromptDescMac: 'Grant one-time administrator authorization to enable TUN mode without repeated prompts.',
  tunPromptLater: 'Not Now',
  tunPromptInstallNow: 'Install Now',

  winBridgePageTitle: 'App Bridge',
  tunAppProxyTitle: 'TUN Per-App',
  tunPerAppEnabled: 'Enable TUN Per-App',
  appProxyTitle: 'Per-App Proxy',
  appProxySubtitle: '',
  appProxyEnabled: 'Enable Per-App Proxy',
  appProxySelectedCount: (n) => `${n} selected`,
  appProxyBypass: 'Bypass Selected',
  appProxyAllowlist: 'Proxy Selected',
  appProxyBypassDesc: '',
  appProxyAllowlistDesc: 'With no apps selected, TUN uses the normal routing rules.',
  tabCommonApps: 'Common Apps',
  tabInstalledApps: 'Installed',
  tabRunningProcs: 'Running',
  tabCustomRules: 'Selected',
  tabSelectedAll: 'Selected',
  bundleTag: 'Bundle',
  bundleCatAiIde: 'Development',
  bundleCatDevTools: 'Dev Tools',
  bundleCatChatMedia: 'Chat & Docs',
  bundleCatBrowser: 'Browsers',
  bundleCatGaming: 'Gaming',
  syncConfigBtn: 'Sync Config',
  syncConfigActive: 'Synced',
  syncConfigToast: (name, port) => `Synced ${name} local proxy to 127.0.0.1:${port}`,
  syncConfigClearedToast: (name) => `Cleared ${name} local proxy config`,
  installedBadge: 'Installed',
  processesCount: (n) => `${n} procs`,
  onlySelectedFilter: 'Selected Only',
  addByFile: 'Pick App',
  addByDir: 'Pick Folder',
  addManualRule: 'Manual Rule',
  enableTunNow: 'Enable TUN',
  authorizing: 'Authorizing…',
  privReadyWin: 'HacBoxCoreService Ready',
  privNeedWin: 'TUN Service Not Installed',
  privInstallWin: 'Install Service',
  privUninstallWin: 'Uninstall',
  privReadyMac: 'TUN Permission Ready',
  privNeedMac: 'TUN Permission Required',
  privInstallMac: 'Authorize',
  privUninstallMac: 'Revoke',
  noPerAppRulesHint: 'No apps selected',
  matchModeDirPrefix: 'Folder',
  matchModeBundlePrefix: '.app Bundle',
  matchModeExactPath: 'Exact Path',
  matchModeProcessName: 'Process Name',
  matchModeRegex: 'Regex',
  manualNameLabel: 'Display Name',
  manualModeLabel: 'Match Scope',
  manualPatternLabel: 'Pattern / Path',
  alreadyInList: 'Already in list',
  addedToAppProxy: (name) => `Added "${name}"`,
  addedToWinBridge: (name) => `Added "${name}" to App Bridge`,
  addedToTunPerApp: (name) => `Added "${name}" to TUN Per-App`,
  bundleProcessesLabel: 'Processes',
  bundleInstallDirLabel: 'Install Path',
  bundleSyncedProxyLabel: 'Synced Proxy',
  usageGuideTitle: 'Usage Guide',
  usageGuideTip: 'Proxy Modes & Usage Guide',

  rulesTitle: 'Routing',
  rulesActiveSummary: (a, t) => `${a} / ${t} enabled`,
  updateRulesets: 'Update Rules',
  updatingRulesets: 'Updating…',
  resetDefaults: 'Reset',
  addRule: 'Add Rule',
  editRule: 'Edit Rule',
  ruleNameLabel: 'Rule Name',
  ruleOutboundLabel: 'Outbound',
  outboundDirect: 'Direct',
  outboundProxy: 'Proxy',
  outboundBlock: 'Block',
  ruleSetsLabel: 'Rule-Sets (.srs)',
  ruleSuffixesLabel: 'Domain Suffixes',
  ruleDomainsLabel: 'Domains',
  ruleKeywordsLabel: 'Keywords',
  ruleCidrsLabel: 'IP CIDRs',
  rulePortsLabel: 'Ports',
  ruleNetworkLabel: 'Network',
  ruleNetworkAny: 'Any',
  ruleProcessNameLabel: 'Process Name',
  ruleProcessRegexLabel: 'Process Regex',
  unnamedRule: 'Unnamed Rule',
  noMatchersHint: 'No matchers',
  presetRuleName: (raw) => raw === 'AI Services (OpenAI / Claude / Gemini)' ? 'Chat services' : raw,

  connectionsActive: (n) => `${n} active`,
  filterAll: 'All',
  filterProxy: 'Proxy',
  filterDirect: 'Direct',
  closeAll: 'Close All',
  noActiveConnections: 'No active connections',
  unknownProcess: 'Unknown process',
  rulePrefix: 'Rule: ',
  quickAddToAppProxy: 'App Proxy',
  quickAddToWinBridge: 'Add to Bridge',
  quickAddToTunPerApp: 'Add to TUN',
  quickAddToWinBridgeTip: 'Add this process to App Bridge list',
  quickAddToTunPerAppTip: 'Add this process to TUN Per-App list',
  closeConnectionTip: 'Close',

  logsBuffered: (n) => `${n} lines`,
  levelAll: 'All',
  pauseLogs: 'Pause',
  resumeLogs: 'Resume',
  clearLogs: 'Clear',
  copyLogs: 'Copy',
  noLogOutput: 'No logs',

  settingsAppearance: 'Appearance',
  settingsCore: 'Network',
  settingsDns: 'DNS & Test',
  settingsSystem: 'System',
  settingsAbout: 'About & Backup',
  themeLight: 'Light',
  themeDark: 'Dark',
  themeSystem: 'System',
  pureBlack: 'OLED Pure Black',
  pureBlackSub: '',
  accentColor: 'Accent Color',
  accentColorNames: ['Blue', 'Purple', 'Pink', 'Red', 'Orange', 'Yellow', 'Green', 'Graphite'],
  language: 'Language',
  langSystem: 'System',
  mixedPortLabel: 'Mixed Port',
  controllerTitle: 'External control',
  controllerAddress: 'Listen Address',
  controllerHost: 'Listen Host',
  controllerPort: 'Control Port',
  controllerHostError: 'Enter a valid IP address (e.g. 127.0.0.1, 0.0.0.0, ::1)',
  controllerHostUnavailable: 'Address is not available on this device',
  controllerNonLoopbackHint: 'Allows other devices to access this API. Keep your secret safe.',
  controllerCopyLocalAddress: 'Copy local address',
  deleteRuleConfirmTitle: 'Delete Routing Rule',
  deleteRuleConfirmDesc: (name) => `Delete rule "${name}"? This action cannot be undone.`,
  controllerPanel: 'Panel URL',
  controllerNativePanel: 'Embedded dashboard',
  controllerOpen: 'Open',
  controllerSaveAndOpen: 'Save & Open',
  controllerSaveAndCopy: 'Save & Copy',
  controllerSavedPendingStart: 'Saved. Takes effect after starting core.',
  controllerSecret: 'Access secret',
  controllerGenerate: 'Generate',
  controllerShow: 'Show',
  controllerHide: 'Hide',
  controllerCopy: 'Copy',
  controllerCopyAddress: 'Copy address',
  controllerEmpty: 'Not set',
  controllerNone: 'None',
  controllerOpenError: 'Could not open dashboard',
  controllerPortError: 'Enter a port from 1024 to 65535',
  controllerConflict: 'Use separate ports for both APIs and the mixed proxy',
  controllerBusy: 'Port unavailable. Choose another port',
  controllerUrlError: 'Enter an HTTPS URL or a local HTTP URL',
  controllerSameUrl: 'Enter the panel URL, not the API address',
  controllerSecretError: 'Use 8–128 printable ASCII characters without spaces',
  sbDashOffTitle: 'sing-box Dashboard Disabled',
  sbDashOffDesc: 'Enable sing-box API and Embedded Dashboard in Settings to inspect live traffic, connections, and logs.',
  sbDashStoppedTitle: 'Core Stopped',
  sbDashStoppedDesc: 'Start the proxy connection to load the local sing-box Dashboard.',
  sbDashMissingTitle: 'Dashboard Bundle Unavailable',
  sbDashMissingDesc: 'The bundled sing-box Dashboard assets are missing or incomplete.',
  sbDashInactiveTitle: 'sing-box API Inactive',
  sbDashInactiveDesc: 'The running core is not serving the local sing-box Dashboard on the configured port. Auto-connect is paused to protect your secret.',
  sbDashTimeoutDesc: 'The dashboard did not finish rendering, likely due to missing static script assets.',
  sbDashLoading: 'Connecting to sing-box Dashboard…',
  sbDashRetry: 'Retry',
  sbDashOpenSettings: 'Open Settings',
  sbDashConnect: 'Connect',
  sbDashReload: 'Reload Dashboard',
  sbDashOpenBrowser: 'Open in Browser',
  sbDashRunningTag: 'Live',
  sbDashDegradedTag: 'Inactive',
  sbDashStoppedTag: 'Stopped',
  mixedPortSub: '',
  allowLanLabel: 'Allow LAN',
  allowLanSub: '',
  tunStackLabel: 'TUN Stack',
  tunStackSub: '',
  tunMtuLabel: 'TUN MTU',
  strictRouteLabel: 'Strict Route',
  strictRouteSub: '',
  sniffLabel: 'Traffic Sniffing',
  sniffSub: '',
  bypassLanLabel: 'Bypass LAN',
  bypassLanSub: '',
  ipv6ModeLabel: 'IPv6 Mode',
  ipv6Disable: 'Disable',
  ipv6Enable: 'Enable',
  ipv6Prefer: 'Prefer',
  ipv6Only: 'Only',
  ruleSetSourceLabel: 'Rule-Set Source',
  ruleSetJsdelivr: 'jsDelivr',
  ruleSetGithub: 'GitHub',
  enableDnsRoutingLabel: 'DNS Routing',
  enableFakeDnsLabel: 'FakeIP',
  enableFakeDnsSub: '',
  remoteDnsLabel: 'Remote DNS',
  directDnsLabel: 'Direct DNS',
  urlTestUrlLabel: 'Test URL',
  urlTestConcurrencyLabel: 'Concurrency',
  launchAtLoginLabel: 'Launch at Login',
  autoConnectLabel: 'Auto-Connect',
  closeToTrayLabel: 'Minimize to Tray',
  autoLightweightLabel: 'Auto Lightweight Mode',
  lightweightModeLabel: 'Behavior',
  lightweightTray: 'Keep Tray',
  lightweightCore: 'Core Only',
  lightweightDelayLabel: 'Activation Delay',
  lightweightTrayHint: 'Release the window after minimizing or hiding it. Click the tray icon to reopen it.',
  lightweightCoreHint: 'Close the window and tray while the proxy runs. Open HacBox again to manage it. The tray stays available when disconnected.',
  lightweightDelayRange: 'Enter a whole number from 1 to 3600 seconds',
  startMinimizedLabel: 'Start Minimized',
  privServiceRowLabel: 'System Service',
  coreVersionLabel: 'Core',
  dataDirLabel: 'Data Directory',
  platformLabel: 'Platform',
  openDataDir: 'Data Directory',
  previewConfigBtn: 'Runtime Config',
  previewConfigTitle: 'sing-box Config',
  exportBackupBtn: 'Copy Backup',
  importBackupBtn: 'Restore Backup',
  importBackupTitle: 'Restore Backup',
  importBackupPlaceholder: 'Paste backup JSON…',
  restoreBtn: 'Restore',
  backupCopiedMsg: 'Backup copied',
  backupRestoredMsg: 'Backup restored',
  deleteRuleConfirmHint: 'This action cannot be undone',
  trafficStatsTitle: 'Traffic Statistics',
  trafficSessionTitle: 'Current Session',
  trafficTotalLabel: 'Total',
  trafficDownloadLabel: 'Download',
  trafficUploadLabel: 'Upload',
  trafficProxySplitLabel: 'Proxy',
  trafficDirectSplitLabel: 'Direct',
  trafficLiveThroughputTitle: 'Live Throughput',
  trafficNodeHistoryTitle: 'Node Traffic History',
  trafficNodeHistoryEmpty: 'No node traffic recorded yet',
  trafficResetHistoryBtn: 'Reset',
  trafficResetConfirmTitle: 'Reset server totals only',
  trafficResetConfirmHint: 'Reset all server totals and keep historical charts. This cannot be undone.',
  trafficResetDone: 'Server totals reset',
  trafficTopConnectionsTitle: 'Top Active Connections',
  trafficViewAllConnections: (n) => `View all connections (${n})`,
  localProxyDialogTitle: 'Local Proxy',
  dashboardStyleTitle: 'Home Style',
  dashboardStyleLandmark: 'Landmark',
  dashboardStyleClassic: 'Classic Cards',
  dashboardStyleFocus: 'Focus Prism',
  dashboardStyleCompact: 'Minimal List',
  dashboardActionConnect: 'Connect',
  dashboardActionDisconnect: 'Disconnect',
  dashboardDurationLabel: 'Duration',
  dashboardIntakeLabel: 'Intake',
  dashboardProtocolLabel: 'Protocol',
  dashboardNodeRowLabel: 'Active Node',
  dashboardEgressRowLabel: 'Egress IP',
  tapToConnect: 'Click to connect',
  tapToDisconnect: 'Click to disconnect',
  localProxyAddressLabel: 'Proxy Address',
  localProxyCopyHttp: 'Copy HTTP',
  localProxyCopySocks: 'Copy SOCKS5',
  localProxySaved: 'Local proxy settings updated',
  autoCheckUpdateLabel: 'Automatic Update Checks',
  updatePromptTitle: 'Update Available',
  updatePromptReadyTitle: 'Update Ready to Install',
  updatePromptLater: 'Later',
  updatePromptSkip: 'Skip This Version',
  updatePromptAction: 'Update Now',
  updatePromptInstallAction: 'Install Now',
  updatePromptNoNotes: 'No release notes are available for this version.',
  trafficRangeDay: 'Today',
  trafficRangeWeek: '7 Days',
  trafficRangeMonth: '30 Days',
  trafficRankHeader: 'Ranking',
  trafficTabApps: 'Apps',
  trafficTabDomains: 'Domains',
  trafficTabNodes: 'Nodes',
  trafficNodeScopeHint: 'Proxy only',
  trafficArchivedNodes: 'Archived nodes',
  trafficOtherApps: 'System & Other',
  trafficAppEmpty: 'No app traffic recorded for this period',
  trafficDomainEmpty: 'No domain traffic recorded for this period',
  trafficHistoryOnlyTitle: 'Clear history only',
  trafficHistoryOnlyHint: 'Clear all time periods and keep server totals. This cannot be undone.',
  trafficHistoryOnlyDone: 'Traffic history cleared',
  trafficClearAllTitle: 'Clear history and server totals',
  trafficClearAllHint: 'Clear all time periods and all server totals. This cannot be undone.',
  trafficClearAllDone: 'All traffic statistics cleared',
  routingProfileLabel: 'Routing Profile',
  routingProfileDefaultName: 'Default',
  routingProfileFollowGlobal: 'Follow Global',
  routingProfileManageTitle: 'Manage Routing Profiles',
  routingProfileNewTitle: 'New Routing Profile',
  routingProfileEditTitle: 'Edit Routing Profile',
  routingProfileDuplicate: 'Duplicate',
  routingProfileDefaultOutbound: 'Fallback Outbound',
  routingProfileDeleteTitle: 'Delete Routing Profile',
  routingProfileDeleteHint: 'Deletes all rules in this profile. Subscriptions using it will revert to Follow Global.',
  routingProfileRuleCount: (n) => (n === 1 ? '1 rule' : `${n} rules`),
  subRoutingProfileLabel: 'Routing Profile',
  rulePickAppsBtn: 'Pick Apps',
  rulePickerTitle: 'Pick Apps or Processes',
  connRouteViaTitle: 'Route Connection',
  connRouteViaBtn: 'Route via…',
  connRouteByApp: 'By Process',
  connRouteByDomain: 'By Domain',
  connRouteTargetLabel: 'Target Outbound',
  connRouteAdded: (name) => `Routing rule added: ${name}`,
  ruleSetsManagerTitle: 'Rule Sets',
  ruleSetsInstalledSection: 'Installed Rule Sets',
  ruleSetsCatalogSection: 'Recommended Catalog',
  ruleSetsAddCustom: 'Add Custom',
  ruleSetsBundledTag: 'Built-in',
  ruleSetsReadyTag: 'Ready',
  ruleSetsMissingTag: 'Not Downloaded',
  ruleSetsDownloadBtn: 'Download',
  ruleSetsDownloaded: (tag) => `Downloaded rule set: ${tag}`,
  ruleSetsDeleted: (tag) => `Removed rule set: ${tag}`,
  ruleSetsCustomTagLabel: 'Rule-Set Tag',
  ruleSetsCustomNameLabel: 'Display Name (Optional)',
  ruleSetsCustomUrlLabel: 'Remote URL (.srs / .json)',
  ruleSetsCustomFormatLabel: 'Format',
  ruleSetsDeleteTitle: 'Remove Rule Set',
  ruleSetsDeleteHint: 'Removes the cached local file. Rules referencing this tag will no longer match it.',
  connectionsLiveLabel: 'Live now',
  connectionsIdleLabel: 'Idle',
  trafficFilterProxy: 'Include Proxy',
  trafficFilterDirect: 'Include Direct',
  trafficFilterMinTitle: 'Hide Below',
  trafficFilterUnlimited: 'No limit',
  trafficFilterCustomValue: 'Custom threshold',
  trafficFilterInvalid: 'Enter a valid nonnegative number. Decimals are allowed.',
  tailscaleTitle: 'Tailscale',
  tailscaleTabStatus: 'Status & Devices',
  tailscaleTabSettings: 'Settings',
  tailscaleOff: 'Off',
  tailscaleIdle: 'On Start',
  tailscaleConnecting: 'Connecting',
  tailscaleNeedsLogin: 'Sign-In Required',
  tailscaleNeedsApproval: 'Pending Approval',
  tailscaleConnected: 'Connected',
  tailscaleFailed: 'Failed',
  tailscaleEnableBtn: 'Enable Tailscale',
  tailscaleEnableLabel: 'Enable Tailscale',
  tailscaleEnableHint: 'Connect directly to devices in your tailnet with MagicDNS, subnet routes, and exit nodes.',
  tailscaleStartHint: 'Tailscale connects automatically once the proxy core is running.',
  tailscaleConnectingDesc: 'Fetching network map from the coordination server.',
  tailscaleSignInTitle: 'Sign in to Tailscale',
  tailscaleSignInDesc: 'Complete sign-in in your browser and this device will connect automatically.',
  tailscaleOpenBrowserLogin: 'Sign in via Browser',
  tailscaleCopyLoginLink: 'Copy Sign-In Link',
  tailscaleApprovalTitle: 'Waiting for Approval',
  tailscaleApprovalDesc: 'Signed in. This device will connect once approved in your admin console.',
  tailscaleFailedHint: 'Check your network connection, detour proxy, or custom control server URL.',
  tailscaleNotLoadedInConfig: 'Not loaded in current config',
  tailscaleNotLoadedDesc: 'The active runtime config (such as a full custom JSON) does not include a Tailscale endpoint.',
  tailscaleTunOffNote: 'Without TUN mode, only apps routed through the local proxy can reach your tailnet.',
  tailscaleSubnetBypassNote: 'When LAN Bypass is enabled, 10.0.0.0/8 and 192.168.0.0/16 subnet routes bypass TUN.',
  tailscaleExitNodeLabel: 'Exit Node',
  tailscaleExitNodeNone: 'None',
  tailscaleExitNodeNoneAvailable: 'No exit nodes available',
  tailscaleExitNodeNote: 'Exit nodes apply to traffic routed to Tailscale via routing rules.',
  tailscaleSavedExitLabel: (name) => `Saved exit node: ${name}`,
  tailscaleCurrentExitBadge: 'Current Exit',
  tailscaleExitOptionBadge: 'Exit Node',
  tailscaleThisDevice: 'This Device',
  tailscaleDeviceName: 'Device Name',
  tailscaleMagicDnsLabel: 'MagicDNS',
  tailscaleDevicesSection: 'Devices',
  tailscaleOnlineSection: (n) => `Online (${n})`,
  tailscaleOfflineSection: (n) => `Offline (${n})`,
  tailscaleNoPeers: 'No other devices in this tailnet',
  tailscalePeerDetailTitle: 'Device Details',
  tailscalePeerOsLabel: 'OS',
  tailscalePeerLastSeenLabel: 'Last Seen',
  tailscalePeerKeyExpiryLabel: 'Key Expiry',
  tailscalePingBtn: 'Ping Peer',
  tailscalePinging: 'Pinging…',
  tailscalePingDirect: (ms) => `Direct ${ms} ms`,
  tailscalePingRelayed: (via, ms) => (via ? `Relayed via ${via} · ${ms} ms` : `Relayed · ${ms} ms`),
  tailscaleDetourSection: 'Control Plane Proxy',
  tailscaleDetourDirect: 'Direct',
  tailscaleDetourProxy: 'Follow Proxy',
  tailscaleDetourNote: 'Applies only to Tailscale coordination and DERP relays; use Follow Proxy on restricted networks.',
  tailscaleHostnameLabel: 'Hostname',
  tailscaleHostnameHint: 'Leave empty to use this device’s system hostname',
  tailscaleEphemeralLabel: 'Ephemeral Device',
  tailscaleRoutingSection: 'Routing',
  tailscaleAcceptRoutesLabel: 'Accept Subnet Routes',
  tailscaleExitLanLabel: 'Allow LAN Access with Exit Node',
  tailscaleSignInSection: 'Sign-In & Server',
  tailscaleControlUrlLabel: 'Control Server',
  tailscaleControlUrlHint: 'Leave empty for official Tailscale, or enter a custom Headscale URL',
  tailscaleControlUrlInvalid: 'Control URL must be a valid http:// or https:// address',
  tailscaleAuthKeyLabel: 'Auth Key',
  tailscaleAuthKeyHint: 'Optional, stored locally only (excluded from cloud sync); leave empty for browser sign-in',
  tailscaleSaveSettings: 'Save Settings',
  tailscaleSettingsSaved: 'Tailscale settings saved',
  tailscaleSignOutBtn: 'Sign Out',
  tailscaleSignOutTitle: 'Sign out of Tailscale?',
  tailscaleSignOutHint: 'This device will leave the tailnet and clear any local auth key. You will need to sign in again.',
  tailscaleSignOutDone: 'Signed out of Tailscale',
  tailscaleOutboundLabel: 'Tailscale'
}

export function systemProxyBadge(strings: DesktopStrings, waiting?: boolean, check?: SystemProxyCheck): string | undefined {
  if (waiting) return strings.winBridgeWaitingTag
  if (check === 'EXTERNAL') return strings.proxyExternalTag
  if (check === 'FAILED') return strings.proxyFailedTag
  if (check === 'CHECKING') return strings.proxyCheckingTag
}

export function resolveStrings(lang: AppLanguage): DesktopStrings {
  if (lang === 'EN') return EN
  if (lang === 'ZH_TW') return ZH_TW
  if (lang === 'ZH_CN') return ZH_CN
  const nav = typeof navigator !== 'undefined' ? navigator.language.toLowerCase() : 'zh-cn'
  if (nav.startsWith('zh-tw') || nav.startsWith('zh-hk')) return ZH_TW
  if (nav.startsWith('zh')) return ZH_CN
  return EN
}
