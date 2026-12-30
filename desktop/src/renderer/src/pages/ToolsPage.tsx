import { appName, isMacDesktop, isRadium, macCommands, macEdition, macFallbackVersion } from '@/utils/identity'
import { macText } from '@/utils/macAccess'
import React, { useEffect, useMemo, useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { desktopNetwork, resolveWinBridgeRuntimeState, routingScope } from '@shared/types'
import { AppProxyPage } from '@/pages/AppProxyPage'
import { developerToolsTitle, LocalDeveloperTools } from '@/components/LocalDeveloperTools'
import { CloudSyncPage } from '@/pages/CloudSyncPage'
import { ConnectionsPage } from '@/pages/ConnectionsPage'
import { LogsPage } from '@/pages/LogsPage'
import { McpPage } from '@/pages/McpPage'
import { RuleSetsPage } from '@/components/RuleSetsDialog'
import { RoutingPage } from '@/pages/RoutingPage'
import { SettingsPage } from '@/pages/SettingsPage'
import { SingBoxDashboardPage } from '@/pages/SingBoxDashboardPage'
import { TailscalePage } from '@/pages/TailscalePage'
import { TrafficStatsPage } from '@/pages/TrafficStatsPage'
import { UpdatePage } from '@/pages/UpdatePage'
import { WinBridgePage } from '@/pages/WinBridgePage'
import { PrismPageShell, PrismSplitWorkspace } from '@/prism/PrismLayout'
import { PrismGroupedCard, PrismHairlineDivider, PrismSettingRow } from '@/prism/PrismKit'
import type { HacGlyph } from '@/prism/HacIcon'
import { useAppStore } from '@/store/useAppStore'

// Only the Electron shell supplies its isolated <webview> implementation.
declare const __BARIUM_RUST_NETWORK__: boolean
const electronWebview = typeof __BARIUM_RUST_NETWORK__ === 'undefined'
const EmbeddedDashboard = electronWebview ? SingBoxDashboardPage : () => null

// One source for split and compact routes. Host support controls visibility,
// whereas transient core readiness is evaluated inside the detail page.
type Section = 'monitoring' | 'routing' | 'services' | 'system' | 'updates'
type Entry = { section: Section; page: React.ComponentType<{ embedded?: boolean }>; supported?: () => boolean }
const registry = {
  traffic_stats: { section: 'monitoring', page: TrafficStatsPage },
  connections: { section: 'monitoring', page: ConnectionsPage },
  logs: { section: 'monitoring', page: LogsPage },
  singbox_dashboard: { section: 'monitoring', page: EmbeddedDashboard, supported: () => electronWebview && !isRadium },
  routing: { section: 'routing', page: RoutingPage },
  rule_sets: { section: 'routing', page: RuleSetsPage, supported: () => isRadium && macCommands?.ruleSets !== false },
  win_bridge: { section: 'routing', page: WinBridgePage, supported: () => !isMacDesktop },
  app_proxy: { section: 'routing', page: AppProxyPage, supported: () => !isMacDesktop ||
    (macEdition === 'release' && macCommands?.perApp !== false) },
  tailscale: { section: 'services', page: TailscalePage },
  mcp: { section: 'services', page: McpPage, supported: () => isRadium && macCommands?.mcp !== false },
  developer_tools: { section: 'services', page: LocalDeveloperTools, supported: () => isMacDesktop },
  settings: { section: 'system', page: SettingsPage },
  cloud_sync: { section: 'system', page: CloudSyncPage },
  updates: { section: 'updates', page: UpdatePage }
} satisfies Record<string, Entry>

export type ToolDetailKey = keyof typeof registry

function available(key: ToolDetailKey) {
  const entry: Entry = registry[key]
  return entry && (!entry.supported || entry.supported())
}

export const ToolContent: React.FC<{
  route: ToolDetailKey
  embedded?: boolean
  onRuleCount?: (count: number | null) => void
}> = ({ route, embedded = false, onRuleCount }) => {
  const key = route === 'win_bridge' && isMacDesktop ? 'app_proxy' : route
  if (key !== 'app_proxy' && !available(key)) return embedded ? null : <ToolsPage />
  if (key === 'routing') return <RoutingPage embedded={embedded} onRuleCount={onRuleCount} />
  const Page = registry[key].page
  return <Page embedded={embedded} />
}

export const ToolsPage: React.FC = () => {
  const settings = useAppStore((s) => s.settings)
  const rules = useAppStore((s) => s.rules)
  const activeConnections = useAppStore((s) => s.stats.activeConnections)
  const mcpEndpoint = useAppStore(s => s.mcpEndpoint)
  const mcpAction = useAppStore(s => s.mcpAction)
  const logCount = useAppStore((s) => s.logCount)
  const status = useAppStore((s) => s.status)
  const tailscaleStatus = useAppStore((s) => s.tailscaleStatus)
  const coreDisconnected = useAppStore((s) => s.coreDisconnected)
  const meta = useAppStore((s) => s.meta)
  const updateState = useAppStore((s) => s.updateState)
  const trial = useAppStore(s => s.macTrialPending)
  const toolsDetail = useAppStore((s) => s.toolsDetail)
  const updateTab = useAppStore((s) => s.updateTab)
  const setToolsDetail = useAppStore((s) => s.setToolsDetail)
  const openSubPage = useAppStore((s) => s.openSubPage)
  const openUpdateCenter = useAppStore((s) => s.openUpdateCenter)

  useEffect(() => {
    if (available('mcp') && window.hacbox.macMcp && !coreDisconnected && !trial) void mcpAction('status')
  }, [coreDisconnected, mcpAction, trial])

  const t = macText(settings?.language)
  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const isWindows = !isMacDesktop && meta?.platform !== 'darwin'
  const canEditPerApp = !isMacDesktop || (available('app_proxy') && !coreDisconnected && !trial &&
    desktopNetwork(macEdition, status?.macNetwork).perApp)
  const localPort = (status?.state === 'RUNNING' && status.mixedPort) || settings?.mixedPort
  const profiles = useAppStore(s => s.profiles)
  const groups = useAppStore(s => s.groups)
  const routingProfiles = useAppStore(s => s.routingProfiles)
  const [detailCount, setDetailCount] = useState<number | null>(null)
  const enabledRules = useMemo(() =>
    routingScope(settings, groups, profiles, routingProfiles, rules).rules.filter(r => r.enabled).length,
    [settings, groups, profiles, routingProfiles, rules])
  const winBridgeCount =
    (settings?.winBridgeBundles || []).length +
    (settings?.winBridgeEntries || []).filter((e) => e.enabled).length
  const winBridgeState = resolveWinBridgeRuntimeState(status, settings)
  const winBridgeSummary = !settings?.winBridgeEnabled
    ? winBridgeCount > 0
      ? strings.appProxySelectedCount(winBridgeCount)
      : strings.offLabel
    : winBridgeState === 'WAITING_NETWORK'
      ? strings.winBridgeWaitingTag
      : winBridgeState === 'RECOVERING'
        ? strings.winBridgeRecoveringTag
        : winBridgeState === 'FAILED'
          ? strings.winBridgeFailedTag
          : winBridgeState === 'STANDBY'
            ? strings.winBridgeStandbyTag
            : `${strings.outboundProxy} ${winBridgeCount}`

  const tunPerAppCount =
    (settings?.tunAppBundles || []).length +
    (settings?.perAppEntries || []).filter((e) => e.enabled).length
  const tunPerAppSummary = !settings?.perAppEnabled
    ? strings.offLabel
    : settings?.perAppBypassMode
      ? `${strings.appProxyBypass} ${tunPerAppCount}`
      : `${strings.appProxyAllowlist} ${tunPerAppCount}`

  const tsCfg = settings?.tailscale
  const tailscaleSummary = !tsCfg?.enabled
    ? strings.tailscaleOff
    : status?.state !== 'RUNNING'
      ? strings.tailscaleIdle
      : tailscaleStatus.running && !tailscaleStatus.endpointActive && !tailscaleStatus.error
        ? strings.tailscaleNotLoadedInConfig
        : tailscaleStatus.backendState === 'Running'
          ? strings.tailscaleConnected
          : tailscaleStatus.backendState === 'NeedsLogin'
            ? strings.tailscaleNeedsLogin
            : tailscaleStatus.backendState === 'NeedsMachineAuth'
              ? strings.tailscaleNeedsApproval
              : tailscaleStatus.error
                ? strings.tailscaleFailed
                : strings.tailscaleConnecting

  const handleSelect = (key: ToolDetailKey, isSplit: boolean) => {
    setToolsDetail(key)
    if (!isSplit) openSubPage(key)
  }

  const activeTool = toolsDetail === 'updates' ? 'update_' + updateTab : toolsDetail

  return (
    <PrismPageShell title={strings.navTools} scroll={false}>
      <PrismSplitWorkspace
        activeKey={isRadium ? activeTool : undefined}
        detail={
          <div key={toolsDetail} className="flex-1 min-h-0 min-w-0 w-full flex flex-col hb-page-enter">
            <ToolContent route={toolsDetail} embedded onRuleCount={setDetailCount} />
          </div>
        }
        master={(isSplit) => {
          type RailRow = {
            id: ToolDetailKey | 'data_dir' | 'update_app' | 'update_core'
            glyph: HacGlyph
            title: string
            subtitle?: string
            valueText?: string
            selected: boolean
            showChevron?: boolean
            onClick?: () => void
          }

          const nativeDashboardEnabled = available('singbox_dashboard') && Boolean(
            settings?.externalController?.native?.enabled && settings?.externalController?.native?.dashboard
          )
          const nativePort = settings?.externalController?.native?.port || 9091
          const nativeLive = Boolean(
            !coreDisconnected &&
              status?.state === 'RUNNING' &&
              status?.nativeDashboardReady &&
              status?.activeNativePort === nativePort
          )
          const page = (id: ToolDetailKey, glyph: HacGlyph, title: string, valueText?: string): RailRow => ({
            id, glyph, title, valueText,
            selected: isSplit && toolsDetail === id,
            onClick: () => handleSelect(id, isSplit)
          })
          const monitoring = [
            page('traffic_stats', 'BarChart', strings.trafficStatsTitle),
            page('connections', 'Connections', strings.navConnections, String(activeConnections)),
            page('logs', 'Logs', isRadium ? t('日志', '日誌', 'Logs') : strings.navLogs, String(logCount))
          ]
          if (nativeDashboardEnabled) {
            monitoring.push(page('singbox_dashboard', 'Monitor', strings.navSingBoxDashboard,
              status?.state !== 'RUNNING' ? strings.sbDashStoppedTag :
                nativeLive ? strings.sbDashRunningTag : strings.sbDashDegradedTag))
          }

          const routing = page('routing', 'Route', strings.navRouting, String(detailCount ?? enabledRules))
          const perApp: RailRow[] = []
          if (isWindows) perApp.push(page('win_bridge', 'Bolt', strings.navWinBridge, winBridgeSummary))
          if (available('app_proxy') && (isRadium || canEditPerApp)) {
            perApp.push(page('app_proxy', 'Apps',
              isRadium ? t('分应用代理', '分應用程式代理', 'Per-App Proxy') : strings.tunAppProxyTitle,
              canEditPerApp ? tunPerAppSummary : coreDisconnected
                ? t('内核离线', '核心離線', 'Offline') : t('暂不可用', '暫時無法使用', 'Unavailable')))
          }
          const tailscale = page('tailscale', 'Tailscale', strings.tailscaleTitle, tailscaleSummary)
          const developer: RailRow[] = []
          if (isMacDesktop) {
            const row = page('developer_tools', 'Code', developerToolsTitle(settings?.language || 'ZH_CN'))
            const port = !coreDisconnected && localPort ? localPort : undefined
            if (isRadium) {
              row.valueText = port ? ':' + port : undefined
            } else {
              row.subtitle = [
                window.hacbox.isolatedToolHome && 'Lab/Private',
                port && '127.0.0.1:' + port
              ].filter(Boolean).join(' · ') || undefined
            }
            developer.push(row)
          }
          const preferences = page('settings', 'Settings', strings.navSettings)
          const sync = page('cloud_sync', 'Cloud', isRadium ? t('云同步', '雲端同步', 'Cloud Sync') : strings.navCloudSync,
            settings?.webdavUrl?.trim() ? 'WebDAV' : strings.offLabel)
          const dataDir: RailRow = {
            id: 'data_dir', glyph: 'Folder', title: strings.openDataDir, selected: false, showChevron: true,
            onClick: () => void window.hacbox.openDataDir()
          }
          const updates: RailRow[] = [
            {
              id: 'update_app',
              glyph: 'Update',
              title: isRadium && updateState?.macAutomatic !== undefined
                ? macText(settings?.language)('软件更新', '軟體更新', 'Software Update')
                : isMacDesktop ? appName : 'HacBox Desktop',
              valueText:
                updateState?.hasUpdate && updateState.release
                  ? `NEW ${updateState.release.latestTag}`
                  : `v${updateState?.currentVersion || meta?.appVersion || (isMacDesktop ? macFallbackVersion : '0.2.4')}`,
              selected: isSplit && toolsDetail === 'updates' && updateTab === 'app',
              onClick: () => openUpdateCenter('app', isSplit)
            },
            {
              id: 'update_core',
              glyph: 'Memory',
              title: strings.coreVersionLabel,
              valueText: `sing-box ${status?.singBoxVersion || '1.14.6'}`,
              selected: isSplit && toolsDetail === 'updates' && updateTab === 'core',
              onClick: () => openUpdateCenter('core', isSplit)
            }
          ]
          const renderGroup = (rows: RailRow[]) => (
            <PrismGroupedCard padded={isSplit}
              className={isSplit && isRadium ? 'flex flex-col gap-[2px]' : undefined}>
              {rows.map((row, idx) => {
                const prevSelected = idx > 0 && rows[idx - 1].selected
                return (
                  <React.Fragment key={row.id}>
                    {idx > 0 && (
                      <PrismHairlineDivider
                        startIndent={isSplit ? 46 : 52}
                        endIndent={isSplit ? 12 : 0}
                        hidden={row.selected || prevSelected}
                      />
                    )}
                    <PrismSettingRow
                      glyph={row.glyph}
                      title={row.title}
                      subtitle={row.subtitle}
                      valueText={row.valueText}
                      selected={row.selected}
                      inset={isSplit}
                      showChevron={row.showChevron ?? !isSplit}
                      onClick={row.onClick}
                    />
                  </React.Fragment>
                )
              })}
            </PrismGroupedCard>
          )

          if (!isRadium) {
            return (
              <div className="space-y-4">
                {renderGroup(monitoring)}
                {renderGroup([routing, tailscale, ...perApp, ...developer, preferences])}
                {renderGroup([sync, ...updates, dataDir])}
              </div>
            )
          }

          const ruleSets = page('rule_sets', 'RuleSets', t('规则集', '規則集', 'Rule Sets'))
          const mcp = page('mcp', 'Link', t('MCP 服务', 'MCP 服務', 'MCP Service'),
            coreDisconnected || mcpEndpoint === null ? '—' :
              mcpEndpoint ? t('运行中', '執行中', 'Running') : strings.offLabel)
          const sections: Record<Section, [string, RailRow[]]> = {
            monitoring: [t('运行监控', '執行監控', 'Monitoring'), []],
            routing: [t('路由与分流', '路由與分流', 'Routing & Rules'), []],
            services: [t('网络服务', '網路服務', 'Network Services'), []],
            system: [t('系统与数据', '系統與資料', 'System & Data'), []],
            updates: [t('版本与更新', '版本與更新', 'Versions & Updates'), []]
          }
          for (const row of [...monitoring, routing, ruleSets, ...perApp, tailscale, mcp, ...developer, preferences, sync, dataDir, ...updates]) {
            const { id } = row
            if (id === 'data_dir') sections.system[1].push(row)
            else if (id === 'update_app' || id === 'update_core') sections.updates[1].push(row)
            else if (available(id)) sections[registry[id].section][1].push(row)
          }
          const groups = Object.values(sections).filter(([, rows]) => rows.length > 0)
          return (
            <div className="space-y-4">
              {groups.map(([label, rows], index) => (
                <section key={rows[0].id} aria-label={label}
                  data-active-tool-group={rows.some(row => row.id === activeTool) || undefined}>
                  {index > 0 && (
                    <h2 className="px-4 mb-2 text-[13px] font-medium leading-[18px] text-[var(--hb-text-muted)]">{label}</h2>
                  )}
                  {renderGroup(rows)}
                </section>
              ))}
            </div>
          )
        }}
      />
    </PrismPageShell>
  )
}
