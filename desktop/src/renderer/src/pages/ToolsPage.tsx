import { appName, isMacDesktop, isRustNetworkLab, macEdition, macFallbackVersion } from '@/utils/identity'
import { macText } from '@/utils/macAccess'
import React, { useEffect } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { desktopNetwork, resolveWinBridgeRuntimeState } from '@shared/types'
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
import { useAppStore, type ToolDetailKey } from '@/store/useAppStore'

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
  const toolsDetail = useAppStore((s) => s.toolsDetail)
  const updateTab = useAppStore((s) => s.updateTab)
  const setToolsDetail = useAppStore((s) => s.setToolsDetail)
  const openSubPage = useAppStore((s) => s.openSubPage)
  const openUpdateCenter = useAppStore((s) => s.openUpdateCenter)

  useEffect(() => {
    if (isRustNetworkLab && window.hacbox.macMcp && !coreDisconnected) void mcpAction('status')
  }, [coreDisconnected, mcpAction])

  const t = macText(settings?.language)
  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const isWindows = !isMacDesktop && meta?.platform !== 'darwin'
  const canEditPerApp = !isMacDesktop || (macEdition === 'release' && !coreDisconnected &&
    desktopNetwork(macEdition, status?.macNetwork).perApp)
  const localPort = (status?.state === 'RUNNING' && status.mixedPort) || settings?.mixedPort
  const enabledRules = rules.filter((r) => r.enabled).length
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

  const activeTool = toolsDetail === 'updates' ? 'update_' + updateTab
    : toolsDetail === 'app_proxy' && !canEditPerApp ? 'developer_tools' : toolsDetail

  const renderDetail = () => {
    switch (toolsDetail) {
      case 'traffic_stats':
        return <TrafficStatsPage embedded />
      case 'logs':
        return <LogsPage embedded />
      case 'singbox_dashboard':
        return isRustNetworkLab ? null : <SingBoxDashboardPage embedded />
      case 'routing':
        return <RoutingPage embedded />
      case 'rule_sets':
        return <RuleSetsPage embedded />
      case 'mcp':
        return isRustNetworkLab ? <McpPage embedded /> : null
      case 'tailscale':
        return <TailscalePage embedded />
      case 'win_bridge':
        return isMacDesktop ? <AppProxyPage embedded /> : <WinBridgePage embedded />
      case 'app_proxy':
        return <AppProxyPage embedded />
      case 'developer_tools':
        return isMacDesktop ? <LocalDeveloperTools embedded /> : null
      case 'cloud_sync':
        return <CloudSyncPage embedded />
      case 'updates':
        return <UpdatePage embedded />
      case 'settings':
        return <SettingsPage embedded />
      default:
        return <ConnectionsPage embedded />
    }
  }

  return (
    <PrismPageShell title={strings.navTools} scroll={false}>
      <PrismSplitWorkspace
        activeKey={isRustNetworkLab ? activeTool : undefined}
        detail={
          <div key={toolsDetail} className="flex-1 min-h-0 min-w-0 w-full flex flex-col hb-page-enter">
            {renderDetail()}
          </div>
        }
        master={(isSplit) => {
          type RailRow = {
            id: string
            glyph: HacGlyph
            title: string
            subtitle?: string
            valueText?: string
            selected: boolean
            showChevron?: boolean
            onClick?: () => void
          }

          const nativeDashboardEnabled = !isRustNetworkLab && Boolean(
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
            page('logs', 'Logs', isRustNetworkLab ? t('日志', '日誌', 'Logs') : strings.navLogs, String(logCount))
          ]
          if (nativeDashboardEnabled) {
            monitoring.push(page('singbox_dashboard', 'Monitor', strings.navSingBoxDashboard,
              status?.state !== 'RUNNING' ? strings.sbDashStoppedTag :
                nativeLive ? strings.sbDashRunningTag : strings.sbDashDegradedTag))
          }

          const routing = page('routing', 'Route', strings.navRouting, String(enabledRules))
          const perApp: RailRow[] = []
          if (isWindows) perApp.push(page('win_bridge', 'Bolt', strings.navWinBridge, winBridgeSummary))
          if (canEditPerApp) {
            perApp.push(page('app_proxy', 'Apps',
              isRustNetworkLab ? t('分应用代理', '分應用程式代理', 'Per-App Proxy') : strings.tunAppProxyTitle,
              tunPerAppSummary))
          }
          const tailscale = page('tailscale', 'Tailscale', strings.tailscaleTitle, tailscaleSummary)
          const developer: RailRow[] = []
          if (isMacDesktop) {
            const row = page('developer_tools', 'Code', developerToolsTitle(settings?.language || 'ZH_CN'))
            const port = !coreDisconnected && localPort ? localPort : undefined
            if (isRustNetworkLab) {
              row.valueText = port ? ':' + port : undefined
            } else {
              row.subtitle = [
                window.hacbox.isolatedToolHome && 'Lab/Private',
                port && '127.0.0.1:' + port
              ].filter(Boolean).join(' · ') || undefined
            }
            row.selected ||= isSplit && toolsDetail === 'app_proxy' && !canEditPerApp
            developer.push(row)
          }
          const preferences = page('settings', 'Settings', strings.navSettings)
          const sync = page('cloud_sync', 'Cloud', isRustNetworkLab ? t('云同步', '雲端同步', 'Cloud Sync') : strings.navCloudSync,
            settings?.webdavUrl?.trim() ? 'WebDAV' : strings.offLabel)
          const dataDir: RailRow = {
            id: 'data_dir', glyph: 'Folder', title: strings.openDataDir, selected: false, showChevron: true,
            onClick: () => void window.hacbox.openDataDir()
          }
          const updates: RailRow[] = [
            {
              id: 'update_app',
              glyph: 'Update',
              title: isRustNetworkLab && updateState?.macAutomatic !== undefined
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
              className={isSplit && isRustNetworkLab ? 'flex flex-col gap-[2px]' : undefined}>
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

          if (!isRustNetworkLab) {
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
          const groups: [string, RailRow[]][] = [
            [t('运行监控', '執行監控', 'Monitoring'), monitoring],
            [t('路由与分流', '路由與分流', 'Routing & Rules'), [routing, ruleSets, ...perApp]],
            [t('网络服务', '網路服務', 'Network Services'), [tailscale, mcp, ...developer]],
            [t('系统与数据', '系統與資料', 'System & Data'), [preferences, sync, dataDir]],
            [t('版本与更新', '版本與更新', 'Versions & Updates'), updates]
          ]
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
