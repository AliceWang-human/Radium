import { appName, isMacDesktop, isRustNetworkLab, macEdition, macFallbackVersion } from '@/utils/identity'
import { macText } from '@/utils/macAccess'
import React from 'react'
import { resolveStrings } from '@/i18n/strings'
import { desktopNetwork, resolveWinBridgeRuntimeState } from '@shared/types'
import { AppProxyPage } from '@/pages/AppProxyPage'
import { developerToolsTitle, LocalDeveloperTools } from '@/components/LocalDeveloperTools'
import { CloudSyncPage } from '@/pages/CloudSyncPage'
import { ConnectionsPage } from '@/pages/ConnectionsPage'
import { LogsPage } from '@/pages/LogsPage'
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

// Adaptive Desktop Tools Hub (strictly aligned with Android ToolsScreen.kt grouping):
// - Group 1: Live Diagnostics (Connections, Logs)
// - Group 2: Routing, Transparent Proxy / TUN Per-App, Settings
// - Group 3: Cloud Sync, HacBox Desktop (Update App), Built-in Core (Update Core & Rules), Data Directory
export const ToolsPage: React.FC = () => {
  const settings = useAppStore((s) => s.settings)
  const rules = useAppStore((s) => s.rules)
  const stats = useAppStore((s) => s.stats)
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
          const diagRows: RailRow[] = [
            {
              id: 'traffic_stats',
              glyph: 'BarChart',
              title: strings.trafficStatsTitle,
              selected: isSplit && toolsDetail === 'traffic_stats',
              onClick: () => handleSelect('traffic_stats', isSplit)
            },
            {
              id: 'connections',
              glyph: 'Connections',
              title: strings.navConnections,
              valueText: `${stats.activeConnections}`,
              selected: isSplit && toolsDetail === 'connections',
              onClick: () => handleSelect('connections', isSplit)
            },
            {
              id: 'logs',
              glyph: 'Logs',
              title: strings.navLogs,
              valueText: `${logCount}`,
              selected: isSplit && toolsDetail === 'logs',
              onClick: () => handleSelect('logs', isSplit)
            },
            ...(nativeDashboardEnabled
              ? [
                  {
                    id: 'singbox_dashboard',
                    glyph: 'Monitor' as HacGlyph,
                    title: strings.navSingBoxDashboard,
                    valueText:
                      status?.state !== 'RUNNING'
                        ? strings.sbDashStoppedTag
                        : nativeLive
                          ? strings.sbDashRunningTag
                          : strings.sbDashDegradedTag,
                    selected: isSplit && toolsDetail === 'singbox_dashboard',
                    onClick: () => handleSelect('singbox_dashboard', isSplit)
                  }
                ]
              : [])
          ]

          const configRows: RailRow[] = [
            {
              id: 'routing',
              glyph: 'Route',
              title: strings.navRouting,
              valueText: `${enabledRules}`,
              selected: isSplit && toolsDetail === 'routing',
              onClick: () => handleSelect('routing', isSplit)
            },
            {
              id: 'tailscale',
              glyph: 'Tailscale',
              title: strings.tailscaleTitle,
              valueText: tailscaleSummary,
              selected: isSplit && toolsDetail === 'tailscale',
              onClick: () => handleSelect('tailscale', isSplit)
            },
            ...(isWindows
              ? [
                  {
                    id: 'win_bridge',
                    glyph: 'Bolt' as HacGlyph,
                    title: strings.navWinBridge,
                    valueText: winBridgeSummary,
                    selected: isSplit && toolsDetail === 'win_bridge',
                    onClick: () => handleSelect('win_bridge', isSplit)
                  }
                ]
              : []),
            ...(canEditPerApp ? [{
              id: 'app_proxy',
              glyph: 'Apps' as const,
              title: strings.tunAppProxyTitle,
              valueText: tunPerAppSummary,
              selected: isSplit && toolsDetail === 'app_proxy',
              onClick: () => handleSelect('app_proxy', isSplit)
            }] : []),
            ...(isMacDesktop ? [{
              id: 'developer_tools',
              glyph: 'Code' as const,
              title: developerToolsTitle(settings?.language || 'ZH_CN'),
              subtitle: [
                window.hacbox.isolatedToolHome && (isRustNetworkLab ? 'Radium/Private' : 'Lab/Private'),
                localPort && !coreDisconnected && '127.0.0.1:' + localPort
              ].filter(Boolean).join(' · ') || undefined,
              selected: isSplit && (toolsDetail === 'developer_tools' || (toolsDetail === 'app_proxy' && !canEditPerApp)),
              onClick: () => handleSelect('developer_tools', isSplit)
            }] : []),
            {
              id: 'settings',
              glyph: 'Settings',
              title: strings.navSettings,
              selected: isSplit && toolsDetail === 'settings',
              onClick: () => handleSelect('settings', isSplit)
            }
          ]

          // Group 3: Cloud Sync + App Update (merged into HacBox Desktop!) + Core Update + Data Dir
          const systemRows: RailRow[] = [
            {
              id: 'cloud_sync',
              glyph: 'Cloud',
              title: strings.navCloudSync,
              valueText: settings?.webdavUrl?.trim() ? 'WebDAV' : strings.offLabel,
              selected: isSplit && toolsDetail === 'cloud_sync',
              onClick: () => handleSelect('cloud_sync', isSplit)
            },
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
            },
            {
              id: 'data_dir',
              glyph: 'Folder',
              title: strings.openDataDir,
              selected: false,
              showChevron: true,
              onClick: () => void window.hacbox.openDataDir()
            }
          ]

          const renderGroup = (rows: RailRow[]) => (
            <PrismGroupedCard padded={isSplit}>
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

          return (
            <div className="space-y-4">
              {renderGroup(diagRows)}
              {renderGroup(configRows)}
              {renderGroup(systemRows)}
            </div>
          )
        }}
      />
    </PrismPageShell>
  )
}
