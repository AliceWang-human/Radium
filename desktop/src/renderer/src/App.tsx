import { appName, isMacDesktop, isRustNetworkLab, macEdition, macFallbackVersion } from '@/utils/identity'
import { macText, macUpdateActions, macUpdateResult } from '@/utils/macAccess'
import { desktopNetwork } from '@shared/types'
import React, { useEffect, useRef, useState } from 'react'
import { MacNetworkService } from '@/components/MacNetworkService'
import { ModeGuideDialog } from '@/components/ModeGuideDialog'
import { OnboardingDialog, ONBOARDING_STORAGE_KEY, TUN_PROMPT_STORAGE_KEY } from '@/components/OnboardingDialog'
import { BottomNavigation, Sidebar } from '@/components/Sidebar'
import { StartupUpdateDialog } from '@/components/StartupUpdateDialog'
import { resolveStrings } from '@/i18n/strings'
import { AppProxyPage } from '@/pages/AppProxyPage'
import { LocalDeveloperTools } from '@/components/LocalDeveloperTools'
import { CloudSyncPage } from '@/pages/CloudSyncPage'
import { ConnectionsPage } from '@/pages/ConnectionsPage'
import { DashboardPage } from '@/pages/DashboardPage'
import { LogsPage } from '@/pages/LogsPage'
import { ProfilesPage } from '@/pages/ProfilesPage'
import { ProxiesPage } from '@/pages/ProxiesPage'
import { McpPage } from '@/pages/McpPage'
import { RuleSetsPage } from '@/components/RuleSetsDialog'
import { RoutingPage } from '@/pages/RoutingPage'
import { SettingsPage } from '@/pages/SettingsPage'
import { SingBoxDashboardPage } from '@/pages/SingBoxDashboardPage'
import { TailscalePage } from '@/pages/TailscalePage'
import { ToolsPage } from '@/pages/ToolsPage'
import { TrafficStatsPage } from '@/pages/TrafficStatsPage'
import { UpdatePage } from '@/pages/UpdatePage'
import { WinBridgePage } from '@/pages/WinBridgePage'
import { HacIcon } from '@/prism/HacIcon'
import { COMPACT_WINDOW_WIDTH, PrismViewportProvider, usePrismViewport } from '@/prism/PrismLayout'
import { PrismDialog, PrismPillButton, PrismToastHost } from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { applyPrismTheme } from '@/theme/palettes'

// Keep the page mounted across width changes. Both navigation surfaces live
// outside its scroll area and its animated stacking context.
export const AppWindow: React.FC<{
  stageRef: React.RefObject<HTMLElement | null>
  children: React.ReactNode
}> = ({ stageRef, children }) => {
  const { railCollapsed } = usePrismViewport()
  const compact = isMacDesktop && railCollapsed
  return (
    <div className={`h-screen w-screen flex overflow-hidden ${compact ? 'hb-compact-window flex-col' : ''}`}
      style={{ backgroundColor: 'var(--hb-page)' }}>
      {!compact && <Sidebar />}
      <main ref={stageRef} className="flex-1 min-w-0 min-h-0 flex flex-col overflow-hidden">
        {children}
      </main>
      {compact && <BottomNavigation />}
      <PrismToastHost />
    </div>
  )
}

export default function App(): React.ReactElement {
  const ready = useAppStore((s) => s.ready)
  const disconnected = useAppStore((s) => s.coreDisconnected)
  const macStateIssue = useAppStore((s) => s.macStateIssue)
  const retryCore = useAppStore((s) => s.retryCore)
  const [retrying, setRetrying] = useState(false)
  const profiles = useAppStore((s) => s.profiles)
  const activeTab = useAppStore((s) => s.activeTab)
  const subPage = useAppStore((s) => s.subPage)
  const toolsDetail = useAppStore((s) => s.toolsDetail)
  const settings = useAppStore((s) => s.settings)
  const meta = useAppStore((s) => s.meta)
  const updateState = useAppStore((s) => s.updateState)
  const downloadDesktopUpdate = useAppStore((s) => s.downloadDesktopUpdate)
  const privilege = useAppStore((s) => s.privilege)
  const canTun = useAppStore((s) => (!isMacDesktop || !s.coreDisconnected) && desktopNetwork(macEdition, s.status?.macNetwork).tun)
  const onboardingOpen = useAppStore((s) => s.onboardingOpen)
  const tunPromptOpen = useAppStore((s) => s.tunPromptOpen)
  const tunPromptTarget = useAppStore((s) => s.tunPromptTarget)
  const bootstrap = useAppStore((s) => s.bootstrap)
  const cycleSidebarMode = useAppStore((s) => s.cycleSidebarMode)
  const openOnboarding = useAppStore((s) => s.openOnboarding)
  const openTunPrompt = useAppStore((s) => s.openTunPrompt)
  const closeTunPrompt = useAppStore((s) => s.closeTunPrompt)
  const openSubPage = useAppStore((s) => s.openSubPage)
  const setUpdateTab = useAppStore((s) => s.setUpdateTab)
  const installPrivilege = useAppStore((s) => s.installPrivilege)
  const updateSettings = useAppStore((s) => s.updateSettings)
  const setAppForeground = useAppStore((s) => s.setAppForeground)
  const onHostNetworkChanged = useAppStore((s) => s.onHostNetworkChanged)

  const stageRef = useRef<HTMLElement>(null)
  const autoPromptCheckedRef = useRef(false)
  const [privBusy, setPrivBusy] = useState(false)
  const [sessionDismissedUpdateVersion, setSessionDismissedUpdateVersion] = useState('')
  const [systemDark, setSystemDark] = useState(
    () => window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false
  )

  useEffect(() => {
    void bootstrap()
  }, [bootstrap])

  // Sync window foreground/visibility & host network changes with Android-aligned egress IP scheduler
  useEffect(() => {
    const onVis = () => setAppForeground(!document.hidden)
    const onFocus = () => setAppForeground(true)
    const onNet = () => onHostNetworkChanged()
    document.addEventListener('visibilitychange', onVis)
    window.addEventListener('focus', onFocus)
    window.addEventListener('online', onNet)
    const navConn = (navigator as Navigator & { connection?: EventTarget }).connection
    navConn?.addEventListener?.('change', onNet)
    return () => {
      document.removeEventListener('visibilitychange', onVis)
      window.removeEventListener('focus', onFocus)
      window.removeEventListener('online', onNet)
      navConn?.removeEventListener?.('change', onNet)
    }
  }, [setAppForeground, onHostNetworkChanged])

  // New users: launch 2-step 3-mode onboarding wizard; returning users: prompt only if service needs upgrade restart
  useEffect(() => {
    if (!ready || !privilege || autoPromptCheckedRef.current) return
    autoPromptCheckedRef.current = true
    const isReturningUser = profiles.length > 0 || privilege.serviceInstalled
    const onboardingDone = Boolean(localStorage.getItem(ONBOARDING_STORAGE_KEY)) || isReturningUser
    if (!onboardingDone) {
      openOnboarding()
      return
    }
    if (isReturningUser && !localStorage.getItem(ONBOARDING_STORAGE_KEY)) {
      localStorage.setItem(ONBOARDING_STORAGE_KEY, '1')
    }
    if (isMacDesktop || !canTun || privilege.tunReady) return
    const alreadyPrompted = Boolean(localStorage.getItem(TUN_PROMPT_STORAGE_KEY)) || profiles.length > 0
    if (profiles.length > 0 && !localStorage.getItem(TUN_PROMPT_STORAGE_KEY)) {
      localStorage.setItem(TUN_PROMPT_STORAGE_KEY, '1')
    }
    if (!alreadyPrompted || privilege.serviceInstalled) {
      openTunPrompt(null)
    }
  }, [ready, privilege, profiles.length, openOnboarding, openTunPrompt, canTun])

  // Navigate to updates (or other main-requested subpages) when launched from the tray notice.
  useEffect(() => {
    const applyRoute = (route: string | null | undefined) => {
      if (route === 'updates') {
        setUpdateTab('app')
        openSubPage('updates')
      }
    }
    const off = window.hacbox.onNavigate(applyRoute)
    void window.hacbox
      .consumePendingRoute()
      .then(applyRoute)
      .catch(() => undefined)
    return off
  }, [openSubPage, setUpdateTab])

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'b') {
        const compact = window.innerWidth < COMPACT_WINDOW_WIDTH
        if (isMacDesktop && (compact || e.isComposing || e.altKey || e.shiftKey || e.defaultPrevented)) return
        e.preventDefault()
        if (isMacDesktop && e.repeat) return
        cycleSidebarMode(compact)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [cycleSidebarMode])

  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const listener = (e: MediaQueryListEvent) => setSystemDark(e.matches)
    mq.addEventListener('change', listener)
    return () => mq.removeEventListener('change', listener)
  }, [])

  useEffect(() => {
    const mode = settings?.themeMode || 'SYSTEM'
    const isDark = mode === 'DARK' || (mode === 'SYSTEM' && systemDark)
    const bg = applyPrismTheme(isDark, Boolean(settings?.pureBlackDark), settings?.seedColorIndex || 0)
    void window.hacbox.setThemeBackground(bg)
  }, [settings?.themeMode, settings?.pureBlackDark, settings?.seedColorIndex, systemDark])

  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const isUpgrade = Boolean(!isMacDesktop && privilege?.serviceInstalled && !privilege?.tunReady)
  const onUpdatesScreen = subPage === 'updates' || (activeTab === 'tools' && toolsDetail === 'updates')
  const latestUpdateVersion = updateState?.release?.latestVersion || ''
  const macUpdate = isMacDesktop && updateState ? macUpdateActions(updateState) : null
  const resultShown = useRef(false)
  useEffect(() => {
    if (!isRustNetworkLab || !ready || !settings || resultShown.current || !updateState?.macResult) return
    const message = macUpdateResult(updateState.macResult, settings.language)
    if (!message) return
    resultShown.current = true
    useAppStore.getState().toast(message, updateState.macResult === 'installed' ? 'success' : 'error')
  }, [ready, settings, updateState?.macResult])

  useEffect(() => {
    // A manual check should not trigger a second announcement on leaving the page.
    if (isMacDesktop && onUpdatesScreen && updateState?.hasUpdate && latestUpdateVersion) {
      setSessionDismissedUpdateVersion(latestUpdateVersion)
    }
  }, [onUpdatesScreen, latestUpdateVersion, updateState?.hasUpdate])

  // Do not show a blank profile list or stale credentials while local data
  // is unreadable. Keep the recovery instructions visible until a snapshot.
  if (isMacDesktop && macStateIssue) {
    const text = macText(settings?.language || 'SYSTEM')
    return (
      <main className="h-screen flex flex-col" style={{ backgroundColor: 'var(--hb-page)' }}>
        <div className="hb-drag h-12 shrink-0" />
        <section className="w-full max-w-md m-auto px-6 pb-12 text-center space-y-4">
          <div className="flex justify-center"><HacIcon glyph="Key" size={32} color="var(--hb-primary)" /></div>
          <h1 className="text-lg font-semibold">{text('无法打开本机数据', '無法開啟本機資料', 'Cannot open local data')}</h1>
          <p role="alert" className="text-[14px] leading-relaxed">{macStateIssue}</p>
          <PrismPillButton variant="primary" disabled={retrying} onClick={async () => {
            if (retrying) return
            setRetrying(true)
            try { await retryCore() } finally { setRetrying(false) }
          }}>
            {retrying ? text('正在重试…', '正在重試…', 'Retrying…') : text('重试', '重試', 'Retry')}
          </PrismPillButton>
        </section>
      </main>
    )
  }

  // Before state/get arrives there is no authoritative mode, selection or IP.
  // Keep the startup view until then, but leave the offline recovery UI accessible.
  if (isRustNetworkLab && !ready && !disconnected) {
    const text = macText(settings?.language || 'SYSTEM')
    return (
      <main className="startup hb-drag" role="status" aria-live="polite"
        style={{ backgroundColor: 'var(--hb-page)', color: 'var(--hb-text-muted)' }}>
        {text(`正在启动 ${appName}…`, `正在啟動 ${appName}…`, `Starting ${appName}…`)}
      </main>
    )
  }

  const handleDismissTunPrompt = () => {
    localStorage.setItem(TUN_PROMPT_STORAGE_KEY, '1')
    closeTunPrompt()
  }

  const handleConfirmTunInstall = async () => {
    if (isMacDesktop || !canTun) return
    setPrivBusy(true)
    const ok = await installPrivilege()
    setPrivBusy(false)
    if (ok) {
      localStorage.setItem(TUN_PROMPT_STORAGE_KEY, '1')
      const target = tunPromptTarget
      closeTunPrompt()
      if (target === 'tun') {
        await updateSettings({ tunEnabled: true, winBridgeEnabled: false }, true)
      } else if (target === 'winbridge') {
        await updateSettings({ winBridgeEnabled: true, tunEnabled: false }, true)
      } else if (isUpgrade) {
        const st = useAppStore.getState()
        if (st.settings?.autoConnect && st.status?.state === 'STOPPED' && st.profiles.length > 0) {
          await st.toggleCore()
        }
      }
    }
  }

  const renderMainContent = () => {
    if (subPage === 'win_bridge') return isMacDesktop ? <AppProxyPage /> : <WinBridgePage />
    if (subPage === 'app_proxy') return <AppProxyPage />
    if (subPage === 'developer_tools' && isMacDesktop) return <LocalDeveloperTools />
    if (subPage === 'routing') return <RoutingPage />
    if (subPage === 'rule_sets' && isRustNetworkLab) return <RuleSetsPage />
    if (subPage === 'mcp' && isRustNetworkLab) return <McpPage />
    if (subPage === 'tailscale') return <TailscalePage />
    if (subPage === 'traffic_stats') return <TrafficStatsPage />
    if (subPage === 'connections') return <ConnectionsPage />
    if (subPage === 'logs') return <LogsPage />
    if (subPage === 'singbox_dashboard') return isRustNetworkLab ? <ToolsPage /> : <SingBoxDashboardPage />
    if (subPage === 'cloud_sync') return <CloudSyncPage />
    if (subPage === 'updates') return <UpdatePage />
    if (subPage === 'settings') return <SettingsPage />

    if (activeTab === 'proxies') return <ProxiesPage />
    if (activeTab === 'profiles') return <ProfilesPage />
    if (activeTab === 'tools') return <ToolsPage />
    return <DashboardPage />
  }

  const pageKey = subPage ? `sub:${subPage}` : `tab:${activeTab}`
  const updateBusyPhase =
    updateState?.phase === 'DOWNLOADING' ||
    updateState?.phase === 'VERIFYING' ||
    updateState?.phase === 'INSTALLING'
  const showStartupUpdatePrompt = Boolean(
    ready &&
      settings &&
      (isMacDesktop ? macEdition === 'release' && updateState?.macAutomatic === true &&
        (updateState.phase === 'IDLE' || macUpdate?.ready) : settings.autoCheckUpdate !== false) &&
      !onboardingOpen &&
      !tunPromptOpen &&
      !onUpdatesScreen &&
      !updateBusyPhase &&
      (!isRustNetworkLab || (updateState?.release?.installerAsset && updateState.macResult !== 'rolled-back')) &&
      updateState?.hasUpdate &&
      latestUpdateVersion &&
      latestUpdateVersion !== (settings.dismissedUpdateVersion || '') &&
      latestUpdateVersion !== sessionDismissedUpdateVersion
  )

  return (
    <PrismViewportProvider stageRef={stageRef}>
      <AppWindow stageRef={stageRef}>
        <div key={pageKey} data-page={subPage || activeTab}
          data-core-ready={isRustNetworkLab && ready && settings && meta ? 'true' : undefined}
          className="flex-1 min-h-0 flex flex-col hb-page-enter">
          {renderMainContent()}
        </div>
      </AppWindow>
      <>
        <ModeGuideDialog />
        <OnboardingDialog />
        <StartupUpdateDialog
          open={showStartupUpdatePrompt}
          language={settings?.language || 'ZH_CN'}
          currentVersion={updateState?.currentVersion || meta?.appVersion || (isMacDesktop ? macFallbackVersion : '0.2.8')}
          latestVersion={latestUpdateVersion}
          releaseNotes={updateState?.release?.releaseNotes || ''}
          actionLabel={isMacDesktop ? macUpdate?.download
            ? macText(settings?.language)('下载更新', '下載更新', 'Download Update')
            : macText(settings?.language)('查看更新', '查看更新', 'View Update') : undefined}
          isReadyToInstall={isMacDesktop ? !!macUpdate?.ready : updateState?.phase === 'READY'}
          onUpdateNow={() => {
            setSessionDismissedUpdateVersion(latestUpdateVersion)
            setUpdateTab('app')
            openSubPage('updates')
            if (macUpdate?.download) void downloadDesktopUpdate()
          }}
          onLater={() => setSessionDismissedUpdateVersion(latestUpdateVersion)}
          onSkipVersion={() => {
            setSessionDismissedUpdateVersion(latestUpdateVersion)
            void updateSettings({ dismissedUpdateVersion: latestUpdateVersion }, false)
          }}
        />

        {isMacDesktop && tunPromptOpen && <MacNetworkService dialog />}
        {/* Windows first-launch / service-upgrade prompt */}
        {!isMacDesktop && canTun && <PrismDialog
          open={tunPromptOpen}
          title={isUpgrade ? strings.tunPromptUpdateTitleWin : strings.tunPromptTitleWin}
          onClose={handleDismissTunPrompt}
          widthClass="max-w-md"
        >
          <div className="space-y-5">
            <div className="flex items-start gap-3.5">
              <div
                className="h-11 w-11 rounded-[14px] flex items-center justify-center shrink-0"
                style={{ backgroundColor: 'rgba(var(--hb-primary-rgb), 0.13)', color: 'var(--hb-primary)' }}
              >
                <HacIcon glyph="Key" size={20} color="var(--hb-primary)" />
              </div>
              <p className="text-[13.5px] leading-relaxed pt-0.5" style={{ color: 'var(--hb-text-muted)' }}>
                {isUpgrade ? strings.tunPromptUpdateDescWin : strings.tunPromptDescWin}
              </p>
            </div>
            <div className="flex justify-end gap-2">
              <PrismPillButton variant="ghost" disabled={privBusy} onClick={handleDismissTunPrompt}>
                {strings.tunPromptLater}
              </PrismPillButton>
              <PrismPillButton
                variant="primary"
                glyph="Key"
                disabled={privBusy}
                onClick={() => void handleConfirmTunInstall()}
              >
                {privBusy
                  ? strings.authorizing
                  : isUpgrade
                    ? strings.privUpdateWin
                    : strings.tunPromptInstallNow}
              </PrismPillButton>
            </div>
          </div>
        </PrismDialog>}
      </>
    </PrismViewportProvider>
  )
}
