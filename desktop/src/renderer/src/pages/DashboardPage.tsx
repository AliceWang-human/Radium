import { MacLocalPortPanel, MacPortDialog } from '@/components/MacLocalPort'
import { defaultMixedPort, isMacDesktop, macEdition } from '@/utils/identity'
import { macText, macActiveModes, macNetworkError, macPowerState, macProxyWarning, modeRequest, isCurrentRequest, type MacMode } from '@/utils/macAccess'
import React, { useEffect, useMemo, useRef, useState } from 'react'
import { CountryFlagSvg } from '@/components/CountryFlagSvg'
import {
  DesktopCompactBody,
  DesktopFocusBody,
  DesktopLandmarkBody,
  DesktopStylePickerDialog,
  loadDesktopDashboardStyle,
  saveDesktopDashboardStyle,
  type DesktopDashboardStyle,
  type DesktopIntakeItem
} from '@/components/DashboardStylesDesktop'
import { buildDesktopPolicyModels } from '@/components/PolicyGroupsPanel'
import { TrafficChart } from '@/components/TrafficChart'
import { resolveStrings, systemProxyBadge } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import { PrismFluidGrid, PrismMasonryColumns, PrismPageShell, usePrismViewport } from '@/prism/PrismLayout'
import {
  HeroPowerCapsule,
  PrismCard,
  PrismDialog,
  PrismHairlineDivider,
  PrismPillButton,
  PrismPopoverMenu,
  PrismSegmentedControl,
  PrismSwitch,
  PrismSwitchRow,
  PrismTextField,
  PrismTooltip,
  PrismTopIconButton,
  PulsingStatusDot,
  SectionHeader,
  TinyTagPill
} from '@/prism/PrismKit'
import { resolveActiveGroupId, useAppStore } from '@/store/useAppStore'
import { formatBytes, formatDuration, formatSpeed, maskIp, protocolShortTag } from '@/utils/format'
import { desktopNetwork, resolveMacSystemProxyCheck, resolveWinBridgeRuntimeState, type OutboundMode } from '@shared/types'

export const DashboardPage: React.FC = () => {
  const { railCollapsed } = usePrismViewport()
  const compactMac = isMacDesktop && railCollapsed
  const settings = useAppStore((s) => s.settings)
  const offline = useAppStore((s) => isMacDesktop && s.coreDisconnected)
  const status = useAppStore((s) => isMacDesktop && s.coreDisconnected ? null : s.status)
  const proxyCheck = useAppStore((s) => s.systemProxyCheck)
  const privilege = useAppStore((s) => s.privilege)
  const connectionEpoch = useAppStore(s => s.connectionEpoch)
  const networkAction = useAppStore(s => s.macNetworkAction)
  const macCommandId = useAppStore(s => s.macCommandId)
  const dismissedRecovery = useAppStore(s => s.dismissedMacRecovery)
  const dismissRecovery = useAppStore(s => s.dismissMacRecovery)
  const stats = useAppStore((s) => s.stats)
  const history = useAppStore((s) => s.trafficHistory)
  const groups = useAppStore((s) => s.groups)
  const profiles = useAppStore((s) => s.profiles)
  const policyGroups = useAppStore((s) => s.policyGroups)
  const runtimeGroups = useAppStore((s) => s.runtimeGroups)
  const testingGroupTags = useAppStore((s) => s.testingGroupTags)
  const egressTargetGroupTag = useAppStore((s) => s.egressTargetGroupTag)
  const egressIp = useAppStore((s) => s.egressIp)
  const egressLoading = useAppStore((s) => s.egressLoading)
  const egressError = useAppStore((s) => s.egressError)
  const lastDirectCountryCode = useAppStore((s) => s.lastDirectCountryCode)
  const testingIds = useAppStore((s) => s.testingProfileIds)

  const toggleCore = useAppStore((s) => s.toggleCore)
  const retryCore = useAppStore((s) => s.retryCore)
  const updateSettings = useAppStore((s) => s.updateSettings)
  const inspectEgressIp = useAppStore((s) => s.inspectEgressIp)
  const setDashboardVisible = useAppStore((s) => s.setDashboardVisible)
  const testProfiles = useAppStore((s) => s.testProfiles)
  const setTab = useAppStore((s) => s.setTab)
  const setViewingGroupId = useAppStore((s) => s.setViewingGroupId)
  const setFocusedPolicyGroupTag = useAppStore((s) => s.setFocusedPolicyGroupTag)
  const setEgressTargetGroupTag = useAppStore((s) => s.setEgressTargetGroupTag)
  const testPolicyGroup = useAppStore((s) => s.testPolicyGroup)
  const openSubPage = useAppStore((s) => s.openSubPage)
  const openTunPrompt = useAppStore((s) => s.openTunPrompt)
  const openGuide = useAppStore((s) => s.openGuide)
  const toast = useAppStore((s) => s.toast)

  const [ipRevealed, setIpRevealed] = useState(false)
  const [detailsExpanded, setDetailsExpanded] = useState(false)
  const [elapsedMs, setElapsedMs] = useState(0)
  const [dashboardStyle, setDashboardStyle] = useState<DesktopDashboardStyle>(() => loadDesktopDashboardStyle())
  const [stylePickerOpen, setStylePickerOpen] = useState(false)
  const [systemDark, setSystemDark] = useState(() =>
    typeof window !== 'undefined' && window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)').matches : false
  )
  const [localProxyOpen, setLocalProxyOpen] = useState(false)
  const [proxyPortInput, setProxyPortInput] = useState('')
  const [proxyAllowLan, setProxyAllowLan] = useState(false)
  const [proxySaveError, setProxySaveError] = useState<string | null>(null)
  const [proxySaving, setProxySaving] = useState(false)
  const [switching, setSwitching] = useState(false)
  const applying = useRef(false)

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const onChange = (e: MediaQueryListEvent) => setSystemDark(e.matches)
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [])

  const isDark =
    settings?.themeMode === 'DARK' || (settings?.themeMode === 'SYSTEM' && systemDark)

  useEffect(() => {
    setDashboardVisible(true)
    return () => setDashboardVisible(false)
  }, [setDashboardVisible])

  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const isRunning = status?.state === 'RUNNING'
  const isStopping = status?.state === 'STOPPING'
  const isTransitioning = status?.state === 'STARTING' || isStopping || Boolean(networkAction)
  const t = macText(settings?.language)
  const offlineLabel = t('内核离线', '核心離線', 'Core offline')
  const unknownMode = t('网络状态未知', '網路狀態未知', 'Network status unknown')
  const egressPlaceholder = offline ? t('暂无出口 IP', '暫無出口 IP', 'Exit IP unavailable')
    : isMacDesktop && !egressError && status?.state === 'STOPPED'
    ? t('点击检测出口 IP', '按一下檢測出口 IP', 'Check exit IP') : strings.egressTapToRetry
  const refreshEgress = () => void inspectEgressIp({ force: true, manual: true })
  const warning = macProxyWarning(status, settings)
  const recovery = Boolean(warning?.recovery)
  const power = macPowerState(status, networkAction)
  const cancelLabel = power.cancel ? t('取消连接', '取消連線', 'Cancel connection') : undefined
  const toggle = () => offline ? void retryCore() : void toggleCore(status ? { status, connectionEpoch, macCommandId, settings } : undefined)
  const isDirectMode = settings?.outboundMode === 'DIRECT'

  useEffect(() => {
    if (isStopping) return
    if (!isRunning || !status?.connectedSinceMs) {
      setElapsedMs(0)
      return
    }
    const tick = () => setElapsedMs(Date.now() - status.connectedSinceMs)
    let timer: ReturnType<typeof setInterval>
    const syncClock = () => {
      clearInterval(timer)
      if (document.hidden) return
      tick()
      timer = setInterval(tick, 1000)
    }
    syncClock()
    document.addEventListener('visibilitychange', syncClock)
    return () => {
      clearInterval(timer)
      document.removeEventListener('visibilitychange', syncClock)
    }
  }, [isRunning, isStopping, status?.connectedSinceMs])

  const selectedProfile = profiles.find((p) => p.id === settings?.selectedProfileId) || null
  const activeGroupId = resolveActiveGroupId(groups, profiles, settings)
  const isEnglish = (settings?.language || 'ZH_CN').toUpperCase().startsWith('EN')
  const isPolicyMode = Boolean(settings?.policyGroupsEnabled)
  const activeGroup = groups.find((g) => g.id === activeGroupId) || null
  const scopedPolicyGroups = useMemo(() => {
    if (!isPolicyMode) return []
    const isFull =
      activeGroup?.importMode === 'FULL_CONFIG' &&
      policyGroups.some((pg) => (pg.originGroupId || 0) === activeGroup.id)
    const originId = isFull && activeGroup ? activeGroup.id : 0
    return policyGroups.filter((pg) => (pg.originGroupId || 0) === originId)
  }, [isPolicyMode, policyGroups, activeGroup])
  const policyModels = useMemo(() => {
    if (!isPolicyMode) return []
    return buildDesktopPolicyModels(
      scopedPolicyGroups,
      runtimeGroups,
      profiles,
      settings?.stripGroupEmojis ?? true,
      isEnglish,
      activeGroupId,
      { summaryOnly: true }
    )
  }, [isPolicyMode, settings?.stripGroupEmojis, scopedPolicyGroups, runtimeGroups, profiles, isEnglish, activeGroupId])
  const primaryPolicy = policyModels[0] || null
  const activeEgressGroup = useMemo(() => {
    if (!isPolicyMode || !isRunning || isDirectMode || policyModels.length === 0) return null
    return policyModels.find((m) => m.tag === egressTargetGroupTag) || policyModels[0]
  }, [isPolicyMode, isRunning, isDirectMode, policyModels, egressTargetGroupTag])
  const dotColor = offline || warning || isTransitioning ? 'var(--hb-amber)' : isRunning ? 'var(--hb-primary)' : 'var(--hb-text-faint)'

  // The running bit and an exit IP alone cannot confirm a system-wide route.
  const active = macActiveModes(status)
  const releaseStatus = macEdition === 'release' && isRunning
    ? active.proxyActive && active.tunActive ? `${strings.systemProxy} + TUN`
      : active.tunActive ? t('TUN 已启用', 'TUN 已啟用', 'TUN active')
      : active.proxyActive ? t('系统代理已启用', '系統代理已啟用', 'System Proxy active')
      : t('本地核心运行中', '本機核心執行中', 'Local core running')
    : null
  const statusText = offline ? offlineLabel : networkAction === 'stop' || isStopping ? strings.statusDisconnecting
    : networkAction === 'mode' && isRunning ? t('正在切换', '正在切換', 'Switching')
    : networkAction === 'start' || status?.state === 'STARTING' ? strings.statusConnecting
    : warning ? warning.label
    : releaseStatus ? releaseStatus
    : isRunning ? strings.statusConnected : strings.statusDisconnected

  const modeLabel =
    settings?.outboundMode === 'GLOBAL'
      ? strings.modeGlobal
      : settings?.outboundMode === 'DIRECT'
        ? strings.modeDirect
        : strings.modeRule

  const ipTypeText = (t?: string) => {
    switch (t) {
      case 'RESIDENTIAL':
        return strings.ipTypeResidential
      case 'MOBILE':
        return strings.ipTypeMobile
      case 'DATACENTER':
        return strings.ipTypeDatacenter
      case 'BUSINESS':
        return strings.ipTypeBusiness
      case 'EDUCATION':
        return strings.ipTypeEducation
      default:
        return ''
    }
  }

  const qualityMeta = (q?: string): { text: string; color: string } | null => {
    switch (q) {
      case 'CLEAN':
        return { text: `${strings.ipQualityPrefix}${strings.ipQualityClean}`, color: 'var(--hb-green)' }
      case 'GOOD':
        return { text: `${strings.ipQualityPrefix}${strings.ipQualityGood}`, color: 'var(--hb-primary)' }
      case 'MODERATE':
        return { text: `${strings.ipQualityPrefix}${strings.ipQualityModerate}`, color: 'var(--hb-amber)' }
      case 'RISKY':
        return { text: `${strings.ipQualityPrefix}${strings.ipQualityRisky}`, color: 'var(--hb-red)' }
      default:
        return null
    }
  }

  const caps = desktopNetwork(macEdition, status?.macNetwork)
  const restoreFailed = macEdition === 'release' && status?.lastError?.includes('mac_proxy_restore_failed')
  const activationError = status?.lastError?.match(/mac_proxy_(?:conflict|apply_failed)/)?.[0]
  const recoveryError = restoreFailed ? 'mac_proxy_restore_failed'
    : status?.lastError?.includes('mac_network_recovery_pending') ? 'mac_network_recovery_pending' : 'mac_proxy_recovery_pending'
  // Hide just this warning. A new failed stop has a new status revision.
  const recoveryKey = [connectionEpoch, status?.serverInstanceId, status?.connectedSinceMs, status?.statusRevision,
    recoveryError].join('/')
  const recoveryLabel = t('关闭系统代理恢复提示', '關閉系統代理復原提示', 'Dismiss proxy recovery warning')
  const modeBlocked = isMacDesktop && (isTransitioning || switching || !!status?.coreCleanupPending)
  const rendered = { settings, status, privilege, connectionEpoch, macCommandId, coreDisconnected: !status }
  const proxyRequest = modeRequest(rendered, 'systemProxy')
  const tunRequest = modeRequest(rendered, 'tun')
  const selectMacMode = async (mode: MacMode, enable: boolean) => {
    if (modeBlocked || applying.current) return
    const request = mode === 'tun' ? tunRequest : proxyRequest
    const live = useAppStore.getState()
    if (!request || !isCurrentRequest(request, live)) {
      toast(t('连接状态已改变，请重新选择。', '連線狀態已變更，請重新選擇。', 'The connection changed. Choose the mode again.'), 'error')
      return
    }
    if (request.recovery && (enable || mode !== 'systemProxy')) return
    const selected = mode === 'tun' ? request.tunActive : request.proxyActive
    const retryStop = !enable && mode === 'systemProxy' && !!warning
    if (!retryStop && enable === selected) return
    if (enable && !request.proxyAvailable) return
    if (enable && !request.ready) return openTunPrompt(mode)
    applying.current = true
    setSwitching(true)
    try {
      // Use the same guarded Start/Stop as the power button. A recovery
      // retry must always stop, even if the listener has already exited.
      // Turning off a legacy TUN-only session must not silently acquire
      // System Proxy. Only keep an already active, authorized proxy.
      const disconnect = !enable && (mode === 'systemProxy' || !request.ready || !request.proxyActive)
      if (!request.running || disconnect) {
        await toggleCore({ ...rendered, macMode: enable ? mode : undefined })
        return
      }
      const tunEnabled = mode === 'tun' ? enable : request.tunActive
      const restart = mode === 'tun' || request.tunActive
      if (restart && stats.activeConnections > 0) {
        toast(t('切换 TUN 需要重连，已有连接可能中断。', '切換 TUN 需要重新連線，現有連線可能中斷。',
          'Switching TUN requires a restart. Active connections may close.'), 'info')
      }
      await updateSettings({ systemProxyEnabled: true, tunEnabled }, restart)
    } finally {
      applying.current = false
      setSwitching(false)
    }
  }
  const isWindows = caps.winBridge
  const winBridgeTotal =
    (settings?.winBridgeBundles || []).length +
    (settings?.winBridgeEntries || []).filter((e) => e.enabled).length
  const tunPerAppTotal =
    (settings?.tunAppBundles || []).length +
    (settings?.perAppEntries || []).filter((e) => e.enabled).length
  const tunPerAppBadge = caps.perApp && settings?.perAppEnabled && tunPerAppTotal > 0
    ? `${settings.perAppBypassMode ? strings.outboundDirect : strings.outboundProxy} ${tunPerAppTotal}`
    : undefined

  const handleToggleSysProxy = async (next: boolean) => {
    if (isMacDesktop) return selectMacMode('systemProxy', next)
    const result = await updateSettings({ systemProxyEnabled: next }, false)
    if (!result.ok) return
    if (next && !isRunning && !isTransitioning) {
      await toggleCore()
    }
  }

  const handleToggleTun = async (next: boolean) => {
    if (isMacDesktop) return selectMacMode('tun', next)
    if (next && privilege && !privilege.tunReady) {
      openTunPrompt('tun')
      return
    }
    await updateSettings({ tunEnabled: next, ...(next ? { winBridgeEnabled: false } : {}) }, isRunning)
    if (next && !isRunning && !isTransitioning) {
      await toggleCore()
    }
  }

  const handleToggleWinBridge = async (next: boolean) => {
    if (next && privilege && !privilege.tunReady) {
      openTunPrompt('winbridge')
      return
    }
    await updateSettings({ winBridgeEnabled: next, ...(next ? { tunEnabled: false } : {}) }, isRunning)
    if (next && !isRunning && !isTransitioning) {
      await toggleCore()
    }
  }

  const proxyRequested = caps.systemProxy && Boolean(settings?.systemProxyEnabled)
  const tunRequested = caps.tun && Boolean(settings?.tunEnabled)
  const proxyEnabled = isMacDesktop ? caps.systemProxy && active.proxyActive : proxyRequested
  const tunEnabled = isMacDesktop ? caps.tun && active.tunActive : tunRequested
  const tunActive = isRunning && tunEnabled
  const needsAuth = isMacDesktop ? Boolean(tunRequest && !tunRequest.ready) : Boolean(privilege && !privilege.tunReady)
  const proxyNeedsService = Boolean(proxyRequest && !proxyRequest.ready)
  const serviceBadge = privilege?.message === 'mac_network_update_required'
    ? t('需更新授权', '需更新授權', 'Reauthorize')
    : privilege?.platform === 'darwin' && !privilege.serviceInstalled
      ? t('需授权', '需授權', 'Not authorized') : t('检查权限', '檢查權限', 'Check permissions')
  const tunNotice = isMacDesktop && !tunActive
    ? needsAuth ? serviceBadge
      : tunRequested && isRunning ? strings.proxyFailedTag : undefined
    : undefined
  const effectiveCheck = macEdition !== undefined ? resolveMacSystemProxyCheck(status, proxyRequested || proxyEnabled) : proxyCheck
  const proxyNotice = recovery ? t('待恢复', '待復原', 'Recovery pending')
    : proxyNeedsService && !status?.systemProxyActive ? serviceBadge
    : (proxyRequested || proxyEnabled) && isRunning ? systemProxyBadge(strings, status?.systemProxyWaiting, effectiveCheck) : undefined
  const proxyFailed = proxyNotice && !recovery && !status?.systemProxyWaiting && effectiveCheck === 'FAILED'
  const proxyTile: Pick<DesktopIntakeItem, 'active' | 'armed' | 'badge' | 'badgeColor' | 'statusTone'> = {
    active: isRunning && proxyEnabled && !proxyNotice,
    armed: !isRunning && proxyEnabled && !warning,
    badge: proxyNotice || (!isRunning && proxyEnabled ? strings.winBridgeStandbyTag : undefined),
    badgeColor: proxyNotice ? (proxyFailed ? 'var(--hb-red)' : 'var(--hb-amber)') : undefined,
    statusTone: proxyNotice ? (proxyFailed ? 'danger' : 'warning') : 'normal'
  }

  const winBridgeRuntimeState = resolveWinBridgeRuntimeState(status, settings)
  const winBridgeActuallyActive = winBridgeRuntimeState === 'ACTIVE'
  const winBridgeStandby = winBridgeRuntimeState === 'STANDBY'
  const winBridgeDegraded =
    winBridgeRuntimeState === 'WAITING_NETWORK' ||
    winBridgeRuntimeState === 'RECOVERING' ||
    winBridgeRuntimeState === 'FAILED'
  const winBridgeMutedByDirect =
    isRunning &&
    Boolean(settings?.winBridgeEnabled) &&
    !settings?.tunEnabled &&
    settings?.outboundMode === 'DIRECT'

  const winBridgeStatusTag =
    winBridgeRuntimeState === 'WAITING_NETWORK'
      ? strings.winBridgeWaitingTag
      : winBridgeRuntimeState === 'RECOVERING'
        ? strings.winBridgeRecoveringTag
        : winBridgeRuntimeState === 'FAILED'
          ? strings.winBridgeFailedTag
          : winBridgeStandby
            ? strings.winBridgeStandbyTag
            : winBridgeMutedByDirect
              ? strings.winBridgeDirectMutedTag
              : undefined

  const activeIntakeLabels = useMemo(() => {
    const parts: string[] = []
    if (proxyEnabled) {
      parts.push(proxyNotice ? `${strings.systemProxy} (${proxyNotice})` : strings.systemProxy)
    }
    if (isWindows && settings?.winBridgeEnabled && !settings?.tunEnabled && settings?.outboundMode !== 'DIRECT') {
      if (winBridgeActuallyActive) {
        parts.push(strings.winBridgeShort)
      } else if (winBridgeStatusTag) {
        parts.push(`${strings.winBridgeShort} (${winBridgeStatusTag})`)
      } else if (!isRunning) {
        parts.push(strings.winBridgeShort)
      }
    }
    if (tunEnabled) parts.push(tunNotice ? `TUN (${tunNotice})` : 'TUN')
    return parts
  }, [
    proxyEnabled,
    proxyNotice,
    tunEnabled,
    tunNotice,
    settings?.winBridgeEnabled,
    settings?.tunEnabled,
    settings?.outboundMode,
    isWindows,
    isRunning,
    winBridgeActuallyActive,
    winBridgeStatusTag,
    strings.systemProxy,
    strings.winBridgeShort
  ])

  const localPortText = offline ? '--' : isMacDesktop && status?.state === 'RUNNING'
    ? Number.isInteger(status.mixedPort) && status.mixedPort >= 1024 && status.mixedPort <= 65535
      ? `:${status.mixedPort}` : '--'
    : `:${settings?.mixedPort || defaultMixedPort}`
  const preview = macEdition === 'release' && caps.systemProxy && status?.state === 'STOPPED' && !warning && !networkAction
    ? t('点击连接启用系统代理', '按下連線啟用系統代理', 'Connect starts System Proxy') : ''
  const intakeSummary = offline ? unknownMode : warning ? warning.label : preview ? preview
    : macEdition === 'release' && !isRunning ? statusText
    : (caps.systemProxy || caps.tun || caps.winBridge) && activeIntakeLabels.length > 0
      ? activeIntakeLabels.join(' + ')
      : t('仅本地', '僅本機', 'Local') + ' ' + localPortText

  const qMeta = qualityMeta(egressIp?.quality)
  const typeLabel = ipTypeText(egressIp?.ipType)
  const orgSummary = egressIp ? (egressIp.org || egressIp.asn || '') : ''
  const locationText = egressIp
    ? [egressIp.country || egressIp.countryCode, egressIp.city]
        .filter((v, i, arr) => Boolean(v) && (i === 0 || v?.toLowerCase() !== arr[0]?.toLowerCase()))
        .join(', ')
    : ''

  const openLocalProxyDialog = () => {
    setProxyPortInput(String(settings?.mixedPort || defaultMixedPort))
    setProxyAllowLan(Boolean(settings?.allowLan))
    setProxySaveError(null)
    setLocalProxyOpen(true)
  }

  const handleSelectStyle = (next: DesktopDashboardStyle) => {
    setDashboardStyle(next)
    saveDesktopDashboardStyle(next)
  }

  const tiles: DesktopIntakeItem[] = [
    {
      id: 'sys_proxy',
      glyph: 'LocalProxy',
      title: strings.systemProxy,
      ...proxyTile,
      checked: proxyEnabled && !warning,
      action: warning && (recovery || proxyRequested) ? (
        <PrismPillButton size="sm" disabled={modeBlocked}
          onClick={() => void handleToggleSysProxy(false)}>
          {warning.retry || strings.tapToDisconnect}
        </PrismPillButton>
      ) : undefined,
      disabled: modeBlocked || recovery,
      onLabelClick: !recovery && proxyNeedsService ? () => openTunPrompt('systemProxy') : undefined,
      onChange: (v) => void handleToggleSysProxy(v)
    },
    ...(isWindows
      ? [
          {
            id: 'win_bridge',
            glyph: 'Apps' as const,
            title: strings.winBridgeShort,
            active: winBridgeActuallyActive,
            armed: !isRunning && !winBridgeDegraded && Boolean(settings?.winBridgeEnabled),
            checked: isRunning ? Boolean(settings?.winBridgeEnabled) : false,
            statusTone: (winBridgeRuntimeState === 'FAILED'
              ? 'danger'
              : winBridgeRuntimeState === 'WAITING_NETWORK' || winBridgeRuntimeState === 'RECOVERING'
                ? 'warning'
                : 'normal') as 'normal' | 'warning' | 'danger',
            badge: winBridgeStatusTag
              ? winBridgeStatusTag
              : winBridgeTotal > 0
                ? `${strings.outboundProxy} ${winBridgeTotal}`
                : !isRunning && settings?.winBridgeEnabled
                  ? strings.winBridgeStandbyTag
                  : undefined,
            badgeColor:
              winBridgeRuntimeState === 'FAILED'
                ? 'var(--hb-red)'
                : winBridgeRuntimeState === 'WAITING_NETWORK' || winBridgeRuntimeState === 'RECOVERING'
                  ? 'var(--hb-amber)'
                  : winBridgeActuallyActive
                    ? 'var(--hb-primary)'
                    : undefined,
            onLabelClick: () => openSubPage('win_bridge'),
            onChange: (v: boolean) => void handleToggleWinBridge(v)
          }
        ]
      : []),
    {
      id: 'tun',
      glyph: 'Bolt',
      title: strings.tunMode,
      active: tunActive,
      armed: !isRunning && tunEnabled,
      checked: tunEnabled,
      disabled: modeBlocked || recovery || (isMacDesktop && !caps.systemProxy && !tunEnabled),
      statusTone: tunNotice && isRunning && tunRequested ? 'warning' : undefined,
      badge: isMacDesktop ? tunNotice || (tunActive ? tunPerAppBadge : undefined)
        : needsAuth ? strings.tunNeedAuthTag
          : tunPerAppBadge || (!isRunning && tunEnabled ? strings.winBridgeStandbyTag : undefined),
      badgeColor: needsAuth || (tunNotice && isRunning && tunRequested) ? 'var(--hb-amber)'
        : tunActive ? 'var(--hb-primary)' : undefined,
      onLabelClick: isMacDesktop && !recovery && needsAuth ? () => openTunPrompt('tun')
        : caps.perApp && !recovery ? () => openSubPage('app_proxy') : undefined,
      onChange: (v) => void handleToggleTun(v)
    }
  ]

  const intakeItems = tiles.filter(item =>
    item.id === 'sys_proxy' ? caps.systemProxy : item.id === 'tun' ? caps.tun : caps.winBridge)
  // A missing snapshot tells us nothing about the last active network mode.
  const localPortPanel = offline ? (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <span role="status" className="text-[13px]">{offlineLabel}</span>
      <div className="flex flex-wrap gap-1.5">
        <PrismPillButton size="sm" variant="ghost" onClick={() => openSubPage('logs')}>{strings.navLogs}</PrismPillButton>
        <PrismPillButton size="sm" variant="primary" onClick={toggle}>
          {t('重连内核', '重新連接核心', 'Retry core')}
        </PrismPillButton>
      </div>
    </div>
  ) : isMacDesktop && !caps.systemProxy && !caps.tun
    ? <MacLocalPortPanel onEdit={openLocalProxyDialog} showLegacyNotice={macEdition === 'lab'} />
    : undefined

  const sharedStyleProps = {
    compactMac,
    strings,
    isDark,
    isEnglish,
    settings,
    stats,
    history,
    isRunning,
    isStopping,
    isTransitioning: power.disabled,
    cancelLabel,
    isDirectMode,
    isPolicyMode,
    dotColor,
    statusText,
    proxyWarning: warning,
    elapsedMs,
    intakeSummary: !isMacDesktop && isDirectMode ? strings.modeDirect : intakeSummary,
    preview,
    egressPlaceholder,
    localPortText,
    intakeItems,
    localPortPanel,
    selectedProfile,
    activePolicyGroup: activeEgressGroup || primaryPolicy,
    policyModels,
    testingIds,
    testingGroupTags,
    egressIp,
    egressLoading,
    lastDirectCountryCode,
    ipRevealed,
    detailsExpanded,
    typeLabel,
    qMeta,
    orgSummary,
    locationText,
    onToggleCore: toggle,
    onSelectOutboundMode: (mode: OutboundMode) => void updateSettings({ outboundMode: mode }, true),
    onOpenProxies: () => {
      if (activeGroupId > 0) setViewingGroupId(activeGroupId)
      setTab('proxies')
    },
    onOpenPolicyGroup: (tag: string) => {
      setFocusedPolicyGroupTag(tag)
      setTab('proxies')
    },
    onSwitchPolicyGroup: (tag: string) => setEgressTargetGroupTag(tag),
    onTestSelected: () => {
      const grp = activeEgressGroup || primaryPolicy
      if (isPolicyMode && grp) {
        if (isRunning) void testPolicyGroup(grp.tag)
      } else if (selectedProfile) {
        void testProfiles([selectedProfile.id])
      }
    },
    onToggleIpReveal: () => setIpRevealed((v) => !v),
    onToggleDetailsExpanded: () => setDetailsExpanded((v) => !v),
    onRefreshEgressIp: refreshEgress,
    onCopyIp: (ip: string) => {
      void window.hacbox.writeClipboard(ip).then(() => toast(strings.copied, 'success'))
    },
    onOpenTrafficStats: () => openSubPage('traffic_stats'),
    onOpenConnections: () => openSubPage('connections'),
    onOpenLocalProxy: openLocalProxyDialog
  }

  return (
    <PrismPageShell
      title={strings.navDashboard}
      actions={
        <div className="flex items-center gap-2">
          <PrismTopIconButton
            glyph="Layout"
            title={strings.dashboardStyleTitle}
            onClick={() => setStylePickerOpen(true)}
          />
          <PrismTopIconButton glyph="Help" title={strings.usageGuideTip} onClick={openGuide} />
          <PrismTopIconButton
            glyph="Settings"
            title={strings.navSettings}
            onClick={() => openSubPage('settings')}
          />
        </div>
      }
    >
      <div className={compactMac ? 'space-y-3' : 'space-y-4'}>
        {warning && (!recovery || dismissedRecovery !== recoveryKey) && (
          <div role="alert" className="flex items-center justify-between gap-3 rounded-[20px] pl-4 pr-2.5 py-2.5 text-[13px] leading-relaxed"
            style={{ backgroundColor: 'rgba(245, 158, 11, 0.14)', color: 'color-mix(in srgb, var(--hb-amber) 45%, var(--hb-text))' }}>
            <div className="flex-1 min-w-0">
              <div className="font-medium">{warning.local}</div>
              <span>{recovery ? macNetworkError(recoveryError, settings?.language) : warning.label}</span>
            </div>
            {warning.retry && <PrismPillButton size="sm" disabled={power.disabled} onClick={toggle}>{cancelLabel || warning.retry}</PrismPillButton>}
            {recovery && <button type="button" aria-label={recoveryLabel} title={recoveryLabel}
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full hover:bg-black/5 dark:hover:bg-white/10 focus-visible:outline-2 cursor-pointer"
              onClick={() => dismissRecovery(recoveryKey)}>
              <HacIcon glyph="Close" size={16} />
            </button>}
          </div>
        )}
        {status?.lastError && !(isMacDesktop && status.lastError === 'mac_start_cancelled') &&
          (activationError || (!restoreFailed && !(recovery && status.lastError.includes(recoveryError)))) && (
          <div
            className="rounded-[20px] px-4 py-3 text-[13px] font-medium"
            style={{ backgroundColor: 'rgba(255, 59, 48, 0.12)', color: 'var(--hb-red)' }}
          >
            {macNetworkError(activationError || status.lastError, settings?.language)}
          </div>
        )}
        {isWindows &&
          (winBridgeRuntimeState === 'WAITING_NETWORK' || winBridgeRuntimeState === 'FAILED') && (
            <div
              className="rounded-[20px] px-4 py-3 text-[12.5px] font-medium"
              style={{
                backgroundColor:
                  winBridgeRuntimeState === 'FAILED'
                    ? 'rgba(255, 59, 48, 0.12)'
                    : 'rgba(245, 158, 11, 0.14)',
                color: winBridgeRuntimeState === 'FAILED' ? 'var(--hb-red)' : 'var(--hb-amber)'
              }}
            >
              <div>
                {winBridgeRuntimeState === 'FAILED'
                  ? strings.winBridgeFailedHint
                  : strings.winBridgeWaitingHint}
              </div>
              {status?.winBridgeMessage && (
                <div className="mt-1 text-[11px] opacity-85 hb-mono break-all">
                  {status.winBridgeMessage}
                </div>
              )}
            </div>
          )}

        {dashboardStyle === 'LANDMARK' && <DesktopLandmarkBody {...sharedStyleProps} />}
        {dashboardStyle === 'FOCUS' && <DesktopFocusBody {...sharedStyleProps} />}
        {dashboardStyle === 'COMPACT' && <DesktopCompactBody {...sharedStyleProps} />}

        {dashboardStyle === 'CLASSIC' && (
          <>
        {/* Top Row: Adaptive 7:5 Bento -> 1-col stack on compact windows */}
        <PrismMasonryColumns
          breakpoint={740}
          gap={compactMac ? 12 : 16}
          leftWeight="7fr"
          rightWeight="5fr"
          left={
            <PrismCard
              className={`flex flex-col justify-between h-full ${compactMac ? 'gap-2.5' : 'gap-4'}`}
              padding={compactMac ? 'px-4 py-3.5' : undefined} radius={compactMac ? 22 : 28}
            >
            {/* Top Status Row + Orbiting Comet Capsule Power Switch */}
            <div className="flex items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <PulsingStatusDot active={isRunning && !warning} color={dotColor} />
                  <h2 className="text-[19px] font-semibold tracking-tight">{statusText}</h2>
                </div>
                <div className="mt-1.5 pl-6 flex items-center gap-2 min-w-0">
                  {macEdition === 'release' ? (
                    <TinyTagPill text={warning ? warning.label : preview || (offline ? unknownMode : modeLabel)} />
                  ) : isDirectMode ? (
                    <TinyTagPill text={modeLabel} />
                  ) : isRunning ? (
                    <TinyTagPill text={intakeSummary} />
                  ) : activeIntakeLabels.length > 0 ? (
                    <TinyTagPill text={intakeSummary} />
                  ) : (
                    <TinyTagPill text={modeLabel} />
                  )}
                  {isRunning && (
                    <span className="text-[11.5px] hb-mono tabular-nums" style={{ color: 'var(--hb-text-muted)' }}>
                      {formatDuration(elapsedMs)}
                    </span>
                  )}
                </div>
              </div>

              {warning ? (
                <PrismPillButton glyph="Stop" onClick={toggle} disabled={power.disabled}>
                  {cancelLabel || warning.retry || strings.dashboardActionDisconnect}
                </PrismPillButton>
              ) : <HeroPowerCapsule
                isRunning={power.cancel || (isRunning && !power.disabled)}
                isTransitioning={power.disabled}
                title={cancelLabel || statusText}
                onClick={toggle}
              />}
            </div>

            {/* Seamless Egress IP Zone (zero boxy gray wrapper — faithful to DashboardHeroCard.kt) */}
            <div className="pt-1">
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-3 min-w-0 flex-1">
                  <CountryFlagSvg countryCode={egressIp?.countryCode} width={36} height={24} />

                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <PrismTooltip content={egressIp ? strings.egressFullIpLabel : strings.refresh}>
                        <button
                          type="button"
                          onClick={() => {
                            if (egressIp) setIpRevealed((v) => !v)
                            else refreshEgress()
                          }}
                          className="text-left cursor-pointer hover:opacity-80 transition-opacity truncate max-w-full"
                        >
                          <span
                            className={egressIp ? 'hb-mono text-[15.5px] font-bold' : 'text-[13px]'}
                            style={{ color: egressIp ? 'var(--hb-text)' : 'var(--hb-text-muted)' }}
                          >
                            {egressIp
                              ? ipRevealed
                                ? egressIp.ip
                                : maskIp(egressIp.ip)
                              : egressLoading
                                ? strings.egressDetecting
                                : egressPlaceholder}
                          </span>
                        </button>
                      </PrismTooltip>

                      {egressIp && (
                        <TinyTagPill
                          text={egressIp.isDirect ? strings.egressDirect : strings.egressProxy}
                          accentColor={egressIp.isDirect ? undefined : 'var(--hb-primary)'}
                        />
                      )}
                    </div>

                    {(typeLabel || qMeta) && (
                      <div className="flex flex-wrap items-center gap-1.5 mt-1.5">
                        {typeLabel && <TinyTagPill text={typeLabel} />}
                        {qMeta && <TinyTagPill text={qMeta.text} accentColor={qMeta.color} />}
                      </div>
                    )}
                  </div>
                </div>

                <PrismTooltip content={strings.refresh}>
                  <button
                    type="button"
                    disabled={egressLoading}
                    aria-label={strings.refresh}
                    onClick={refreshEgress}
                    className="h-7 w-7 rounded-full flex items-center justify-center shrink-0 hb-interactive hover:opacity-85 active:scale-90 cursor-pointer"
                    style={{ backgroundColor: 'var(--hb-block)' }}
                  >
                    <HacIcon
                      glyph="Sync"
                      size={14}
                      color="var(--hb-text-muted)"
                      className={egressLoading ? 'animate-spin' : ''}
                    />
                  </button>
                </PrismTooltip>
              </div>

              {/* Dedicated full-width Organization row (click to expand untruncated ASN/Region/Full IP) */}
              {egressIp && orgSummary && (
                <div className="mt-3">
                  <button
                    type="button"
                    onClick={() => setDetailsExpanded((v) => !v)}
                    className="w-full flex items-center justify-between gap-2 py-1 rounded-lg text-left cursor-pointer hover:opacity-85 transition-opacity"
                  >
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="text-[11px] font-medium shrink-0" style={{ color: 'var(--hb-text-faint)' }}>
                        {strings.orgLabel}
                      </span>
                      <span className="text-[12.5px] font-medium truncate">{orgSummary}</span>
                    </div>
                    <HacIcon
                      glyph="ChevronDown"
                      size={13}
                      color="var(--hb-text-faint)"
                      style={{
                        transform: detailsExpanded ? 'rotate(180deg)' : 'rotate(0deg)',
                        transition: 'transform 180ms ease'
                      }}
                    />
                  </button>

                  {detailsExpanded && (
                    <div className="mt-2 pt-2.5 space-y-1.5 text-[12px]" style={{ borderTop: '1px solid var(--hb-divider)' }}>
                      <DetailLine label={strings.orgLabel} value={egressIp.org || '--'} />
                      {egressIp.asn && <DetailLine label="ASN" value={egressIp.asn} mono />}
                      {locationText && <DetailLine label={strings.egressLocationLabel} value={locationText} />}
                      <div className="flex items-center justify-between gap-2">
                        <DetailLine label={strings.egressFullIpLabel} value={egressIp.ip} mono />
                        <PrismTooltip content={strings.copyIp}>
                          <button
                            type="button"
                            aria-label={strings.copyIp}
                            onClick={async () => {
                              await window.hacbox.writeClipboard(egressIp.ip)
                              toast(strings.copied, 'success')
                            }}
                            className="h-6 w-6 rounded-full flex items-center justify-center shrink-0 cursor-pointer hover:opacity-80"
                            style={{ backgroundColor: 'var(--hb-block)' }}
                          >
                            <HacIcon glyph="Copy" size={12} color="var(--hb-text-muted)" />
                          </button>
                        </PrismTooltip>
                      </div>
                      {egressIp.source && <DetailLine label={strings.egressSourceLabel} value={egressIp.source} mono />}
                    </div>
                  )}
                </div>
              )}
            </div>
          </PrismCard>
          }
          right={
            <PrismCard
              className={`flex flex-col justify-between h-full ${compactMac ? 'gap-2.5' : 'gap-4'}`}
              padding={compactMac ? 'px-4 py-3.5' : undefined} radius={compactMac ? 22 : 28}
            >
              <div>
                <SectionHeader glyph="Tune" title={strings.outboundMode} className="mb-3" />
                <PrismSegmentedControl
                  fullWidth
                  value={settings?.outboundMode || 'RULE'}
                  options={[
                    { value: 'RULE', label: strings.modeRule },
                    { value: 'GLOBAL', label: strings.modeGlobal },
                    { value: 'DIRECT', label: strings.modeDirect }
                  ]}
                  onChange={(v) => void updateSettings({ outboundMode: v as OutboundMode }, true)}
                />
              </div>

              {!isDirectMode ? (
                isPolicyMode && (activeEgressGroup || primaryPolicy) ? (
                  (() => {
                    const shownGroup = activeEgressGroup || primaryPolicy!
                    const canSwitch = policyModels.length > 1
                    const groupRowContent = (
                      <div className="flex items-center gap-3 min-w-0 flex-1 text-left">
                        <div
                          className="h-9 w-9 rounded-[11px] flex items-center justify-center shrink-0"
                          style={{ backgroundColor: 'rgba(var(--hb-primary-rgb), 0.11)' }}
                        >
                          <HacIcon glyph="Route" size={18} color="var(--hb-primary)" />
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1 min-w-0">
                            <span className="text-[14px] font-semibold truncate">{shownGroup.displayName}</span>
                            {canSwitch && (
                              <HacIcon glyph="ChevronDown" size={12} color="var(--hb-text-muted)" className="shrink-0" />
                            )}
                          </div>
                          <div className="flex items-center gap-1.5 mt-0.5 min-w-0">
                            <span
                              className="h-1.5 w-1.5 rounded-full shrink-0"
                              style={{ backgroundColor: shownGroup.dotColor }}
                            />
                            <span className="text-[11px] truncate" style={{ color: 'var(--hb-text-muted)' }}>
                              {shownGroup.resolvedName}
                            </span>
                          </div>
                        </div>
                      </div>
                    )
                    return (
                      <div className="pt-1 flex items-center justify-between gap-2">
                        {canSwitch ? (
                          <div className="min-w-0 flex-1">
                            <PrismPopoverMenu
                              trigger={
                                <button
                                  type="button"
                                  className="w-full flex items-center cursor-pointer hover:opacity-85 transition-opacity"
                                >
                                  {groupRowContent}
                                </button>
                              }
                              actions={policyModels.map((m) => ({
                                label: m.displayName,
                                glyph: m.tag === shownGroup.tag ? 'Check' : undefined,
                                onClick: () => setEgressTargetGroupTag(m.tag)
                              }))}
                            />
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => {
                              setFocusedPolicyGroupTag(shownGroup.tag)
                              setTab('proxies')
                            }}
                            className="min-w-0 flex-1 flex items-center cursor-pointer hover:opacity-85 transition-opacity"
                          >
                            {groupRowContent}
                          </button>
                        )}
                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            type="button"
                            onClick={() => {
                              if (isRunning) void testPolicyGroup(shownGroup.tag)
                            }}
                            className="px-1.5 py-1 rounded-[8px] cursor-pointer hover:opacity-80"
                          >
                            <span
                              className="text-[11.5px] hb-mono font-medium whitespace-nowrap"
                              style={{
                                color: testingGroupTags[shownGroup.tag]
                                  ? 'var(--hb-text-faint)'
                                  : shownGroup.resolvedLatencyMs > 0
                                    ? shownGroup.resolvedLatencyMs < 350
                                      ? 'var(--hb-green)'
                                      : shownGroup.resolvedLatencyMs < 800
                                        ? 'var(--hb-amber)'
                                        : 'var(--hb-red)'
                                    : 'var(--hb-text-faint)'
                              }}
                            >
                              {testingGroupTags[shownGroup.tag]
                                ? '…'
                                : shownGroup.resolvedLatencyMs > 0
                                  ? `${shownGroup.resolvedLatencyMs}ms`
                                  : shownGroup.resolvedLatencyMs === 0
                                    ? strings.timeout
                                    : '--'}
                            </span>
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setFocusedPolicyGroupTag(shownGroup.tag)
                              setTab('proxies')
                            }}
                            className="h-7 w-7 rounded-full flex items-center justify-center cursor-pointer hover:bg-black/[0.05] dark:hover:bg-white/[0.08]"
                            aria-label={strings.navProxies}
                          >
                            <HacIcon glyph="ChevronRight" size={14} color="var(--hb-text-faint)" />
                          </button>
                        </div>
                      </div>
                    )
                  })()
                ) : (
                  <div
                    onClick={() => {
                      if (activeGroupId > 0) {
                        setViewingGroupId(activeGroupId)
                      }
                      setTab('proxies')
                    }}
                    className="pt-1 flex items-center justify-between gap-2 cursor-pointer hover:opacity-85 transition-opacity"
                  >
                    {!isPolicyMode && selectedProfile ? (
                      <>
                        <div className="flex items-center gap-3 min-w-0 flex-1">
                          <div
                            className="h-9 w-9 rounded-[11px] flex items-center justify-center shrink-0"
                            style={{ backgroundColor: 'rgba(var(--hb-primary-rgb), 0.11)' }}
                          >
                            <HacIcon glyph="Proxies" size={18} color="var(--hb-primary)" />
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="text-[14px] font-semibold truncate">{selectedProfile.name}</div>
                            <div className="flex items-center gap-1.5 mt-0.5 min-w-0">
                              <span
                                className="px-1.5 py-[1px] rounded-[5px] text-[10px] font-semibold hb-mono shrink-0"
                                style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
                              >
                                {selectedProfile.protocol === 'CHAIN'
                                  ? 'CHAIN'
                                  : protocolShortTag(selectedProfile.protocol)}
                              </span>
                              <span className="text-[11px] hb-mono truncate" style={{ color: 'var(--hb-text-muted)' }}>
                                {selectedProfile.protocol === 'CHAIN'
                                  ? isEnglish
                                    ? `${(selectedProfile.config.chainHops || []).length} hops`
                                    : `${(selectedProfile.config.chainHops || []).length} 跳`
                                  : `${selectedProfile.config.server}:${selectedProfile.config.serverPort}`}
                              </span>
                            </div>
                          </div>
                        </div>
                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation()
                              void testProfiles([selectedProfile.id])
                            }}
                            className="px-1.5 py-1 rounded-[8px] cursor-pointer hover:opacity-80"
                          >
                            <span
                              className="text-[11.5px] hb-mono font-medium whitespace-nowrap"
                              style={{
                                color: testingIds[selectedProfile.id]
                                  ? 'var(--hb-text-faint)'
                                  : selectedProfile.latencyMs > 0
                                    ? selectedProfile.latencyMs < 350
                                      ? 'var(--hb-green)'
                                      : selectedProfile.latencyMs < 800
                                        ? 'var(--hb-amber)'
                                        : 'var(--hb-red)'
                                    : 'var(--hb-text-faint)'
                              }}
                            >
                              {testingIds[selectedProfile.id]
                                ? '…'
                                : selectedProfile.latencyMs > 0
                                  ? `${selectedProfile.latencyMs}ms`
                                  : selectedProfile.latencyMs === 0
                                    ? strings.timeout
                                    : '--'}
                            </span>
                          </button>
                          <HacIcon glyph="ChevronRight" size={14} color="var(--hb-text-faint)" />
                        </div>
                      </>
                    ) : (
                      <div className="flex items-center justify-between w-full gap-2">
                        <div className="flex items-center gap-3 min-w-0">
                          <div
                            className="h-9 w-9 rounded-[11px] flex items-center justify-center shrink-0"
                            style={{ backgroundColor: 'var(--hb-block)' }}
                          >
                            <HacIcon glyph="Proxies" size={17} color="var(--hb-text-muted)" />
                          </div>
                          <span className="text-[13px] truncate" style={{ color: 'var(--hb-text-muted)' }}>
                            {strings.noNodeSelectedHint}
                          </span>
                        </div>
                        <HacIcon glyph="ChevronRight" size={14} color="var(--hb-text-faint)" />
                      </div>
                    )}
                  </div>
                )
              ) : (
                <div
                  className="pt-1 flex items-center gap-2.5 text-[12.5px]"
                  style={{ color: 'var(--hb-text-muted)' }}
                >
                  <HacIcon glyph="Route" size={15} color="var(--hb-text-faint)" />
                  <span className="truncate">{strings.directModeActiveHint}</span>
                </div>
              )}
            </PrismCard>
          }
        />

        {localPortPanel ? <PrismCard>{localPortPanel}</PrismCard> : (
          <PrismFluidGrid minItemWidth={205} maxCols={isWindows ? 3 : 2} gap={14}>
            {intakeItems.map(item => (
              <IntakeSwitchTile
                key={item.id}
                {...item}
                switchChecked={(isMacDesktop || isRunning) && item.checked}
              />
            ))}
          </PrismFluidGrid>
        )}

        {/* Network Speed Waveform Card */}
        <PrismCard radius={compactMac ? 22 : 26} padding={compactMac ? 'p-4' : undefined}>
          <SectionHeader
            glyph="Speed"
            title={strings.networkSpeed}
            className="mb-2.5"
            trailing={
              <div className="flex items-center gap-4 text-[12px] hb-mono">
                <span className="flex items-center gap-1" style={{ color: 'var(--hb-text)' }}>
                  <HacIcon glyph="ArrowUp" size={13} color="var(--hb-text-muted)" />
                  {formatSpeed(stats.uplinkRate)}
                </span>
                <span className="flex items-center gap-1 font-semibold" style={{ color: 'var(--hb-text)' }}>
                  <HacIcon glyph="ArrowDown" size={13} color="var(--hb-primary)" />
                  {formatSpeed(stats.downlinkRate)}
                </span>
              </div>
            }
          />
          <TrafficChart history={history} height={compactMac ? 80 : 124} />
        </PrismCard>

        {/* Adaptive 2 -> 4-column Telemetry Tiles (quiet 2-level typography, zero small-text clutter) */}
        <PrismFluidGrid minItemWidth={185} maxCols={compactMac ? 2 : 4} gap={compactMac ? 10 : 14}>
          <MetricTile
            glyph="Traffic"
            title={strings.sessionTraffic}
            primary={formatBytes(stats.downlinkTotal + stats.uplinkTotal)}
            onClick={() => openSubPage('traffic_stats')}
          />
          <MetricTile
            glyph="Connections"
            title={strings.activeConnections}
            primary={`${stats.activeConnections}`}
            onClick={() => openSubPage('connections')}
          />
          <MetricTile
            glyph="Memory"
            title={strings.coreMemory}
            primary={stats.memoryBytes > 0 ? formatBytes(stats.memoryBytes) : '--'}
          />
          <MetricTile
            glyph="LocalProxy"
            title={strings.localProxy}
            primary={localPortText}
            inlineTag={settings?.allowLan ? 'LAN' : undefined}
            onClick={openLocalProxyDialog}
          />
        </PrismFluidGrid>
          </>
        )}
      </div>

      <DesktopStylePickerDialog
        open={stylePickerOpen}
        currentStyle={dashboardStyle}
        isDark={isDark}
        strings={strings}
        onSelect={handleSelectStyle}
        onClose={() => setStylePickerOpen(false)}
      />

      {/* Quick Local Proxy Settings Dialog */}
      {macEdition !== undefined ? (
        localProxyOpen && <MacPortDialog onClose={() => setLocalProxyOpen(false)} />
      ) : (
        <PrismDialog
          open={localProxyOpen}
          title={strings.localProxyDialogTitle}
          onClose={() => {
            if (!proxySaving) setLocalProxyOpen(false)
          }}
          widthClass="max-w-md"
        >
          {(() => {
            const trimmed = proxyPortInput.trim()
            const parsedPort = /^\d+$/.test(trimmed) ? Number(trimmed) : Number.NaN
            const validPort = Number.isInteger(parsedPort) && parsedPort >= 1024 && parsedPort <= 65535
            const api = settings?.externalController
            const hasControllerConflict =
              validPort &&
              Boolean(
                (api?.enabled && parsedPort === api.port) || (api?.native?.enabled && parsedPort === api.native.port)
              )
            const inlineError = !validPort
              ? strings.controllerPortError
              : hasControllerConflict
                ? strings.controllerConflict
                : proxySaveError
            const displayPort = validPort ? parsedPort : settings?.mixedPort || defaultMixedPort
            const copyUrl = async (url: string) => {
              await window.hacbox.writeClipboard(url)
              toast(strings.copied, 'success')
            }

            return (
              <form
                className="space-y-4"
                onSubmit={async (e) => {
                  e.preventDefault()
                  if (!validPort || hasControllerConflict || proxySaving) return
                  setProxySaving(true)
                  setProxySaveError(null)
                  const res = await updateSettings({ mixedPort: parsedPort, allowLan: proxyAllowLan }, true)
                  setProxySaving(false)
                  if (res.ok) {
                    setLocalProxyOpen(false)
                    toast(strings.localProxySaved, 'success')
                  } else {
                    setProxySaveError(res.error || strings.controllerBusy)
                  }
                }}
              >
                <PrismTextField
                  label={strings.mixedPortLabel}
                  value={proxyPortInput}
                  mono
                  type="number"
                  placeholder={String(defaultMixedPort)}
                  onChange={(v) => {
                    setProxyPortInput(v)
                    setProxySaveError(null)
                  }}
                />

                <div className="rounded-[18px] overflow-hidden" style={{ backgroundColor: 'var(--hb-block)' }}>
                  <PrismSwitchRow
                    title={strings.allowLanLabel}
                    checked={proxyAllowLan}
                    onChange={(v) => {
                      setProxyAllowLan(v)
                      setProxySaveError(null)
                    }}
                  />
                  <PrismHairlineDivider startIndent={18} />
                  <button
                    type="button"
                    onClick={() => void copyUrl(`http://127.0.0.1:${displayPort}`)}
                    className="w-full px-4 py-3 flex items-center justify-between text-left cursor-pointer hover:bg-black/[0.03] dark:hover:bg-white/[0.03] transition-colors"
                  >
                    <span className="text-[13.5px]">HTTP</span>
                    <span className="flex items-center gap-1.5 text-[12.5px] hb-mono" style={{ color: 'var(--hb-text-muted)' }}>
                      127.0.0.1:{displayPort}
                      <HacIcon glyph="Copy" size={13} color="var(--hb-text-faint)" />
                    </span>
                  </button>
                  <PrismHairlineDivider startIndent={18} />
                  <button
                    type="button"
                    onClick={() => void copyUrl(`socks5://127.0.0.1:${displayPort}`)}
                    className="w-full px-4 py-3 flex items-center justify-between text-left cursor-pointer hover:bg-black/[0.03] dark:hover:bg-white/[0.03] transition-colors"
                  >
                    <span className="text-[13.5px]">SOCKS5</span>
                    <span className="flex items-center gap-1.5 text-[12.5px] hb-mono" style={{ color: 'var(--hb-text-muted)' }}>
                      127.0.0.1:{displayPort}
                      <HacIcon glyph="Copy" size={13} color="var(--hb-text-faint)" />
                    </span>
                  </button>
                </div>

                {inlineError && (
                  <div role="alert" className="text-[12.5px] pl-1" style={{ color: 'var(--hb-red)' }}>
                    {inlineError}
                  </div>
                )}

                <div className="flex justify-end gap-2 pt-1">
                  <PrismPillButton
                    variant="ghost"
                    disabled={proxySaving}
                    onClick={() => setLocalProxyOpen(false)}
                  >
                    {strings.cancel}
                  </PrismPillButton>
                  <PrismPillButton
                    type="submit"
                    variant="primary"
                    disabled={!validPort || hasControllerConflict || proxySaving}
                  >
                    {strings.save}
                  </PrismPillButton>
                </div>
              </form>
            )
          })()}
        </PrismDialog>
      )}
    </PrismPageShell>
  )
}

const DetailLine: React.FC<{ label: string; value: string; mono?: boolean }> = ({ label, value, mono }) => (
  <div className="flex items-baseline gap-3 min-w-0">
    <span className="text-[11px] shrink-0 w-12" style={{ color: 'var(--hb-text-faint)' }}>
      {label}
    </span>
    <span className={`text-[12px] break-all hb-select-text ${mono ? 'hb-mono' : ''}`}>{value}</span>
  </div>
)

const IntakeSwitchTile: React.FC<{
  glyph: DesktopIntakeItem['glyph']
  title: string
  tonal?: boolean
  active: boolean
  switchChecked?: boolean
  action?: React.ReactNode
  disabled?: boolean
  statusTone?: 'normal' | 'warning' | 'danger'
  armed?: boolean
  badge?: string
  badgeColor?: string
  onLabelClick?: () => void
  onChange: (next: boolean) => void
}> = ({ glyph, title, tonal = false, active, switchChecked, action, disabled, statusTone = 'normal', armed, badge, badgeColor, onLabelClick, onChange }) => {
  const iconBg =
    statusTone === 'danger'
      ? 'rgba(255, 59, 48, 0.14)'
      : statusTone === 'warning'
        ? 'rgba(245, 158, 11, 0.16)'
        : active
          ? 'rgba(var(--hb-primary-rgb), 0.13)'
          : tonal
            ? 'var(--hb-card)'
            : 'var(--hb-block)'
  const iconColor =
    statusTone === 'danger'
      ? 'var(--hb-red)'
      : statusTone === 'warning'
        ? 'var(--hb-amber)'
        : active
          ? 'var(--hb-primary)'
          : 'var(--hb-text-muted)'
  const Label = onLabelClick ? 'button' : 'div'
  const inner = (
    <div className={`flex items-center justify-between gap-2.5 ${action ? 'flex-wrap' : ''}`} style={{ opacity: !active && armed ? 0.78 : 1 }}>
      <Label
        type={onLabelClick ? 'button' : undefined}
        onClick={onLabelClick}
        className={`flex items-center gap-2.5 min-w-0 flex-1 text-left rounded-lg focus-visible:outline-2 ${
          onLabelClick ? 'cursor-pointer hover:opacity-80 transition-opacity' : ''
        }`}
      >
        <span
          className="h-8 w-8 rounded-[10px] flex items-center justify-center shrink-0 transition-colors"
          style={{
            backgroundColor: iconBg,
            color: iconColor
          }}
        >
          <HacIcon glyph={glyph} size={16} />
        </span>
        <span className={action ? 'flex flex-col items-start gap-1' : 'contents'}>
          <span className="text-[13.5px] font-semibold truncate">{title}</span>
          {badge && <TinyTagPill text={badge} accentColor={badgeColor} />}
        </span>
        {onLabelClick && <HacIcon glyph="ChevronRight" size={12} color="var(--hb-text-faint)" className="shrink-0" />}
      </Label>
      {action ?? <PrismSwitch label={title} checked={switchChecked ?? active} disabled={disabled} onChange={onChange} />}
    </div>
  )
  if (tonal) {
    return (
      <div className="px-3.5 py-2.5 rounded-[18px]" style={{ backgroundColor: 'var(--hb-block)' }}>
        {inner}
      </div>
    )
  }
  return (
    <PrismCard padding="px-4 py-3" radius={22}>
      {inner}
    </PrismCard>
  )
}

const MetricTile: React.FC<{
  glyph: 'Traffic' | 'Connections' | 'Memory' | 'LocalProxy'
  title: string
  primary: string
  inlineTag?: string
  onClick?: () => void
}> = ({ glyph, title, primary, inlineTag, onClick }) => (
  <PrismCard padding="px-4 py-3.5" radius={22} onClick={onClick}>
    <div className="flex items-center justify-between gap-2">
      <div className="flex items-center gap-1.5 min-w-0">
        <HacIcon glyph={glyph} size={15} color="var(--hb-text-muted)" />
        <span className="text-[12px] font-medium truncate" style={{ color: 'var(--hb-text-muted)' }}>
          {title}
        </span>
      </div>
      {onClick && <HacIcon glyph="ChevronRight" size={12} color="var(--hb-text-faint)" className="shrink-0" />}
    </div>
    <div className="mt-2.5 flex items-center gap-1.5 min-w-0">
      <span className="text-[20px] font-semibold hb-mono truncate">{primary}</span>
      {inlineTag && <TinyTagPill text={inlineTag} accentColor="var(--hb-primary)" />}
    </div>
  </PrismCard>
)
