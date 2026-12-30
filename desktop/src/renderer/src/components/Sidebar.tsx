import bariumIcon from '@/assets/barium.png'
import labIcon from '@/assets/barium-lab.png'
import radiumIcon from '@/assets/radium.png'
import { appName, isMacDesktop, isMacLab, isRadium, macEdition } from '@/utils/identity'
import { macActiveModes, macPowerState, macProxyWarning, macText } from '@/utils/macAccess'
import React from 'react'
import { resolveStrings } from '@/i18n/strings'
import { HacBoxAppIcon, HacIcon, type HacGlyph } from '@/prism/HacIcon'
import { usePrismViewport } from '@/prism/PrismLayout'
import { PrismTooltip, PulsingStatusDot } from '@/prism/PrismKit'
import { useAppStore, type TopTab } from '@/store/useAppStore'
import { useDashboardRoute } from '@/components/useDashboardRoute'
import { formatSpeed } from '@/utils/format'
import { desktopNetwork, resolveWinBridgeRuntimeState, type AppSettings, type CoreStatus } from '@shared/types'

function SidebarNode({ settings, status }: { settings: AppSettings | null; status: CoreStatus | null }) {
  const { selectedProfile, isPolicyMode, activeEgressGroup, primaryPolicy } = useDashboardRoute(settings, status)
  const t = macText(settings?.language)
  const policy = isPolicyMode ? activeEgressGroup || primaryPolicy : null
  const direct = settings?.outboundMode === 'DIRECT'
  const live = status?.state === 'RUNNING' && !direct
  const name = policy?.resolvedName || (live && !isPolicyMode && status.activeProfileName?.trim()) ||
    selectedProfile?.name || ''
  const label = status?.selectionRecoveryPending ? t('选择待核对', '選擇待核對', 'Check selection')
    : direct && status?.state === 'RUNNING' ? t('本机直连', '本機直連', 'Direct connection')
    : name || t('未选择节点', '未選擇節點', 'No node selected')
  const title = !status?.selectionRecoveryPending && name && direct
    ? t('已选节点', '已選節點', 'Selected node') + ' · ' + name
    : policy && !status?.selectionRecoveryPending ? policy.tag + ' → ' + label : label
  return <div data-sidebar-node="" className="font-semibold truncate leading-tight text-[12.5px]" title={title}>{label}</div>
}

function primaryDestinations(strings: ReturnType<typeof resolveStrings>): { id: TopTab; label: string; glyph: HacGlyph }[] {
  return [
    { id: 'dashboard', label: strings.navDashboard, glyph: 'Dashboard' },
    { id: 'proxies', label: strings.navProxies, glyph: 'Proxies' },
    { id: 'profiles', label: strings.navProfiles, glyph: 'Profiles' },
    { id: 'tools', label: strings.navTools, glyph: 'Tools' }
  ]
}

function moveFocus(event: React.KeyboardEvent<HTMLElement>) {
  if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return
  const buttons = Array.from(event.currentTarget.querySelectorAll('button'))
  const index = buttons.indexOf(event.target as HTMLButtonElement)
  if (index < 0) return
  let next: number
  switch (event.key) {
    case 'ArrowLeft': next = (index + buttons.length - 1) % buttons.length; break
    case 'ArrowRight': next = (index + 1) % buttons.length; break
    case 'Home': next = 0; break
    case 'End': next = buttons.length - 1; break
    default: return
  }
  event.preventDefault()
  buttons[next].focus()
}

export const BottomNavigation: React.FC = () => {
  const language = useAppStore(s => s.settings?.language || 'ZH_CN')
  const current = useAppStore(s => s.subPage ? 'tools' : s.activeTab)
  const setTab = useAppStore(s => s.setTab)
  return (
    <nav className="hb-bottom-nav hb-no-drag" aria-label={macText(language)('主导航', '主導覽', 'Main navigation')}
      onKeyDown={moveFocus}>
      {primaryDestinations(resolveStrings(language)).map(({ id, label, glyph }) => (
        <button key={id} type="button" aria-label={label}
          aria-current={current === id ? 'page' : undefined} onClick={() => setTab(id)}>
          <HacIcon glyph={glyph} size={21} filled={current === id} />
          <span className="truncate max-w-full">{label}</span>
        </button>
      ))}
    </nav>
  )
}

// Keep per-second updates inside the visible footer. Disconnected sessions
// must never show the last traffic sample from a previous connection.
function SidebarRates({ running, language }: { running: boolean; language?: string }) {
  const up = useAppStore(s => running ? s.stats.uplinkRate : 0)
  const down = useAppStore(s => running ? s.stats.downlinkRate : 0)
  const t = macText(language)
  const rate = (label: string, arrow: string, n: number, accent: boolean) => {
    const value = formatSpeed(Number.isFinite(n) && n > 0 ? n : 0)
    return (
      <span className="whitespace-nowrap" title={label}
        style={{ color: !running ? 'var(--hb-text-faint)' : accent ? 'var(--hb-primary)' : 'var(--hb-text-muted)' }}>
        <span className="sr-only">{label} </span><span aria-hidden="true">{arrow} </span>{value}
      </span>
    )
  }
  const upload = rate(t('上传', '上傳', 'Upload'), '↑', up, false)
  const download = rate(t('下载', '下載', 'Download'), '↓', down, true)
  return (
    <div className="hb-mono flex justify-between items-center text-[11px] leading-[15px] tabular-nums"
      data-sidebar-rates="">
      {download}
      {upload}
    </div>
  )
}

// macOS keeps one stationary toggle beside the native window controls. Only the
// other desktop platforms cycle through the intermediate 68px icon rail.
export const Sidebar: React.FC = () => {
  const current = useAppStore((s) => s.subPage ? 'tools' : s.activeTab)
  const sidebarMode = useAppStore((s) => s.sidebarMode)
  const setTab = useAppStore((s) => s.setTab)
  const cycleSidebarMode = useAppStore((s) => s.cycleSidebarMode)
  const settings = useAppStore((s) => s.settings)
  const status = useAppStore((s) => s.status)
  const offline = useAppStore((s) => isMacDesktop && s.coreDisconnected)
  const tooltipRate = useAppStore((s) => isMacDesktop ? 0 : s.stats?.downlinkRate)
  const toggleCore = useAppStore((s) => s.toggleCore)
  const connectionEpoch = useAppStore((s) => s.connectionEpoch)
  const networkAction = useAppStore((s) => s.macNetworkAction)
  const macCommandId = useAppStore((s) => s.macCommandId)
  const platform = useAppStore((s) => s.meta?.platform)
  const { railCollapsed } = usePrismViewport()

  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const isMac = isMacDesktop || platform === 'darwin'
  const isRunning = !offline && status?.state === 'RUNNING'
  const power = macPowerState(status, networkAction)
  const isBusy = offline || power.disabled
  const warning = offline ? null : macProxyWarning(status, settings)
  const stop = isRunning || power.cancel || !!warning
  const toggle = () => void toggleCore({ status, connectionEpoch, macCommandId, settings })
  const action = power.cancel ? macText(settings?.language)('取消连接', '取消連線', 'Cancel connection')
    : warning?.retry || (stop ? strings.tapToDisconnect : strings.tapToConnect)
  // The requested port can change before a restart has actually succeeded.
  const caps = desktopNetwork(macEdition, status?.macNetwork)
  const { proxyActive, tunActive } = macActiveModes(status)
  const activeMode = caps.tun && tunActive && caps.systemProxy && proxyActive ? `${strings.systemProxy} + TUN`
    : caps.tun && tunActive ? 'TUN'
    : caps.systemProxy && proxyActive ? strings.systemProxy
      : caps.systemProxy && status?.systemProxyWaiting ? strings.winBridgeWaitingTag : ''
  const macStatus = offline ? macText(settings?.language)('内核离线', '核心離線', 'Core offline') : networkAction === 'stop' ? strings.statusDisconnecting
    : power.cancel ? strings.statusConnecting : warning ? warning.label : isRunning
    ? activeMode || (Number.isInteger(status.mixedPort) && status.mixedPort >= 1024 && status.mixedPort <= 65535
      ? `127.0.0.1:${status.mixedPort}`
      : strings.statusConnected)
    : status?.state === 'STARTING' ? strings.statusConnecting
    : status?.state === 'STOPPING' ? strings.statusDisconnecting
    : strings.statusDisconnected
  const winBridgeState = resolveWinBridgeRuntimeState(status, settings)

  const collapsed = sidebarMode === 'collapsed' || (sidebarMode === 'auto' && railCollapsed)
  const isHidden = sidebarMode === 'hidden' || (isMac && collapsed)
  const isFolded = !isMac && collapsed
  const t = macText(settings?.language)
  const toggleLabel = isHidden ? t('展开侧边栏', '展開側邊欄', 'Show sidebar') : t('收起侧边栏', '收起側邊欄', 'Hide sidebar')

  const modeText =
    settings?.outboundMode === 'GLOBAL'
      ? strings.modeGlobal
      : settings?.outboundMode === 'DIRECT'
        ? strings.modeDirect
        : strings.modeRule

  const dotColor = warning || isBusy || power.cancel ? 'var(--hb-amber)' : isRunning ? 'var(--hb-primary)' : 'var(--hb-text-faint)'
  const powerStyle = {
    backgroundColor: warning || power.cancel ? 'rgba(245, 158, 11, 0.14)' : isRunning ? 'rgba(var(--hb-primary-rgb), 0.14)' : 'var(--hb-primary)',
    color: stop ? dotColor : 'var(--hb-on-primary)'
  }

  const sidebar = (
    <aside
      id="app-sidebar"
      aria-hidden={isHidden}
      inert={isHidden}
      className="shrink-0 h-full flex flex-col justify-between overflow-hidden"
      style={{
        width: isHidden ? 0 : isFolded ? 68 : 206,
        paddingLeft: isHidden ? 0 : isFolded ? 10 : 12,
        paddingRight: isHidden ? 0 : isFolded ? 10 : 12,
        paddingBottom: 14,
        paddingTop: isMac ? 52 : 15,
        opacity: isHidden ? 0 : 1,
        pointerEvents: isHidden ? 'none' : 'auto',
        backgroundColor: 'var(--hb-sidebar)',
        borderRight: isHidden ? 'none' : '1px solid var(--hb-divider)',
        transition:
          'width var(--hb-dur-base) var(--hb-ease), padding var(--hb-dur-base) var(--hb-ease), opacity var(--hb-dur-fast) var(--hb-ease)'
      }}
    >
      <div className={isMac ? 'min-w-[181px]' : ''}>
        {/* Brand Header + Sidebar Collapse/Hide Control */}
        <div
          className={`hb-sidebar-brand hb-drag flex items-center pb-5 ${
            isFolded ? 'flex-col gap-2.5 px-0' : 'justify-between gap-2 px-2'
          }`}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            {isMacDesktop ? (
              <img
                src={isRadium ? radiumIcon : isMacLab ? labIcon : bariumIcon}
                className={isRadium ? 'radium-artwork' : undefined}
                width="32" height="32" alt="" draggable={false}
              />
            ) : <HacBoxAppIcon size={28} />}
            {!isFolded && (
              <div className="text-[16px] font-bold tracking-tight leading-none truncate" title={appName}>{appName}</div>
            )}
          </div>

          {!isMac && <PrismTooltip content={isFolded ? strings.sidebarHideTip : strings.sidebarCollapseTip} placement="bottom">
            <button
              type="button"
              aria-label={isFolded ? strings.sidebarHideTip : strings.sidebarCollapseTip}
              onClick={() => cycleSidebarMode(isFolded)}
              className="hb-no-drag h-7 w-7 rounded-lg flex items-center justify-center shrink-0 hb-interactive hover:bg-black/[0.06] dark:hover:bg-white/[0.08] cursor-pointer active:scale-92"
              style={{ color: 'var(--hb-text-muted)' }}
            >
              <HacIcon glyph="Sidebar" size={16} />
            </button>
          </PrismTooltip>}
        </div>

        {/* 4 Primary Destinations */}
        <nav className="flex flex-col gap-1">
          {primaryDestinations(strings).map((item) => {
            const selected = current === item.id
            const navBtn = (
              <button
                type="button"
                aria-label={item.label}
                aria-current={selected ? 'page' : undefined}
                onClick={() => setTab(item.id)}
                className={`w-full flex items-center rounded-[14px] text-[13.5px] hb-interactive cursor-pointer active:scale-[0.98] ${
                  isFolded ? 'justify-center h-[42px] px-0' : 'gap-3 px-3 py-2.5'
                }`}
                style={{
                  backgroundColor: selected ? 'rgba(var(--hb-primary-rgb), 0.11)' : 'transparent',
                  color: selected ? 'var(--hb-primary)' : 'var(--hb-text-muted)',
                  fontWeight: selected ? 600 : 500
                }}
              >
                <HacIcon
                  glyph={item.glyph}
                  size={18}
                  color={selected ? 'var(--hb-primary)' : 'var(--hb-text-muted)'}
                  filled={selected}
                />
                {!isFolded && <span className="truncate">{item.label}</span>}
              </button>
            )
            return isFolded ? (
              <PrismTooltip key={item.id} content={item.label} block>
                {navBtn}
              </PrismTooltip>
            ) : (
              <React.Fragment key={item.id}>{navBtn}</React.Fragment>
            )
          })}
        </nav>
      </div>

      {/* Bottom Area: Floating calm Prism status mini-card (zero raw horizontal divider) */}
      <div className={isMac ? 'min-w-[181px]' : ''}>
        {isFolded ? (
          <div className="flex flex-col items-center gap-2">
            <PrismTooltip
              content={
                isMacDesktop ? macStatus : isRunning
                  ? `${status?.activeProfileName || strings.statusConnected} ↓ ${formatSpeed(tooltipRate)}`
                  : strings.statusDisconnected
              }
            >
              <button
                type="button"
                disabled={isBusy}
                onClick={toggle}
                aria-label={action}
                className="h-9 w-9 rounded-full flex items-center justify-center hb-interactive hover:opacity-88 active:scale-90 cursor-pointer disabled:opacity-50"
                style={powerStyle}
              >
                <HacIcon
                  glyph={stop ? 'Stop' : 'Play'}
                  size={13}
                  color={powerStyle.color}
                  filled
                />
              </button>
            </PrismTooltip>
          </div>
        ) : (
          <div
            className={`rounded-[16px] py-2.5 space-y-2 ${isMacDesktop ? 'px-2' : 'px-3'}`}
            style={{ backgroundColor: 'var(--hb-sidebar-well)' }}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <PulsingStatusDot active={isRunning && !warning} color={dotColor} />
                <div className="min-w-0">
                  {isRadium ? <SidebarNode settings={settings} status={offline ? null : status} /> :
                  <div title={isMacDesktop ? macStatus : undefined} className={`font-semibold truncate leading-tight ${isMacDesktop && isRunning && !activeMode ? 'hb-mono text-[11px]' : 'text-[12.5px]'}`}>
                    {isMacDesktop ? macStatus : isRunning
                      ? settings?.outboundMode === 'DIRECT'
                        ? strings.modeDirect
                        : status?.activeProfileName || strings.statusConnected
                      : isBusy
                        ? strings.statusConnecting
                        : strings.statusDisconnected}
                  </div>}
                  {!isMacDesktop && <div
                    className="flex items-center gap-1.5 text-[10.5px] truncate mt-0.5"
                    style={{
                      color:
                        winBridgeState === 'FAILED'
                          ? 'var(--hb-red)'
                          : winBridgeState === 'WAITING_NETWORK' || winBridgeState === 'RECOVERING'
                            ? 'var(--hb-amber)'
                            : 'var(--hb-text-faint)'
                    }}
                  >
                    <span className="truncate">
                      {settings?.tunEnabled
                        ? 'TUN'
                        : settings?.winBridgeEnabled
                          ? winBridgeState === 'WAITING_NETWORK'
                            ? `${strings.winBridgeShort} (${strings.winBridgeWaitingTag})`
                            : winBridgeState === 'RECOVERING'
                              ? `${strings.winBridgeShort} (${strings.winBridgeRecoveringTag})`
                              : winBridgeState === 'FAILED'
                                ? `${strings.winBridgeShort} (${strings.winBridgeFailedTag})`
                                : winBridgeState === 'STANDBY'
                                  ? `${strings.winBridgeShort} (${strings.winBridgeStandbyTag})`
                                  : strings.winBridgeShort
                          : strings.systemProxy}
                    </span>
                    <span className="shrink-0 opacity-70">{modeText}</span>
                  </div>}
                </div>
              </div>

              {/* WebKit can retain the previous native title under a stationary pointer after a click. */}
              <PrismTooltip content={isRadium ? (isBusy ? macStatus : action) : undefined} className="shrink-0">
                <button
                  type="button"
                  disabled={isBusy}
                  onClick={toggle}
                  aria-label={action}
                  title={isRadium ? undefined : action}
                  className="h-7 w-7 rounded-full flex items-center justify-center shrink-0 hb-interactive hover:opacity-88 active:scale-90 cursor-pointer disabled:opacity-50"
                  style={powerStyle}
                >
                  <HacIcon
                    glyph={stop ? 'Stop' : 'Play'}
                    size={11}
                    color={powerStyle.color}
                    filled
                  />
                </button>
              </PrismTooltip>
            </div>

            {isRadium && (
              <div className="hb-sidebar-route" data-sidebar-route="">
                <span title={macStatus} style={{ color: warning ? 'var(--hb-amber)' : undefined }}>{macStatus}</span>
                <span>{modeText}</span>
              </div>
            )}
            {!isHidden && (!isMacDesktop || isRadium) && (
              <SidebarRates running={isRunning && !isBusy} language={settings?.language} />
            )}
          </div>
        )}
      </div>
    </aside>
  )

  if (!isMac) return sidebar
  return (
    <>
      {sidebar}
      <div data-tauri-drag-region={isRadium ? 'deep' : undefined} className="hb-drag fixed top-0 left-0 z-40 flex h-[52px] items-center"
        style={{ paddingLeft: 'var(--hb-mac-toggle-left)', width: isHidden ? 'var(--hb-mac-toggle-end)' : 206 }}>
        <PrismTooltip content={`${toggleLabel} (⌘B)`} placement="bottom">
          <button
            type="button"
            data-tauri-drag-region={isRadium ? 'false' : undefined}
            aria-controls="app-sidebar"
            aria-expanded={!isHidden}
            aria-keyshortcuts="Meta+B"
            aria-label={toggleLabel}
            onClick={() => cycleSidebarMode(railCollapsed)}
            className="hb-no-drag h-8 w-8 rounded-lg flex items-center justify-center hb-interactive hover:bg-black/[0.06] dark:hover:bg-white/[0.08] cursor-pointer active:scale-92"
            style={{ color: 'var(--hb-text-muted)' }}
          >
            <svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none"
              stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
              <rect x="2.5" y="4" width="19" height="16" rx="3.5" />
              <path d="M9 4.5v15" />
              <path d={isHidden ? 'M14 9l3 3-3 3' : 'M17 9l-3 3 3 3'} />
            </svg>
          </button>
        </PrismTooltip>
      </div>
    </>
  )
}
