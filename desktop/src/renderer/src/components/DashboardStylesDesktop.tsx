import type { macProxyWarning } from '@/utils/macAccess'
import { isMacDesktop } from '@/utils/identity'
import React from 'react'
import { CountryFlagSvg } from '@/components/CountryFlagSvg'
import { CountryLandmarkArt, inferCountryCodeFromNodeName } from '@/components/CountryLandmarkArt'
import type { PolicyGroupDisplay } from '@/components/PolicyGroupsPanel'
import { TrafficChart } from '@/components/TrafficChart'
import type { DesktopStrings } from '@/i18n/strings'
import { HacIcon, type HacGlyph } from '@/prism/HacIcon'
import {
  PrismDialog,
  PrismHairlineDivider,
  PrismPopoverMenu,
  PrismSegmentedControl,
  PrismSwitch,
  PrismTooltip,
  PulsingStatusDot,
  TinyTagPill
} from '@/prism/PrismKit'
import type { TrafficPoint } from '@/store/useAppStore'
import { formatBytes, formatDuration, formatSpeed, maskIp, protocolShortTag } from '@/utils/format'
import type {
  AppSettings,
  CoreStatsSnapshot,
  EgressIpInfo,
  OutboundMode,
  ProxyProfile
} from '@shared/types'

export type DesktopDashboardStyle = 'LANDMARK' | 'CLASSIC' | 'FOCUS' | 'COMPACT'

const STYLE_STORAGE_KEY = 'hacbox_dashboard_style_v2'

export function loadDesktopDashboardStyle(): DesktopDashboardStyle {
  try {
    const raw = window.localStorage.getItem(STYLE_STORAGE_KEY)
    if (raw === 'LANDMARK' || raw === 'CLASSIC' || raw === 'FOCUS' || raw === 'COMPACT') {
      return raw
    }
  } catch {
    // ignore storage errors
  }
  return isMacDesktop ? 'CLASSIC' : 'LANDMARK'
}

export function saveDesktopDashboardStyle(style: DesktopDashboardStyle): void {
  try {
    window.localStorage.setItem(STYLE_STORAGE_KEY, style)
  } catch {
    // ignore storage errors
  }
}

export interface DesktopIntakeItem {
  id: string
  glyph: HacGlyph
  title: string
  active: boolean
  armed?: boolean
  disabled?: boolean
  checked: boolean
  action?: React.ReactNode
  statusTone?: 'normal' | 'warning' | 'danger'
  badge?: string
  badgeColor?: string
  onLabelClick?: () => void
  onChange: (next: boolean) => void
}

export interface DesktopDashboardViewProps {
  compactMac: boolean
  strings: DesktopStrings
  isDark: boolean
  isEnglish: boolean
  settings: AppSettings | null
  stats: CoreStatsSnapshot
  history: TrafficPoint[]
  isRunning: boolean
  isStopping: boolean
  isTransitioning: boolean
  cancelLabel?: string
  isDirectMode: boolean
  isPolicyMode: boolean
  dotColor: string
  statusText: string
  proxyWarning: ReturnType<typeof macProxyWarning>
  elapsedMs: number
  intakeSummary: string
  preview: string
  egressPlaceholder: string
  localPortText: string
  intakeItems: DesktopIntakeItem[]
  localPortPanel?: React.ReactNode
  selectedProfile: ProxyProfile | null
  activePolicyGroup: PolicyGroupDisplay | null
  policyModels: PolicyGroupDisplay[]
  testingIds: Record<number, boolean>
  testingGroupTags: Record<string, boolean>
  egressIp: EgressIpInfo | null
  egressLoading: boolean
  lastDirectCountryCode: string
  ipRevealed: boolean
  detailsExpanded: boolean
  typeLabel: string
  qMeta: { text: string; color: string } | null
  orgSummary: string
  locationText: string
  onToggleCore: () => void
  onSelectOutboundMode: (mode: OutboundMode) => void
  onOpenProxies: () => void
  onOpenPolicyGroup: (tag: string) => void
  onSwitchPolicyGroup: (tag: string) => void
  onTestSelected: () => void
  onToggleIpReveal: () => void
  onToggleDetailsExpanded: () => void
  onRefreshEgressIp: () => void
  onCopyIp: (ip: string) => void
  onOpenTrafficStats: () => void
  onOpenConnections: () => void
  onOpenLocalProxy: () => void
}

function resolveLandmarkCountryCode(p: DesktopDashboardViewProps): string {
  const visualConnected = !p.proxyWarning && (p.isRunning || p.isStopping)
  const activeGroupIsDirect = p.isPolicyMode && Boolean(p.activePolicyGroup?.isResolvedDirect)
  const useProxyExit = visualConnected && !p.isDirectMode && !activeGroupIsDirect
  const live = (p.egressIp?.countryCode || '').trim().toUpperCase()
  const liveMatchesRoute = p.egressIp !== null && p.egressIp.isDirect === !useProxyExit
  if (liveMatchesRoute && live.length === 2) return live
  if (useProxyExit) {
    const exitName = p.isPolicyMode ? p.activePolicyGroup?.resolvedName : undefined
    return inferCountryCodeFromNodeName(exitName || p.selectedProfile?.name)
  }
  const cachedDirect = (p.lastDirectCountryCode || '').trim().toUpperCase()
  return cachedDirect.length === 2 ? cachedDirect : ''
}

function resolveNodeCountryCode(p: DesktopDashboardViewProps): string {
  const exitName = p.isPolicyMode ? p.activePolicyGroup?.resolvedName : undefined
  const inferred = inferCountryCodeFromNodeName(exitName || p.selectedProfile?.name)
  if (inferred) return inferred
  const live = (p.egressIp?.countryCode || '').trim().toUpperCase()
  return live.length === 2 ? live : ''
}

function latencyColor(ms: number, testing: boolean): string {
  if (testing) return 'var(--hb-text-faint)'
  if (ms > 0) return ms < 350 ? 'var(--hb-green)' : ms < 800 ? 'var(--hb-amber)' : 'var(--hb-red)'
  return 'var(--hb-text-faint)'
}

function latencyText(ms: number, testing: boolean, timeoutLabel: string): string {
  if (testing) return '…'
  if (ms > 0) return `${ms}ms`
  if (ms === 0) return timeoutLabel
  return '--'
}

function resolveActiveHeadline(p: DesktopDashboardViewProps) {
  const headlineTitle = p.isDirectMode
    ? p.strings.modeDirect
    : p.isPolicyMode && p.activePolicyGroup
      ? p.activePolicyGroup.displayName
      : p.selectedProfile
        ? p.selectedProfile.name
        : p.statusText

  const protocolShort = p.isDirectMode
    ? p.strings.modeDirect
    : p.isPolicyMode && p.activePolicyGroup
      ? p.activePolicyGroup.resolvedName
      : p.selectedProfile
        ? p.selectedProfile.protocol === 'CHAIN'
          ? 'CHAIN'
          : protocolShortTag(p.selectedProfile.protocol)
        : '--'

  const activeLatency = p.isDirectMode
    ? -1
    : p.isPolicyMode && p.activePolicyGroup
      ? p.activePolicyGroup.resolvedLatencyMs
      : p.selectedProfile
        ? p.selectedProfile.latencyMs
        : -1

  const isTesting =
    p.isPolicyMode && p.activePolicyGroup
      ? Boolean(p.testingGroupTags[p.activePolicyGroup.tag])
      : p.selectedProfile
        ? Boolean(p.testingIds[p.selectedProfile.id])
        : false

  const canSwitchGroup = !p.isDirectMode && p.isPolicyMode && p.policyModels.length > 1

  return { headlineTitle, protocolShort, activeLatency, isTesting, canSwitchGroup }
}

// =================================================================================================
// LANDMARK — Desktop Widescreen Panoramic Hero Banner + 2-Column Bento Workspace
// =================================================================================================

export const DesktopLandmarkBody: React.FC<DesktopDashboardViewProps> = (p) => {
  const compact = p.compactMac
  const card = compact ? 'rounded-[22px] p-4 gap-3' : 'rounded-[24px] p-5 gap-3.5'
  const visualConnected = !p.proxyWarning && (p.isRunning || p.isStopping)
  const stop = p.isRunning || p.isStopping || !!p.proxyWarning || !!p.cancelLabel
  const countryCode = resolveLandmarkCountryCode(p)
  const { headlineTitle, protocolShort, activeLatency, isTesting, canSwitchGroup } = resolveActiveHeadline(p)
  const totalSession = p.stats.downlinkTotal + p.stats.uplinkTotal

  const skyGradient = p.isDark
    ? visualConnected
      ? 'linear-gradient(180deg, rgba(var(--hb-primary-rgb), 0.20) 0%, rgba(var(--hb-primary-rgb), 0.08) 100%)'
      : 'linear-gradient(180deg, rgba(var(--hb-primary-rgb), 0.09) 0%, rgba(var(--hb-primary-rgb), 0.03) 100%)'
    : visualConnected
      ? 'linear-gradient(180deg, rgba(var(--hb-primary-rgb), 0.14) 0%, rgba(var(--hb-primary-rgb), 0.05) 100%)'
      : 'linear-gradient(180deg, rgba(var(--hb-primary-rgb), 0.06) 0%, rgba(var(--hb-primary-rgb), 0.02) 100%)'

  const titleEl = (
    <div className="flex items-center gap-1.5 min-w-0">
      <span className="text-[22px] font-bold tracking-tight truncate">{headlineTitle}</span>
      <HacIcon glyph="ChevronRight" size={16} color="var(--hb-text-muted)" className="shrink-0 opacity-65" />
    </div>
  )

  return (
    <div className={compact ? 'flex flex-col gap-3' : 'flex flex-col gap-4 lg:min-h-[calc(100vh-98px)]'}>
      {/* Row 1: Widescreen Scenic Landmark Hero + Seamless Integrated Telemetry Dock */}
      <div
        className="rounded-[26px] overflow-hidden"
        style={{
          backgroundColor: 'var(--hb-card)',
          border: '1px solid var(--hb-card-border)'
        }}
      >
        <div style={{ background: skyGradient }}>
          {/* Compact scenic top stage: headline + power pill floating cleanly above the panoramic skyline */}
          <div className={`flex items-start justify-between gap-4 relative z-10 ${compact ? 'px-4 pt-3' : 'px-6 pt-4'}`}>
            <div className="min-w-0 flex-1">
              {canSwitchGroup ? (
                <PrismPopoverMenu
                  trigger={
                    <button
                      type="button"
                      className="max-w-full text-left cursor-pointer hover:opacity-85 transition-opacity"
                    >
                      {titleEl}
                    </button>
                  }
                  actions={p.policyModels.map((m) => ({
                    label: m.displayName,
                    selected: m.tag === p.activePolicyGroup?.tag,
                    onClick: () => p.onSwitchPolicyGroup(m.tag)
                  }))}
                />
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    if (p.isPolicyMode && p.activePolicyGroup) {
                      p.onOpenPolicyGroup(p.activePolicyGroup.tag)
                    } else {
                      p.onOpenProxies()
                    }
                  }}
                  className="max-w-full text-left cursor-pointer hover:opacity-85 transition-opacity"
                >
                  {titleEl}
                </button>
              )}

              <div className="mt-1 flex items-center gap-2.5 text-[12.5px]">
                <span className="flex items-center gap-1.5" style={{ color: 'var(--hb-text-muted)' }}>
                  <PulsingStatusDot active={p.isRunning && !p.proxyWarning} color={p.dotColor} />
                  {p.statusText}
                </span>
                {!p.isDirectMode && (p.selectedProfile || p.activePolicyGroup) && (
                  <button
                    type="button"
                    onClick={p.onTestSelected}
                    className="px-1.5 py-0.5 rounded-[7px] hb-mono text-[12px] font-medium cursor-pointer hover:opacity-80"
                    style={{ color: latencyColor(activeLatency, isTesting) }}
                  >
                    {latencyText(activeLatency, isTesting, p.strings.timeout)}
                  </button>
                )}
              </div>
            </div>

            <button
              type="button"
              disabled={p.isTransitioning}
              onClick={p.onToggleCore}
              className="h-[36px] px-4 rounded-full flex items-center gap-2 text-[13px] font-semibold shrink-0 cursor-pointer hb-interactive hover:opacity-90 active:scale-95 transition-all"
              style={{
                backgroundColor: stop || p.isTransitioning ? 'var(--hb-card)' : 'var(--hb-primary)',
                color: stop || p.isTransitioning ? 'var(--hb-text)' : 'var(--hb-on-primary)',
                border:
                  stop || p.isTransitioning
                    ? p.isDark
                      ? '1px solid rgba(255,255,255,0.10)'
                      : '1px solid rgba(var(--hb-primary-rgb), 0.16)'
                    : 'none',
                boxShadow: p.isRunning && !p.isDark ? '0 2px 10px rgba(0,0,0,0.06)' : 'none'
              }}
            >
              {p.isTransitioning ? (
                <span
                  className="h-3.5 w-3.5 rounded-full border-2 animate-spin"
                  style={{ borderColor: 'var(--hb-primary)', borderTopColor: 'transparent' }}
                />
              ) : (
                <HacIcon
                  glyph={stop ? 'Stop' : 'Play'}
                  size={12}
                  color={stop ? p.dotColor : 'var(--hb-on-primary)'}
                  filled
                />
              )}
              <span>{p.cancelLabel || p.proxyWarning?.retry || (stop ? p.strings.dashboardActionDisconnect : p.strings.dashboardActionConnect)}</span>
            </button>
          </div>

          {/* Panoramic Skyline Stage overlapping 28px cleanly behind the rounded telemetry dock */}
          <div className={`relative -mt-2 ${compact ? 'pt-[78px]' : 'pt-[146px]'}`}>
            <div className={`absolute inset-x-0 top-0 ${compact ? 'h-[106px]' : 'h-[174px]'}`}>
              <CountryLandmarkArt
                countryCode={countryCode}
                resolving={p.egressLoading}
                isDark={p.isDark}
                connected={visualConnected}
              />
            </div>

            {/* Integrated Lower Telemetry Dock */}
            <div
              className={`relative z-10 rounded-t-[22px] space-y-3 ${compact ? 'px-4 py-3' : 'px-6 py-3.5'}`}
              style={{ backgroundColor: 'var(--hb-card)' }}
            >
              <div className={compact
                ? 'grid grid-cols-[1fr_1.55fr_1fr] gap-x-3 gap-y-3 items-center'
                : 'grid grid-cols-2 lg:grid-cols-[120px_1fr_110px_1.6fr] gap-x-5 gap-y-2.5 items-center'}>
                <div className="min-w-0">
                  <div className="text-[11px]" style={{ color: 'var(--hb-text-muted)' }}>
                    {p.strings.dashboardDurationLabel}
                  </div>
                  <div className="mt-0.5 text-[14.5px] font-semibold hb-mono tabular-nums">
                    {visualConnected ? formatDuration(p.elapsedMs) : '--:--:--'}
                  </div>
                </div>

                <button
                  type="button"
                  onClick={p.onOpenLocalProxy}
                  className="text-left cursor-pointer hover:opacity-80 transition-opacity min-w-0 lg:border-l lg:pl-5"
                  style={{ borderColor: 'var(--hb-divider)' }}
                >
                  <div className="text-[11px]" style={{ color: 'var(--hb-text-muted)' }}>
                    {p.strings.dashboardIntakeLabel}
                  </div>
                  <div className="mt-0.5 text-[14px] font-semibold truncate">
                    {p.intakeSummary}
                  </div>
                </button>

                <div
                  className="min-w-0 lg:border-l lg:pl-5"
                  style={{ borderColor: 'var(--hb-divider)' }}
                >
                  <div className="text-[11px]" style={{ color: 'var(--hb-text-muted)' }}>
                    {p.strings.dashboardProtocolLabel}
                  </div>
                  <div className={`mt-0.5 text-[14px] font-semibold truncate ${!p.isPolicyMode ? 'hb-mono' : ''}`}>
                    {protocolShort}
                  </div>
                </div>

                <div
                  className={compact ? 'col-span-3 min-w-0 border-t pt-3' : 'col-span-2 lg:col-span-1 min-w-0 lg:border-l lg:pl-5'}
                  style={{ borderColor: 'var(--hb-divider)' }}
                >
                  <InlineEgressControl p={p} />
                </div>
              </div>

              {p.egressIp && p.detailsExpanded && <EgressExpandedDrawer p={p} />}
            </div>
          </div>
        </div>
      </div>

      {/* Row 2: Desktop-Native Asymmetric 2-Column Workspace (Live Traffic Left | Routing & Intake Right) */}
      <div className={compact ? 'flex flex-col gap-3' : 'flex-1 grid grid-cols-1 lg:grid-cols-[1.45fr_1fr] lg:grid-rows-[minmax(0,1fr)] gap-4 items-stretch'}>
        {/* Left: Live Speed Graph + 4-Item Compact Footer */}
        <div
          className={`${card} flex flex-col justify-between`}
          style={{
            backgroundColor: 'var(--hb-card)',
            border: '1px solid var(--hb-card-border)'
          }}
        >
          <div className="flex items-center justify-between gap-3 flex-wrap">
            <div className="flex items-center gap-2">
              <HacIcon glyph="Speed" size={16} color="var(--hb-text-muted)" />
              <span className="text-[13.5px] font-semibold">{p.strings.networkSpeed}</span>
            </div>
            <div className="flex items-center gap-4 text-[13px] hb-mono font-semibold">
              <span className="inline-flex items-center gap-1" style={{ color: 'var(--hb-primary)' }}>
                <HacIcon glyph="ArrowDown" size={12} color="var(--hb-primary)" />
                {formatSpeed(p.stats.downlinkRate)}
              </span>
              <span className="inline-flex items-center gap-1" style={{ color: 'var(--hb-text-muted)' }}>
                <HacIcon glyph="ArrowUp" size={12} color="var(--hb-text-muted)" />
                {formatSpeed(p.stats.uplinkRate)}
              </span>
            </div>
          </div>

          {/* The grid sizes the chart. Its backing canvas must not stretch the neighboring controls. */}
          <div className={compact ? 'h-20' : 'h-0 flex-1 min-h-[138px]'}>
            <TrafficChart history={p.history} height={compact ? 80 : 138} fill />
          </div>

          <div>
            <PrismHairlineDivider startIndent={0} endIndent={0} />
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 pt-2.5">
              <FooterStatLink
                label={p.strings.sessionTraffic}
                value={formatBytes(totalSession)}
                onClick={p.onOpenTrafficStats}
              />
              <FooterStatLink
                label={p.strings.activeConnections}
                value={`${p.stats.activeConnections}`}
                onClick={p.onOpenConnections}
              />
              <FooterStatLink
                label={p.strings.coreMemory}
                value={p.stats.memoryBytes > 0 ? formatBytes(p.stats.memoryBytes) : '--'}
              />
              <FooterStatLink
                label={p.strings.localProxy}
                value={p.localPortText}
                tag={p.settings?.allowLan ? 'LAN' : undefined}
                onClick={p.onOpenLocalProxy}
              />
            </div>
          </div>
        </div>

        {/* Right: Outbound Mode Control + Vertical Desktop Intake Switch Stack */}
        <div
          className={`${card} flex flex-col justify-between ${compact ? 'order-first' : ''}`}
          style={{
            backgroundColor: 'var(--hb-card)',
            border: '1px solid var(--hb-card-border)'
          }}
        >
          <div className={compact ? 'grid grid-cols-[auto_1fr] items-center gap-4' : 'space-y-2.5'}>
            <div className="flex items-center justify-between">
              <span className="text-[13px] font-semibold" style={{ color: 'var(--hb-text-muted)' }}>
                {p.strings.outboundMode}
              </span>
            </div>
            <PrismSegmentedControl
              fullWidth
              value={p.settings?.outboundMode || 'RULE'}
              options={[
                { value: 'RULE', label: p.strings.modeRule },
                { value: 'GLOBAL', label: p.strings.modeGlobal },
                { value: 'DIRECT', label: p.strings.modeDirect }
              ]}
              onChange={(v) => p.onSelectOutboundMode(v as OutboundMode)}
            />
          </div>

          <PrismHairlineDivider startIndent={0} endIndent={0} />

          <div className="flex-1 flex flex-col justify-center gap-2">
            {p.localPortPanel ?? p.intakeItems.map((item) => (
              <DesktopIntakeControlRow key={item.id} item={item} compact={compact} />
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}

// =================================================================================================
// Style 3: FOCUS — Desktop Widescreen Split Sanctuary (Power Hub Left | Controls & Telemetry Right)
// =================================================================================================

export const DesktopFocusBody: React.FC<DesktopDashboardViewProps> = (p) => {
  const stop = p.isRunning || !!p.proxyWarning || !!p.cancelLabel
  const accent = p.proxyWarning ? 'var(--hb-amber)' : 'var(--hb-primary)'
  const action = p.cancelLabel || p.proxyWarning?.retry || (stop ? p.strings.tapToDisconnect : p.strings.tapToConnect)
  const countryCode = resolveNodeCountryCode(p)
  const { headlineTitle, activeLatency, isTesting, canSwitchGroup } = resolveActiveHeadline(p)
  const totalSession = p.stats.downlinkTotal + p.stats.uplinkTotal

  return (
    <div className="grid grid-cols-1 lg:grid-cols-[316px_1fr] gap-4 items-stretch lg:min-h-[calc(100vh-98px)]">
      {/* Left: Full-Height Focused Power Sanctuary Column */}
      <div
        className="rounded-[26px] p-6 flex flex-col items-center justify-between gap-6"
        style={{
          backgroundColor: 'var(--hb-card)',
          border: '1px solid var(--hb-card-border)'
        }}
      >
        <div className="text-center pt-2">
          <div className="inline-flex items-center gap-2 text-[14px] font-medium" style={{ color: 'var(--hb-text-muted)' }}>
            <PulsingStatusDot active={p.isRunning && !p.proxyWarning} color={p.dotColor} />
            <span>{p.statusText}</span>
          </div>
          {p.preview && <div className="mt-1 text-xs" style={{ color: 'var(--hb-text-muted)' }}>{p.preview}</div>}
          <div
            className="mt-2 text-[32px] font-bold hb-mono tabular-nums tracking-tight"
            style={{ color: p.isRunning ? 'var(--hb-text)' : 'var(--hb-text-faint)' }}
          >
            {p.isRunning ? formatDuration(p.elapsedMs) : '00:00:00'}
          </div>
        </div>

        {/* Sculpted Prism Dual-Squircle Power Hero Button */}
        <div className="flex flex-col items-center">
          <button
            type="button"
            disabled={p.isTransitioning}
            onClick={p.onToggleCore}
            aria-label={action}
            className="relative h-[164px] w-[164px] flex items-center justify-center cursor-pointer active:scale-95 transition-transform"
          >
            <svg viewBox="0 0 164 164" className="absolute inset-0 w-full h-full pointer-events-none">
              <defs>
                <radialGradient id="focus-hero-glow" cx="50%" cy="50%" r="50%">
                  <stop
                    offset="0%"
                    stopColor={accent}
                    stopOpacity={p.isRunning ? (p.isDark ? 0.34 : 0.24) : 0.06}
                  />
                  <stop offset="100%" stopColor={accent} stopOpacity="0" />
                </radialGradient>
              </defs>
              <circle cx="82" cy="82" r="82" fill="url(#focus-hero-glow)" />
              <rect
                x="56"
                y="24"
                width="86"
                height="86"
                rx="24"
                fill={stop || p.isTransitioning ? accent : p.isDark ? '#3A3A3E' : '#BAC3D2'}
              />
              <rect
                x="28"
                y="55"
                width="82"
                height="82"
                rx="23"
                fill={stop ? accent : '#000000'}
                fillOpacity={p.isDark ? 0.28 : 0.12}
              />
              <rect
                x="28"
                y="50"
                width="82"
                height="82"
                rx="23"
                fill={p.isDark ? 'rgba(60, 64, 72, 0.80)' : 'rgba(255, 255, 255, 0.88)'}
                stroke={p.isDark ? 'rgba(255, 255, 255, 0.36)' : 'rgba(255, 255, 255, 0.96)'}
                strokeWidth="1.8"
              />
            </svg>
            <span
              className="relative z-10 flex items-center justify-center"
              style={{ transform: 'translate(-12px, 8px)' }}
            >
              {p.isTransitioning ? (
                <span
                  className="h-5 w-5 rounded-full border-2 animate-spin"
                  style={{ borderColor: 'var(--hb-primary)', borderTopColor: 'transparent' }}
                />
              ) : (
                <HacIcon
                  glyph={stop ? 'Stop' : 'Play'}
                  size={24}
                  color={stop ? accent : 'var(--hb-text-muted)'}
                  filled
                />
              )}
            </span>
          </button>
          <div className="mt-2.5 text-[12.5px] font-medium" style={{ color: 'var(--hb-text-muted)' }}>
            {action}
          </div>
        </div>

        {/* Egress Readout Footnote */}
        <div className="w-full pt-4 border-t space-y-2.5" style={{ borderColor: 'var(--hb-divider)' }}>
          <InlineEgressControl p={p} compact />
          {p.egressIp && p.detailsExpanded && <EgressExpandedDrawer p={p} />}
        </div>
      </div>

      {/* Right: Stacked Node/Controls Card + Expanding Live Telemetry Card */}
      <div className="flex flex-col gap-4 min-w-0">
        {/* Node + Outbound + Full-Width Intake Rows (never wraps chevron or orphans a tile) */}
        <div
          className="rounded-[24px] p-5 space-y-3.5"
          style={{
            backgroundColor: 'var(--hb-card)',
            border: '1px solid var(--hb-card-border)'
          }}
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            {canSwitchGroup ? (
              <PrismPopoverMenu
                trigger={
                  <button
                    type="button"
                    className="flex items-center gap-2.5 min-w-0 cursor-pointer hover:opacity-85 transition-opacity"
                  >
                    <CountryFlagSvg countryCode={countryCode} width={28} height={19} />
                    <span className="text-[15.5px] font-bold truncate">{headlineTitle}</span>
                    <HacIcon glyph="ChevronDown" size={14} color="var(--hb-text-faint)" />
                  </button>
                }
                actions={p.policyModels.map((m) => ({
                  label: m.displayName,
                  selected: m.tag === p.activePolicyGroup?.tag,
                  onClick: () => p.onSwitchPolicyGroup(m.tag)
                }))}
              />
            ) : (
              <button
                type="button"
                onClick={() => {
                  if (p.isPolicyMode && p.activePolicyGroup) {
                    p.onOpenPolicyGroup(p.activePolicyGroup.tag)
                  } else {
                    p.onOpenProxies()
                  }
                }}
                className="flex items-center gap-2.5 min-w-0 cursor-pointer hover:opacity-85 transition-opacity"
              >
                <CountryFlagSvg countryCode={countryCode} width={28} height={19} />
                <span className="text-[15.5px] font-bold truncate">{headlineTitle}</span>
                {!p.isPolicyMode && !p.isDirectMode && p.selectedProfile && (
                  <TinyTagPill
                    text={
                      p.selectedProfile.protocol === 'CHAIN'
                        ? 'CHAIN'
                        : protocolShortTag(p.selectedProfile.protocol)
                    }
                  />
                )}
                <HacIcon glyph="ChevronRight" size={14} color="var(--hb-text-faint)" />
              </button>
            )}

            <div className="flex items-center gap-2.5 shrink-0">
              {!p.isDirectMode && (p.selectedProfile || p.activePolicyGroup) && (
                <button
                  type="button"
                  onClick={p.onTestSelected}
                  className="px-2 py-1 rounded-[8px] hb-mono text-[12px] font-medium cursor-pointer hover:opacity-80"
                  style={{ backgroundColor: 'var(--hb-block)', color: latencyColor(activeLatency, isTesting) }}
                >
                  {latencyText(activeLatency, isTesting, p.strings.timeout)}
                </button>
              )}
              <div className="w-[216px]">
                <PrismSegmentedControl
                  fullWidth
                  value={p.settings?.outboundMode || 'RULE'}
                  options={[
                    { value: 'RULE', label: p.strings.modeRule },
                    { value: 'GLOBAL', label: p.strings.modeGlobal },
                    { value: 'DIRECT', label: p.strings.modeDirect }
                  ]}
                  onChange={(v) => p.onSelectOutboundMode(v as OutboundMode)}
                />
              </div>
            </div>
          </div>

          <div className="space-y-2">
            {p.localPortPanel ?? p.intakeItems.map((item) => (
              <DesktopIntakeControlRow key={item.id} item={item} />
            ))}
          </div>
        </div>

        {/* Expanding Live Traffic Graph + Clean 4-Column Footer */}
        <div
          className="rounded-[24px] p-5 flex-1 flex flex-col justify-between gap-3.5"
          style={{
            backgroundColor: 'var(--hb-card)',
            border: '1px solid var(--hb-card-border)'
          }}
        >
          <div className="flex items-center justify-between gap-3 flex-wrap">
            <div className="flex items-center gap-2">
              <HacIcon glyph="Speed" size={16} color="var(--hb-text-muted)" />
              <span className="text-[13.5px] font-semibold">{p.strings.networkSpeed}</span>
            </div>
            <div className="flex items-center gap-5 text-[14px] hb-mono font-bold">
              <span className="inline-flex items-center gap-1.5" style={{ color: 'var(--hb-primary)' }}>
                <HacIcon glyph="ArrowDown" size={13} color="var(--hb-primary)" />
                {formatSpeed(p.stats.downlinkRate)}
              </span>
              <span className="inline-flex items-center gap-1.5" style={{ color: 'var(--hb-text-muted)' }}>
                <HacIcon glyph="ArrowUp" size={13} color="var(--hb-text-muted)" />
                {formatSpeed(p.stats.uplinkRate)}
              </span>
            </div>
          </div>

          <div className="flex-1 min-h-[150px]">
            <TrafficChart history={p.history} height={150} fill />
          </div>

          <div>
            <PrismHairlineDivider startIndent={0} endIndent={0} />
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 pt-2.5">
              <FooterStatLink
                label={p.strings.sessionTraffic}
                value={formatBytes(totalSession)}
                onClick={p.onOpenTrafficStats}
              />
              <FooterStatLink
                label={p.strings.activeConnections}
                value={`${p.stats.activeConnections}`}
                onClick={p.onOpenConnections}
              />
              <FooterStatLink
                label={p.strings.coreMemory}
                value={p.stats.memoryBytes > 0 ? formatBytes(p.stats.memoryBytes) : '--'}
              />
              <FooterStatLink
                label={p.strings.localProxy}
                value={p.localPortText}
                tag={p.settings?.allowLan ? 'LAN' : undefined}
                onClick={p.onOpenLocalProxy}
              />
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

// =================================================================================================
// Style 4: COMPACT — Full-Viewport High-Density Command Strip + Split Inspector Table
// =================================================================================================

export const DesktopCompactBody: React.FC<DesktopDashboardViewProps> = (p) => {
  const stop = p.isRunning || !!p.proxyWarning || !!p.cancelLabel
  const { headlineTitle, protocolShort, activeLatency, isTesting, canSwitchGroup } = resolveActiveHeadline(p)
  const totalSession = p.stats.downlinkTotal + p.stats.uplinkTotal

  return (
    <div
      className="rounded-[24px] overflow-hidden flex flex-col lg:min-h-[calc(100vh-98px)]"
      style={{
        backgroundColor: 'var(--hb-card)',
        border: '1px solid var(--hb-card-border)'
      }}
    >
      {/* Slim Desktop Command Header */}
      <div className="px-6 py-4 flex flex-wrap items-center justify-between gap-4 shrink-0">
        <div className="flex items-center gap-3 min-w-0 flex-1">
          <PulsingStatusDot active={p.isRunning && !p.proxyWarning} color={p.dotColor} />
          {canSwitchGroup ? (
            <PrismPopoverMenu
              trigger={
                <button
                  type="button"
                  className="flex items-center gap-1.5 min-w-0 cursor-pointer hover:opacity-80"
                >
                  <span className="text-[17px] font-bold tracking-tight truncate">{headlineTitle}</span>
                  <HacIcon glyph="ChevronDown" size={14} color="var(--hb-text-faint)" />
                </button>
              }
              actions={p.policyModels.map((m) => ({
                label: m.displayName,
                selected: m.tag === p.activePolicyGroup?.tag,
                onClick: () => p.onSwitchPolicyGroup(m.tag)
              }))}
            />
          ) : (
            <button
              type="button"
              onClick={() => {
                if (p.isPolicyMode && p.activePolicyGroup) {
                  p.onOpenPolicyGroup(p.activePolicyGroup.tag)
                } else {
                  p.onOpenProxies()
                }
              }}
              className="flex items-center gap-1.5 min-w-0 cursor-pointer hover:opacity-80"
            >
              <span className="text-[17px] font-bold tracking-tight truncate">{headlineTitle}</span>
              <HacIcon glyph="ChevronRight" size={14} color="var(--hb-text-faint)" />
            </button>
          )}

          {!p.isDirectMode && (p.selectedProfile || p.activePolicyGroup) && (
            <button
              type="button"
              onClick={p.onTestSelected}
              className="px-1.5 py-0.5 rounded-[7px] hb-mono text-[12px] font-medium cursor-pointer shrink-0 hover:opacity-80"
              style={{ color: latencyColor(activeLatency, isTesting) }}
            >
              {latencyText(activeLatency, isTesting, p.strings.timeout)}
            </button>
          )}
          <span
            className="hidden sm:inline-block text-[12px] hb-mono tabular-nums shrink-0"
            style={{ color: 'var(--hb-text-faint)' }}
          >
            {p.isRunning ? formatDuration(p.elapsedMs) : '--:--:--'}
          </span>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <div className="w-[210px]">
            <PrismSegmentedControl
              fullWidth
              value={p.settings?.outboundMode || 'RULE'}
              options={[
                { value: 'RULE', label: p.strings.modeRule },
                { value: 'GLOBAL', label: p.strings.modeGlobal },
                { value: 'DIRECT', label: p.strings.modeDirect }
              ]}
              onChange={(v) => p.onSelectOutboundMode(v as OutboundMode)}
            />
          </div>
          <button
            type="button"
            disabled={p.isTransitioning}
            onClick={p.onToggleCore}
            className="h-[34px] px-3.5 rounded-full flex items-center gap-1.5 text-[12.5px] font-semibold shrink-0 cursor-pointer hb-interactive hover:opacity-90 active:scale-95 transition-all"
            style={{
              backgroundColor: stop || p.isTransitioning ? 'var(--hb-block)' : 'var(--hb-primary)',
              color: stop || p.isTransitioning ? 'var(--hb-text)' : 'var(--hb-on-primary)'
            }}
          >
            {p.isTransitioning ? (
              <span
                className="h-3.5 w-3.5 rounded-full border-2 animate-spin"
                style={{ borderColor: 'var(--hb-primary)', borderTopColor: 'transparent' }}
              />
            ) : (
              <HacIcon
                glyph={stop ? 'Stop' : 'Play'}
                size={11}
                color={stop ? p.dotColor : 'var(--hb-on-primary)'}
                filled
              />
            )}
            <span>{p.cancelLabel || p.proxyWarning?.retry || (stop ? p.strings.dashboardActionDisconnect : p.strings.dashboardActionConnect)}</span>
          </button>
        </div>
      </div>

      <PrismHairlineDivider startIndent={0} endIndent={0} />

      {/* 2-Column Full-Height Split Desktop Inspector Body */}
      <div className="flex-1 grid grid-cols-1 lg:grid-cols-[1.38fr_1fr]">
        {/* Left: Expanding Telemetry Graph + Egress */}
        <div className="p-6 flex flex-col justify-between gap-4">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-2">
              <HacIcon glyph="Speed" size={15} color="var(--hb-text-muted)" />
              <span className="text-[13px] font-semibold">{p.strings.networkSpeed}</span>
            </div>
            <div className="flex items-center gap-4 text-[13.5px] hb-mono font-semibold">
              <span className="inline-flex items-center gap-1" style={{ color: 'var(--hb-primary)' }}>
                <HacIcon glyph="ArrowDown" size={12} color="var(--hb-primary)" />
                {formatSpeed(p.stats.downlinkRate)}
              </span>
              <span className="inline-flex items-center gap-1" style={{ color: 'var(--hb-text-muted)' }}>
                <HacIcon glyph="ArrowUp" size={12} color="var(--hb-text-muted)" />
                {formatSpeed(p.stats.uplinkRate)}
              </span>
            </div>
          </div>

          <div className="flex-1 min-h-[210px]">
            <TrafficChart history={p.history} height={210} fill />
          </div>

          <div className="pt-4 border-t space-y-2.5" style={{ borderColor: 'var(--hb-divider)' }}>
            <InlineEgressControl p={p} />
            {p.egressIp && p.detailsExpanded && <EgressExpandedDrawer p={p} />}
          </div>
        </div>

        {/* Right: Intake Toggles + Full-Height Key-Value Inspector Rows */}
        <div
          className="flex flex-col justify-between border-t lg:border-t-0 lg:border-l"
          style={{ borderColor: 'var(--hb-divider)' }}
        >
          <div className="p-5 space-y-2">
            {p.localPortPanel ?? p.intakeItems.map((item) => (
              <DesktopIntakeControlRow key={item.id} item={item} />
            ))}
          </div>

          <div className="pb-1">
            <CompactRow
              label={p.strings.dashboardIntakeLabel}
              value={p.intakeSummary}
            />
            <CompactRow label={p.strings.dashboardProtocolLabel} value={protocolShort} />
            <CompactRow
              label={p.strings.dashboardDurationLabel}
              value={p.isRunning ? formatDuration(p.elapsedMs) : '--:--:--'}
            />
            <CompactRow
              label={p.strings.sessionTraffic}
              value={formatBytes(totalSession)}
              onClick={p.onOpenTrafficStats}
            />
            <CompactRow
              label={p.strings.activeConnections}
              value={`${p.stats.activeConnections}`}
              onClick={p.onOpenConnections}
            />
            <CompactRow
              label={p.strings.coreMemory}
              value={p.stats.memoryBytes > 0 ? formatBytes(p.stats.memoryBytes) : '--'}
            />
            <CompactRow
              label={p.strings.localProxy}
              value={p.localPortText}
              tag={p.settings?.allowLan ? 'LAN' : undefined}
              onClick={p.onOpenLocalProxy}
            />
          </div>
        </div>
      </div>
    </div>
  )
}

// =================================================================================================
// 2x2 Desktop Style Picker Dialog (Widescreen Wireframe Previews Matching Actual Desktop Layouts)
// =================================================================================================

export const DesktopStylePickerDialog: React.FC<{
  open: boolean
  currentStyle: DesktopDashboardStyle
  isDark: boolean
  strings: DesktopStrings
  onSelect: (style: DesktopDashboardStyle) => void
  onClose: () => void
}> = ({ open, currentStyle, isDark, strings, onSelect, onClose }) => {
  const options: { id: DesktopDashboardStyle; label: string }[] = [
    { id: 'CLASSIC', label: strings.dashboardStyleClassic },
    { id: 'LANDMARK', label: strings.dashboardStyleLandmark },
    { id: 'FOCUS', label: strings.dashboardStyleFocus },
    { id: 'COMPACT', label: strings.dashboardStyleCompact }
  ]

  const bg = isDark ? '#141416' : '#EEF1F7'
  const softCanvas = isDark ? '#121214' : '#F6F8FC'
  const card = isDark ? '#232326' : '#FFFFFF'
  const lineSoft = isDark ? 'rgba(255,255,255,0.14)' : 'rgba(0,0,0,0.09)'
  const unselectedBorder = isDark ? 'rgba(255,255,255,0.14)' : '#D5DCE8'

  return (
    <PrismDialog open={open} title={strings.dashboardStyleTitle} onClose={onClose} widthClass="max-w-lg">
      <div className="grid grid-cols-2 gap-3.5 pt-1">
        {options.map((opt) => {
          const selected = opt.id === currentStyle
          return (
            <button
              key={opt.id}
              type="button"
              onClick={() => {
                onSelect(opt.id)
                onClose()
              }}
              className="group flex flex-col items-center cursor-pointer active:scale-[0.97] transition-transform"
            >
              <div
                className="relative w-full h-[116px] rounded-[16px] overflow-hidden transition-colors"
                style={{
                  border: selected ? '2px solid var(--hb-primary)' : `1px solid ${unselectedBorder}`
                }}
              >
                <svg viewBox="0 0 200 116" className="w-full h-full block">
                  {opt.id === 'LANDMARK' && (
                    <>
                      <defs>
                        <linearGradient id="desk-prev-sky" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="rgba(var(--hb-primary-rgb), 0.18)" />
                          <stop offset="100%" stopColor="rgba(var(--hb-primary-rgb), 0.05)" />
                        </linearGradient>
                      </defs>
                      <rect width="200" height="116" fill={bg} />
                      {/* Top Widescreen Landmark Hero Banner */}
                      <rect x="8" y="8" width="184" height="50" rx="9" fill="url(#desk-prev-sky)" />
                      <path
                        d="M8,46 L8,34 L54,31 L114,18 L156,33 L192,30 L192,46 Z"
                        fill="rgba(var(--hb-primary-rgb), 0.22)"
                      />
                      <path d="M40,44 L49,20 L58,44 Z" fill="rgba(var(--hb-primary-rgb), 0.56)" />
                      <rect x="74" y="30" width="10" height="14" fill="rgba(var(--hb-primary-rgb), 0.40)" />
                      <circle cx="144" cy="21" r="4.5" fill={isDark ? 'rgba(255,255,255,0.22)' : 'rgba(255,255,255,0.85)'} />
                      <rect x="15" y="14" width="48" height="4" rx="2" fill={lineSoft} />
                      <rect x="158" y="12" width="26" height="9" rx="4.5" fill={card} />
                      <rect x="8" y="42" width="184" height="16" rx="6" fill={card} />
                      <rect x="16" y="48.5" width="32" height="3.5" rx="1.7" fill={lineSoft} />
                      <rect x="60" y="48.5" width="34" height="3.5" rx="1.7" fill={lineSoft} />
                      <rect x="132" y="48.5" width="50" height="3.5" rx="1.7" fill={lineSoft} />
                      {/* Bottom 2-Column Desktop Bento */}
                      <rect x="8" y="64" width="108" height="44" rx="9" fill={card} />
                      <path
                        d="M16,90 C40,76 68,94 108,80"
                        fill="none"
                        stroke="var(--hb-primary)"
                        strokeWidth="1.8"
                        strokeLinecap="round"
                      />
                      <rect x="16" y="98" width="92" height="3" rx="1.5" fill={lineSoft} />
                      <rect x="122" y="64" width="70" height="44" rx="9" fill={card} />
                      <rect x="129" y="71" width="56" height="8" rx="4" fill="rgba(var(--hb-primary-rgb), 0.14)" />
                      <rect x="129" y="84" width="56" height="6" rx="3" fill={lineSoft} />
                      <rect x="129" y="94" width="56" height="6" rx="3" fill={lineSoft} />
                    </>
                  )}
                  {opt.id === 'CLASSIC' && (
                    <>
                      <rect width="200" height="116" fill={bg} />
                      <rect x="8" y="8" width="108" height="48" rx="9" fill={card} />
                      <rect x="16" y="16" width="46" height="4.5" rx="2" fill={lineSoft} />
                      <rect x="88" y="14" width="20" height="10" rx="5" fill="var(--hb-primary)" />
                      <rect x="16" y="34" width="84" height="12" rx="4" fill={bg} />
                      <rect x="122" y="8" width="70" height="48" rx="9" fill={card} />
                      <rect x="129" y="16" width="56" height="8" rx="4" fill="rgba(var(--hb-primary-rgb), 0.14)" />
                      <rect x="129" y="30" width="56" height="18" rx="5" fill={bg} />
                      <rect x="8" y="62" width="184" height="22" rx="8" fill={card} />
                      <path
                        d="M18,78 C64,65 118,81 182,70"
                        fill="none"
                        stroke="var(--hb-primary)"
                        strokeWidth="1.8"
                        strokeLinecap="round"
                      />
                      <rect x="8" y="89" width="43" height="19" rx="6" fill={card} />
                      <rect x="55" y="89" width="43" height="19" rx="6" fill={card} />
                      <rect x="102" y="89" width="43" height="19" rx="6" fill={card} />
                      <rect x="149" y="89" width="43" height="19" rx="6" fill={card} />
                    </>
                  )}
                  {opt.id === 'FOCUS' && (
                    <>
                      <rect width="200" height="116" fill={bg} />
                      {/* Left Focus Sanctuary Column */}
                      <rect x="8" y="8" width="66" height="100" rx="10" fill={card} />
                      <circle cx="41" cy="54" r="21" fill="rgba(var(--hb-primary-rgb), 0.14)" />
                      <rect x="37" y="42" width="16" height="16" rx="4.5" fill="var(--hb-primary)" />
                      <rect
                        x="28"
                        y="48"
                        width="16"
                        height="16"
                        rx="4.5"
                        fill={isDark ? 'rgba(44,44,48,0.9)' : 'rgba(255,255,255,0.95)'}
                        stroke="rgba(var(--hb-primary-rgb), 0.55)"
                        strokeWidth="1.2"
                      />
                      <rect x="21" y="18" width="40" height="5" rx="2.5" fill={lineSoft} />
                      <rect x="18" y="94" width="46" height="4" rx="2" fill={lineSoft} />
                      {/* Right Controls + Graph Stack */}
                      <rect x="80" y="8" width="112" height="42" rx="9" fill={card} />
                      <rect x="88" y="16" width="52" height="5" rx="2.5" fill={lineSoft} />
                      <rect x="148" y="15" width="36" height="7" rx="3.5" fill="rgba(var(--hb-primary-rgb), 0.16)" />
                      <rect x="88" y="30" width="30" height="11" rx="4" fill={bg} />
                      <rect x="122" y="30" width="30" height="11" rx="4" fill={bg} />
                      <rect x="156" y="30" width="28" height="11" rx="4" fill={bg} />
                      <rect x="80" y="56" width="112" height="52" rx="9" fill={card} />
                      <path
                        d="M88,88 C116,72 146,92 184,78"
                        fill="none"
                        stroke="var(--hb-primary)"
                        strokeWidth="1.8"
                        strokeLinecap="round"
                      />
                      <rect x="88" y="96" width="96" height="3.5" rx="1.7" fill={lineSoft} />
                    </>
                  )}
                  {opt.id === 'COMPACT' && (
                    <>
                      <rect width="200" height="116" fill={softCanvas} />
                      <rect x="8" y="8" width="184" height="100" rx="10" fill={card} />
                      {/* Top Command Strip */}
                      <rect x="16" y="16" width="54" height="6" rx="3" fill={lineSoft} />
                      <rect x="118" y="15" width="40" height="8" rx="4" fill="rgba(var(--hb-primary-rgb), 0.14)" />
                      <circle cx="176" cy="19" r="5" fill="var(--hb-primary)" />
                      <line x1="8" y1="31" x2="192" y2="31" stroke={lineSoft} strokeWidth="1" />
                      {/* Split Left Chart | Right Table */}
                      <line x1="112" y1="31" x2="112" y2="108" stroke={lineSoft} strokeWidth="1" />
                      <path
                        d="M16,74 C40,56 68,80 104,64"
                        fill="none"
                        stroke="var(--hb-primary)"
                        strokeWidth="1.8"
                        strokeLinecap="round"
                      />
                      <rect x="16" y="92" width="82" height="4" rx="2" fill={lineSoft} />
                      {[42, 56, 70, 84, 96].map((y) => (
                        <g key={y}>
                          <rect x="120" y={y} width="30" height="3.5" rx="1.7" fill={lineSoft} />
                          <rect x="164" y={y} width="20" height="3.5" rx="1.7" fill={lineSoft} />
                        </g>
                      ))}
                    </>
                  )}
                </svg>

                {selected && (
                  <span
                    className="absolute top-2 right-2 h-[18px] w-[18px] rounded-full flex items-center justify-center"
                    style={{ backgroundColor: 'var(--hb-primary)' }}
                  >
                    <HacIcon glyph="Check" size={10} color="var(--hb-on-primary)" />
                  </span>
                )}
              </div>
              <span
                className="mt-2 text-[12.5px] font-medium"
                style={{ color: selected ? 'var(--hb-primary)' : 'var(--hb-text-muted)' }}
              >
                {opt.label}
              </span>
            </button>
          )
        })}
      </div>
    </PrismDialog>
  )
}

// =================================================================================================
// Shared Compact Desktop Sub-components
// =================================================================================================

const DesktopIntakeControlRow: React.FC<{ item: DesktopIntakeItem; compact?: boolean }> = ({
  item,
  compact = false
}) => {
  const Label = item.onLabelClick ? 'button' : 'div'
  const accentColor =
    item.statusTone === 'danger'
      ? 'var(--hb-red)'
      : item.statusTone === 'warning'
        ? 'var(--hb-amber)'
        : item.active
          ? 'var(--hb-primary)'
          : 'var(--hb-text-muted)'

  return (
    <div
      className={`rounded-[14px] flex items-center justify-between gap-2.5 transition-colors ${
        compact ? 'px-3 py-2' : 'px-3.5 py-2.5'
      }`}
      style={{
        backgroundColor: item.active
          ? 'rgba(var(--hb-primary-rgb), 0.08)'
          : 'var(--hb-block)'
      }}
    >
      <Label
        type={item.onLabelClick ? 'button' : undefined}
        className={`flex items-center gap-2.5 min-w-0 flex-1 text-left rounded-lg focus-visible:outline-2 ${
          item.onLabelClick ? 'cursor-pointer hover:opacity-80' : ''
        }`}
        onClick={item.onLabelClick}
      >
        <span
          className="h-7 w-7 rounded-[9px] flex items-center justify-center shrink-0"
          style={{
            backgroundColor: item.active ? 'rgba(var(--hb-primary-rgb), 0.14)' : 'var(--hb-card)'
          }}
        >
          <HacIcon glyph={item.glyph} size={14} color={accentColor} />
        </span>
        <span className={`min-w-0 flex ${item.action ? 'flex-col items-start gap-1' : 'items-center gap-1.5'} whitespace-nowrap overflow-hidden`}>
          <span className="text-[13px] font-medium truncate">{item.title}</span>
          {item.badge && (
            <TinyTagPill text={item.badge} accentColor={item.badgeColor || 'var(--hb-text-muted)'} />
          )}
          {item.onLabelClick && (
            <HacIcon glyph="ChevronRight" size={12} color="var(--hb-text-faint)" className="shrink-0" />
          )}
        </span>
      </Label>

      {item.action ?? <PrismSwitch label={item.title} checked={item.checked} disabled={item.disabled} onChange={item.onChange} />}
    </div>
  )
}

const InlineEgressControl: React.FC<{ p: DesktopDashboardViewProps; compact?: boolean }> = ({
  p,
  compact = false
}) => (
  <div className="flex items-center justify-between gap-2 min-w-0 min-h-[38px]">
    <div className="flex items-center gap-2.5 min-w-0">
      <CountryFlagSvg countryCode={p.egressIp?.countryCode} width={compact ? 24 : 28} height={compact ? 16 : 19} />
      <div className="min-w-0">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={p.egressIp ? p.onToggleIpReveal : p.onRefreshEgressIp}
            className="text-left cursor-pointer hover:opacity-80 truncate"
          >
            <span
              className={p.egressIp ? 'hb-mono text-[13.5px] font-bold' : 'text-[12px]'}
              style={{ color: p.egressIp ? 'var(--hb-text)' : 'var(--hb-text-muted)' }}
            >
              {p.egressIp
                ? p.ipRevealed
                  ? p.egressIp.ip
                  : maskIp(p.egressIp.ip)
                : p.egressLoading
                  ? p.strings.egressDetecting
                  : p.egressPlaceholder}
            </span>
          </button>
          {!compact && p.qMeta && <TinyTagPill text={p.qMeta.text} accentColor={p.qMeta.color} />}
        </div>
        {p.egressIp && p.orgSummary ? (
          <button
            type="button"
            onClick={p.onToggleDetailsExpanded}
            className="mt-0.5 flex items-center gap-1 text-[11px] cursor-pointer hover:opacity-80 max-w-full"
            style={{ color: 'var(--hb-text-muted)' }}
          >
            <span className="truncate">{p.orgSummary}</span>
            {!compact && (
              <HacIcon
                glyph="ChevronDown"
                size={10}
                color="var(--hb-text-faint)"
                style={{
                  transform: p.detailsExpanded ? 'rotate(180deg)' : 'rotate(0deg)',
                  transition: 'transform 180ms ease'
                }}
              />
            )}
          </button>
        ) : !p.egressIp && p.egressLoading ? (
          <div
            className="mt-1 h-[10px] w-[92px] rounded-full"
            style={{ backgroundColor: 'var(--hb-block)' }}
            aria-hidden="true"
          />
        ) : null}
      </div>
    </div>
    <PrismTooltip content={p.strings.refresh}>
      <button
        type="button"
        disabled={p.egressLoading}
        aria-label={p.strings.refresh}
        onClick={p.onRefreshEgressIp}
        className="h-7 w-7 rounded-full flex items-center justify-center shrink-0 cursor-pointer hover:opacity-80"
        style={{ backgroundColor: 'var(--hb-block)' }}
      >
        <HacIcon
          glyph="Sync"
          size={12}
          color="var(--hb-text-muted)"
          className={p.egressLoading ? 'animate-spin' : ''}
        />
      </button>
    </PrismTooltip>
  </div>
)

const EgressExpandedDrawer: React.FC<{ p: DesktopDashboardViewProps }> = ({ p }) => {
  if (!p.egressIp) return null
  return (
    <div
      className="rounded-[14px] px-4 py-2.5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-5 gap-y-1.5 text-[12px]"
      style={{ backgroundColor: 'var(--hb-block)' }}
    >
      <EgressMetaLine label={p.strings.orgLabel} value={p.egressIp.org || '--'} />
      {p.egressIp.asn && <EgressMetaLine label="ASN" value={p.egressIp.asn} mono />}
      {p.locationText && <EgressMetaLine label={p.strings.egressLocationLabel} value={p.locationText} />}
      {p.typeLabel && <EgressMetaLine label="Type" value={p.typeLabel} />}
      <div className="flex items-center justify-between gap-2">
        <EgressMetaLine label={p.strings.egressFullIpLabel} value={p.egressIp.ip} mono />
        <button
          type="button"
          onClick={() => p.onCopyIp(p.egressIp!.ip)}
          className="h-6 w-6 rounded-full flex items-center justify-center shrink-0 cursor-pointer hover:opacity-80"
          style={{ backgroundColor: 'var(--hb-card)' }}
          title={p.strings.copyIp}
        >
          <HacIcon glyph="Copy" size={11} color="var(--hb-text-muted)" />
        </button>
      </div>
      {p.egressIp.source && <EgressMetaLine label={p.strings.egressSourceLabel} value={p.egressIp.source} mono />}
    </div>
  )
}

const EgressMetaLine: React.FC<{ label: string; value: string; mono?: boolean }> = ({ label, value, mono }) => (
  <div className="flex items-baseline gap-2 min-w-0">
    <span className="text-[11px] shrink-0" style={{ color: 'var(--hb-text-faint)' }}>
      {label}
    </span>
    <span className={`truncate hb-select-text ${mono ? 'hb-mono' : ''}`}>{value}</span>
  </div>
)

const FooterStatLink: React.FC<{
  label: string
  value: string
  tag?: string
  onClick?: () => void
}> = ({ label, value, tag, onClick }) => (
  <div
    onClick={onClick}
    className={`px-2.5 py-1.5 rounded-[12px] flex items-center justify-between gap-1.5 min-w-0 ${
      onClick ? 'cursor-pointer hover:bg-black/[0.03] dark:hover:bg-white/[0.04] transition-colors' : ''
    }`}
  >
    <div className="min-w-0">
      <div className="flex items-center gap-1.5 min-w-0">
        <span className="text-[11px] truncate" style={{ color: 'var(--hb-text-muted)' }}>
          {label}
        </span>
        {tag && <TinyTagPill text={tag} accentColor="var(--hb-primary)" />}
      </div>
      <div className="mt-0.5 text-[14px] font-semibold hb-mono truncate">{value}</div>
    </div>
    {onClick && <HacIcon glyph="ChevronRight" size={12} color="var(--hb-text-faint)" className="shrink-0" />}
  </div>
)

const CompactRow: React.FC<{
  label: string
  value: string
  tag?: string
  onClick?: () => void
}> = ({ label, value, tag, onClick }) => (
  <>
    <PrismHairlineDivider startIndent={18} endIndent={18} />
    <div
      onClick={onClick}
      className={`px-5 py-3 flex items-center justify-between gap-3 ${
        onClick ? 'cursor-pointer hover:bg-black/[0.02] dark:hover:bg-white/[0.03] transition-colors' : ''
      }`}
    >
      <span className="text-[12.5px]" style={{ color: 'var(--hb-text-muted)' }}>
        {label}
      </span>
      <div className="flex items-center gap-1.5 min-w-0">
        {tag && <TinyTagPill text={tag} accentColor="var(--hb-primary)" />}
        <span className="text-[13px] font-semibold hb-mono truncate">{value}</span>
        {onClick && <HacIcon glyph="ChevronRight" size={13} color="var(--hb-text-faint)" />}
      </div>
    </div>
  </>
)
