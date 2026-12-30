import React, { useCallback, useEffect, useMemo, useState } from 'react'
import type { AppTrafficRankItem, DomainTrafficRankItem, ProxyProfile, TrafficRange, TrafficStatsResponse } from '@shared/types'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import { PrismPageShell } from '@/prism/PrismLayout'
import {
  PrismCard,
  PrismConfirmDialog,
  PrismDialog,
  PrismGroupLabel,
  PrismHairlineDivider,
  PrismPillButton,
  PrismPopoverMenu,
  PrismSegmentedControl,
  PrismTextField,
  PrismTopIconButton,
  TinyTagPill
} from '@/prism/PrismKit'
import { useAppStore, type TrafficReset } from '@/store/useAppStore'
import { formatBytes, protocolShortTag } from '@/utils/format'
import { pollWhileVisible } from '@/utils/visibility'

type RankTab = 'apps' | 'domains' | 'nodes'
const byteUnits = { KB: 1024, MB: 1024 ** 2, GB: 1024 ** 3 }
type ThresholdUnit = keyof typeof byteUnits

function thresholdBytes(raw: string, unit: ThresholdUnit): number | null {
  const value = raw.trim()
  if (!value) return 0
  if (!/^(?:\d+(?:\.\d*)?|\.\d+)$/.test(value)) return null
  const bytes = Math.floor(Number(value) * byteUnits[unit])
  return Number.isSafeInteger(bytes) ? bytes : null
}

type TrafficView = TrafficStatsResponse & {
  labels: Map<number, Pick<ProxyProfile, 'name' | 'protocol'>>
}

const TRAFFIC_FILTER_STORAGE_KEY = 'hacbox.trafficFilter.v1'

interface TrafficFilterPrefs {
  includeProxy: boolean
  includeDirect: boolean
  minBytes: number
}

function rankTraffic<T extends AppTrafficRankItem | DomainTrafficRankItem>(
  rows: T[] = [], { includeProxy, includeDirect, minBytes }: TrafficFilterPrefs
) {
  return rows.map(row => {
    const proxyUp = includeProxy ? row.proxyUp : 0
    const proxyDown = includeProxy ? row.proxyDown : 0
    const directUp = includeDirect ? row.directUp : 0
    const directDown = includeDirect ? row.directDown : 0
    return { ...row, proxyUp, proxyDown, directUp, directDown, totalBytes: proxyUp + proxyDown + directUp + directDown }
  }).filter(row => row.totalBytes > 0 && row.totalBytes >= minBytes)
    .sort((a, b) => b.totalBytes - a.totalBytes)
}

function loadTrafficFilterPrefs(): TrafficFilterPrefs {
  try {
    const raw = localStorage.getItem(TRAFFIC_FILTER_STORAGE_KEY)
    if (!raw) return { includeProxy: true, includeDirect: true, minBytes: 0 }
    const parsed = JSON.parse(raw) as Partial<TrafficFilterPrefs>
    const includeProxy = parsed.includeProxy !== false
    const includeDirect = parsed.includeDirect !== false
    const minBytes = typeof parsed.minBytes === 'number' && Number.isSafeInteger(parsed.minBytes) && parsed.minBytes > 0 ? parsed.minBytes : 0
    return {
      includeProxy: includeProxy || !includeDirect,
      includeDirect: includeDirect || !includeProxy,
      minBytes
    }
  } catch {
    return { includeProxy: true, includeDirect: true, minBytes: 0 }
  }
}

function normalizeExeKey(raw?: string): string {
  if (!raw) return ''
  const norm = raw.replace(/\\/g, '/').trim().toLowerCase()
  const idx = norm.lastIndexOf('/')
  return idx >= 0 ? norm.slice(idx + 1) : norm
}

export const TrafficStatsPage: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
  const settings = useAppStore((s) => s.settings)
  const instance = useAppStore(s => s.status?.serverInstanceId)
  const installedApps = useAppStore((s) => s.installedApps)
  const loadInstalledApps = useAppStore((s) => s.loadInstalledApps)
  const fetchTrafficStats = useAppStore((s) => s.fetchTrafficStats)
  const resetTraffic = useAppStore((s) => s.resetTraffic)
  const resetting = useAppStore((s) => s.trafficResetBusy)
  const goBack = useAppStore((s) => s.goBack)

  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const stripEmojis = settings?.stripGroupEmojis !== false

  const [requestedRange, setRange] = useState<TrafficRange>('day')
  const [rankTab, setRankTab] = useState<RankTab>('apps')
  const [data, setData] = useState<TrafficView | null>(null)
  const [revision, setRevision] = useState(0)
  // Keep the previous totals, labels and chart together until the next snapshot arrives.
  const range = data?.range ?? requestedRange
  const pending = range !== requestedRange
  const [expandedKey, setExpandedKey] = useState<string | null>(null)
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null)
  const [resetScope, setResetScope] = useState<TrafficReset | null>(null)
  const [filters, setFilters] = useState<TrafficFilterPrefs>(() => loadTrafficFilterPrefs())
  const [thresholdDialogOpen, setThresholdDialogOpen] = useState(false)
  const [thresholdUnit, setThresholdUnit] = useState<ThresholdUnit>('MB')
  const [thresholdAmount, setThresholdAmount] = useState('')

  const updateFilters = useCallback((next: TrafficFilterPrefs) => {
    const safe: TrafficFilterPrefs = {
      includeProxy: next.includeProxy || !next.includeDirect,
      includeDirect: next.includeDirect || !next.includeProxy,
      minBytes: Math.max(0, Math.floor(next.minBytes || 0))
    }
    setFilters(safe)
    try {
      localStorage.setItem(TRAFFIC_FILTER_STORAGE_KEY, JSON.stringify(safe))
    } catch {
      // ignore storage quota failures
    }
  }, [])

  const threshold = thresholdBytes(thresholdAmount, thresholdUnit)
  const editThreshold = (bytes: number) => {
    const unit = bytes >= byteUnits.GB ? 'GB' : bytes >= byteUnits.MB || !bytes ? 'MB' : 'KB'
    setThresholdUnit(unit)
    setThresholdAmount(bytes ? String(bytes / byteUnits[unit]) : '')
  }
  const openThresholdDialog = () => {
    editThreshold(filters.minBytes)
    setThresholdDialogOpen(true)
  }

  useEffect(() => {
    setHoveredIdx(null)
    setExpandedKey(null)
  }, [requestedRange, revision])

  useEffect(() => {
    // A restore can reuse an ID before the next stats poll. Keep the display
    // labels and their totals together, without retaining any node secrets.
    return pollWhileVisible(5000, async current => {
      const { profiles, configRevision } = useAppStore.getState()
      const labels = new Map(profiles.map(({ id, name, protocol }) => [id, { name, protocol }]))
      const res = await fetchTrafficStats(requestedRange)
      if (current() && res.range === requestedRange && configRevision === useAppStore.getState().configRevision) {
        setData({ ...res, labels })
      }
    })
  }, [fetchTrafficStats, requestedRange, revision, instance])

  useEffect(() => {
    void loadInstalledApps({ silent: true, force: false })
  }, [loadInstalledApps])

  // Build quick lookup from executable filename / full path -> installed app icon & label.
  const appMetaByKey = useMemo(() => {
    const map = new Map<string, { name: string; iconData?: string }>()
    for (const app of installedApps) {
      const entry = { name: app.name, iconData: app.iconData }
      if (app.execPath) {
        map.set(app.execPath.replace(/\\/g, '/').toLowerCase(), entry)
        const base = normalizeExeKey(app.execPath)
        if (base && !map.has(base)) map.set(base, entry)
      }
      if (app.bundleId) {
        map.set(app.bundleId.toLowerCase(), entry)
      }
    }
    return map
  }, [installedApps])

  const stripLabel = (raw: string) =>
    stripEmojis
      ? raw
          .replace(/^[\p{Emoji_Presentation}\p{Extended_Pictographic}\u{1F1E6}-\u{1F1FF}\uFE0F\uFE0E\u200D\s|｜\-–—•·]+/gu, '')
          .trim() || raw
      : raw

  const includeProxy = filters.includeProxy
  const includeDirect = filters.includeDirect
  const minBytes = filters.minBytes

  const proxyTotal = includeProxy ? (data?.proxyUp ?? 0) + (data?.proxyDown ?? 0) : 0
  const directTotal = includeDirect ? (data?.directUp ?? 0) + (data?.directDown ?? 0) : 0
  const totalBytes = proxyTotal + directTotal
  const downTotal = (includeProxy ? data?.proxyDown ?? 0 : 0) + (includeDirect ? data?.directDown ?? 0 : 0)
  const upTotal = (includeProxy ? data?.proxyUp ?? 0 : 0) + (includeDirect ? data?.directUp ?? 0 : 0)

  const buckets = useMemo(
    () =>
      (data?.buckets ?? []).map((b) => {
        const p = includeProxy ? b.proxyBytes : 0
        const d = includeDirect ? b.directBytes : 0
        return { ...b, proxyBytes: p, directBytes: d, totalBytes: p + d }
      }),
    [data?.buckets, includeProxy, includeDirect]
  )

  // Only rank the visible tab on each poll.
  const ranked = useMemo(() => {
    if (rankTab === 'apps') return rankTraffic(data?.apps, filters)
    if (rankTab === 'domains') return rankTraffic(data?.domains, filters)
    return []
  }, [rankTab, data?.apps, data?.domains, filters])
  const maxRowBytes = Math.max(1, ranked[0]?.totalBytes ?? 0)

  const maxBucketBytes = useMemo(
    () => Math.max(1, ...buckets.map((b) => b.totalBytes)),
    [buckets]
  )
  const hasBucketData = useMemo(() => buckets.some((b) => b.totalBytes > 0), [buckets])

  const rankedNodes = useMemo(() => {
    if (rankTab !== 'nodes' || !includeProxy) return []
    return Object.entries(data?.nodes ?? {})
      .map(([key, bytes]) => {
        const id = Number(key)
        if (id === 0) return { id, name: strings.trafficArchivedNodes, protocol: undefined, ...bytes }
        const profile = data?.labels.get(id)
        return { id, name: profile?.name ?? `#${key}`, protocol: profile?.protocol, ...bytes }
      })
      .filter((node) => node.txBytes + node.rxBytes >= Math.max(1, minBytes))
      .sort((a, b) => b.txBytes + b.rxBytes - (a.txBytes + a.rxBytes))
  }, [rankTab, data, strings.trafficArchivedNodes, includeProxy, minBytes])

  const maxNodeBytes = rankedNodes[0]
    ? Math.max(1, (rankedNodes[0].txBytes || 0) + (rankedNodes[0].rxBytes || 0))
    : 1

  const resets = [
    { scope: 'history', label: strings.trafficHistoryOnlyTitle, hint: strings.trafficHistoryOnlyHint },
    { scope: 'profiles', label: strings.trafficResetConfirmTitle, hint: strings.trafficResetConfirmHint },
    { scope: 'all', label: strings.trafficClearAllTitle, hint: strings.trafficClearAllHint }
  ] as const
  const confirmation = resets.find(item => item.scope === resetScope)
  const activeBucket = hoveredIdx !== null ? buckets[hoveredIdx] ?? null : null

  const axisLabels = useMemo(() => {
    if (range === 'day') return ['00', '06', '12', '18', '23']
    if (range === 'week') return buckets.map((b) => b.label)
    return [0, 7, 14, 21, 29].map((i) => buckets[i]?.label).filter(Boolean) as string[]
  }, [range, buckets])

  return (
    <PrismPageShell
      title={strings.trafficStatsTitle}
      showBack={!embedded}
      onBack={embedded ? undefined : goBack}
      embedded={embedded}
      maxWidth={920}
      actions={
        <PrismPopoverMenu
          trigger={(open) => (
            <PrismTopIconButton
              glyph="More"
              title={strings.trafficStatsTitle}
              active={open}
              onClick={() => {}}
            />
          )}
          actions={[
            {
              label: strings.trafficFilterProxy,
              selected: includeProxy,
              onClick: () => {
                if (!includeProxy || includeDirect) {
                  updateFilters({ ...filters, includeProxy: !includeProxy })
                }
              }
            },
            {
              label: strings.trafficFilterDirect,
              selected: includeDirect,
              onClick: () => {
                if (!includeDirect || includeProxy) {
                  updateFilters({ ...filters, includeDirect: !includeDirect })
                }
              }
            },
            {
              label:
                minBytes > 0
                  ? `${strings.trafficFilterMinTitle} (≥ ${formatBytes(minBytes)})`
                  : strings.trafficFilterMinTitle,
              glyph: 'Filter',
              selected: minBytes > 0,
              onClick: openThresholdDialog
            },
            ...resets.map(({ scope, label }) => ({
              label, glyph: 'Delete' as const, danger: true, disabled: resetting,
              onClick: () => setResetScope(scope)
            }))
          ]}
        />
      }
    >
      <div
        aria-busy={pending}
        className={`space-y-4 [&>section]:transition-opacity [&>div]:transition-opacity ${
          pending ? '[&>*:not(:first-child)]:opacity-50 [&>*:not(:first-child)]:pointer-events-none' : ''
        }`}
      >
        {/* Range Switcher */}
        <PrismSegmentedControl
          fullWidth
          options={[
            { value: 'day', label: strings.trafficRangeDay },
            { value: 'week', label: strings.trafficRangeWeek },
            { value: 'month', label: strings.trafficRangeMonth }
          ]}
          value={requestedRange}
          onChange={(v) => setRange(v as TrafficRange)}
        />

        {/* Card 1: Clean Total + Stacked Trend Bar Chart */}
        <PrismCard radius={26}>
          <div className="flex items-start justify-between gap-4">
            <div>
              <div className="text-[30px] font-bold hb-mono tracking-tight leading-tight">
                {formatBytes(totalBytes)}
              </div>
              <div className="flex items-center gap-4 mt-1.5 text-[12px]">
                {includeProxy && (
                  <span className="flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full" style={{ backgroundColor: 'var(--hb-primary)' }} />
                    <span style={{ color: 'var(--hb-text-muted)' }}>{strings.outboundProxy}</span>
                    <span className="hb-mono font-medium">{formatBytes(proxyTotal)}</span>
                  </span>
                )}
                {includeDirect && (
                  <span className="flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full" style={{ backgroundColor: 'var(--hb-chart-direct)' }} />
                    <span style={{ color: 'var(--hb-text-muted)' }}>{strings.outboundDirect}</span>
                    <span className="hb-mono font-medium">{formatBytes(directTotal)}</span>
                  </span>
                )}
              </div>
            </div>

            {activeBucket && (
              <div
                className="px-3 py-1 rounded-full text-[11.5px] hb-mono flex items-center gap-2 shrink-0"
                style={{ backgroundColor: 'var(--hb-block)' }}
              >
                <span style={{ color: 'var(--hb-text-muted)' }}>{activeBucket.label}</span>
                <span className="font-semibold">{formatBytes(activeBucket.totalBytes)}</span>
              </div>
            )}
          </div>

          {/* Stacked Bar Chart */}
          <div className="mt-5">
            <div className="h-[118px] flex items-end justify-between gap-1 select-none">
              {buckets.map((bucket, idx) => {
                const isDimmed = hoveredIdx !== null && hoveredIdx !== idx
                const maxBarW = range === 'week' ? 24 : range === 'day' ? 12 : 9
                const chartPx = 114
                const rawTotalPx =
                  hasBucketData && bucket.totalBytes > 0
                    ? Math.max(maxBarW, Math.round((bucket.totalBytes / maxBucketBytes) * chartPx))
                    : 0
                const hasProxy = bucket.proxyBytes > 0
                const hasDirect = bucket.directBytes > 0
                let proxyPx = 0
                let directPx = 0
                if (rawTotalPx > 0) {
                  if (hasProxy && hasDirect) {
                    const effTotal = Math.min(chartPx, Math.max(rawTotalPx, maxBarW * 2))
                    const ratio = bucket.proxyBytes / bucket.totalBytes
                    proxyPx = Math.min(effTotal - maxBarW, Math.max(maxBarW, Math.round(effTotal * ratio)))
                    directPx = Math.max(maxBarW, effTotal - proxyPx)
                  } else if (hasProxy) {
                    proxyPx = rawTotalPx
                  } else {
                    directPx = rawTotalPx
                  }
                }

                return (
                  <div
                    key={bucket.key}
                    className="flex-1 h-full flex items-end justify-center cursor-pointer"
                    onMouseEnter={() => setHoveredIdx(idx)}
                    onMouseLeave={() => setHoveredIdx(null)}
                    onClick={() => setHoveredIdx((cur) => (cur === idx ? null : idx))}
                  >
                    {rawTotalPx === 0 ? (
                      <div
                        className="w-full rounded-full transition-opacity"
                        style={{
                          maxWidth: maxBarW,
                          height: 3,
                          backgroundColor: 'var(--hb-block)',
                          opacity: isDimmed ? 0.45 : 1
                        }}
                      />
                    ) : (
                      <div
                        className="w-full flex flex-col justify-end transition-all duration-200"
                        style={{
                          maxWidth: maxBarW,
                          height: proxyPx + directPx,
                          opacity: isDimmed ? 0.35 : 1
                        }}
                      >
                        {directPx > 0 && (
                          <div
                            className="w-full rounded-full shrink-0"
                            style={{
                              height: directPx,
                              backgroundColor: 'var(--hb-chart-direct)'
                            }}
                          />
                        )}
                        {proxyPx > 0 && (
                          <div
                            className="w-full rounded-full shrink-0"
                            style={{
                              height: proxyPx,
                              backgroundColor: 'var(--hb-primary)'
                            }}
                          />
                        )}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>

            {axisLabels.length > 0 && (
              <div
                className="flex items-center justify-between mt-2 text-[10.5px] hb-mono"
                style={{ color: 'var(--hb-text-muted)', opacity: 0.78 }}
              >
                {axisLabels.map((lbl, i) => (
                  <span key={`${lbl}-${i}`}>{lbl}</span>
                ))}
              </div>
            )}
          </div>

          <div className="my-3.5">
            <PrismHairlineDivider startIndent={0} endIndent={0} />
          </div>

          <div className="flex items-center justify-between text-[12.5px]">
            <span className="flex items-center gap-2">
              <span style={{ color: 'var(--hb-text-muted)' }}>{strings.trafficDownloadLabel}</span>
              <span className="hb-mono font-medium">{formatBytes(downTotal)}</span>
            </span>
            <span className="flex items-center gap-2">
              <span style={{ color: 'var(--hb-text-muted)' }}>{strings.trafficUploadLabel}</span>
              <span className="hb-mono font-medium">{formatBytes(upTotal)}</span>
            </span>
          </div>
        </PrismCard>

        {/* Card 2: Ranking (Apps | Domains | Nodes) */}
        <section>
          <div className="flex items-center justify-between pr-1">
            <div className="flex items-center gap-2">
              <PrismGroupLabel text={strings.trafficRankHeader} />
              {rankTab === 'nodes' && (
                <span
                  className="text-[11px] font-medium px-2 py-0.5 rounded-full"
                  style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
                >
                  {strings.trafficNodeScopeHint}
                </span>
              )}
            </div>
            {minBytes > 0 && (
              <button
                type="button"
                onClick={openThresholdDialog}
                className="text-[11.5px] hb-mono font-medium px-2 py-0.5 rounded-full cursor-pointer hover:opacity-80"
                style={{ color: 'var(--hb-primary)' }}
              >
                ≥ {formatBytes(minBytes)}
              </button>
            )}
          </div>
          <PrismCard radius={26} padding="pt-4 pb-1.5 px-0">
            <div className="px-4 mb-2.5">
              <PrismSegmentedControl
                fullWidth
                options={[
                  { value: 'apps', label: strings.trafficTabApps },
                  { value: 'domains', label: strings.trafficTabDomains },
                  { value: 'nodes', label: strings.trafficTabNodes }
                ]}
                value={rankTab}
                onChange={(v) => {
                  setRankTab(v as RankTab)
                  setExpandedKey(null)
                }}
              />
            </div>

            {rankTab !== 'nodes' ? (
              ranked.length === 0 ? (
                <div className="px-5 py-8 text-center text-[13px]" style={{ color: 'var(--hb-text-muted)' }}>
                  {rankTab === 'apps' ? strings.trafficAppEmpty : strings.trafficDomainEmpty}
                </div>
              ) : (
                <div>
                  {ranked.map((row, idx) => {
                    const isApp = 'appId' in row
                    const rowKey = isApp ? `app:${row.appId}` : `dom:${row.domain}`
                    const expanded = expandedKey === rowKey
                    const path = isApp ? row.processPath?.replace(/\\/g, '/').toLowerCase() : undefined
                    const meta = isApp && row.appId
                      ? (path && appMetaByKey.get(path)) || appMetaByKey.get(normalizeExeKey(row.processPath || row.appId))
                      : undefined
                    const displayName = isApp
                      ? (row.appId ? meta?.name || row.label || row.appId : strings.trafficOtherApps)
                      : row.domain
                    const totalPct = Math.max(3, Math.round((row.totalBytes / maxRowBytes) * 100))
                    const proxy = row.proxyUp + row.proxyDown
                    const direct = row.directUp + row.directDown
                    const proxyPct = 100 * proxy / row.totalBytes
                    const directPct = 100 * direct / row.totalBytes

                    return (
                      <React.Fragment key={rowKey}>
                        {idx > 0 && <PrismHairlineDivider startIndent={64} endIndent={16} />}
                        <button
                          type="button"
                          aria-expanded={expanded}
                          onClick={() => setExpandedKey(expanded ? null : rowKey)}
                          className="w-full text-left px-4 py-3 transition-colors hover:bg-[var(--hb-hover)]"
                        >
                          <div className="flex items-center gap-3">
                            <div
                              className="h-9 w-9 rounded-[10px] shrink-0 flex items-center justify-center overflow-hidden"
                              style={{ backgroundColor: 'var(--hb-block)' }}
                            >
                              {meta?.iconData ? (
                                <img src={meta.iconData} alt="" className="h-6 w-6 object-contain" />
                              ) : (
                                <HacIcon glyph={isApp ? 'Apps' : 'Proxies'} size={17} color="var(--hb-text-muted)" />
                              )}
                            </div>

                            <div className="min-w-0 flex-1">
                              <div className="flex items-center justify-between gap-3">
                                <span className="text-[13.5px] font-medium truncate">{displayName}</span>
                                <span className="text-[13px] font-semibold hb-mono shrink-0">
                                  {formatBytes(row.totalBytes)}
                                </span>
                              </div>
                              <div
                                className="h-[5px] w-full rounded-full overflow-hidden mt-2"
                                style={{ backgroundColor: 'var(--hb-block)' }}
                              >
                                <div className="h-full flex items-center" style={{ width: `${totalPct}%` }}>
                                  {proxyPct > 0 && (
                                    <div
                                      className="h-full rounded-full"
                                      style={{
                                        width: `${proxyPct}%`,
                                        minWidth: 5,
                                        backgroundColor: 'var(--hb-primary)'
                                      }}
                                    />
                                  )}
                                  {directPct > 0 && (
                                    <div
                                      className="h-full rounded-full"
                                      style={{
                                        width: `${directPct}%`,
                                        minWidth: 5,
                                        backgroundColor: 'var(--hb-chart-direct)'
                                      }}
                                    />
                                  )}
                                </div>
                              </div>
                            </div>
                          </div>

                          {expanded && (
                            <div
                              className="ml-12 mt-2.5 rounded-[12px] px-3 py-2 grid grid-cols-2 gap-x-6 gap-y-1.5 text-[11.5px]"
                              style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
                            >
                              {([
                                [strings.outboundProxy, proxy],
                                [strings.outboundDirect, direct],
                                [strings.trafficDownloadLabel, row.proxyDown + row.directDown],
                                [strings.trafficUploadLabel, row.proxyUp + row.directUp]
                              ] as const).map(([label, bytes]) => (
                                <div key={label} className="flex items-center justify-between gap-2">
                                  <span>{label}</span>
                                  <span className="hb-mono font-medium" style={{ color: 'var(--hb-text)' }}>
                                    {formatBytes(bytes)}
                                  </span>
                                </div>
                              ))}
                            </div>
                          )}
                        </button>
                      </React.Fragment>
                    )
                  })}
                </div>
              )
            ) : rankedNodes.length === 0 ? (
              <div className="px-5 py-8 text-center text-[13px]" style={{ color: 'var(--hb-text-muted)' }}>
                {strings.trafficNodeHistoryEmpty}
              </div>
            ) : (
              <div>
                {rankedNodes.slice(0, 20).map((node, idx) => {
                  const rowKey = `node:${node.id}`
                  const expanded = expandedKey === rowKey
                  const total = (node.txBytes || 0) + (node.rxBytes || 0)
                  const pct = Math.max(3, Math.round((total / maxNodeBytes) * 100))

                  return (
                    <React.Fragment key={rowKey}>
                      {idx > 0 && <PrismHairlineDivider startIndent={16} endIndent={16} />}
                      <button
                        type="button"
                        onClick={() => setExpandedKey(expanded ? null : rowKey)}
                        className="w-full text-left px-4 py-3 transition-colors hover:bg-[var(--hb-hover)]"
                      >
                        <div className="flex items-center justify-between gap-3">
                          <div className="flex items-center gap-2 min-w-0">
                            <span className="text-[13.5px] font-medium truncate">{stripLabel(node.name)}</span>
                            {node.protocol && <TinyTagPill text={protocolShortTag(node.protocol)} />}
                          </div>
                          <span className="text-[13px] font-semibold hb-mono shrink-0">{formatBytes(total)}</span>
                        </div>
                        <div
                          className="h-1 w-full rounded-full overflow-hidden mt-2"
                          style={{ backgroundColor: 'var(--hb-block)' }}
                        >
                          <div
                            className="h-full rounded-full"
                            style={{ width: `${pct}%`, backgroundColor: 'var(--hb-primary)' }}
                          />
                        </div>
                        {expanded && (
                          <div
                            className="mt-2.5 rounded-[12px] px-3 py-2 grid grid-cols-2 gap-x-6 text-[11.5px]"
                            style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span>{strings.trafficDownloadLabel}</span>
                              <span className="hb-mono font-medium" style={{ color: 'var(--hb-text)' }}>
                                {formatBytes(node.rxBytes || 0)}
                              </span>
                            </div>
                            <div className="flex items-center justify-between gap-2">
                              <span>{strings.trafficUploadLabel}</span>
                              <span className="hb-mono font-medium" style={{ color: 'var(--hb-text)' }}>
                                {formatBytes(node.txBytes || 0)}
                              </span>
                            </div>
                          </div>
                        )}
                      </button>
                    </React.Fragment>
                  )
                })}
              </div>
            )}
          </PrismCard>
        </section>
      </div>

      <PrismDialog
        open={thresholdDialogOpen}
        title={strings.trafficFilterMinTitle}
        onClose={() => setThresholdDialogOpen(false)}
        widthClass="max-w-sm"
      >
        <form
          className="space-y-3.5"
          onSubmit={(e) => {
            e.preventDefault()
            if (threshold === null) return
            updateFilters({ ...filters, minBytes: threshold })
            setThresholdDialogOpen(false)
          }}
        >
          <div className="flex flex-wrap gap-1.5">
            {[
              { label: strings.trafficFilterUnlimited, bytes: 0 },
              { label: '100 KB', bytes: 100 * 1024 },
              { label: '1 MB', bytes: 1024 ** 2 },
              { label: '10 MB', bytes: 10 * 1024 ** 2 },
              { label: '100 MB', bytes: 100 * 1024 ** 2 }
            ].map((preset) => {
              const active = threshold === preset.bytes
              return (
                <button
                  key={preset.label}
                  type="button"
                  onClick={() => editThreshold(preset.bytes)}
                  className="px-3 py-1 rounded-full text-[12px] font-medium cursor-pointer transition-colors"
                  style={{
                    backgroundColor: active ? 'var(--hb-primary)' : 'var(--hb-block)',
                    color: active ? 'var(--hb-on-primary)' : 'var(--hb-text)'
                  }}
                >
                  {preset.label}
                </button>
              )
            })}
          </div>
          <PrismSegmentedControl
            fullWidth
            value={thresholdUnit}
            options={[
              { value: 'KB', label: 'KB' },
              { value: 'MB', label: 'MB' },
              { value: 'GB', label: 'GB' }
            ]}
            onChange={(v) => setThresholdUnit(v as ThresholdUnit)}
          />
          <PrismTextField
            mono
            label={`${strings.trafficFilterCustomValue} (${thresholdUnit})`}
            value={thresholdAmount}
            onChange={setThresholdAmount}
          />
          {threshold === null && (
            <p role="alert" className="text-xs" style={{ color: 'var(--hb-red)' }}>{strings.trafficFilterInvalid}</p>
          )}
          <div className="flex justify-end gap-2 pt-1">
            <PrismPillButton variant="ghost" onClick={() => setThresholdDialogOpen(false)}>
              {strings.cancel}
            </PrismPillButton>
            <PrismPillButton type="submit" variant="primary" disabled={threshold === null}>
              {strings.save}
            </PrismPillButton>
          </div>
        </form>
      </PrismDialog>

      <PrismConfirmDialog
        destructive
        open={!!confirmation}
        title={confirmation?.label ?? ''}
        confirmText={strings.trafficResetHistoryBtn}
        cancelText={strings.cancel}
        hint={confirmation?.hint}
        onConfirm={() => {
          if (!confirmation || resetting) return
          setResetScope(null)
          void resetTraffic(confirmation.scope).then(ok => {
            if (!ok || confirmation.scope === 'profiles') return
            setData(null)
            setRevision(value => value + 1)
          })
        }}
        onClose={() => setResetScope(null)}
      />
    </PrismPageShell>
  )
}
