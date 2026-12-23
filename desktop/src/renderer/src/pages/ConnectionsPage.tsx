import React, { useEffect, useMemo, useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import { PrismPageShell, PrismToolbar } from '@/prism/PrismLayout'
import {
  PrismDialog,
  PrismGroupedCard,
  PrismHairlineDivider,
  PrismPillButton,
  PrismSearchBar,
  PrismSegmentedControl,
  PrismTooltip,
  TinyTagPill
} from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { formatBytes } from '@/utils/format'
import { isMacDesktop, macEdition } from '@/utils/identity'
import { pollWhileVisible } from '@/utils/visibility'
import { desktopNetwork, directConnection, selectConnections, subscriptionRules, type ActiveConnection, type PerAppEntry, type PerAppMatchMode, type RoutingRule } from '@shared/types'

// Preserve exact normalized host instead of naively stripping to the last 2 labels
// (which wrongly produces public/private suffixes like com.br, co.in, or github.io).
function extractDomainSuffix(rawHost?: string): string {
  const host = (rawHost || '').trim().replace(/\.+$/, '').toLowerCase()
  if (!host || host.includes(':')) return ''
  const parts = host.split('.').filter(Boolean)
  if (parts.length < 2) return ''
  if (parts.every((p) => /^\d+$/.test(p))) return ''
  return host
}

function extractExeName(procName?: string, procPath?: string): string {
  const raw = (procName || procPath || '').replace(/\\/g, '/').trim()
  if (!raw) return ''
  const idx = raw.lastIndexOf('/')
  return idx >= 0 ? raw.slice(idx + 1) : raw
}

export const ConnectionsPage: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
  const settings = useAppStore((s) => s.settings)
  const groups = useAppStore((s) => s.groups)
  const profiles = useAppStore((s) => s.profiles)
  const allRules = useAppStore((s) => s.rules)
  const allPolicyGroups = useAppStore((s) => s.policyGroups)
  const connections = useAppStore((s) => s.connections)
  const refreshConnections = useAppStore((s) => s.refreshConnections)
  const clearConnections = useAppStore((s) => s.clearConnections)
  const closeConnection = useAppStore((s) => s.closeConnection)
  const closeAllConnections = useAppStore((s) => s.closeAllConnections)
  const saveRule = useAppStore((s) => s.saveRule)
  const updateSettings = useAppStore((s) => s.updateSettings)
  const goBack = useAppStore((s) => s.goBack)
  const toast = useAppStore((s) => s.toast)

  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const stripEmojis = settings?.stripGroupEmojis !== false
  const [query, setQuery] = useState('')
  const [outboundFilter, setOutboundFilter] = useState<'all' | 'proxy' | 'direct'>('all')
  const [routeTarget, setRouteTarget] = useState<ActiveConnection | null>(null)
  const [routeByApp, setRouteByApp] = useState(true)
  const [routeOutbound, setRouteOutbound] = useState('proxy')

  const activeGroupId = useMemo(() => {
    const sel = profiles.find((p) => p.id === settings?.selectedProfileId)
    if (sel && groups.some((g) => g.id === sel.groupId)) return sel.groupId
    if (settings?.selectedGroupId && groups.some((g) => g.id === settings.selectedGroupId)) return settings.selectedGroupId
    return groups[0]?.id ?? 0
  }, [groups, profiles, settings?.selectedProfileId, settings?.selectedGroupId])

  const policyMode = Boolean(settings?.policyGroupsEnabled)
  const activeGroup = groups.find((g) => g.id === activeGroupId) || null
  const isFullSub = policyMode && activeGroup?.importMode === 'FULL_CONFIG'
  const activeRuleOriginId = useMemo(() => {
    if (isFullSub && activeGroup && subscriptionRules(activeGroup, allRules)) {
      return activeGroup.id
    }
    return 0
  }, [allRules, isFullSub, activeGroup])
  const scopedPolicyGroups = useMemo(() => {
    if (!policyMode) return []
    if (isFullSub && activeGroup) {
      const owned = allPolicyGroups.filter((pg) => (pg.originGroupId || 0) === activeGroup.id)
      if (owned.length > 0) return owned
    }
    return allPolicyGroups.filter((pg) => (pg.originGroupId || 0) === 0)
  }, [policyMode, allPolicyGroups, isFullSub, activeGroup])

  const stripLabel = (raw: string) =>
    stripEmojis
      ? raw.replace(/^[\p{Emoji_Presentation}\p{Extended_Pictographic}\u{1F1E6}-\u{1F1FF}\uFE0F\uFE0E\u200D\s|｜\-–—•·]+/gu, '').trim() || raw
      : raw

  const openQuickRoute = (c: ActiveConnection) => {
    const exe = isMacDesktop ? '' : extractExeName(c.processName, c.process)
    setRouteTarget(c)
    setRouteByApp(Boolean(exe))
    setRouteOutbound(directConnection(c) ? 'proxy' : 'direct')
  }

  const submitQuickRoute = async () => {
    if (!routeTarget) return
    const exe = isMacDesktop ? '' : extractExeName(routeTarget.processName, routeTarget.process)
    const suffix = extractDomainSuffix(routeTarget.domain)
    const byApp = routeByApp && Boolean(exe)
    const value = byApp ? exe : suffix
    if (!value) return
    const targetProfileId =
      activeRuleOriginId !== 0
        ? 'default'
        : (activeGroup?.routingProfileId || '').trim() || settings?.activeRoutingProfileId || 'default'
    const rule: RoutingRule = {
      id: 0,
      name: value,
      enabled: true,
      orderIndex: 0,
      domains: byApp ? '' : value,
      domainSuffixes: '',
      domainKeywords: '',
      ipCidrs: '',
      ruleSets: '',
      ports: '',
      network: '',
      processNames: byApp ? value : '',
      processPaths: '',
      processPathRegexes: '',
      outbound: routeOutbound,
      originGroupId: activeRuleOriginId,
      profileId: targetProfileId
    }
    setRouteTarget(null)
    await saveRule(rule)
    toast(strings.connRouteAdded(value), 'success')
  }

  // Clearing the store also invalidates a connections/list reply still in flight.
  useEffect(() => pollWhileVisible(1200, refreshConnections, clearConnections), [refreshConnections, clearConnections])

  const { filtered, direct, proxy } = useMemo(
    () => selectConnections(connections, query, outboundFilter), [connections, query, outboundFilter])

  const useWinBridgeTarget = !isMacDesktop && Boolean(settings?.winBridgeEnabled && !settings?.tunEnabled)
  const canAddProcess = useAppStore((s) => !isMacDesktop || (macEdition === 'release' && !s.coreDisconnected &&
    !s.macNetworkAction && s.status?.state === 'RUNNING' && desktopNetwork(macEdition, s.status.macNetwork).perApp))

  const quickAddProcessToPerApp = async (execPath: string, procName: string) => {
    if (!canAddProcess || !settings || !execPath || (isMacDesktop && !execPath.startsWith('/'))) return
    const isBundle = execPath.includes('.app/')
    const mode: PerAppMatchMode = isBundle ? 'bundle_prefix' : 'exact_path'
    const pattern = isBundle ? execPath.slice(0, execPath.indexOf('.app/') + 4) : execPath
    const id = `${mode}:${pattern.toLowerCase()}`
    const targetList = useWinBridgeTarget ? settings.winBridgeEntries || [] : settings.perAppEntries || []
    const existing = targetList.find((e) => e.id === id)
    if (existing && (!isMacDesktop || existing.enabled)) {
      toast(strings.alreadyInList, 'info')
      return
    }
    const label = procName || pattern
    const next: PerAppEntry[] = existing ? targetList.map(e => e === existing ? { ...e, enabled: true } : e) : [
      { id, name: label, execPath, matchMode: mode, pattern, enabled: true },
      ...targetList
    ]
    if (useWinBridgeTarget) {
      await updateSettings({ winBridgeEntries: next }, true)
      toast(strings.addedToWinBridge(label), 'success')
    } else {
      const result = await updateSettings(
        isMacDesktop ? { perAppEntries: next } : { perAppEnabled: true, perAppEntries: next },
        !isMacDesktop || (settings.tunEnabled && settings.perAppEnabled)
      )
      if (result.ok) toast(strings.addedToTunPerApp(label), 'success')
    }
  }

  return (
    <PrismPageShell
      title={strings.navConnections}
      subtitle={strings.connectionsActive(filtered.length)}
      showBack={!embedded}
      onBack={goBack}
      embedded={embedded}
      actions={
        <PrismPillButton
          size="sm"
          variant="danger"
          glyph="Delete"
          disabled={connections.length === 0}
          onClick={() => void closeAllConnections()}
        >
          {strings.closeAll}
        </PrismPillButton>
      }
      toolbar={
        <PrismToolbar
          left={
            <PrismSegmentedControl
              value={outboundFilter}
              options={[
                { value: 'all', label: `${strings.filterAll} (${direct + proxy})` },
                { value: 'proxy', label: `${strings.filterProxy} (${proxy})` },
                { value: 'direct', label: `${strings.filterDirect} (${direct})` }
              ]}
              onChange={(v) => setOutboundFilter(v as 'all' | 'proxy' | 'direct')}
            />
          }
          right={
            <PrismSearchBar
              value={query}
              onChange={setQuery}
              placeholder={strings.searchPlaceholder}
              className="w-56 sm:w-64"
            />
          }
        />
      }
    >
      <PrismGroupedCard>
        {filtered.length === 0 ? (
          <div className="py-16 flex flex-col items-center gap-2.5 text-center">
            <div
              className="h-12 w-12 rounded-2xl flex items-center justify-center"
              style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
            >
              <HacIcon glyph="Connections" size={22} />
            </div>
            <div className="text-[13px]" style={{ color: 'var(--hb-text-muted)' }}>
              {strings.noActiveConnections}
            </div>
          </div>
        ) : (
          <div>
            {filtered.map((c, idx) => {
              const isDirect = directConnection(c)
              const outboundLabel = isDirect
                ? strings.outboundDirect
                : c.outbound.toLowerCase() === 'proxy'
                  ? strings.outboundProxy
                  : c.outbound || strings.outboundProxy
              return (
                <React.Fragment key={c.id}>
                  {idx > 0 && <PrismHairlineDivider startIndent={18} />}
                  <div className="px-4 py-3.5 flex items-center justify-between gap-3 hover:bg-black/[0.02] dark:hover:bg-white/[0.025] transition-colors">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-[13px] font-semibold hb-mono truncate hb-select-text max-w-md">
                          {c.domain || c.destination}
                        </span>
                        <TinyTagPill
                          text={outboundLabel}
                          accentColor={isDirect ? 'var(--hb-green)' : 'var(--hb-primary)'}
                        />
                        <TinyTagPill text={(c.network || 'TCP').toUpperCase()} />
                      </div>
                      <div
                        className="flex items-center gap-3 mt-1 text-[11.5px] hb-mono"
                        style={{ color: 'var(--hb-text-muted)' }}
                      >
                        <span className="truncate">{c.processName || c.process || strings.unknownProcess}</span>
                        {c.rule && (
                          <span className="truncate hidden sm:inline">
                            {strings.rulePrefix}
                            {c.rule}
                          </span>
                        )}
                        <span className="shrink-0 inline-flex items-center gap-2">
                          <span>↓ {formatBytes(c.download)}</span>
                          <span>↑ {formatBytes(c.upload)}</span>
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      {((!isMacDesktop && extractExeName(c.processName, c.process)) || extractDomainSuffix(c.domain)) && (
                        <button
                          type="button"
                          onClick={() => openQuickRoute(c)}
                          className="h-7 px-2.5 rounded-full text-[11.5px] font-medium inline-flex items-center gap-1 cursor-pointer hb-interactive hover:opacity-85 active:scale-95"
                          style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-primary)' }}
                        >
                          <HacIcon glyph="Route" size={12} color="var(--hb-primary)" />
                          {strings.connRouteViaBtn}
                        </button>
                      )}
                      {canAddProcess && c.process && (!isMacDesktop || c.process.startsWith('/')) && (
                        <PrismTooltip
                          rich
                          content={
                            <div className="space-y-1">
                              <div className="text-[12px] font-semibold">
                                {useWinBridgeTarget ? strings.quickAddToWinBridgeTip : strings.quickAddToTunPerAppTip}
                              </div>
                              <div
                                className="text-[11px] hb-mono break-all"
                                style={{ color: 'var(--hb-text-muted)' }}
                              >
                                {c.process}
                              </div>
                            </div>
                          }
                        >
                          <button
                            type="button"
                            onClick={() => void quickAddProcessToPerApp(c.process, c.processName)}
                            className="h-7 px-3 rounded-full text-[11.5px] font-medium inline-flex items-center gap-1 cursor-pointer hb-interactive hover:opacity-85 active:scale-95"
                            style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-primary)' }}
                          >
                            <HacIcon glyph="Add" size={12} color="var(--hb-primary)" />
                            {useWinBridgeTarget ? strings.quickAddToWinBridge : strings.quickAddToTunPerApp}
                          </button>
                        </PrismTooltip>
                      )}
                      <PrismTooltip content={strings.closeConnectionTip}>
                        <button
                          type="button"
                          aria-label={strings.closeConnectionTip}
                          onClick={() => void closeConnection(c.id)}
                          className="h-7 w-7 rounded-full flex items-center justify-center cursor-pointer hb-interactive hover:opacity-85 active:scale-90"
                          style={{ backgroundColor: 'rgba(255,59,48,0.12)', color: 'var(--hb-red)' }}
                        >
                          <HacIcon glyph="Close" size={12} />
                        </button>
                      </PrismTooltip>
                    </div>
                  </div>
                </React.Fragment>
              )
            })}
          </div>
        )}
      </PrismGroupedCard>

      <PrismDialog
        open={Boolean(routeTarget)}
        title={strings.connRouteViaTitle}
        onClose={() => setRouteTarget(null)}
        widthClass="max-w-[400px]"
      >
        {routeTarget && (() => {
          const exe = isMacDesktop ? '' : extractExeName(routeTarget.processName, routeTarget.process)
          const suffix = extractDomainSuffix(routeTarget.domain)
          const hasBoth = Boolean(exe && suffix)
          const byApp = routeByApp && Boolean(exe)
          const matchValue = byApp ? exe : suffix
          const targets = [
            { value: 'proxy', label: strings.outboundProxy },
            { value: 'direct', label: strings.outboundDirect },
            { value: 'block', label: strings.outboundBlock },
            ...scopedPolicyGroups.map((pg) => ({ value: `pg:${pg.tag}`, label: stripLabel(pg.tag) }))
          ]
          return (
            <div className="space-y-3.5">
              {hasBoth && (
                <PrismSegmentedControl
                  fullWidth
                  value={byApp ? 'app' : 'domain'}
                  options={[
                    { value: 'app', label: strings.connRouteByApp },
                    { value: 'domain', label: strings.connRouteByDomain }
                  ]}
                  onChange={(v) => setRouteByApp(v === 'app')}
                />
              )}

              <div className="rounded-[14px] px-3.5 py-2.5" style={{ backgroundColor: 'var(--hb-block)' }}>
                <div className="text-[13px] font-medium hb-mono truncate">{matchValue}</div>
                {byApp && routeTarget.process && routeTarget.process !== exe && (
                  <div className="text-[11px] hb-mono truncate mt-0.5" style={{ color: 'var(--hb-text-muted)' }}>
                    {routeTarget.process}
                  </div>
                )}
              </div>

              <div>
                <div className="text-[12px] font-medium mb-2 pl-0.5" style={{ color: 'var(--hb-text-muted)' }}>
                  {strings.connRouteTargetLabel}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {targets.map((t) => {
                    const active = routeOutbound === t.value
                    return (
                      <button
                        key={t.value}
                        type="button"
                        onClick={() => setRouteOutbound(t.value)}
                        className="px-3 py-1.5 rounded-full text-[12px] cursor-pointer transition-colors"
                        style={{
                          backgroundColor: active ? 'rgba(var(--hb-primary-rgb), 0.16)' : 'var(--hb-block)',
                          color: active ? 'var(--hb-primary)' : 'var(--hb-text)',
                          fontWeight: active ? 600 : 500
                        }}
                      >
                        {t.label}
                      </button>
                    )
                  })}
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-1">
                <PrismPillButton size="sm" variant="ghost" onClick={() => setRouteTarget(null)}>
                  {strings.cancel}
                </PrismPillButton>
                <PrismPillButton
                  size="sm"
                  variant="primary"
                  disabled={!matchValue}
                  onClick={() => void submitQuickRoute()}
                >
                  {strings.save}
                </PrismPillButton>
              </div>
            </div>
          )
        })()}
      </PrismDialog>
    </PrismPageShell>
  )
}
