import { resolvedLanguage } from '@/i18n/locale'
import { probeTiming } from '@/utils/probeTiming'
import { ShareDialog } from '@/components/ShareDialog'
import type { ShareTarget } from '@/utils/sharing'
import { SecretField } from '@/components/SensitiveContent'
import React, { useCallback, useMemo, useRef, useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon, type HacGlyph } from '@/prism/HacIcon'
import { PrismGridRows } from '@/prism/PrismGridRows'
import { PrismFluidGrid, PrismPageShell, PrismToolbar } from '@/prism/PrismLayout'
import {
  PrismCard,
  PrismConfirmDialog,
  PrismDialog,
  PrismHairlineDivider,
  PrismPillButton,
  PrismPopoverMenu,
  PrismSearchBar,
  PrismSelect,
  PrismSwitch,
  PrismTextField,
  PrismTopIconButton
} from '@/prism/PrismKit'
import { ChainEditorDialog } from '@/components/ChainEditorDialog'
import {
  buildDesktopPolicyModels,
  filterPolicyGroups,
  policyProfileIds,
  probeFailureLabel,
  PolicyGroupEditorDialog,
  PolicyGroupsPanel,
  QuietLatencySpan,
  stripLeadingGroupEmoji
} from '@/components/PolicyGroupsPanel'
import { QrImportDialog } from '@/components/QrImportDialog'
import { resolveActiveGroupId, useAppStore } from '@/store/useAppStore'
import { protocolShortTag } from '@/utils/format'
import { customConfigObject } from '@/utils/configInputs'
import { macNetworkError, macText } from '@/utils/macAccess'
import { manualDestination, subscriptionRules, type PolicyGroup, type ProxyConfig, type ProxyProfile, type ProxyProtocol } from '@shared/types'

const PROTOCOLS: ProxyProtocol[] = [
  'VLESS',
  'VMESS',
  'SHADOWSOCKS',
  'TROJAN',
  'HYSTERIA2',
  'HYSTERIA',
  'TUIC',
  'ANYTLS',
  'SHADOWTLS',
  'SSH',
  'SNELL',
  'WIREGUARD',
  'NAIVE',
  'SHADOWSOCKSR',
  'JUICITY',
  'MIERU',
  'TRUSTTUNNEL',
  'MASQUE',
  'OPENVPN',
  'OPENCONNECT',
  'SOCKS5',
  'HTTP',
  'CUSTOM'
]

function emptyProfile(groupId: number): ProxyProfile {
  return {
    id: 0,
    groupId,
    name: '',
    protocol: 'VLESS',
    config: {
      protocol: 'VLESS',
      server: '',
      serverPort: 443,
      uuid: '',
      password: '',
      method: 'aes-256-gcm',
      security: 'auto',
      transport: 'tcp',
      tlsEnabled: true,
      sni: '',
      packetEncoding: 'xudp',
      congestionControl: 'bbr',
      udpRelayMode: 'native',
      wgLocalAddresses: ['10.0.0.2/32'],
      wgMtu: 1280
    },
    latencyMs: -1,
    orderIndex: 0,
    createdAt: 0,
    txBytes: 0,
    rxBytes: 0
  }
}

export const ProxiesPage: React.FC = () => {
  const [share,setShare] = useState<ShareTarget | null>(null)
  const settings = useAppStore((s) => s.settings)
  const t = macText(settings?.language)
  const status = useAppStore((s) => s.status)
  const groups = useAppStore((s) => s.groups)
  const profiles = useAppStore((s) => s.profiles)
  const policyGroups = useAppStore((s) => s.policyGroups)
  const runtimeGroups = useAppStore((s) => s.runtimeGroups)
  const testingIds = useAppStore((s) => s.testingProfileIds)
  const testingGroupTags = useAppStore((s) => s.testingGroupTags)
  const focusedPolicyGroupTag = useAppStore((s) => s.focusedPolicyGroupTag)
  const setFocusedPolicyGroupTag = useAppStore((s) => s.setFocusedPolicyGroupTag)
  const selectProfile = useAppStore((s) => s.selectProfile)
  const saveProfile = useAppStore((s) => s.saveProfile)
  const deleteProfile = useAppStore((s) => s.deleteProfile)
  const importText = useAppStore((s) => s.importText)
  const testProfiles = useAppStore((s) => s.testProfiles)
  const profileBatch = useAppStore((s) => s.profileBatch)
  const run = useAppStore(s => s.latestProbeRun)
  const retryIds = useAppStore(s => s.retryProfileIds)
  const [cleanup, setCleanup] = useState<{group: number; run: string; revision?: number; rows: ProxyProfile[]} | null>(null)
  const cancelProfileTests = useAppStore((s) => s.cancelProfileTests)
  const clearLatencies = useAppStore((s) => s.clearLatencies)
  const deleteTimedOut = useAppStore((s) => s.deleteTimedOut)
  const deduplicateProfiles = useAppStore((s) => s.deduplicateProfiles)
  const exportGroupLinks = useAppStore((s) => s.exportGroupLinks)
  const savePolicyGroup = useAppStore((s) => s.savePolicyGroup)
  const deletePolicyGroup = useAppStore((s) => s.deletePolicyGroup)
  const applyPolicyTemplate = useAppStore((s) => s.applyPolicyTemplate)
  const selectPolicyOutbound = useAppStore((s) => s.selectPolicyOutbound)
  const rules = useAppStore((s) => s.rules)
  const routingProfiles = useAppStore((s) => s.routingProfiles)
  const revision = useAppStore(s => s.configRevision)
  const undoKind = useAppStore(s => s.undoKind)
  const undo = useAppStore(s => s.undoChange)
  const [template, setTemplate] = useState<{ revision?: number; names: string[] } | null>(null)
  const previewTemplate = () => setTemplate({revision, names: policyGroups.filter(g => !g.originGroupId).map(g => g.tag)})
  const editRevision = useRef<number | undefined>(undefined)
  const committing = useRef(false)
  const testPolicyGroup = useAppStore((s) => s.testPolicyGroup)
  const viewingGroupId = useAppStore((s) => s.viewingGroupId)
  const setViewingGroupId = useAppStore((s) => s.setViewingGroupId)
  const updateSettings = useAppStore((s) => s.updateSettings)
  const toast = useAppStore((s) => s.toast)

  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const failureLabel = probeFailureLabel(strings.timeout, t)
  const isEnglish = resolvedLanguage(settings?.language) === 'EN'
  const policyGroupsEnabled = Boolean(settings?.policyGroupsEnabled)
  // A routing deep link is temporary. Old snapshots always stored NODES,
  // even if the user had never selected a view.
  const [policyFocus, setPolicyFocus] = useState(false)
  const preferNodes = settings?.proxyViewModeChosen && settings.proxyViewMode === 'NODES'
  const viewMode = policyGroupsEnabled && (policyFocus || focusedPolicyGroupTag || !preferNodes) ? 'POLICY' : 'NODES'
  const focusedNode = useRef<number | null>(null)
  const stripEmojis = settings?.stripGroupEmojis !== false
  const isCoreRunning = status?.state === 'RUNNING'
  const [query, setQuery] = useState('')
  const [editing, setEditing] = useState<ProxyProfile | null>(null)
  const savingNode = useRef(false)
  const [nodeBusy, setNodeBusy] = useState(false)
  const [nodeSaveFailed, setNodeSaveFailed] = useState(false)
  const closeNode = () => {
    if (savingNode.current) return
    setNodeSaveFailed(false)
    setEditing(null)
  }
  const [qrOpen, setQrOpen] = useState(false)
  const [chainDialogOpen, setChainDialogOpen] = useState(false)
  const [editingChain, setEditingChain] = useState<ProxyProfile | null>(null)
  const [editingPolicy, setPolicyDraft] = useState<PolicyGroup | null>(null)
  const setEditingPolicy = (value: PolicyGroup | null) => {
    if (committing.current) return
    editRevision.current = revision
    setPolicyDraft(value)
  }

  const newEmptyPolicyGroup = (originGroupId = 0): PolicyGroup => ({
    id: 0,
    tag: '',
    type: 'selector',
    selected: '',
    memberRefs: [],
    sourceGroupIds: [originGroupId > 0 ? originGroupId : -1],
    includeAllNodes: true,
    includeRegex: '',
    excludeRegex: '',
    url: '',
    intervalSec: 600,
    toleranceMs: 50,
    idleTimeoutSec: 1800,
    interruptExistConnections: false,
    hidden: false,
    orderIndex: policyGroups.filter((g) => (g.originGroupId || 0) === originGroupId).length,
    originGroupId
  })

  // Strictly mirrors Android MainActivity.kt:
  // activeGroupId is tied to selectedProfile.groupId, while viewingGroupId is purely local browsing state
  // so switching group tabs here NEVER hijacks Profiles' "✓ 当前" badge or active outbound.
  const activeOutboundGroupId = resolveActiveGroupId(groups, profiles, settings)
  const activeGroupId =
    viewingGroupId !== null && groups.some((g) => g.id === viewingGroupId)
      ? viewingGroupId
      : activeOutboundGroupId > 0
        ? activeOutboundGroupId
        : groups[0]?.id || 1

  const destination = manualDestination(groups, profiles, settings, activeGroupId)
  const destinationId = destination?.id || 0
  const localName = destination?.name || 'Local'
  const selectionPending = !!status?.selectionRecoveryPending
  const isDirectMode = settings?.outboundMode === 'DIRECT'

  const selectionHint = selectionPending
    ? macNetworkError('policy_selection_reconcile_required', settings?.language)
    : isDirectMode ? strings.directModeActiveHint : null
  const groupNodes = useMemo(() => profiles.filter(p => p.groupId === activeGroupId), [profiles, activeGroupId])
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    let list = groupNodes
    if (q) {
      list = list.filter(
        (p) =>
          p.name.toLowerCase().includes(q) ||
          p.config.server.toLowerCase().includes(q) ||
          p.protocol.toLowerCase().includes(q)
      )
    }
    const sortMode = settings?.proxySortMode || 'DEFAULT'
    if (sortMode === 'LATENCY_ASC') {
      list = [...list].sort((a, b) => {
        const la = a.latencyMs > 0 ? a.latencyMs : 999999
        const lb = b.latencyMs > 0 ? b.latencyMs : 999999
        return la - lb
      })
    } else if (sortMode === 'NAME_ASC') {
      list = [...list].sort((a, b) => a.name.localeCompare(b.name))
    }
    return list
  }, [groupNodes, query, settings?.proxySortMode])

  const timedOut = filtered.filter(p => run && p.latencyMs === 0 && p.measurement?.run === run && p.measurement.reason === 'timeout')
  const anyPolicyTesting = Object.keys(testingGroupTags).length > 0
  const invalidCustomIds = useMemo(() => new Set(
    profiles.filter(p => p.config.protocol === 'CUSTOM' && !customConfigObject(p.config.rawSingBoxJson)).map(p => p.id)
  ), [profiles])
  const profileById = useMemo(() => new Map(profiles.map((p) => [p.id, p])), [profiles])
  const isViewingActiveGroup = activeGroupId === activeOutboundGroupId
  const viewingSubEntity = useMemo(
    () => groups.find((g) => g.id === activeGroupId),
    [groups, activeGroupId]
  )
  const viewingPolicyOriginId = useMemo(() => {
    if (
      viewingSubEntity?.importMode === 'FULL_CONFIG' &&
      policyGroups.some((g) => (g.originGroupId || 0) === activeGroupId)
    ) {
      return activeGroupId
    }
    return 0
  }, [policyGroups, viewingSubEntity?.importMode, activeGroupId])
  const scopedPolicyGroups = useMemo(() => {
    return policyGroups.filter((g) => (g.originGroupId || 0) === viewingPolicyOriginId)
  }, [policyGroups, viewingPolicyOriginId])
  const scopedRules = useMemo(() => {
    const owned = subscriptionRules(viewingSubEntity, rules)
    if (owned) return owned
    const profileId = [viewingSubEntity?.routingProfileId?.trim(), settings?.activeRoutingProfileId?.trim()]
      .find((id) => id && routingProfiles.some((profile) => profile.id === id)) || 'default'
    return rules.filter((r) => (r.originGroupId || 0) === 0 && (r.profileId || 'default') === profileId)
  }, [rules, viewingSubEntity, routingProfiles, settings?.activeRoutingProfileId])
  // A full subscription can own only groups or only rules. Its fallback
  // belongs to a different scope and must not be rewritten by this editor.
  const editableRules = useMemo(
    () => scopedRules.filter((rule) => (rule.originGroupId || 0) === (editingPolicy?.originGroupId || 0)),
    [scopedRules, editingPolicy?.originGroupId]
  )
  const primaryScopedTag = scopedPolicyGroups[0]?.tag || ''
  const ruleCountByGroupTag = useMemo(() => {
    const counts: Record<string, number> = {}
    for (const r of scopedRules) {
      if (!r.enabled || (r.originGroupId || 0) !== viewingPolicyOriginId) continue
      const ob = (r.outbound || '').trim()
      const tag = ob.startsWith('pg:')
        ? ob.slice(3).trim()
        : ob.toLowerCase() === 'proxy'
          ? primaryScopedTag
          : ob.toLowerCase() === 'direct' || ob.toLowerCase() === 'block' || ob.startsWith('node:')
            ? ''
            : ob
      if (tag) counts[tag] = (counts[tag] || 0) + 1
    }
    return counts
  }, [scopedRules, primaryScopedTag, viewingPolicyOriginId])
  const policyModels = useMemo(() => {
    if (!policyGroupsEnabled) return []
    return buildDesktopPolicyModels(
      scopedPolicyGroups,
      isViewingActiveGroup && isCoreRunning ? runtimeGroups : [],
      profiles,
      stripEmojis,
      isEnglish,
      activeGroupId,
      { ruleCountByGroupTag, selectionPending }
    )
  }, [policyGroupsEnabled, scopedPolicyGroups, isViewingActiveGroup, isCoreRunning, runtimeGroups, profiles, stripEmojis, isEnglish, activeGroupId, ruleCountByGroupTag, selectionPending])

  const visiblePolicies = useMemo(() => filterPolicyGroups(policyModels, query), [policyModels, query])
  const probeIds = useMemo(() => viewMode === 'POLICY'
    ? policyProfileIds(visiblePolicies)
    : filtered.map(p => p.id), [viewMode, visiblePolicies, filtered])
  const anyTesting = probeIds.some(id => testingIds[id])
  const probeBusy = anyTesting || anyPolicyTesting || Boolean(profileBatch)
  const retry = useMemo(() => {
    const pending = new Set(retryIds)
    return probeIds.filter(id => pending.has(id))
  }, [probeIds, retryIds])
  const probeGroup = (tag: string) => {
    if (probeBusy) return
    if (!query.trim() && isViewingActiveGroup && isCoreRunning && runtimeGroups.some(g => g.tag === tag)) {
      void testPolicyGroup(tag)
      return
    }
    const ids = policyProfileIds(visiblePolicies.filter(group => group.tag === tag))
    if (ids.length) void testProfiles(ids)
    else toast(t('本组没有可测速的节点', '本群組沒有可測速的節點', 'No testable servers in this group'), 'info')
  }

  const handleImportClipboard = async () => {
    try {
      const txt = await window.hacbox.readClipboard()
      if (!txt.trim()) {
        toast(strings.clipboardEmpty, 'info')
        return
      }
      const n = await importText(txt, destinationId)
      toast(strings.importedNodes(n), 'success')
    } catch (err) {
      toast((err as Error).message, 'error')
    }
  }

  const handleCopyLink = async (profileId: number) => {
    try {
      const res = await window.hacbox.rpc<{ link: string; fields?: string[] }>('profile/exportLink', { profileId, explain: true })
      if (!res.link?.trim()) {
        toast(res.fields?.length ? t('分享链接无法保留', '分享連結無法保留', 'Not portable') + ' · ' + res.fields.join(', ') : strings.exportNoNodes, 'info')
        return
      }
      await window.hacbox.writeClipboard(res.link, true)
      toast(strings.copied, 'success')
    } catch (err) {
      toast((err as Error).message, 'error')
    }
  }

  const preferredCols = settings?.proxyGridColumns || 3
  const [gridInfo, setGridInfo] = useState<{ effectiveCols: number; maxAvailableCols: number }>({
    effectiveCols: Math.min(preferredCols, 4),
    maxAvailableCols: 4
  })
  const handleGridLayoutChange = useCallback(
    (info: { effectiveCols: number; maxAvailableCols: number }) => {
      setGridInfo((prev) =>
        prev.effectiveCols === info.effectiveCols && prev.maxAvailableCols === info.maxAvailableCols
          ? prev
          : info
      )
    },
    []
  )

  const effectiveCols = Math.min(preferredCols, gridInfo.maxAvailableCols)
  const nextCols = gridInfo.maxAvailableCols <= 1 ? 1 : effectiveCols >= gridInfo.maxAvailableCols ? 1 : effectiveCols + 1
  const colGlyph: HacGlyph =
    effectiveCols <= 1 ? 'List' : effectiveCols === 2 ? 'Cols2' : effectiveCols === 3 ? 'Cols3' : 'Grid'

  const cycleColumns = () => {
    if (gridInfo.maxAvailableCols <= 1) return
    void updateSettings({ proxyGridColumns: nextCols }, false)
  }

  return (
    <PrismPageShell
      title={strings.navProxies}
      stackActions
      actions={
        <div className="flex flex-wrap items-center justify-end gap-2">
          {(undoKind === 'profile' || undoKind === 'timeouts' || undoKind === 'policies') && <PrismPillButton size="sm" onClick={() => void undo()}>
            {t('撤销上次操作','復原上次操作','Undo last change')}
          </PrismPillButton>}
          {window.hacbox.macShare && <PrismPillButton glyph="Export" size="sm"
            disabled={!groups.some(g=>g.id===activeGroupId)} onClick={()=>setShare({groupId: activeGroupId})}>
            {t('分享','分享','Share')}
          </PrismPillButton>}
          <PrismTopIconButton
            glyph="QrCode"
            title={strings.importQrCode + ' · ' + localName}
            onClick={() => setQrOpen(true)}
          />
          <PrismTopIconButton
            glyph="Clipboard"
            title={strings.importClipboard + ' · ' + localName}
            onClick={() => void handleImportClipboard()}
          />
          <PrismTopIconButton
            glyph="Add"
            title={viewMode === 'POLICY' ? (isEnglish ? 'New Policy Group' : '新建策略组') : strings.addNode}
            onClick={() => {
              if (viewMode === 'POLICY') setEditingPolicy(newEmptyPolicyGroup(viewingPolicyOriginId))
              else setEditing(emptyProfile(destinationId))
            }}
          />
          <PrismTopIconButton
            glyph="Link"
            title={isEnglish ? 'New Chain Proxy' : '新建链式代理'}
            onClick={() => {
              setEditingChain(null)
              setChainDialogOpen(true)
            }}
          />
          {viewMode === 'NODES' && (
            <PrismTopIconButton
              glyph={colGlyph}
              disabled={gridInfo.maxAvailableCols <= 1}
              title={
                gridInfo.maxAvailableCols <= 1
                  ? strings.columnsSingleOnlyTip
                  : strings.columnsCycleTip(effectiveCols, nextCols, gridInfo.maxAvailableCols)
              }
              onClick={cycleColumns}
            />
          )}
          <PrismPopoverMenu
            trigger={<PrismTopIconButton glyph="More" onClick={() => undefined} />}
            actions={
              viewMode === 'POLICY'
                ? [
                    {
                      label: strings.addNode,
                      glyph: 'Edit',
                      onClick: () => setEditing(emptyProfile(destinationId))
                    },
                    {
                      label: isEnglish ? 'Hide Leading Emoji' : '净化组名 Emoji',
                      glyph: stripEmojis ? 'Check' : undefined,
                      onClick: () => void updateSettings({ stripGroupEmojis: !stripEmojis }, false)
                    },
                    ...(viewingSubEntity?.importMode === 'FULL_CONFIG' ? [] : [{
                      label: t('重置全局策略组','重設全域策略群組','Reset global groups'),
                      glyph: 'Sync' as const,
                      danger: true,
                      onClick: previewTemplate
                    }])
                  ]
                : [
                    {
                      label: strings.exportAllNodes,
                      glyph: 'Export',
                      onClick: async () => {
                        try {
                          const res = await exportGroupLinks(activeGroupId)
                          if (res.exported <= 0 || !res.links.trim()) {
                            toast(strings.exportNoNodes, 'info')
                            return
                          }
                          await window.hacbox.writeClipboard(res.links, true)
                          toast(strings.exportedAllNodes(res.exported, res.skipped), 'success')
                        } catch (err) {
                          toast((err as Error).message, 'error')
                        }
                      }
                    },
                    {
                      label: strings.deduplicateNodes,
                      glyph: 'Deduplicate',
                      onClick: async () => {
                        try {
                          const n = await deduplicateProfiles(activeGroupId)
                          toast(strings.deduplicatedNodes(n), n > 0 ? 'success' : 'info')
                        } catch (err) {
                          toast((err as Error).message, 'error')
                        }
                      }
                    },
                    {
                      label: strings.clearTestResults,
                      glyph: 'Sync',
                      onClick: () => void clearLatencies(activeGroupId)
                    },
                    {
                      label: strings.deleteTimedOutNodes,
                      glyph: 'Delete',
                      danger: true,
                      onClick: () => {
                        if (!run || !timedOut.length || anyTesting) {
                          toast(t('本次测速中没有可清理的超时节点', '本次測速中沒有可清理的逾時節點', 'No confirmed timeouts in the current test'), 'info')
                          return
                        }
                        setCleanup({group: activeGroupId, run, revision, rows: timedOut})
                      }
                    }
                  ]
            }
          />
          {retry.length > 0 && !probeBusy && <PrismPillButton size="sm" onClick={() => void testProfiles(retry)}>
            {t('重试未完成项','重試未完成項','Retry unfinished')} ({retry.length})
          </PrismPillButton>}
          {profileBatch ? (
            <PrismPillButton
              size="sm"
              glyph="Stop"
              disabled={profileBatch.cancelling}
              onClick={() => void cancelProfileTests(profileBatch.id)}
            >
              {profileBatch.cancelling ? strings.cancellingBatch : strings.cancelBatch}
            </PrismPillButton>
          ) : (
            <PrismPillButton
              size="sm"
              variant="primary"
              glyph="Bolt"
              disabled={probeBusy || !probeIds.length}
              onClick={() => void testProfiles(probeIds)}
            >
              {probeBusy ? strings.testing : strings.testAll}
            </PrismPillButton>
          )}
        </div>
      }
      toolbar={
        <PrismToolbar
          left={
            <div className="flex items-center gap-2 overflow-x-auto py-1 max-w-full">
              {policyGroupsEnabled && (
                <PrismPillButton size="sm" onClick={() => {
                  setQuery('')
                  setPolicyFocus(false)
                  setFocusedPolicyGroupTag(null)
                  void updateSettings({ proxyViewMode: viewMode === 'POLICY' ? 'NODES' : 'POLICY', proxyViewModeChosen: true }, false)
                }}>
                  {viewMode === 'POLICY'
                    ? t('节点列表', '節點清單', 'Servers')
                    : t('策略组', '策略群組', 'Policy groups')}
                </PrismPillButton>
              )}
              {(viewMode === 'NODES' || groups.length > 1) &&
                groups.map((g) => {
                  const active = g.id === activeGroupId
                  const isLiveSub = g.id === activeOutboundGroupId && groups.length > 1
                  return (
                    <button
                      key={g.id}
                      type="button"
                      onClick={() => setViewingGroupId(g.id)}
                      className="px-3.5 py-1.5 rounded-full text-[12.5px] transition-colors cursor-pointer shrink-0 active:scale-96 outline-none inline-flex items-center gap-1.5"
                      style={{
                        backgroundColor: active ? 'var(--hb-primary)' : 'var(--hb-card)',
                        color: active ? 'var(--hb-on-primary)' : 'var(--hb-text-muted)',
                        border: active ? '1px solid transparent' : '1px solid var(--hb-divider)',
                        fontWeight: active ? 600 : 500
                      }}
                    >
                      {isLiveSub && !active && isCoreRunning && (
                        <span
                          className="h-1.5 w-1.5 rounded-full shrink-0"
                          style={{ backgroundColor: 'var(--hb-primary)' }}
                        />
                      )}
                      <span>{g.name}</span>
                    </button>
                  )
                })}
            </div>
          }
          right={
            <>
              <PrismSearchBar
                value={query}
                onChange={setQuery}
                placeholder={strings.searchPlaceholder}
                className="w-52 sm:w-56"
              />
              {viewMode === 'NODES' && <PrismSelect
                surface="card"
                align="right"
                value={settings?.proxySortMode || 'DEFAULT'}
                options={[
                  { value: 'DEFAULT', label: strings.sortDefault },
                  { value: 'LATENCY_ASC', label: strings.sortLatency },
                  { value: 'NAME_ASC', label: strings.sortName }
                ]}
                onChange={(v) =>
                  void updateSettings({ proxySortMode: v as 'DEFAULT' | 'LATENCY_ASC' | 'NAME_ASC' }, false)
                }
              />}
            </>
          }
        />
      }
    >
      {viewMode === 'POLICY' ? (
        <PolicyGroupsPanel
          models={visiblePolicies}
          probeBusy={probeBusy}
          previewWarning={t('无法预览筛选条件，连接后可查看实际成员。', '無法預覽篩選條件，連線後可查看實際成員。', 'Filter preview unavailable. Connect to verify members.')}
          isCoreRunning={isCoreRunning}
          isDirectMode={isDirectMode}
          preferredCols={preferredCols}
          query={query}
          testingGroupTags={testingGroupTags}
          testingProfileIds={testingIds}
          focusedTag={focusedPolicyGroupTag}
          onConsumeFocusedTag={() => { setPolicyFocus(true); setQuery(''); setFocusedPolicyGroupTag(null) }}
          isEnglish={isEnglish}
          failureLabel={failureLabel}
          onSelectOutbound={(gTag, targetTag) => void selectPolicyOutbound(gTag, targetTag, activeGroupId)}
          onTestGroup={probeGroup}
          onApplyTemplate={viewingSubEntity?.importMode === 'FULL_CONFIG' ? undefined : previewTemplate}
          onCreateGroup={() => setEditingPolicy(newEmptyPolicyGroup(viewingPolicyOriginId))}
          onEditGroup={(g) => setEditingPolicy(g)}
          onDeleteGroup={(g) => void deletePolicyGroup(g.id)}
          onTestProfile={(p) => void testProfiles([p.id])}
          onEditProfile={(p) => {
            if (p.protocol === 'CHAIN') {
              setEditingChain(structuredClone(p))
              setChainDialogOpen(true)
            } else {
              setEditing(structuredClone(p))
            }
          }}
          onDeleteProfile={(p) => void deleteProfile(p.id)}
          onDirectModeHint={() => toast(strings.directModeActiveHint, 'info')}
        />
      ) : !filtered.length && groupNodes.length > 0 ? (
        <PrismCard className="text-center py-14">
          <p role="status" className="text-[15.5px] font-semibold mb-5">
            {t('没有匹配的节点', '沒有相符的節點', 'No matching nodes')}
          </p>
          <PrismPillButton onClick={() => setQuery('')}>
            {t('清空搜索', '清除搜尋', 'Clear search')}
          </PrismPillButton>
        </PrismCard>
      ) : filtered.length === 0 ? (
        <PrismCard className="text-center py-14">
          <div className="text-[15.5px] font-semibold">{strings.noNodesYet}</div>
          <div className="text-[13px] mt-1.5 mb-5 max-w-md mx-auto" style={{ color: 'var(--hb-text-muted)' }}>
            {strings.noNodesHint}
          </div>
          <div className="flex justify-center gap-2.5 flex-wrap">
            <PrismPillButton variant="primary" glyph="Clipboard" onClick={() => void handleImportClipboard()}>
              {strings.importClipboard}
            </PrismPillButton>
            <PrismPillButton glyph="QrCode" onClick={() => setQrOpen(true)}>
              {strings.importQrCode}
            </PrismPillButton>
            <PrismPillButton glyph="Add" onClick={() => setEditing(emptyProfile(destinationId))}>
              {strings.addNode}
            </PrismPillButton>
          </div>
        </PrismCard>
      ) : (
        <PrismFluidGrid
          minItemWidth={205}
          fixedCols={preferredCols}
          maxCols={4}
          gap={12}
          onLayoutChange={handleGridLayoutChange}
        >
          {(columns) => (
            <PrismGridRows
              columns={columns}
              keepItem={(p) => focusedNode.current === p.id}
              items={filtered}
              rowKind={(row) => effectiveCols === 1 || row.some((p) => p.protocol === 'CHAIN') ? 'detail' : 'compact'}
            >
              {(p) => {
                const selected = !selectionHint && p.id === settings?.selectedProfileId
                return (
                  <div
                    key={p.id}
                    className="hb-card relative px-4 py-3 active:scale-[0.985]"
                    style={{
                      borderRadius: 18,
                      opacity: isDirectMode ? 0.66 : 1,
                      backgroundColor: selected
                        ? 'color-mix(in srgb, var(--hb-primary) 11%, var(--hb-card))'
                        : 'var(--hb-card)',
                      borderColor: selected ? 'rgba(var(--hb-primary-rgb), 0.24)' : undefined
                    }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <button
                        type="button"
                        className="hb-node-select flex items-center gap-2 min-w-0 flex-1 text-left cursor-pointer"
                        aria-label={selectionHint ? [p.name, selectionHint].join(' · ') : p.name}
                        aria-pressed={selected}
                        aria-disabled={!!selectionHint}
                        title={selectionHint || p.name}
                        onFocus={() => { focusedNode.current = p.id }}
                        onBlur={() => { focusedNode.current = null }}
                        ref={(el) => {
                          if (el && focusedNode.current === p.id && document.activeElement === document.body) el.focus()
                        }}
                        onClick={() => {
                          if (selectionHint) toast(selectionHint, 'info')
                          else void selectProfile(p.id)
                        }}
                      >
                        {selected && (
                          <span
                            className="h-[6px] w-[6px] rounded-full shrink-0"
                            style={{ backgroundColor: 'var(--hb-primary)' }}
                          />
                        )}
                        {invalidCustomIds.has(p.id) && (
                          <span className="shrink-0 text-[12px]" style={{ color: 'var(--hb-red)' }}>
                            {t('请修复 JSON', '請修復 JSON', 'Fix JSON')}
                          </span>
                        )}
                        <span
                          className="text-[14px] truncate transition-colors"
                          style={{
                            color: selected ? 'var(--hb-primary)' : 'var(--hb-text)',
                            fontWeight: selected ? 600 : 500
                          }}
                        >
                          {p.name}
                        </span>
                      </button>

                      <PrismPopoverMenu
                        trigger={
                          <button
                            type="button"
                            aria-label={[t('更多操作', '更多操作', 'More actions'), p.name].join(' · ')}
                            data-node-menu={p.id}
                            className="relative h-6 w-6 rounded-full flex items-center justify-center hover:bg-black/[0.06] dark:hover:bg-white/[0.08] cursor-pointer"
                          >
                            <HacIcon glyph="More" size={14} color="var(--hb-text-muted)" />
                          </button>
                        }
                        actions={[
                          {
                            label: strings.testLatency,
                            glyph: 'Bolt',
                            onClick: () => void testProfiles([p.id])
                          },
                          {
                            label: strings.edit,
                            glyph: 'Edit',
                            onClick: () => {
                              if (p.protocol === 'CHAIN') {
                                setEditingChain(structuredClone(p))
                                setChainDialogOpen(true)
                              } else {
                                setEditing(structuredClone(p))
                              }
                            }
                          },
                          ...(window.hacbox.macShare ? [{
                            label: t('分享节点','分享節點','Share node'),
                            glyph: 'Export' as const,
                            onClick: () => setShare({groupId:p.groupId,nodeId:p.id})
                          }] : []),
                          {
                            label: strings.copyShareLink,
                            glyph: 'Copy',
                            onClick: () => void handleCopyLink(p.id)
                          },
                          {
                            label: strings.delete,
                            glyph: 'Delete',
                            danger: true,
                            onClick: () => void deleteProfile(p.id)
                          }
                        ]}
                      />
                    </div>

                    {(effectiveCols === 1 || p.protocol === 'CHAIN') && (() => {
                      const missingLabel = isEnglish ? 'Missing node' : '已失效节点'
                      const hasMissingHop =
                        p.protocol === 'CHAIN' &&
                        (p.config.chainHops || []).some((h) => h.startsWith('node:') && !profileById.has(Number(h.slice(5))))
                      return (
                        <div
                          className={`text-[11.5px] truncate mt-1 ${p.protocol === 'CHAIN' ? '' : 'hb-mono'}`}
                          style={{ color: hasMissingHop ? 'var(--hb-red)' : 'var(--hb-text-muted)' }}
                        >
                          {p.config.protocol === 'CUSTOM'
                            ? 'Custom sing-box JSON'
                            : p.protocol === 'CHAIN'
                              ? (p.config.chainHops || [])
                                  .map((h) => {
                                    if (h.startsWith('node:')) {
                                      const hp = profileById.get(Number(h.slice(5)))
                                      return hp ? stripLeadingGroupEmoji(hp.name, stripEmojis) : missingLabel
                                    }
                                    return h.startsWith('pg:') ? stripLeadingGroupEmoji(h.slice(3), stripEmojis) : h
                                  })
                                  .join(' → ') || (isEnglish ? 'No hops' : '未配置跳板')
                              : `${p.config.server}:${p.config.serverPort}`}
                        </div>
                      )
                    })()}

                    <div className="flex items-center justify-between gap-2 mt-3">
                      <span
                        className="text-[12px] font-medium truncate"
                        style={{ color: 'var(--hb-text-muted)' }}
                      >
                        {protocolShortTag(p.protocol)}
                      </span>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation()
                          void testProfiles([p.id])
                        }}
                        title={probeTiming(p.measurement?.timing, settings?.language)}
                        aria-label={[strings.testLatency, p.name].join(' · ')}
                        className="relative px-1 py-0.5 rounded-[6px] cursor-pointer hover:opacity-80 shrink-0"
                      >
                        <QuietLatencySpan
                          latencyMs={p.latencyMs}
                          testing={Boolean(testingIds[p.id])}
                          failureLabel={failureLabel(p.measurement?.reason)}
                          fallback="--"
                        />
                      </button>
                    </div>
                  </div>
                )
              }}
            </PrismGridRows>
          )}
        </PrismFluidGrid>
      )}

      {/* Complete Protocol Node Editor Modal */}
      <PrismDialog
        open={Boolean(editing)}
        title={editing?.id ? strings.editNode : strings.addNode}
        onClose={closeNode}
        widthClass="max-w-xl"
      >
        {editing && (
          <NodeEditorForm
            profile={editing}
            allProfiles={profiles}
            policyGroups={policyGroupsEnabled ? policyGroups : []}
            stripEmojis={stripEmojis}
            isEnglish={isEnglish}
            strings={strings}
            saving={nodeBusy}
            onCancel={closeNode}
            onSave={async (next) => {
              if (savingNode.current) return
              savingNode.current = true
              setNodeBusy(true)
              setNodeSaveFailed(false)
              try {
                if (await saveProfile(next)) setEditing(null)
                else setNodeSaveFailed(true)
              } finally {
                savingNode.current = false
                setNodeBusy(false)
              }
            }}
          />
        )}
        {nodeSaveFailed && <p role="alert" className="mt-2 text-[13px]" style={{ color: 'var(--hb-red)' }}>
          {t('保存节点失败，已保留输入内容，请重试。', '儲存節點失敗，已保留輸入內容，請重試。',
            'Could not save the node. Your edits are still here. Please retry.')}
        </p>}
      </PrismDialog>

      <ChainEditorDialog
        open={chainDialogOpen}
        initial={editingChain}
        groupId={destinationId}
        policyGroupsEnabled={policyGroupsEnabled}
        subscriptionGroups={groups}
        allProfiles={profiles}
        policyGroups={policyGroups}
        stripEmojis={stripEmojis}
        isEnglish={isEnglish}
        onClose={() => {
          setChainDialogOpen(false)
          setEditingChain(null)
        }}
        onSave={saveProfile}
      />

      {editingPolicy && <PolicyGroupEditorDialog
        key={editingPolicy.id}
        initial={editingPolicy}
        allPolicyGroups={scopedPolicyGroups}
        subscriptionGroups={groups}
        profiles={profiles}
        rules={editableRules}
        stripEmojis={stripEmojis}
        isEnglish={isEnglish}
        onClose={() => setEditingPolicy(null)}
        onSave={async (g, boundRuleIds) => {
          const prevTag = editingPolicy?.tag?.trim() || ''
          const nextTag = g.tag.trim()
          const primary = scopedPolicyGroups[0]
          const isPrimary = Boolean(primary && (primary.id === g.id || primary.tag === prevTag || primary.tag === nextTag))
          if (committing.current) return false
          const bindings: {id: number; previous: string; target: string}[] = []
          const targetRef = `pg:${nextTag}`
          const boundSet = new Set(boundRuleIds)
          for (const r of editableRules) {
            const curOb = (r.outbound || '').trim()
            const isDefaultProxy = isPrimary && curOb.toLowerCase() === 'proxy'
            const wasBound =
              curOb === targetRef ||
              curOb === nextTag ||
              isDefaultProxy ||
              (Boolean(prevTag) && (curOb === `pg:${prevTag}` || curOb === prevTag))
            const shouldBind = boundSet.has(r.id)
            if (shouldBind && curOb !== targetRef && !isDefaultProxy) {
              bindings.push({id: r.id, previous: r.outbound, target: targetRef})
            } else if (!shouldBind && wasBound) {
              bindings.push({id: r.id, previous: r.outbound, target: isPrimary ? 'direct' : 'proxy'})
            }
          }
          committing.current = true
          try { return await savePolicyGroup(g, bindings, editRevision.current) }
          finally { committing.current = false }
        }}
      />}
      {cleanup && <PrismConfirmDialog open destructive glyph="Delete"
        title={strings.deleteTimedOutNodes + ' (' + cleanup.rows.length + ')'}
        confirmText={strings.deleteTimedOutNodes} cancelText={strings.cancel}
        onClose={() => setCleanup(null)}
        onConfirm={async () => {
          setCleanup(null)
          try {
            const n = await deleteTimedOut(cleanup.group, cleanup.rows.map(p => p.id), cleanup.run, cleanup.revision)
            toast(strings.deletedTimedOut(n), 'info')
          } catch (err) { toast((err as Error).message, 'error') }
        }}>
        <p>{t('仅删除本次测速中超时的可见节点。','僅移除本次測速中逾時的可見節點。','Remove only visible nodes that timed out in this test.')}</p>
        <ul className="max-h-48 overflow-auto break-words">{cleanup.rows.map(p =>
          <li key={p.id}>{p.name} · {new Date(p.measurement!.at).toLocaleTimeString()}
            {p.measurement?.lastSuccess ? ' · ' + t('上次成功','上次成功','Last success') + ' ' + p.measurement.lastSuccess + ' ms' : ''}</li>)}</ul>
      </PrismConfirmDialog>}
      {template && <PrismConfirmDialog open destructive
        title={t('重置全局策略组？','重設全域策略群組？','Reset global groups?')}
        confirmText={strings.resetDefaults} cancelText={strings.cancel}
        onClose={() => setTemplate(null)}
        onConfirm={() => { setTemplate(null); void applyPolicyTemplate(template.revision) }}>
        <p>{t('将替换以下全局组并更新关联的服务规则。订阅组保留。','將取代以下全域群組並更新關聯服務規則。訂閱群組保留。','Replace global groups and update service rules. Subscription groups are kept.')} ({template.names.length})</p>
        <div className="max-h-40 overflow-auto break-words">{template.names.join(' · ')}</div>
      </PrismConfirmDialog>}
      {share && <ShareDialog target={share} close={()=>setShare(null)} />}
      <QrImportDialog
        open={qrOpen}
        isEnglish={isEnglish}
        onClose={() => setQrOpen(false)}
        onDecoded={async (text) => {
          const n = await importText(text, destinationId)
          toast(strings.importedNodes(n), 'success')
        }}
      />
    </PrismPageShell>
  )
}

const NodeEditorForm: React.FC<{
  profile: ProxyProfile
  allProfiles: ProxyProfile[]
  policyGroups: PolicyGroup[]
  stripEmojis: boolean
  isEnglish: boolean
  strings: ReturnType<typeof resolveStrings>
  onCancel: () => void
  saving: boolean
  onSave: (p: ProxyProfile) => Promise<void>
}> = ({ profile, allProfiles, policyGroups, stripEmojis, isEnglish, strings, onCancel, saving, onSave }) => {
  const [name, setName] = useState(profile.name)
  const [cfg, setCfg] = useState<ProxyConfig>(profile.config)
  const [awg, setAwg] = useState(() =>
    Object.entries(profile.config.wgAmnezia || {}).map(([k, v]) => `${k} = ${v}`).join('\n')
  )
  const [realmStun, setRealmStun] = useState((profile.config.realmStun || []).join(', '))
  const [ssCustomPluginMode, setSsCustomPluginMode] = useState(() => {
    const raw = (profile.config.plugin || '').trim().toLowerCase()
    if (!raw) return false
    const norm = raw === 'obfs' || raw === 'simple-obfs' ? 'obfs-local' : raw === 'shadowtls' ? 'shadow-tls' : raw
    return !['obfs-local', 'v2ray-plugin', 'shadow-tls', 'gost-plugin', 'restls'].includes(norm)
  })
  const patch = (p: Partial<ProxyConfig>) => setCfg((c) => ({ ...c, ...p }))
  const otherNodes = useMemo(
    () => allProfiles.filter((p) => p.id !== profile.id && p.protocol !== 'CUSTOM'),
    [allProfiles, profile.id]
  )

  const invalidCustom = cfg.protocol === 'CUSTOM' && !customConfigObject(cfg.rawSingBoxJson)
  const supportsTls =
    cfg.protocol === 'VLESS' ||
    cfg.protocol === 'VMESS' ||
    cfg.protocol === 'TROJAN' ||
    cfg.protocol === 'HYSTERIA2' ||
    cfg.protocol === 'HYSTERIA' ||
    cfg.protocol === 'TUIC' ||
    cfg.protocol === 'ANYTLS' ||
    cfg.protocol === 'SHADOWTLS' ||
    cfg.protocol === 'NAIVE' ||
    cfg.protocol === 'JUICITY' ||
    cfg.protocol === 'TRUSTTUNNEL' ||
    cfg.protocol === 'MASQUE' ||
    cfg.protocol === 'HTTP'

  const supportsTransport = cfg.protocol === 'VLESS' || cfg.protocol === 'VMESS' || cfg.protocol === 'TROJAN'
  const supportsMultiplex =
    cfg.protocol === 'VMESS' ||
    cfg.protocol === 'SHADOWSOCKS' ||
    cfg.protocol === 'TROJAN' ||
    (cfg.protocol === 'VLESS' && (!cfg.flow || cfg.transport === 'xhttp' || cfg.transport === 'splithttp'))

  return (
    <form
      className="space-y-3.5"
      aria-busy={saving}
      inert={saving}
      onSubmit={(e) => {
        e.preventDefault()
        if (saving || invalidCustom) return
        const config: ProxyConfig = { ...cfg }
        if (cfg.protocol !== 'VLESS') {
          delete config.vlessEncryption
        }
        if (!supportsTransport || cfg.transport !== 'ws') {
          delete config.wsEarlyData
          delete config.wsEarlyDataHeader
        } else {
          config.wsEarlyData = Math.max(0, Number(config.wsEarlyData) || 0)
        }
        if (cfg.protocol === 'WIREGUARD') {
          const awgKeys = new Set(['jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4', 'h1', 'h2', 'h3', 'h4', 'i1', 'i2', 'i3', 'i4', 'i5'])
          const parsedAwg: Record<string, string> = {}
          for (const rawLine of awg.split('\n')) {
            const line = rawLine.trim()
            if (!line || line.startsWith('#') || line.startsWith(';') || line.startsWith('[')) continue
            const eq = line.indexOf('=')
            if (eq <= 0) continue
            const key = line.slice(0, eq).trim().toLowerCase()
            const val = line.slice(eq + 1).trim()
            if (awgKeys.has(key) && val) parsedAwg[key] = val
          }
          config.wgAmnezia = Object.keys(parsedAwg).length > 0 ? parsedAwg : undefined
        } else {
          delete config.wgAmnezia
          delete config.wgPreSharedKey
          delete config.wgPrivateKey
          delete config.wgAllowedIPs
          delete config.wgReserved
          delete config.wgPersistentKeepalive
          delete config.wgAdditionalPeers
        }
        if (cfg.protocol === 'HYSTERIA2') {
          config.realmStun = realmStun.split(',').map((s) => s.trim()).filter(Boolean)
          config.realmIpVersion = Math.max(0, Number(config.realmIpVersion) || 0)
        } else {
          delete config.realmUrl
          delete config.realmId
          delete config.realmToken
          delete config.realmStun
          delete config.realmIpVersion
        }
        if (cfg.protocol === 'SHADOWSOCKS') {
          config.plugin = (cfg.plugin || '').trim() || undefined
          config.pluginOpts = config.plugin ? (cfg.pluginOpts || '').trim() || undefined : undefined
        } else {
          delete config.plugin
          delete config.pluginOpts
        }
        if (cfg.protocol !== 'OPENCONNECT') {
          delete config.ocFlavor
          delete config.ocPath
          delete config.ocAuthGroup
          delete config.ocCookie
          delete config.ocNoUdp
          delete config.ocFingerprint
          delete config.ocCa
          delete config.ocCertificate
          delete config.ocKey
        }
        void onSave({
          ...profile,
          name: name.trim() || `${cfg.protocol} ${cfg.server}`,
          protocol: cfg.protocol,
          config
        })
      }}
    >
      <div className="grid grid-cols-2 gap-3">
        <PrismTextField
          label={strings.nodeRemarkLabel}
          value={name}
          onChange={setName}
          placeholder="HK 01"
        />
        <div>
          <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
            {strings.nodeProtocolLabel}
          </label>
          <PrismSelect
            size="field"
            className="w-full"
            value={cfg.protocol}
            options={PROTOCOLS.map((pr) => ({ value: pr, label: pr }))}
            onChange={(v) => {
              const next = v as ProxyProtocol
              const extra: Partial<ProxyConfig> = { protocol: next }
              if (next === 'SHADOWTLS') {
                extra.protocolVersion = cfg.protocolVersion && cfg.protocolVersion >= 1 && cfg.protocolVersion <= 3 ? cfg.protocolVersion : 3
                extra.tlsEnabled = true
              } else if (next === 'SNELL') {
                extra.protocolVersion = cfg.protocolVersion === 6 ? 6 : 4
              } else if (next === 'SSH') {
                if (!cfg.serverPort || cfg.serverPort === 443) extra.serverPort = 22
                if (!cfg.username) extra.username = 'root'
              } else if (next === 'NAIVE') {
                extra.tlsEnabled = true
                if (cfg.naiveUot === undefined) extra.naiveUot = true
              } else if (next === 'SHADOWSOCKSR') {
                if (!cfg.method || cfg.method === 'aes-256-gcm') extra.method = 'aes-256-cfb'
                if (!cfg.ssrProtocol) extra.ssrProtocol = 'origin'
                if (!cfg.ssrObfs) extra.ssrObfs = 'plain'
              } else if (next === 'MIERU') {
                if (!cfg.mieruTransport) extra.mieruTransport = 'TCP'
              } else if (next === 'MASQUE') {
                extra.tlsEnabled = true
                if (!cfg.serverPort || cfg.serverPort === 443) extra.serverPort = 2408
                if (!cfg.masqueUri) extra.masqueUri = 'https://cloudflareaccess.com'
                if (!cfg.masqueMtu) extra.masqueMtu = 1280
                if (!cfg.masqueLocalAddresses || cfg.masqueLocalAddresses.length === 0) {
                  extra.masqueLocalAddresses = ['172.16.0.2/32']
                }
              } else if (next === 'OPENCONNECT') {
                extra.ocFlavor = cfg.ocFlavor || 'anyconnect'
                if (!cfg.serverPort) extra.serverPort = 443
              } else if (next === 'OPENVPN') {
                if (!cfg.serverPort || cfg.serverPort === 443) extra.serverPort = 1194
                if (!cfg.ovpnMode) extra.ovpnMode = 'tls'
                if (!cfg.ovpnNetwork) extra.ovpnNetwork = 'udp'
              } else if (
                next === 'ANYTLS' ||
                next === 'HYSTERIA' ||
                next === 'HYSTERIA2' ||
                next === 'TUIC' ||
                next === 'TROJAN' ||
                next === 'JUICITY' ||
                next === 'TRUSTTUNNEL'
              ) {
                extra.tlsEnabled = true
              }
              patch(extra)
            }}
          />
        </div>
      </div>

      {cfg.protocol === 'CUSTOM' ? (
        <>
          <SecretField
            label={strings.nodeRawJsonLabel}
            value={cfg.rawSingBoxJson || ''}
            onChange={(v) => patch({ rawSingBoxJson: v })}
            multiline
            rows={11}
            mono
          />
          {invalidCustom && (
            <div role="alert" className="text-[12.5px]" style={{ color: 'var(--hb-red)' }}>
              {isEnglish ? 'Enter a valid sing-box JSON object.' : '请输入有效的 sing-box JSON 对象。'}
            </div>
          )}
        </>
      ) : (
        <>
          <div className="grid grid-cols-3 gap-3">
            <PrismTextField
              className="col-span-2"
              required
              mono
              label={strings.nodeServerLabel}
              value={cfg.server}
              onChange={(v) => patch({ server: v })}
              placeholder="example.com"
            />
            <PrismTextField
              required
              mono
              type="number"
              label={strings.nodePortLabel}
              value={String(cfg.serverPort || 443)}
              onChange={(v) => patch({ serverPort: Number(v) || 443 })}
            />
          </div>

          {(cfg.protocol === 'VLESS' || cfg.protocol === 'VMESS' || cfg.protocol === 'TUIC' || cfg.protocol === 'JUICITY') && (
            <div className="grid grid-cols-2 gap-3">
              <SecretField
                className={cfg.protocol === 'VLESS' ? '' : 'col-span-2'}
                mono
                label={strings.nodeUuidLabel}
                value={cfg.uuid || ''}
                onChange={(v) => patch({ uuid: v })}
              />
              {cfg.protocol === 'VLESS' && (
                <PrismTextField
                  mono
                  label={strings.nodeFlowLabel}
                  value={cfg.flow || ''}
                  onChange={(v) => patch({ flow: v })}
                  placeholder="xtls-rprx-vision"
                />
              )}
              {cfg.protocol === 'VLESS' && (
                <PrismTextField
                  className="col-span-2"
                  mono
                  label={isEnglish ? 'VLESS Encryption' : 'VLESS 加密'}
                  value={cfg.vlessEncryption || ''}
                  onChange={(v) => patch({ vlessEncryption: v })}
                  placeholder="mlkem768x25519plus.native.1rtt.…"
                />
              )}
              {cfg.protocol === 'VLESS' &&
                cfg.vlessEncryption?.trim() &&
                cfg.vlessEncryption.trim().toLowerCase() !== 'none' &&
                cfg.flow?.trim() &&
                cfg.transport !== 'xhttp' &&
                cfg.transport !== 'splithttp' && (
                  <div className="col-span-2 text-[12px] pl-1" style={{ color: 'var(--hb-danger, #ef4444)' }}>
                    {isEnglish
                      ? 'VLESS Encryption + XTLS Vision is unsupported; Flow will be ignored at runtime (servers requiring Vision will reject the connection).'
                      : '暂不支持 VLESS 加密与 XTLS Vision 同时启用；运行时将忽略 Flow（强制 Vision 的服务端将拒绝连接）。'}
                  </div>
                )}
            </div>
          )}

          {(cfg.protocol === 'SHADOWSOCKS' ||
            cfg.protocol === 'SHADOWSOCKSR' ||
            cfg.protocol === 'TROJAN' ||
            cfg.protocol === 'HYSTERIA2' ||
            cfg.protocol === 'HYSTERIA' ||
            cfg.protocol === 'ANYTLS' ||
            cfg.protocol === 'TUIC' ||
            cfg.protocol === 'JUICITY' ||
            cfg.protocol === 'MIERU' ||
            cfg.protocol === 'TRUSTTUNNEL' ||
            cfg.protocol === 'NAIVE' ||
            cfg.protocol === 'SOCKS5' ||
            cfg.protocol === 'HTTP') && (
            <div className="grid grid-cols-2 gap-3">
              {(cfg.protocol === 'SHADOWSOCKS' || cfg.protocol === 'SHADOWSOCKSR') && (
                <PrismTextField
                  mono
                  label={strings.nodeCipherLabel}
                  value={cfg.method || (cfg.protocol === 'SHADOWSOCKSR' ? 'aes-256-cfb' : 'aes-256-gcm')}
                  onChange={(v) => patch({ method: v })}
                />
              )}
              {(cfg.protocol === 'NAIVE' ||
                cfg.protocol === 'MIERU' ||
                cfg.protocol === 'TRUSTTUNNEL' ||
                cfg.protocol === 'SOCKS5' ||
                cfg.protocol === 'HTTP') && (
                <PrismTextField
                  label={strings.nodeUsernameLabel}
                  value={cfg.username || ''}
                  onChange={(v) => patch({ username: v })}
                />
              )}
              <SecretField
                className={
                  cfg.protocol === 'TROJAN' ||
                  cfg.protocol === 'HYSTERIA2' ||
                  cfg.protocol === 'HYSTERIA' ||
                  cfg.protocol === 'ANYTLS' ||
                  cfg.protocol === 'TUIC' ||
                  cfg.protocol === 'JUICITY'
                    ? 'col-span-2'
                    : ''
                }
                mono
                label={cfg.protocol === 'HYSTERIA' ? 'Auth' : strings.nodePasswordLabel}
                value={cfg.password || ''}
                onChange={(v) => patch({ password: v })}
              />
            </div>
          )}

          {cfg.protocol === 'SHADOWSOCKS' && (() => {
            const rawPlugin = (cfg.plugin || '').trim()
            const normPlugin =
              rawPlugin.toLowerCase() === 'obfs' || rawPlugin.toLowerCase() === 'simple-obfs'
                ? 'obfs-local'
                : rawPlugin.toLowerCase() === 'shadowtls'
                  ? 'shadow-tls'
                  : rawPlugin.toLowerCase()
            const builtInPlugins = ['obfs-local', 'v2ray-plugin', 'shadow-tls', 'gost-plugin', 'restls']
            const isCustom = ssCustomPluginMode || (rawPlugin !== '' && !builtInPlugins.includes(normPlugin))
            const selectVal = isCustom ? '__custom__' : rawPlugin === '' ? '' : normPlugin
            return (
              <div className="rounded-[18px] overflow-hidden" style={{ backgroundColor: 'var(--hb-block)' }}>
                <div className="flex items-center justify-between gap-3 px-4 py-2.5">
                  <span className="text-[13.5px] font-medium">{isEnglish ? 'Plugin' : '插件'}</span>
                  <PrismSelect
                    size="compact"
                    surface="card"
                    align="right"
                    value={selectVal}
                    options={[
                      { value: '', label: isEnglish ? 'None' : '无' },
                      { value: 'obfs-local', label: 'obfs-local' },
                      { value: 'v2ray-plugin', label: 'v2ray-plugin' },
                      { value: 'shadow-tls', label: 'shadow-tls' },
                      { value: 'gost-plugin', label: 'gost-plugin' },
                      { value: 'restls', label: 'restls' },
                      { value: '__custom__', label: isEnglish ? 'Custom' : '自定义' }
                    ]}
                    onChange={(v) => {
                      if (v === '') {
                        setSsCustomPluginMode(false)
                        patch({ plugin: '', pluginOpts: '' })
                      } else if (v === '__custom__') {
                        setSsCustomPluginMode(true)
                        if (builtInPlugins.includes(normPlugin)) {
                          patch({ plugin: '' })
                        }
                      } else {
                        setSsCustomPluginMode(false)
                        patch({ plugin: v })
                      }
                    }}
                  />
                </div>
                {(isCustom || rawPlugin !== '') && (
                  <>
                    <PrismHairlineDivider startIndent={16} endIndent={16} />
                    <div className="p-4 space-y-3">
                      {isCustom && (
                        <PrismTextField
                          surface="card"
                          mono
                          label={isEnglish ? 'Plugin Name' : '插件名称'}
                          value={cfg.plugin || ''}
                          onChange={(v) => patch({ plugin: v })}
                        />
                      )}
                      <PrismTextField
                        surface="card"
                        mono
                        multiline
                        rows={2}
                        label={isEnglish ? 'Plugin Options' : '插件参数'}
                        value={cfg.pluginOpts || ''}
                        onChange={(v) => patch({ pluginOpts: v })}
                      />
                    </div>
                  </>
                )}
              </div>
            )
          })()}

          {cfg.protocol === 'SHADOWSOCKSR' && (
            <div className="rounded-[18px] p-4 space-y-3" style={{ backgroundColor: 'var(--hb-block)' }}>
              <div className="text-[12px] font-semibold" style={{ color: 'var(--hb-text-muted)' }}>
                ShadowsocksR
              </div>
              <div className="grid grid-cols-2 gap-3">
                <PrismTextField
                  surface="card"
                  mono
                  label="Protocol"
                  value={cfg.ssrProtocol || 'origin'}
                  onChange={(v) => patch({ ssrProtocol: v })}
                  placeholder="origin / auth_aes128_md5 / auth_chain_a"
                />
                <PrismTextField
                  surface="card"
                  mono
                  label="Protocol Param"
                  value={cfg.ssrProtocolParam || ''}
                  onChange={(v) => patch({ ssrProtocolParam: v })}
                />
                <PrismTextField
                  surface="card"
                  mono
                  label="Obfs"
                  value={cfg.ssrObfs || 'plain'}
                  onChange={(v) => patch({ ssrObfs: v })}
                  placeholder="plain / http_simple / tls1.2_ticket_auth"
                />
                <PrismTextField
                  surface="card"
                  mono
                  label="Obfs Param"
                  value={cfg.ssrObfsParam || ''}
                  onChange={(v) => patch({ ssrObfsParam: v })}
                />
              </div>
            </div>
          )}

          {cfg.protocol === 'JUICITY' && (
            <div className="rounded-[18px] p-4 space-y-3" style={{ backgroundColor: 'var(--hb-block)' }}>
              <div className="text-[12px] font-semibold" style={{ color: 'var(--hb-text-muted)' }}>
                Juicity
              </div>
              <div className="grid grid-cols-2 gap-3">
                <PrismTextField
                  surface="card"
                  mono
                  label={isEnglish ? 'Congestion Control' : '拥塞控制'}
                  value={cfg.congestionControl || 'bbr'}
                  onChange={(v) => patch({ congestionControl: v })}
                  placeholder="bbr / cubic / new_reno"
                />
                <PrismTextField
                  surface="card"
                  mono
                  label="Pinned Cert Chain SHA256"
                  value={cfg.juicityPinnedCertSha256 || ''}
                  onChange={(v) => patch({ juicityPinnedCertSha256: v })}
                  placeholder="optional hex or base64"
                />
              </div>
            </div>
          )}

          {cfg.protocol === 'MIERU' && (
            <div className="rounded-[18px] p-4 space-y-3" style={{ backgroundColor: 'var(--hb-block)' }}>
              <div className="text-[12px] font-semibold" style={{ color: 'var(--hb-text-muted)' }}>
                Mieru
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                    Transport
                  </label>
                  <PrismSelect
                    size="field"
                    className="w-full"
                    value={(cfg.mieruTransport || 'TCP').toUpperCase()}
                    options={[
                      { value: 'TCP', label: 'TCP' },
                      { value: 'UDP', label: 'UDP' }
                    ]}
                    onChange={(v) => patch({ mieruTransport: v })}
                  />
                </div>
                <PrismTextField
                  surface="card"
                  mono
                  label={isEnglish ? 'Port Range (optional)' : '端口范围（可选）'}
                  value={cfg.mieruPortRange || ''}
                  onChange={(v) => patch({ mieruPortRange: v })}
                  placeholder="2012-2022"
                />
                <PrismTextField
                  surface="card"
                  mono
                  label="Multiplexing"
                  value={cfg.mieruMultiplexing || ''}
                  onChange={(v) => patch({ mieruMultiplexing: v })}
                  placeholder="MULTIPLEXING_LOW / MIDDLE / HIGH"
                />
                <PrismTextField
                  surface="card"
                  mono
                  label="Handshake Mode"
                  value={cfg.mieruHandshakeMode || ''}
                  onChange={(v) => patch({ mieruHandshakeMode: v })}
                  placeholder="HANDSHAKE_STANDARD / NO_WAIT"
                />
                <PrismTextField
                  surface="card"
                  mono
                  type="number"
                  label="MTU"
                  value={String(cfg.mieruMtu || '')}
                  onChange={(v) => patch({ mieruMtu: Math.max(0, Number(v) || 0) })}
                  placeholder="1400"
                />
              </div>
            </div>
          )}

          {cfg.protocol === 'TRUSTTUNNEL' && (
            <div className="rounded-[18px] p-4 space-y-3" style={{ backgroundColor: 'var(--hb-block)' }}>
              <div className="text-[12px] font-semibold" style={{ color: 'var(--hb-text-muted)' }}>
                TrustTunnel
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <div
                  className="flex items-center justify-between gap-2 rounded-[14px] px-3.5 py-2.5 cursor-pointer"
                  style={{ backgroundColor: 'var(--hb-card)', border: '1px solid var(--hb-divider)' }}
                  onClick={() => patch({ trustTunnelQuic: !cfg.trustTunnelQuic })}
                >
                  <span className="text-[13px] font-medium">
                    {isEnglish ? 'HTTP/3 (QUIC)' : '使用 QUIC (HTTP/3)'}
                  </span>
                  <PrismSwitch checked={Boolean(cfg.trustTunnelQuic)} onChange={(v) => patch({ trustTunnelQuic: v })} />
                </div>
                <div
                  className="flex items-center justify-between gap-2 rounded-[14px] px-3.5 py-2.5 cursor-pointer"
                  style={{ backgroundColor: 'var(--hb-card)', border: '1px solid var(--hb-divider)' }}
                  onClick={() => patch({ trustTunnelHealthCheck: !cfg.trustTunnelHealthCheck })}
                >
                  <span className="text-[13px] font-medium">
                    {isEnglish ? 'Health Check' : '健康检查'}
                  </span>
                  <PrismSwitch checked={Boolean(cfg.trustTunnelHealthCheck)} onChange={(v) => patch({ trustTunnelHealthCheck: v })} />
                </div>
              </div>
              {cfg.trustTunnelQuic && (
                <PrismTextField
                  surface="card"
                  mono
                  label={isEnglish ? 'Congestion Control' : '拥塞控制'}
                  value={cfg.congestionControl || 'bbr'}
                  onChange={(v) => patch({ congestionControl: v })}
                  placeholder="bbr / cubic / new_reno"
                />
              )}
            </div>
          )}

          {cfg.protocol === 'MASQUE' && (
            <div className="rounded-[18px] p-4 space-y-3" style={{ backgroundColor: 'var(--hb-block)' }}>
              <div className="text-[12px] font-semibold" style={{ color: 'var(--hb-text-muted)' }}>
                MASQUE (RFC 9484 CONNECT-IP)
              </div>
              <PrismSelect
                size="field"
                className="w-full"
                value={cfg.masqueNetwork || 'h3'}
                options={[{ value: 'h3', label: 'HTTP/3 (QUIC)' }, { value: 'h2', label: 'HTTP/2 (TLS)' }]}
                onChange={(v) => patch({ masqueNetwork: v })}
              />
              <div className="grid grid-cols-2 gap-3">
                <SecretField
                  surface="card"
                  mono
                  label="Private Key"
                  value={cfg.masquePrivateKey || ''}
                  onChange={(v) => patch({ masquePrivateKey: v })}
                  placeholder="ECDSA Base64 / PEM"
                />
                <PrismTextField
                  surface="card"
                  mono
                  label="Public Key"
                  value={cfg.masquePublicKey || ''}
                  onChange={(v) => patch({ masquePublicKey: v })}
                  placeholder="Peer ECDSA Base64 / PEM"
                />
                <PrismTextField
                  surface="card"
                  mono
                  label="Local Addresses"
                  value={(cfg.masqueLocalAddresses || ['172.16.0.2/32']).join(', ')}
                  onChange={(v) =>
                    patch({
                      masqueLocalAddresses: v
                        .split(',')
                        .map((s) => s.trim())
                        .filter(Boolean)
                    })
                  }
                />
                <PrismTextField
                  surface="card"
                  mono
                  label="CONNECT-IP URI"
                  value={cfg.masqueUri || 'https://cloudflareaccess.com'}
                  onChange={(v) => patch({ masqueUri: v })}
                />
                <PrismTextField
                  surface="card"
                  mono
                  type="number"
                  label="MTU"
                  value={String(cfg.masqueMtu || 1280)}
                  onChange={(v) => patch({ masqueMtu: Math.max(1200, Number(v) || 1280) })}
                />
              </div>
            </div>
          )}

          {cfg.protocol === 'OPENCONNECT' && (
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                  OpenConnect
                </label>
                <PrismSelect
                  size="field"
                  className="w-full"
                  value={cfg.ocFlavor || 'anyconnect'}
                  options={[
                    { value: 'anyconnect', label: 'Cisco AnyConnect' },
                    { value: 'gp', label: 'GlobalProtect' },
                    { value: 'fortinet', label: 'Fortinet' },
                    { value: 'f5', label: 'F5' },
                    { value: 'pulse', label: 'Pulse Secure' },
                    { value: 'nc', label: 'Juniper Network Connect' }
                  ]}
                  onChange={(v) => patch({ ocFlavor: v })}
                />
              </div>
              <PrismTextField
                mono
                label={isEnglish ? 'Gateway Path' : '网关路径'}
                value={cfg.ocPath || ''}
                onChange={(v) => patch({ ocPath: v })}
                placeholder="/"
              />
              <PrismTextField
                mono
                label={strings.nodeUsernameLabel}
                value={cfg.username || ''}
                onChange={(v) => patch({ username: v })}
              />
              <SecretField
                mono
                type="password"
                label={strings.nodePasswordLabel}
                value={cfg.password || ''}
                onChange={(v) => patch({ password: v })}
              />
              <PrismTextField
                mono
                label={isEnglish ? 'Auth Group' : '认证组'}
                value={cfg.ocAuthGroup || ''}
                onChange={(v) => patch({ ocAuthGroup: v })}
              />
              <SecretField
                mono
                type="password"
                label="Cookie"
                value={cfg.ocCookie || ''}
                onChange={(v) => patch({ ocCookie: v })}
              />
              <PrismTextField
                mono
                label="SNI"
                value={cfg.sni || ''}
                onChange={(v) => patch({ sni: v })}
              />
              <PrismTextField
                mono
                label={isEnglish ? 'Peer Fingerprint' : '服务器指纹'}
                value={cfg.ocFingerprint || ''}
                onChange={(v) => patch({ ocFingerprint: v })}
                placeholder="SHA256"
              />
              <PrismTextField
                mono
                label="CA (PEM)"
                className="col-span-2"
                multiline
                rows={3}
                value={cfg.ocCa || ''}
                onChange={(v) => patch({ ocCa: v })}
              />
              <PrismTextField
                mono
                label={isEnglish ? 'Client Certificate (PEM)' : '客户端证书 (PEM)'}
                className="col-span-2"
                multiline
                rows={3}
                value={cfg.ocCertificate || ''}
                onChange={(v) => patch({ ocCertificate: v })}
              />
              <SecretField
                mono
                label={isEnglish ? 'Client Key (PEM)' : '客户端私钥 (PEM)'}
                className="col-span-2"
                multiline
                rows={3}
                value={cfg.ocKey || ''}
                onChange={(v) => patch({ ocKey: v })}
              />
              <label className="flex items-center justify-between gap-2 text-[13px]">
                {isEnglish ? 'TCP only' : '仅使用 TCP'}
                <PrismSwitch checked={Boolean(cfg.ocNoUdp)} onChange={(v) => patch({ ocNoUdp: v })} />
              </label>
              <label className="flex items-center justify-between gap-2 text-[13px]">
                {isEnglish ? 'Allow insecure TLS' : '允许不安全证书'}
                <PrismSwitch checked={Boolean(cfg.allowInsecure)} onChange={(v) => patch({ allowInsecure: v })} />
              </label>
            </div>
          )}

          {cfg.protocol === 'OPENVPN' && (
            <div className="rounded-[18px] p-4 space-y-3" style={{ backgroundColor: 'var(--hb-block)' }}>
              <div className="text-[12px] font-semibold" style={{ color: 'var(--hb-text-muted)' }}>
                OpenVPN
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                    Network
                  </label>
                  <PrismSelect
                    size="field"
                    className="w-full"
                    value={cfg.ovpnNetwork || 'udp'}
                    options={[
                      { value: 'udp', label: 'UDP' },
                      { value: 'tcp', label: 'TCP' }
                    ]}
                    onChange={(v) => patch({ ovpnNetwork: v })}
                  />
                </div>
                <div>
                  <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                    Mode
                  </label>
                  <PrismSelect
                    size="field"
                    className="w-full"
                    value={cfg.ovpnMode || 'tls'}
                    options={[
                      { value: 'tls', label: 'TLS' },
                      { value: 'static_key', label: 'Static Key' }
                    ]}
                    onChange={(v) => patch({ ovpnMode: v })}
                  />
                </div>
                <PrismTextField
                  surface="card"
                  label={strings.nodeUsernameLabel}
                  value={cfg.username || ''}
                  onChange={(v) => patch({ username: v })}
                />
                <SecretField
                  surface="card"
                  mono
                  label={strings.nodePasswordLabel}
                  value={cfg.password || ''}
                  onChange={(v) => patch({ password: v })}
                />
                <PrismTextField
                  surface="card"
                  mono
                  label="SNI / verify-x509-name"
                  value={cfg.sni || ''}
                  onChange={(v) => patch({ sni: v })}
                />
                <PrismTextField
                  surface="card"
                  mono
                  label="Cipher / Auth"
                  value={cfg.ovpnCipher || ''}
                  onChange={(v) => patch({ ovpnCipher: v })}
                  placeholder="AES-256-GCM"
                />
              </div>
              <PrismTextField
                surface="card"
                mono
                multiline
                rows={3}
                label="CA Certificate (PEM)"
                value={cfg.ovpnCaCert || ''}
                onChange={(v) => patch({ ovpnCaCert: v })}
              />
              <div className="grid grid-cols-2 gap-3">
                <PrismTextField
                  surface="card"
                  mono
                  multiline
                  rows={3}
                  label="Client Certificate (PEM)"
                  value={cfg.ovpnClientCert || ''}
                  onChange={(v) => patch({ ovpnClientCert: v })}
                />
                <SecretField
                  surface="card"
                  mono
                  multiline
                  rows={3}
                  label="Client Key (PEM)"
                  value={cfg.ovpnClientKey || ''}
                  onChange={(v) => patch({ ovpnClientKey: v })}
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <PrismTextField
                  surface="card"
                  mono
                  label="Control Wrap Type"
                  value={cfg.ovpnTlsCryptType || ''}
                  onChange={(v) => patch({ ovpnTlsCryptType: v })}
                  placeholder="tls_crypt / tls_auth / tls_crypt_v2"
                />
                <PrismTextField
                  surface="card"
                  mono
                  label="Key Direction"
                  value={cfg.ovpnKeyDirection || ''}
                  onChange={(v) => patch({ ovpnKeyDirection: v })}
                  placeholder="client / server"
                />
              </div>
              <SecretField
                surface="card"
                mono
                multiline
                rows={2}
                label={cfg.ovpnMode === 'static_key' ? 'Static Key' : 'Control Wrap'}
                key={cfg.ovpnMode || 'tls'}
                value={(cfg.ovpnMode === 'static_key' ? cfg.ovpnStaticKey : cfg.ovpnTlsCryptKey) || ''}
                onChange={(v) =>
                  cfg.ovpnMode === 'static_key' ? patch({ ovpnStaticKey: v }) : patch({ ovpnTlsCryptKey: v })
                }
              />
            </div>
          )}

          {cfg.protocol === 'NAIVE' && (
            <div className="rounded-[18px] p-4 space-y-3" style={{ backgroundColor: 'var(--hb-block)' }}>
              <div className="text-[12px] font-semibold" style={{ color: 'var(--hb-text-muted)' }}>
                NaiveProxy
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <div
                  className="flex items-center justify-between gap-2 rounded-[14px] px-3.5 py-2.5 cursor-pointer"
                  style={{ backgroundColor: 'var(--hb-card)', border: '1px solid var(--hb-divider)' }}
                  onClick={() => patch({ naiveQuic: !cfg.naiveQuic })}
                >
                  <span className="text-[13px] font-medium">
                    {isEnglish ? 'HTTP/3 (QUIC)' : '使用 QUIC (HTTP/3)'}
                  </span>
                  <PrismSwitch checked={Boolean(cfg.naiveQuic)} onChange={(v) => patch({ naiveQuic: v })} />
                </div>
                <PrismSelect
                  size="field"
                  className="w-full"
                  value={cfg.naiveUot ? String(cfg.naiveUotVersion || 2) : '0'}
                  options={[
                    { value: '0', label: isEnglish ? 'UDP over TCP · Off' : 'UDP over TCP · 关闭' },
                    { value: '1', label: 'UDP over TCP · v1' },
                    { value: '2', label: 'UDP over TCP · v2' }
                  ]}
                  onChange={(v) => patch({ naiveUot: v !== '0', naiveUotVersion: Number(v) })}
                />
              </div>
              <PrismTextField
                surface="card"
                type="number"
                mono
                label={isEnglish ? 'Insecure Concurrency (0 = off)' : '并发隧道数 (0 关闭)'}
                value={String(cfg.naiveInsecureConcurrency || 0)}
                onChange={(v) => patch({ naiveInsecureConcurrency: Math.max(0, Number(v) || 0) })}
              />
            </div>
          )}

          {cfg.protocol === 'SOCKS5' && (
            <div>
              <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                {isEnglish ? 'SOCKS Version' : 'SOCKS 版本'}
              </label>
              <PrismSelect
                size="field"
                className="w-full"
                value={cfg.socksVersion || '5'}
                options={[
                  { value: '5', label: 'SOCKS5' },
                  { value: '4a', label: 'SOCKS4a' },
                  { value: '4', label: 'SOCKS4' }
                ]}
                onChange={(v) => patch({ socksVersion: v })}
              />
            </div>
          )}

          {cfg.protocol === 'HYSTERIA2' && (
            <div className="grid grid-cols-2 gap-3">
              <PrismTextField
                mono
                label={isEnglish ? 'Realm URL' : 'Realm 地址'}
                value={cfg.realmUrl || ''}
                onChange={(v) => patch({ realmUrl: v })}
                placeholder="https://realm.example.com"
              />
              <PrismTextField
                mono
                label="Realm ID"
                value={cfg.realmId || ''}
                onChange={(v) => patch({ realmId: v })}
              />
              <SecretField
                mono
                type="password"
                label="Realm Token"
                value={cfg.realmToken || ''}
                onChange={(v) => patch({ realmToken: v })}
              />
              <PrismTextField
                mono
                label={isEnglish ? 'STUN Servers' : 'STUN 服务器'}
                value={realmStun}
                onChange={setRealmStun}
                placeholder="stun.example.com:3478"
              />
              <PrismTextField
                mono
                type="number"
                label={isEnglish ? 'Realm IP Version' : 'Realm IP 版本'}
                value={String(cfg.realmIpVersion || '')}
                onChange={(v) => patch({ realmIpVersion: Math.max(0, Number(v) || 0) })}
                placeholder="0 / 4 / 6"
              />
              <PrismTextField
                mono
                label={isEnglish ? 'Port Hopping' : '端口跳跃'}
                value={(cfg.serverPorts || []).join(', ')}
                onChange={(v) =>
                  patch({
                    serverPorts: v
                      .split(',')
                      .map((s) => s.trim())
                      .filter(Boolean)
                  })
                }
                placeholder="20000:50000"
              />
              <PrismTextField
                mono
                label={isEnglish ? 'Hop Interval' : '跳跃间隔'}
                value={cfg.hopInterval || ''}
                onChange={(v) => patch({ hopInterval: v })}
                placeholder="30s"
              />
              <PrismTextField
                mono
                label={strings.nodeObfsType}
                value={cfg.obfsType || ''}
                onChange={(v) => patch({ obfsType: v })}
                placeholder="salamander / gecko"
              />
              <SecretField
                mono
                label={strings.nodeObfsPassword}
                value={cfg.obfsPassword || ''}
                onChange={(v) => patch({ obfsPassword: v })}
              />
              <PrismTextField
                type="number"
                mono
                label={strings.nodeUpMbps}
                value={String(cfg.upMbps || 0)}
                onChange={(v) => patch({ upMbps: Number(v) || 0 })}
              />
              <PrismTextField
                type="number"
                mono
                label={strings.nodeDownMbps}
                value={String(cfg.downMbps || 0)}
                onChange={(v) => patch({ downMbps: Number(v) || 0 })}
              />
            </div>
          )}

          {cfg.protocol === 'HYSTERIA' && (
            <div className="grid grid-cols-2 gap-3">
              <PrismTextField
                type="number"
                mono
                label={strings.nodeUpMbps}
                value={String(cfg.upMbps || 50)}
                onChange={(v) => patch({ upMbps: Number(v) || 50 })}
              />
              <PrismTextField
                type="number"
                mono
                label={strings.nodeDownMbps}
                value={String(cfg.downMbps || 100)}
                onChange={(v) => patch({ downMbps: Number(v) || 100 })}
              />
              <SecretField
                className="col-span-2"
                mono
                label="Obfs (XPlus)"
                value={cfg.obfsPassword || ''}
                onChange={(v) => patch({ obfsPassword: v })}
              />
              <PrismTextField
                mono
                label={isEnglish ? 'Port Hopping' : '端口跳跃'}
                value={(cfg.serverPorts || []).join(', ')}
                onChange={(v) =>
                  patch({
                    serverPorts: v
                      .split(',')
                      .map((s) => s.trim())
                      .filter(Boolean)
                  })
                }
                placeholder="20000:50000"
              />
              <PrismTextField
                mono
                label={isEnglish ? 'Hop Interval' : '跳跃间隔'}
                value={cfg.hopInterval || ''}
                onChange={(v) => patch({ hopInterval: v })}
                placeholder="30s"
              />
            </div>
          )}

          {cfg.protocol === 'ANYTLS' && (
            <div className="grid grid-cols-3 gap-3">
              <PrismTextField
                mono
                label={isEnglish ? 'Idle Check' : '空闲检测'}
                value={cfg.idleSessionCheckInterval || ''}
                onChange={(v) => patch({ idleSessionCheckInterval: v })}
                placeholder="30s"
              />
              <PrismTextField
                mono
                label={isEnglish ? 'Idle Timeout' : '空闲超时'}
                value={cfg.idleSessionTimeout || ''}
                onChange={(v) => patch({ idleSessionTimeout: v })}
                placeholder="30s"
              />
              <PrismTextField
                type="number"
                mono
                label={isEnglish ? 'Min Idle' : '最小空闲'}
                value={String(cfg.minIdleSession || 0)}
                onChange={(v) => patch({ minIdleSession: Number(v) || 0 })}
              />
            </div>
          )}

          {cfg.protocol === 'SHADOWTLS' && (
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                  {isEnglish ? 'Version' : '协议版本'}
                </label>
                <PrismSelect
                  size="field"
                  className="w-full"
                  value={String(cfg.protocolVersion && cfg.protocolVersion >= 1 && cfg.protocolVersion <= 3 ? cfg.protocolVersion : 3)}
                  options={[
                    { value: '3', label: 'v3' },
                    { value: '2', label: 'v2' },
                    { value: '1', label: 'v1' }
                  ]}
                  onChange={(v) => patch({ protocolVersion: Number(v) || 3 })}
                />
              </div>
              {(cfg.protocolVersion ?? 3) >= 2 && (
                <SecretField
                  className="col-span-2"
                  mono
                  label={strings.nodePasswordLabel}
                  value={cfg.password || ''}
                  onChange={(v) => patch({ password: v })}
                />
              )}
            </div>
          )}

          {cfg.protocol === 'SSH' && (
            <div className="grid grid-cols-2 gap-3">
              <PrismTextField
                mono
                label={strings.nodeUsernameLabel}
                value={cfg.username || 'root'}
                onChange={(v) => patch({ username: v })}
              />
              <SecretField
                mono
                label={strings.nodePasswordLabel}
                value={cfg.password || ''}
                onChange={(v) => patch({ password: v })}
              />
              <SecretField
                className="col-span-2"
                mono
                multiline
                rows={4}
                label={isEnglish ? 'Private Key PEM (optional)' : '私钥 PEM（可选）'}
                value={cfg.sshPrivateKey || ''}
                onChange={(v) => patch({ sshPrivateKey: v })}
                placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
              />
              {cfg.sshPrivateKey && (
                <SecretField
                  className="col-span-2"
                  mono
                  label={isEnglish ? 'Key Passphrase' : '私钥口令'}
                  value={cfg.sshPrivateKeyPassphrase || ''}
                  onChange={(v) => patch({ sshPrivateKeyPassphrase: v })}
                />
              )}
            </div>
          )}

          {cfg.protocol === 'SNELL' && (
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                  {isEnglish ? 'Version (v4 / v6)' : '协议版本 (v4 / v6)'}
                </label>
                <PrismSelect
                  size="field"
                  className="w-full"
                  value={String(cfg.protocolVersion === 6 ? 6 : 4)}
                  options={[
                    { value: '4', label: 'v4' },
                    { value: '6', label: 'v6' }
                  ]}
                  onChange={(v) => patch({ protocolVersion: Number(v) === 6 ? 6 : 4 })}
                />
              </div>
              <SecretField
                mono
                label="PSK"
                value={cfg.password || ''}
                onChange={(v) => patch({ password: v })}
              />
              <SecretField
                mono
                label={isEnglish ? 'User Key (optional)' : 'UserKey（可选）'}
                value={cfg.snellUserKey || ''}
                onChange={(v) => patch({ snellUserKey: v })}
              />
              {cfg.protocolVersion === 6 ? (
                <div>
                  <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                    {isEnglish ? 'Mode' : '模式'}
                  </label>
                  <PrismSelect
                    size="field"
                    className="w-full"
                    value={cfg.snellMode || 'default'}
                    options={[
                      { value: 'default', label: 'default' },
                      { value: 'unshaped', label: 'unshaped' },
                      { value: 'unsafe-raw', label: 'unsafe-raw' }
                    ]}
                    onChange={(v) => patch({ snellMode: v })}
                  />
                </div>
              ) : (
                <>
                  <div>
                    <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                      Obfs
                    </label>
                    <PrismSelect
                      size="field"
                      className="w-full"
                      value={cfg.obfsType || 'none'}
                      options={[
                        { value: 'none', label: 'none' },
                        { value: 'http', label: 'http' },
                        { value: 'tls', label: 'tls' }
                      ]}
                      onChange={(v) => patch({ obfsType: v === 'none' ? '' : v })}
                    />
                  </div>
                  {cfg.obfsType && cfg.obfsType !== 'none' && (
                    <PrismTextField
                      className="col-span-2"
                      mono
                      label="Obfs Host"
                      value={cfg.transportHost || ''}
                      onChange={(v) => patch({ transportHost: v })}
                      placeholder="bing.com"
                    />
                  )}
                </>
              )}
              <div
                className="col-span-2 flex items-center justify-between rounded-[14px] px-3.5 py-2.5 cursor-pointer"
                style={{ backgroundColor: 'var(--hb-block)' }}
                onClick={() => patch({ snellReuse: !cfg.snellReuse })}
              >
                <span className="text-[13px] font-medium">
                  {isEnglish ? 'Reuse Connections' : '连接复用'}
                </span>
                <PrismSwitch checked={Boolean(cfg.snellReuse)} onChange={(v) => patch({ snellReuse: v })} />
              </div>
            </div>
          )}

          {cfg.protocol === 'WIREGUARD' && (
            <div className="grid grid-cols-2 gap-3">
              {!!cfg.wgAdditionalPeers?.length && (
                <p className="col-span-2 text-[12px]" style={{ color: 'var(--hb-text-muted)' }}>
                  {isEnglish
                    ? `Server and peer fields edit the first of ${cfg.wgAdditionalPeers.length + 1} peers. Other peers are preserved.`
                    : `共 ${cfg.wgAdditionalPeers.length + 1} 个对端。服务器和对端密钥仅修改第一个对端，其余对端保持不变。`}
                </p>
              )}
              {!!cfg.wgAllowedIPs?.length && (
                <p className="col-span-2 break-all text-[12px]" style={{ color: 'var(--hb-text-muted)' }}>
                  {isEnglish ? 'Allowed IPs' : '允许网段'} · {cfg.wgAllowedIPs.join(', ')}
                </p>
              )}
              <SecretField
                mono
                type="password"
                label="Pre-Shared Key"
                value={cfg.wgPreSharedKey || ''}
                onChange={(v) => patch({ wgPreSharedKey: v })}
              />
              {!cfg.wgAdditionalPeers?.length && !cfg.wgReserved?.length && (
                <PrismTextField
                  mono
                  label="AmneziaWG (.conf)"
                  className="col-span-2"
                  multiline
                  rows={3}
                  value={awg}
                  onChange={setAwg}
                  placeholder={"Jc = 5\nJmin = 40\nJmax = 80"}
                />
              )}
              <SecretField
                mono
                label={strings.nodeWgPrivateKey}
                value={cfg.wgPrivateKey || ''}
                onChange={(v) => patch({ wgPrivateKey: v })}
              />
              <PrismTextField
                mono
                label={strings.nodeWgPeerPublicKey}
                value={cfg.wgPeerPublicKey || ''}
                onChange={(v) => patch({ wgPeerPublicKey: v })}
              />
              <PrismTextField
                className="col-span-2"
                mono
                label={strings.nodeWgLocalAddr}
                value={(cfg.wgLocalAddresses || ['10.0.0.2/32']).join(', ')}
                onChange={(v) =>
                  patch({
                    wgLocalAddresses: v
                      .split(',')
                      .map((s) => s.trim())
                      .filter(Boolean)
                  })
                }
              />
            </div>
          )}

          {supportsTransport && (
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                  {strings.nodeTransportLabel}
                </label>
                <PrismSelect
                  size="field"
                  className="w-full"
                  value={cfg.transport || 'tcp'}
                  options={[
                    { value: 'tcp', label: 'TCP' },
                    { value: 'ws', label: 'WebSocket' },
                    { value: 'grpc', label: 'gRPC' },
                    { value: 'httpupgrade', label: 'HTTPUpgrade' },
                    { value: 'http', label: 'HTTP/2' },
                    { value: 'xhttp', label: 'XHTTP (SplitHTTP)' },
                    { value: 'quic', label: 'QUIC' }
                  ]}
                  onChange={(v) => patch({ transport: v })}
                />
              </div>
              {cfg.transport === 'grpc' ? (
                <PrismTextField
                  mono
                  label={strings.nodeGrpcServiceLabel}
                  value={cfg.grpcServiceName || ''}
                  onChange={(v) => patch({ grpcServiceName: v })}
                />
              ) : cfg.transport === 'xhttp' || cfg.transport === 'splithttp' ? (
                <div>
                  <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                    {isEnglish ? 'XHTTP Mode' : 'XHTTP 模式'}
                  </label>
                  <PrismSelect
                    size="field"
                    className="w-full"
                    value={cfg.xhttpMode || 'auto'}
                    options={[
                      { value: 'auto', label: 'auto' },
                      { value: 'packet-up', label: 'packet-up' },
                      { value: 'stream-up', label: 'stream-up' },
                      { value: 'stream-one', label: 'stream-one' }
                    ]}
                    onChange={(v) => patch({ xhttpMode: v })}
                  />
                </div>
              ) : (
                <PrismTextField
                  mono
                  label={strings.nodeTransportPathLabel}
                  value={cfg.transportPath || ''}
                  onChange={(v) => patch({ transportPath: v })}
                  placeholder="/"
                />
              )}
              {(cfg.transport === 'xhttp' || cfg.transport === 'splithttp') && (
                <>
                  <PrismTextField
                    mono
                    label={strings.nodeTransportPathLabel}
                    value={cfg.transportPath || ''}
                    onChange={(v) => patch({ transportPath: v })}
                    placeholder="/"
                  />
                  <PrismTextField
                    mono
                    label={strings.nodeTransportHostLabel}
                    value={cfg.transportHost || ''}
                    onChange={(v) => patch({ transportHost: v })}
                  />
                  <PrismTextField
                    className="col-span-2"
                    mono
                    multiline
                    rows={3}
                    label={isEnglish ? 'XHTTP Extra JSON (optional)' : 'XHTTP Extra JSON（可选）'}
                    value={cfg.xhttpExtra || ''}
                    onChange={(v) => patch({ xhttpExtra: v })}
                    placeholder='{"xmux":{"maxConcurrency":"8-16"},"downloadSettings":{…}}'
                  />
                </>
              )}
              {cfg.transport === 'ws' && (
                <>
                  <PrismTextField
                    mono
                    type="number"
                    label={isEnglish ? 'Early Data (bytes)' : '早期数据 (字节)'}
                    value={String(cfg.wsEarlyData || '')}
                    onChange={(v) => {
                      const prev = cfg.wsEarlyData || 0
                      const next = Math.max(0, Number(v) || 0)
                      const nextPatch: Partial<ProxyConfig> = { wsEarlyData: next }
                      if (prev <= 0 && next > 0 && !cfg.wsEarlyDataHeader) {
                        nextPatch.wsEarlyDataHeader = 'Sec-WebSocket-Protocol'
                      }
                      patch(nextPatch)
                    }}
                    placeholder="2048"
                  />
                  <PrismTextField
                    mono
                    label={isEnglish ? 'Early Data Header' : '早期数据请求头'}
                    value={cfg.wsEarlyDataHeader || ''}
                    onChange={(v) => patch({ wsEarlyDataHeader: v })}
                    placeholder={isEnglish ? 'Sec-WebSocket-Protocol (empty = path)' : 'Sec-WebSocket-Protocol（留空为路径模式）'}
                  />
                </>
              )}
              {(cfg.transport === 'ws' || cfg.transport === 'http' || cfg.transport === 'httpupgrade') && (
                <PrismTextField
                  className="col-span-2"
                  mono
                  label={strings.nodeTransportHostLabel}
                  value={cfg.transportHost || ''}
                  onChange={(v) => patch({ transportHost: v })}
                />
              )}
            </div>
          )}

          {supportsTls && (
            <div className="rounded-[18px] p-4 space-y-3" style={{ backgroundColor: 'var(--hb-block)' }}>
              <div className="flex items-center justify-between gap-3">
                <div className="text-[12.5px] font-semibold" style={{ color: 'var(--hb-text-muted)' }}>
                  {strings.nodeTlsSection}
                </div>
                <div className="flex items-center gap-2.5">
                  <span className="text-[12.5px] font-medium" style={{ color: 'var(--hb-text-muted)' }}>
                    {strings.nodeEnableTls}
                  </span>
                  <PrismSwitch
                    checked={Boolean(cfg.tlsEnabled)}
                    onChange={(v) => patch({ tlsEnabled: v, realityEnabled: v ? cfg.realityEnabled : false })}
                  />
                </div>
              </div>

              {(cfg.tlsEnabled || cfg.realityEnabled) && (
                <>
                  <div className="grid grid-cols-2 gap-3">
                    <PrismTextField
                      surface="card"
                      mono
                      className={cfg.protocol === 'HYSTERIA2' ? 'col-span-2' : undefined}
                      label={strings.nodeSniLabel}
                      value={cfg.sni || ''}
                      onChange={(v) => patch({ sni: v })}
                      placeholder={cfg.server || 'example.com'}
                    />
                    {cfg.protocol !== 'HYSTERIA2' && (
                      <div>
                        <label
                          className="block text-[12px] font-medium mb-1.5 pl-1"
                          style={{ color: 'var(--hb-text-muted)' }}
                        >
                          {strings.nodeFingerprint}
                        </label>
                        <PrismSelect
                          surface="card"
                          size="field"
                          className="w-full"
                          value={cfg.utlsFingerprint || ''}
                          options={[
                            { value: '', label: strings.offLabel },
                            { value: 'chrome', label: 'chrome' },
                            { value: 'firefox', label: 'firefox' },
                            { value: 'safari', label: 'safari' },
                            { value: 'ios', label: 'ios' },
                            { value: 'android', label: 'android' },
                            { value: 'edge', label: 'edge' },
                            { value: 'random', label: 'random' },
                            { value: 'randomized', label: 'randomized' }
                          ]}
                          onChange={(v) => patch({ utlsFingerprint: v })}
                        />
                      </div>
                    )}
                    <PrismTextField
                      className="col-span-2"
                      surface="card"
                      mono
                      label="ALPN"
                      value={(cfg.alpn || []).join(', ')}
                      onChange={(v) =>
                        patch({
                          alpn: v
                            .split(',')
                            .map((s) => s.trim())
                            .filter(Boolean)
                        })
                      }
                      placeholder={cfg.protocol === 'HYSTERIA2' ? 'h3' : 'h2, http/1.1'}
                    />
                  </div>

                  <div className="grid grid-cols-2 gap-2.5">
                    <div
                      className="flex items-center justify-between gap-2 rounded-[14px] px-3.5 py-2.5 cursor-pointer"
                      style={{ backgroundColor: 'var(--hb-card)', border: '1px solid var(--hb-divider)' }}
                      onClick={() => patch({ allowInsecure: !cfg.allowInsecure })}
                    >
                      <span className="text-[12.5px] font-medium truncate">{strings.nodeAllowInsecure}</span>
                      <PrismSwitch
                        checked={Boolean(cfg.allowInsecure)}
                        onChange={(v) => patch({ allowInsecure: v })}
                      />
                    </div>
                    {(cfg.protocol === 'VLESS' || cfg.protocol === 'VMESS' || cfg.protocol === 'TROJAN') && (
                      <div
                        className="flex items-center justify-between gap-2 rounded-[14px] px-3.5 py-2.5 cursor-pointer"
                        style={{ backgroundColor: 'var(--hb-card)', border: '1px solid var(--hb-divider)' }}
                        onClick={() =>
                          patch({ realityEnabled: !cfg.realityEnabled, tlsEnabled: !cfg.realityEnabled ? true : cfg.tlsEnabled })
                        }
                      >
                        <span className="text-[12.5px] font-medium truncate">{strings.nodeEnableReality}</span>
                        <PrismSwitch
                          checked={Boolean(cfg.realityEnabled)}
                          onChange={(v) => patch({ realityEnabled: v, tlsEnabled: v ? true : cfg.tlsEnabled })}
                        />
                      </div>
                    )}
                    <div
                      className={`flex items-center justify-between gap-2 rounded-[14px] px-3.5 py-2.5 cursor-pointer ${
                        cfg.protocol === 'VLESS' || cfg.protocol === 'VMESS' || cfg.protocol === 'TROJAN' ? 'col-span-2' : ''
                      }`}
                      style={{ backgroundColor: 'var(--hb-card)', border: '1px solid var(--hb-divider)' }}
                      onClick={() => patch({ echEnabled: !cfg.echEnabled })}
                    >
                      <span className="text-[12.5px] font-medium truncate">
                        {isEnglish ? 'Encrypted Client Hello (ECH)' : '启用 ECH (Encrypted Client Hello)'}
                      </span>
                      <PrismSwitch checked={Boolean(cfg.echEnabled)} onChange={(v) => patch({ echEnabled: v })} />
                    </div>
                  </div>
                </>
              )}

              {cfg.realityEnabled && (
                <div className="grid grid-cols-2 gap-3 pt-0.5">
                  <PrismTextField
                    surface="card"
                    mono
                    label={strings.nodeRealityPbk}
                    value={cfg.realityPublicKey || ''}
                    onChange={(v) => patch({ realityPublicKey: v })}
                  />
                  <PrismTextField
                    surface="card"
                    mono
                    label={strings.nodeRealitySid}
                    value={cfg.realityShortId || ''}
                    onChange={(v) => patch({ realityShortId: v })}
                  />
                </div>
              )}

              {(cfg.tlsEnabled || cfg.realityEnabled) && cfg.echEnabled && (
                <div className="grid grid-cols-2 gap-3 pt-0.5">
                  <PrismTextField
                    surface="card"
                    mono
                    label={isEnglish ? 'ECH Config (PEM / Base64, optional)' : 'ECH 配置（可选，留空走 DNS）'}
                    value={cfg.echConfig || ''}
                    onChange={(v) => patch({ echConfig: v })}
                  />
                  <PrismTextField
                    surface="card"
                    mono
                    label={isEnglish ? 'ECH Query Server Name' : 'ECH 查询域名（可选）'}
                    value={cfg.echQueryServerName || ''}
                    onChange={(v) => patch({ echQueryServerName: v })}
                  />
                </div>
              )}
            </div>
          )}

          {supportsMultiplex && (
            <div className="rounded-[18px] p-4 space-y-3" style={{ backgroundColor: 'var(--hb-block)' }}>
              <div className="flex items-center justify-between">
                <span className="text-[12.5px] font-semibold" style={{ color: 'var(--hb-text-muted)' }}>
                  {isEnglish ? 'Multiplex' : '多路复用 (Multiplex)'}
                </span>
                <PrismSwitch checked={Boolean(cfg.muxEnabled)} onChange={(v) => patch({ muxEnabled: v })} />
              </div>
              {cfg.muxEnabled && (
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                      {isEnglish ? 'Protocol' : '复用协议'}
                    </label>
                    <PrismSelect
                      surface="card"
                      size="field"
                      className="w-full"
                      value={cfg.muxProtocol || 'h2mux'}
                      options={[
                        { value: 'h2mux', label: 'h2mux' },
                        { value: 'smux', label: 'smux' },
                        { value: 'yamux', label: 'yamux' }
                      ]}
                      onChange={(v) => patch({ muxProtocol: v })}
                    />
                  </div>
                  <PrismTextField
                    surface="card"
                    type="number"
                    mono
                    label={isEnglish ? 'Max Connections' : '最大连接数'}
                    value={String(cfg.muxMaxConnections || 0)}
                    onChange={(v) => patch({ muxMaxConnections: Math.max(0, Number(v) || 0) })}
                  />
                  <PrismTextField
                    surface="card"
                    type="number"
                    mono
                    label={isEnglish ? 'Min Streams' : '最小流数'}
                    value={String(cfg.muxMinStreams || 0)}
                    onChange={(v) => patch({ muxMinStreams: Math.max(0, Number(v) || 0) })}
                  />
                  <div className="flex flex-col justify-end">
                    <div
                      className="h-[40px] flex items-center justify-between rounded-[14px] px-3.5 cursor-pointer"
                      style={{ backgroundColor: 'var(--hb-card)', border: '1px solid var(--hb-divider)' }}
                      onClick={() => patch({ muxPadding: !cfg.muxPadding })}
                    >
                      <span className="text-[12.5px] font-medium">Padding</span>
                      <PrismSwitch checked={Boolean(cfg.muxPadding)} onChange={(v) => patch({ muxPadding: v })} />
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}
          <div>
            <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
              {isEnglish ? 'Upstream' : '前置出站'}
            </label>
            <PrismSelect
              size="field"
              className="w-full"
              value={cfg.detourRef || ''}
              options={[
                { value: '', label: isEnglish ? 'Direct' : '直连' },
                ...policyGroups.map((g) => ({
                  value: `pg:${g.tag}`,
                  label: `${isEnglish ? '[Group] ' : '[策略组] '}${stripLeadingGroupEmoji(g.tag, stripEmojis)}`
                })),
                ...otherNodes.map((n) => ({
                  value: `node:${n.id}`,
                  label: `[${n.protocol}] ${stripLeadingGroupEmoji(n.name, stripEmojis)}`
                }))
              ]}
              onChange={(v) => patch({ detourRef: v || undefined })}
            />
          </div>
        </>
      )}

      <div className="flex justify-end gap-2 pt-2">
        <PrismPillButton onClick={onCancel} disabled={saving}>{strings.cancel}</PrismPillButton>
        <PrismPillButton type="submit" variant="primary" disabled={saving || invalidCustom}>
          {strings.save}
        </PrismPillButton>
      </div>
    </form>
  )
}
