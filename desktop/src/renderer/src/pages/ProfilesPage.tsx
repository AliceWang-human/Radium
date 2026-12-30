import { resolvedLanguage } from '@/i18n/locale'
import { GroupChangeDialog, reviewGroupChange, type GroupChange } from '@/components/GroupChangeDialog'
import { ShareDialog, ConfigDialog } from '@/components/ShareDialog'
import type { ShareTarget } from '@/utils/sharing'
import React, { useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import { PrismFluidGrid, PrismPageShell } from '@/prism/PrismLayout'
import {
  PrismCard,
  PrismDialog,
  PrismHairlineDivider,
  PrismPillButton,
  PrismPopoverMenu,
  PrismSegmentedControl,
  PrismSelect,
  PrismSwitch,
  PrismTextField,
  PrismTooltip,
  PrismTopIconButton,
  ProfileTrafficBar
} from '@/prism/PrismKit'
import { OverridesDialog } from '@/components/OverridesDialog'
import { QrImportDialog } from '@/components/QrImportDialog'
import {
  SubscriptionReportDialog,
  SubscriptionReviewDialog,
  subscriptionFailure,
  summarizeRefresh,
  updateRefreshRows
} from '@/components/SubscriptionFeedback'
import {
  resolveActiveGroupId,
  useAppStore,
  type SubscriptionReview,
  type SubscriptionRefreshReport
} from '@/store/useAppStore'
import { macText } from '@/utils/macAccess'
import { formatBytes, formatRelativeDate } from '@/utils/format'
import { manualDestination, type ProxyGroup } from '@shared/types'

export const ProfilesPage: React.FC = () => {
  const [share,setShare] = useState<ShareTarget | null>(null)
  const [configOpen,setConfigOpen] = useState(false)
  const settings = useAppStore((s) => s.settings)
  const groups = useAppStore((s) => s.groups)
  const deferred = useAppStore((s) => s.deferredSubscriptionIds)
  const t = macText(settings?.language)
  const profiles = useAppStore((s) => s.profiles)
  const routingProfiles = useAppStore((s) => s.routingProfiles)
  const addSubscription = useAppStore((s) => s.addSubscription)
  const importRawFullConfig = useAppStore((s) => s.importRawFullConfig)
  const refreshSubscription = useAppStore((s) => s.refreshSubscription)
  const progress = useAppStore(s => s.refreshProgress)
  const stopRefresh = useAppStore(s => s.stopRefresh)
  const refreshAllSubscriptions = useAppStore((s) => s.refreshAllSubscriptions)
  const saveGroup = useAppStore((s) => s.saveGroup)
  const [pendingChange, setPendingChange] = useState<GroupChange | null>(null)
  const undoGroup = useAppStore(s => s.undoKind === 'group' || s.undoKind === 'subscription')
  const undoChange = useAppStore(s => s.undoChange)
  const deleteGroup = useAppStore((s) => s.deleteGroup)
  const importText = useAppStore((s) => s.importText)
  const activateGroup = useAppStore((s) => s.activateGroup)
  const setViewingGroupId = useAppStore((s) => s.setViewingGroupId)
  const setTab = useAppStore((s) => s.setTab)
  const toast = useAppStore((s) => s.toast)

  const localTarget = manualDestination(groups,profiles,settings)
  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const isDirectMode = settings?.outboundMode === 'DIRECT'
  const activeGroupId = resolveActiveGroupId(groups, profiles, settings)
  const [showAdd, setShowAdd] = useState(false)
  const [addMode, setAddMode] = useState<'sub' | 'paste' | 'local'>('sub')
  const [subUrl, setSubUrl] = useState('')
  const [pasteRaw, setPasteRaw] = useState('')
  const [groupName, setGroupName] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [refreshingIds, setRefreshingIds] = useState<Record<number, boolean>>({})
  const [refreshingAll, setRefreshingAll] = useState(false)
  const refreshBusy = refreshingAll || Object.values(refreshingIds).some(Boolean)
  const [report, setReport] = useState<SubscriptionRefreshReport | null>(null)
  const [reviews, setReviews] = useState<(SubscriptionReview & { groupId?: number })[]>([])
  const review = reviews[0]
  const closeReview = () => setReviews((pending) => pending.slice(1))
  const [editingGroup, setEditingGroup] = useState<(ProxyGroup & { base: ProxyGroup }) | null>(null)
  const [savingGroup, setSavingGroup] = useState(false)
  const [editIntervalDraft, setEditIntervalDraft] = useState('24')
  const [editCustomUa, setEditCustomUa] = useState(false)
  const [addProxyOnly, setAddProxyOnly] = useState(false)
  const proxyOnlyRow = (checked: boolean, onChange: (enabled: boolean) => void) => (
    <div className="flex items-center justify-between gap-3">
      <div className="min-w-0">
        <div className="text-[13px] font-medium">{t('仅经代理更新', '僅經代理更新', 'Update via proxy only')}</div>
        <div className="text-[11.5px]" style={{ color: 'var(--hb-text-muted)' }}>
          {checked ? t('主订阅和子来源均使用当前代理节点，无法连接时停止更新。',
            '主訂閱和子來源均使用目前代理節點，無法連線時停止更新。',
            'Use the current proxy for this feed and its providers. Stop if unavailable.')
            : t('代理不可用时，主订阅可能通过直连更新。', '代理不可用時，主訂閱可能透過直連更新。', 'The main feed may retry directly if the proxy is unavailable.')}
        </div>
      </div>
      <PrismSwitch checked={checked} onChange={onChange} />
    </div>
  )
  const [addAutoUpdate, setAddAutoUpdate] = useState(true)
  const [addIntervalDraft, setAddIntervalDraft] = useState('24')
  const [importMode, setImportMode] = useState<'NODES_ONLY' | 'FULL_CONFIG'>('NODES_ONLY')
  const [showOverrides, setShowOverrides] = useState(false)
  const [qrTargetGroupId, setQrTargetGroupId] = useState<number | null>(null)
  const isEn = resolvedLanguage(settings?.language) === 'EN'
  const isZhTw = (settings?.language || '').toUpperCase() === 'ZH_TW'
  const policyGroupsEnabled = Boolean(settings?.policyGroupsEnabled)
  const intervalPresets = [1, 6, 12, 24, 72, 168]
  const uaPresets = [
    { label: strings.defaultOption, value: '' },
    { label: 'Clash Verge', value: 'clash-verge/v2.0.0' },
    { label: 'NekoBox', value: 'NekoBox/Android/1.3.8 (Prefer ClashMeta Format)' },
    { label: 'sing-box', value: 'sing-box/1.14.6' }
  ]
  const customOptionLabel = isEn ? 'Custom' : isZhTw ? '自訂' : '自定义'
  const effectiveRoutingProfiles =
    routingProfiles.length > 0
      ? routingProfiles
      : [{ id: 'default', name: '', defaultOutbound: 'proxy' as const, orderIndex: 0 }]
  const displayRoutingProfileName = (id: string, name: string) =>
    id === 'default' && !name.trim()
      ? strings.routingProfileDefaultName
      : name.trim() || strings.routingProfileDefaultName

  const clampIntervalHr = (raw: string, fallback = 24): number => {
    const n = Number.parseInt(raw.trim(), 10)
    if (!Number.isFinite(n)) return fallback
    return Math.max(1, Math.min(720, n))
  }

  const openEditGroup = (g: ProxyGroup) => {
    const copy = { ...g, base: g }
    const hr = Math.max(1, Math.min(720, copy.autoUpdateIntervalHr || 24))
    const ua = (copy.userAgent || '').trim()
    setEditIntervalDraft(String(hr))
    setEditCustomUa(ua !== '' && !uaPresets.some((p) => p.value === ua))
    setEditingGroup(copy)
  }

  const submitGroupChange = async (base: ProxyGroup, draft?: ProxyGroup, review?: GroupChange, discardCustom = false) => {
    if (savingGroup) return
    setSavingGroup(true)
    try {
      if (draft) {
        await saveGroup(draft, base, review && {revision: review.revision, discardCustom})
        setEditingGroup(null)
      } else if (review) {
        await deleteGroup(base, review.revision)
      }
    } catch {
      toast(t('未能保存更改。请核对最新配置和引用后重试。','未能儲存變更。請核對最新設定和引用後重試。','Could not save. Check the latest settings and references, then retry.'), 'error')
    } finally {
      setPendingChange(null)
      setSavingGroup(false)
    }
  }
  const reviewChange = (base: ProxyGroup, draft?: ProxyGroup) => {
    const review = reviewGroupChange(base, draft)
    if (!review) {
      toast(t('配置已变化，请重新打开分组。','設定已變更，請重新開啟分組。','Settings changed. Reopen the group.'), 'error')
    } else if (draft && !review.rules && !review.policies) {
      void submitGroupChange(base, draft, review)
    } else {
      setPendingChange(review)
    }
  }

  const openAddDialog = (mode: 'sub' | 'paste' | 'local' = 'sub') => {
    setAddMode(mode)
    setSubUrl('')
    setPasteRaw('')
    setGroupName('')
    setImportMode('NODES_ONLY')
    setAddAutoUpdate(true)
    setAddProxyOnly(false)
    setAddIntervalDraft('24')
    setShowAdd(true)
  }

  const handleAddSubmit = async (confirmed?: SubscriptionReview) => {
    if (submitting) return
    setSubmitting(true)
    try {
      if (addMode === 'sub') {
        if (!subUrl.trim()) return
        const effectiveMode = policyGroupsEnabled ? importMode : 'NODES_ONLY'
        const n = await addSubscription(subUrl.trim(), groupName.trim(), effectiveMode, {
          confirmed,
          proxyOnly: addProxyOnly,
          autoUpdate: addAutoUpdate,
          autoUpdateIntervalHr: clampIntervalHr(addIntervalDraft, 24)
        })
        if (typeof n !== 'number') return setReviews((pending) => [...pending, n])
        toast(strings.subImportedMsg(n), 'success')
      } else if (addMode === 'paste') {
        if (!pasteRaw.trim()) return
        if (policyGroupsEnabled && importMode === 'FULL_CONFIG') {
          const r = await importRawFullConfig(groupName.trim() || 'Imported Config', pasteRaw.trim(), 'FULL_CONFIG', confirmed)
          if ('blocked' in r) return setReviews((pending) => [...pending, r])
          toast(
            isEn
              ? `Imported ${r.count} nodes, ${r.pgCount} groups, ${r.ruleCount} rules`
              : `已导入 ${r.count} 个节点、${r.pgCount} 个策略组、${r.ruleCount} 条规则`,
            'success'
          )
        } else {
          const n = await importText(pasteRaw.trim(), groupName.trim() ? 0 : localTarget?.id || 0, groupName.trim() || undefined)
          toast(strings.importedNodes(n), 'success')
        }
      } else {
        if (!groupName.trim()) return
        await saveGroup({
          id: 0,
          name: groupName.trim(),
          type: 'MANUAL',
          autoUpdate: false,
          autoUpdateIntervalHr: 24,
          lastUpdatedMs: 0,
          uploadBytes: 0,
          downloadBytes: 0,
          totalBytes: 0,
          expireMs: 0,
          orderIndex: groups.length
        })
      }
      setSubUrl('')
      setPasteRaw('')
      setGroupName('')
      setShowAdd(false)
    } catch (err) {
      toast(addMode === 'local' ? (err as Error).message : subscriptionFailure(err, 'import', settings?.language), 'error')
    } finally {
      setSubmitting(false)
    }
  }

  const handlePasteFromClipboard = async (target: 'sub' | 'paste') => {
    const txt = (await window.hacbox.readClipboard()).trim()
    if (!txt) {
      toast(strings.clipboardEmpty, 'info')
      return
    }
    if (target === 'sub') setSubUrl(txt)
    else setPasteRaw(txt)
  }

  const handleRefresh = async (groupId: number, confirmed?: SubscriptionReview) => {
    setRefreshingIds((m) => ({ ...m, [groupId]: true }))
    try {
      let impact = ''
      const n = await refreshSubscription(groupId, confirmed, code => { impact = code })
      if (typeof n !== 'number') {
        setReport((current) => current && updateRefreshRows(current, [{
          groupId, status: 'failed', reasonCode: n.blocked ? 'blocked' : 'confirmation', warnings: n.warnings
        }]))
        return setReviews((pending) => [...pending, { ...n, groupId }])
      }
      setReport((current) => current && updateRefreshRows(current, [{ groupId, status: 'success', count: n }]))
      const detail: Record<string, string> = {
        metadata: t('仅更新订阅信息', '僅更新訂閱資訊', 'Metadata only'),
        unchanged: t('当前路由和节点未变，连接已保留', '目前路由和節點未變，已保留連線', 'Active configuration unchanged. Connections kept.'),
        inactive: t('核心未运行，无需重载', '核心未執行，無須重新載入', 'Core stopped. No reload needed.'),
        node: t('当前节点已变更，已重载', '目前節點已變更，已重新載入', 'Reloaded the active node'),
        selection: t('出站选择已变更，已重载', '出站選擇已變更，已重新載入', 'Reloaded outbound selection'),
        runtime: t('生效配置已变更，已重载', '生效設定已變更，已重新載入', 'Reloaded the active configuration'),
        services: t('已重载网络服务', '已重新載入網路服務', 'Reloaded network services'),
        controller: t('已重载控制器映射', '已重新載入控制器對應', 'Reloaded controller mapping'),
        bypass: t('已重载代理绕过规则', '已重新載入代理略過規則', 'Reloaded proxy exclusions')
      }
      toast([strings.subUpdatedMsg(n), detail[impact]].filter(Boolean).join(' · '), 'success')
    } catch (err) {
      const busy = /subscription_busy|subscription is already refreshing/.test(String(err))
      setReport((current) => current && updateRefreshRows(current, [{
        groupId, status: 'failed', reasonCode: busy ? 'busy' : 'failed'
      }]))
      const message = busy
        ? t('此订阅正在更新，请稍后重试。', '此訂閱正在更新，請稍後再試。', 'This subscription is busy. Try again later.')
        : subscriptionFailure(err, 'refresh', settings?.language)
      toast(message, busy ? 'info' : 'error')
    } finally {
      setRefreshingIds((m) => ({ ...m, [groupId]: false }))
    }
  }

  const handleRefreshAll = async (groupIds?: number[]) => {
    setRefreshingAll(true)
    try {
      const res = await refreshAllSubscriptions(groupIds)
      const updated = groupIds && report && res.results ? updateRefreshRows(report, res.results) : res
      const { message, tone } = summarizeRefresh(updated, settings?.language)
      setReport((current) => {
        if (groupIds && !current) return null
        return tone !== 'success' && updated.results?.length ? updated : null
      })
      toast(message, tone)
    } catch {
      toast(t('未收到更新结果，请稍后重试。', '未收到更新結果，請稍後再試。', 'No update results received. Try again later.'), 'error')
    } finally {
      setRefreshingAll(false)
    }
  }

  const handleImportClipboard = async (targetGroupId?: number) => {
    try {
      const txt = await window.hacbox.readClipboard()
      if (!txt.trim()) {
        toast(strings.clipboardEmpty, 'info')
        return
      }
      const n = await importText(txt, targetGroupId)
      toast(strings.importedNodes(n), 'success')
    } catch (err) {
      toast(subscriptionFailure(err, 'import', settings?.language), 'error')
    }
  }

  const hasSubs = groups.some((g) => g.type === 'SUBSCRIPTION')

  return (
    <PrismPageShell
      title={strings.navProfiles}
      stackActions
      actions={
        <div className="flex flex-wrap items-center justify-end gap-2">
          {undoGroup && <PrismPillButton size="sm" onClick={() => void undoChange()}>
            {t('撤销分组更改','復原分組變更','Undo group change')}
          </PrismPillButton>}
          {window.hacbox.macShare && <PrismPillButton size="sm" glyph="Folder" onClick={()=>setConfigOpen(true)}>
            {t('完整配置','完整設定','Full configuration')}
          </PrismPillButton>}
          {progress && progress.total > 1 && <PrismPillButton size="sm" disabled={progress.stopping} onClick={stopRefresh}>
            {progress.done}/{progress.total} · {t('本组后停止','此組後停止','Stop after current')}
          </PrismPillButton>}
          {hasSubs && (
            <PrismTopIconButton
              glyph="Sync"
              title={strings.refreshAllSubs}
              spinning={refreshingAll}
              disabled={refreshBusy}
              onClick={() => void handleRefreshAll()}
            />
          )}
          {policyGroupsEnabled && (
            <PrismTopIconButton
              glyph="Tune"
              title={isEn ? 'Overrides' : '配置覆写'}
              onClick={() => setShowOverrides(true)}
            />
          )}
          <PrismTopIconButton
            glyph="QrCode"
            title={strings.importQrCode}
            onClick={() => setQrTargetGroupId(0)}
          />
          <PrismTopIconButton
            glyph="Clipboard"
            title={strings.importClipboard}
            onClick={() => void handleImportClipboard()}
          />
          <PrismPillButton size="sm" variant="primary" glyph="Add" onClick={() => openAddDialog('sub')}>
            {strings.addSubscription}
          </PrismPillButton>
        </div>
      }
    >
      {groups.length === 0 ? (
        <PrismCard radius={26} padding="py-14 px-6" className="max-w-lg mx-auto mt-6 text-center">
          <div
            className="h-13 w-13 rounded-[16px] mx-auto flex items-center justify-center mb-4"
            style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
          >
            <HacIcon glyph="Profiles" size={24} />
          </div>
          <div className="text-[16px] font-semibold">{strings.noProfilesYet}</div>
          <div className="text-[13px] mt-1.5 mb-6" style={{ color: 'var(--hb-text-muted)' }}>
            {strings.noProfilesHint}
          </div>
          <div className="flex items-center justify-center gap-2.5 flex-wrap">
            <PrismPillButton variant="primary" glyph="Add" onClick={() => openAddDialog('sub')}>
              {strings.addSubscription}
            </PrismPillButton>
            <PrismPillButton variant="ghost" glyph="QrCode" onClick={() => setQrTargetGroupId(0)}>
              {strings.importQrCode}
            </PrismPillButton>
            <PrismPillButton variant="ghost" glyph="Clipboard" onClick={() => void handleImportClipboard()}>
              {strings.importClipboard}
            </PrismPillButton>
          </div>
        </PrismCard>
      ) : (
        <PrismFluidGrid minItemWidth={350} maxCols={3} gap={16}>
          {groups.map((g) => {
            const count = profiles.filter((p) => p.groupId === g.id).length
            const isSub = g.type === 'SUBSCRIPTION'
            const isActive = !isDirectMode && g.id === activeGroupId
            const used = Math.max(0, (g.uploadBytes || 0) + (g.downloadBytes || 0))
            const total = g.totalBytes || 0
            const hasQuota = total > 0 && !!g.usageReported
            const ratio = hasQuota ? used / total : 0
            const remaining = hasQuota ? Math.max(0, total - used) : 0
            const isRefreshing = Boolean(refreshingIds[g.id])
            const postponed = deferred.includes(g.id)

            return (
              <PrismCard
                key={g.id}
                radius={24}
                padding="p-5"
                onClick={async () => {
                  if (isDirectMode) {
                    toast(strings.directModeActiveHint, 'info')
                    return
                  }
                  if (isActive) {
                    setViewingGroupId(g.id)
                    setTab('proxies')
                  } else {
                    void activateGroup(g.id)
                  }
                }}
                style={{
                  opacity: isDirectMode ? 0.72 : 1,
                  backgroundColor: isActive
                    ? 'color-mix(in srgb, var(--hb-primary) 7%, var(--hb-card))'
                    : 'var(--hb-card)'
                }}
                className="flex flex-col justify-between gap-4"
              >
                {/* Header: 1:1 Android ProfilesScreen proportions */}
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-3 min-w-0 flex-1">
                    <div
                      className="h-10 w-10 rounded-[13px] flex items-center justify-center shrink-0 mt-0.5"
                      style={{
                        backgroundColor: isActive ? 'rgba(var(--hb-primary-rgb), 0.14)' : 'var(--hb-block)'
                      }}
                    >
                      <HacIcon
                        glyph={isSub ? 'Cloud' : 'Folder'}
                        size={20}
                        filled={isActive}
                        color={isActive ? 'var(--hb-primary)' : 'var(--hb-text-muted)'}
                      />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="text-[15px] font-semibold truncate leading-snug">{g.name}</div>
                      <div className="flex flex-wrap items-center gap-x-1.5 gap-y-1 mt-1 min-w-0">
                        <span className="text-[12px] whitespace-nowrap" style={{ color: 'var(--hb-text-muted)' }}>
                          {strings.nodesCount(count)}
                        </span>
                        <span
                          className="px-1.5 py-[1px] rounded-[6px] text-[10.5px] font-medium whitespace-nowrap"
                          style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
                        >
                          {isSub ? `${strings.subscriptionTag} #${g.id}` : strings.localGroupTag}
                        </span>
                        {isSub && g.autoUpdate && (
                          <span
                            className="px-1.5 py-[1px] rounded-[6px] text-[10.5px] font-medium hb-mono whitespace-nowrap"
                            style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
                          >
                            {postponed ? (
                              <span style={{ color: 'var(--hb-amber)' }} title={t(
                                '为保留当前连接，自动更新会稍后重试。手动刷新可能中断连接。',
                                '為保留目前連線，自動更新會稍後重試。手動重新整理可能中斷連線。',
                                'Automatic update will retry later to keep connections open. Manual refresh may interrupt them.'
                              )}>
                                {t('更新已延后', '更新已延後', 'Update deferred')}
                              </span>
                            ) : strings.autoUpdateEveryH(g.autoUpdateIntervalHr || 24)}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0" onClick={(e) => e.stopPropagation()}>
                    {isActive && (
                      <span
                        className="inline-flex items-center gap-1 px-2.5 py-[3.5px] rounded-full text-[11px] font-semibold"
                        style={{
                          backgroundColor: 'var(--hb-primary)',
                          color: 'var(--hb-on-primary)'
                        }}
                      >
                        <HacIcon glyph="Check" size={10} color="var(--hb-on-primary)" />
                        {strings.activeProfileBadge}
                      </span>
                    )}
                    {isSub && (
                      <PrismTooltip content={strings.refresh}>
                        <button
                          type="button"
                          disabled={isRefreshing || refreshingAll}
                          aria-label={strings.refresh}
                          onClick={() => void handleRefresh(g.id)}
                          className="h-8 w-8 rounded-full flex items-center justify-center cursor-pointer hover:bg-black/[0.05] dark:hover:bg-white/[0.07] transition-colors"
                        >
                          <HacIcon
                            glyph="Sync"
                            size={16}
                            color={isRefreshing ? 'var(--hb-primary)' : 'var(--hb-text-muted)'}
                            className={isRefreshing ? 'animate-spin' : ''}
                          />
                        </button>
                      </PrismTooltip>
                    )}
                    <PrismPopoverMenu
                      trigger={
                        <button
                          type="button"
                          className="h-8 w-8 rounded-full flex items-center justify-center cursor-pointer hover:bg-black/[0.05] dark:hover:bg-white/[0.07] transition-colors"
                        >
                          <HacIcon glyph="More" size={16} color="var(--hb-text-muted)" />
                        </button>
                      }
                      actions={[
                        {
                          label: strings.viewNodes,
                          glyph: 'Proxies',
                          onClick: () => {
                            setViewingGroupId(g.id)
                            setTab('proxies')
                          }
                        },
                        ...(window.hacbox.macShare ? [{
                          label: isSub ? t('分享订阅或节点','分享訂閱或節點','Share subscription or nodes') : t('分享分组','分享群組','Share group'),
                          glyph: 'Export' as const,
                          onClick: () => setShare({groupId:g.id})
                        }] : []),
                        {
                          label: strings.importIntoGroup,
                          glyph: 'Clipboard',
                          onClick: () => void handleImportClipboard(g.id)
                        },
                        {
                          label: strings.importQrCode,
                          glyph: 'QrCode',
                          onClick: () => setQrTargetGroupId(g.id)
                        },
                        {
                          label: strings.edit,
                          glyph: 'Edit',
                          onClick: () => openEditGroup(g)
                        },
                        ...(isSub
                          ? [
                              {
                                label: strings.copySubLink,
                                glyph: 'Copy' as const,
                                onClick: async () => {
                                  await window.hacbox.writeClipboard(g.subscriptionUrl || '', true)
                                  toast(strings.copied, 'success')
                                }
                              }
                            ]
                          : []),
                        {
                          label: strings.delete,
                          glyph: 'Delete',
                          danger: true,
                          onClick: () => reviewChange(g)
                        }
                      ]}
                    />
                  </div>
                </div>

                {/* Telemetry body: crisp Silk-Aurora / quota ribbon + clean 2-row telemetry */}
                {isSub ? (
                  <div className="space-y-2.5">
                    <ProfileTrafficBar hasQuota={hasQuota} ratio={ratio} active={isActive} />
                    <div className="space-y-1">
                      <div className="flex items-center justify-between gap-2 text-[12.5px] hb-mono">
                        <span className="font-semibold truncate">
                          {!g.usageReported ? t('用量未知','用量未知','Usage unknown') : hasQuota
                            ? `${strings.usedLabel} ${formatBytes(used)} / ${formatBytes(total)}`
                            : `${strings.usedLabel} ${formatBytes(used)}`}
                        </span>
                        <span
                          className="shrink-0 font-medium"
                          style={{
                            color: !hasQuota && isActive ? 'var(--hb-primary)' : 'var(--hb-text-muted)'
                          }}
                        >
                          {hasQuota ? `${strings.remainingLabel} ${formatBytes(remaining)}` : total > 0 ? formatBytes(total) : g.quotaReported ? t('服务商返回额度 0','服務商回報額度 0','Reported quota 0') : t('额度未知','額度未知','Quota unknown')}
                        </span>
                      </div>
                      <div
                        className="flex items-center justify-between gap-2 text-[11.5px]"
                        style={{ color: 'var(--hb-text-faint)' }}
                      >
                        <span className="truncate">
                          {g.expireMs > 0 ? `${strings.expirePrefix}${formatRelativeDate(g.expireMs)}` : g.expiryReported ? t('服务商返回有效期 0','服務商回報有效期 0','Reported expiry 0') : t('有效期未知','有效期未知','Expiry unknown')}
                        </span>
                        <span className="shrink-0">
                          {g.sourcePending ? t('等待首次刷新 · 沿用原节点','等待首次重新整理 · 沿用原節點','Awaiting first refresh · previous nodes retained') : g.lastUpdatedMs > 0 ? `${strings.updatedPrefix}${formatRelativeDate(g.lastUpdatedMs)}` : ''}
                        </span>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="flex items-center justify-between pt-1">
                    <span className="text-[12px]" style={{ color: 'var(--hb-text-faint)' }}>
                      {strings.localGroupHint}
                    </span>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation()
                        setViewingGroupId(g.id)
                        setTab('proxies')
                      }}
                      className="inline-flex items-center gap-1 text-[12px] font-medium cursor-pointer hover:opacity-80"
                      style={{ color: 'var(--hb-primary)' }}
                    >
                      {strings.viewNodes}
                      <HacIcon glyph="ChevronRight" size={13} color="var(--hb-primary)" />
                    </button>
                  </div>
                )}
              </PrismCard>
            )
          })}
        </PrismFluidGrid>
      )}

      {/* 3-in-1 Add / Import Dialog */}
      <PrismDialog open={showAdd} title={strings.addSubscription} onClose={() => !submitting && setShowAdd(false)} widthClass="max-w-lg">
        <form
          className="space-y-4"
          inert={submitting}
          onSubmit={(e) => {
            e.preventDefault()
            void handleAddSubmit()
          }}
        >
          <PrismSegmentedControl
            fullWidth
            value={addMode}
            options={[
              { value: 'sub', label: strings.subscriptionTag },
              { value: 'paste', label: strings.pasteImportTab },
              { value: 'local', label: strings.newLocalGroup }
            ]}
            onChange={(v) => setAddMode(v as 'sub' | 'paste' | 'local')}
          />

          {addMode === 'sub' && (
            <>
              <div className="space-y-1.5">
                <div className="flex items-center justify-between px-1">
                  <span className="text-[12px] font-medium" style={{ color: 'var(--hb-text-muted)' }}>
                    {strings.subUrlLabel}
                  </span>
                  <button
                    type="button"
                    onClick={() => void handlePasteFromClipboard('sub')}
                    className="text-[12px] font-medium cursor-pointer hover:opacity-80"
                    style={{ color: 'var(--hb-primary)' }}
                  >
                    {strings.pasteFromClipboard}
                  </button>
                </div>
                <PrismTextField
                  required
                  mono
                  value={subUrl}
                  onChange={setSubUrl}
                  placeholder="https://example.com/sub?token=..."
                />
              </div>
              <PrismTextField
                label={strings.groupNameLabel}
                value={groupName}
                onChange={setGroupName}
                placeholder={strings.autoDetectNamePlaceholder}
              />
              {policyGroupsEnabled && (
                <div className="space-y-1.5">
                  <span className="text-[12px] font-medium pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                    {isEn ? 'Import Mode' : '导入模式'}
                  </span>
                  <PrismSegmentedControl
                    fullWidth
                    value={importMode}
                    options={[
                      { value: 'NODES_ONLY', label: isEn ? 'Nodes Only' : '仅节点' },
                      { value: 'FULL_CONFIG', label: isEn ? 'Full Config' : '完整配置' }
                    ]}
                    onChange={(v) => setImportMode(v as 'NODES_ONLY' | 'FULL_CONFIG')}
                  />
                </div>
              )}
              <div
                className="rounded-[14px] p-3 space-y-2.5"
                style={{ backgroundColor: 'var(--hb-surface-subtle, rgba(128,128,128,0.08))' }}
              >
                {proxyOnlyRow(addProxyOnly, setAddProxyOnly)}
                <div className="flex items-center justify-between">
                  <span className="text-[13px] font-medium">{strings.autoUpdateLabel}</span>
                  <PrismSwitch checked={addAutoUpdate} onChange={setAddAutoUpdate} />
                </div>
                {addAutoUpdate && (
                  <div className="space-y-2 pt-1">
                    <div className="flex flex-wrap gap-1.5">
                      {intervalPresets.map((hr) => {
                        const selected = Number.parseInt(addIntervalDraft.trim(), 10) === hr
                        const label = hr >= 24 && hr % 24 === 0 ? `${hr / 24}d` : `${hr}h`
                        return (
                          <button
                            key={hr}
                            type="button"
                            onClick={() => setAddIntervalDraft(String(hr))}
                            className="px-2.5 py-1 rounded-full text-[11.5px] font-medium cursor-pointer transition-colors"
                            style={{
                              backgroundColor: selected ? 'var(--hb-primary)' : 'var(--hb-card)',
                              color: selected ? 'var(--hb-on-primary)' : 'var(--hb-text)'
                            }}
                          >
                            {label}
                          </button>
                        )
                      })}
                    </div>
                    <PrismTextField
                      mono
                      label={strings.autoUpdateIntervalLabel}
                      placeholder={strings.autoUpdateIntervalHint}
                      value={addIntervalDraft}
                      onChange={(v) => setAddIntervalDraft(v.replace(/\D/g, '').slice(0, 3))}
                    />
                  </div>
                )}
              </div>
            </>
          )}

          {addMode === 'paste' && (
            <>
              <PrismTextField
                label={strings.groupNameLabel}
                value={groupName}
                onChange={setGroupName}
                placeholder={strings.autoDetectNamePlaceholder}
              />
              <div className="space-y-1.5">
                <div className="flex items-center justify-between px-1">
                  <span className="text-[12px] font-medium" style={{ color: 'var(--hb-text-muted)' }}>
                    {strings.pasteNodesLabel}
                  </span>
                  <button
                    type="button"
                    onClick={() => void handlePasteFromClipboard('paste')}
                    className="text-[12px] font-medium cursor-pointer hover:opacity-80"
                    style={{ color: 'var(--hb-primary)' }}
                  >
                    {strings.pasteFromClipboard}
                  </button>
                </div>
                <PrismTextField
                  required
                  multiline
                  rows={6}
                  mono
                  value={pasteRaw}
                  onChange={setPasteRaw}
                  placeholder={strings.pasteNodesPlaceholder}
                />
                {(!policyGroupsEnabled || importMode === 'NODES_ONLY') && <p className="text-xs mt-2">
                  {t('本地节点将导入','本機節點將匯入','Local nodes will go to')} {groupName.trim() || localTarget?.name || 'Local'}
                </p>}
              </div>
              {policyGroupsEnabled && (
                <div className="space-y-1.5">
                  <span className="text-[12px] font-medium pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                    {isEn ? 'Import Mode' : '导入模式'}
                  </span>
                  <PrismSegmentedControl
                    fullWidth
                    value={importMode}
                    options={[
                      { value: 'NODES_ONLY', label: isEn ? 'Nodes Only' : '仅节点' },
                      { value: 'FULL_CONFIG', label: isEn ? 'Full Config' : '完整配置' }
                    ]}
                    onChange={(v) => setImportMode(v as 'NODES_ONLY' | 'FULL_CONFIG')}
                  />
                </div>
              )}
            </>
          )}

          {addMode === 'local' && (
            <PrismTextField
              label={strings.groupNameLabel}
              required
              value={groupName}
              onChange={setGroupName}
              placeholder="My Nodes"
            />
          )}

          <div className="flex justify-end gap-2 pt-1">
            <PrismPillButton variant="ghost" disabled={submitting} onClick={() => setShowAdd(false)}>
              {strings.cancel}
            </PrismPillButton>
            <PrismPillButton type="submit" variant="primary" disabled={submitting}>
              {submitting ? strings.fetchingSub : addMode === 'local' ? strings.create : strings.save}
            </PrismPillButton>
          </div>
        </form>
      </PrismDialog>

      {report && (
        <SubscriptionReportDialog
          report={report}
          language={settings?.language}
          busy={refreshBusy}
          onClose={() => setReport(null)}
          onRetry={handleRefreshAll}
          onReview={handleRefresh}
        />
      )}
      {review && (
        <SubscriptionReviewDialog
          review={review}
          language={settings?.language}
          onClose={closeReview}
          onConfirm={() => {
            closeReview()
            if (review.groupId !== undefined) void handleRefresh(review.groupId, review)
            else void handleAddSubmit(review)
          }}
        />
      )}

      {/* Edit Group Modal */}
      <PrismDialog
        open={Boolean(editingGroup) && !pendingChange}
        title={strings.editGroupTitle}
        onClose={() => !savingGroup && setEditingGroup(null)}
      >
        {editingGroup && (
          <form
            className="space-y-4"
            onSubmit={async (e) => {
              e.preventDefault()
              if (savingGroup) return
              const { base, ...draft } = editingGroup
              if (draft.type === 'SUBSCRIPTION') {
                if (draft.userAgent !== base.userAgent) draft.userAgent = (draft.userAgent || '').trim()
                const originalHours = Math.max(1, Math.min(720, base.autoUpdateIntervalHr || 24))
                if (editIntervalDraft !== String(originalHours)) {
                  draft.autoUpdateIntervalHr = clampIntervalHr(editIntervalDraft, originalHours)
                }
              }
              if (base.importMode === 'FULL_CONFIG' && draft.importMode === 'NODES_ONLY') {
                reviewChange(base, draft)
              } else {
                await submitGroupChange(base, draft)
              }
            }}
          >
            {/* Unified Prism grouped identity card matching the settings card below */}
            <div className="rounded-[18px] overflow-hidden" style={{ backgroundColor: 'var(--hb-block)' }}>
              <label className="block px-3.5 py-2.5 focus-within:[&>span]:text-[var(--hb-primary)]">
                <span
                  className="block text-[11.5px] font-medium mb-1 transition-colors"
                  style={{ color: 'var(--hb-text-muted)' }}
                >
                  {strings.groupNameLabel}
                </span>
                <input
                  required
                  value={editingGroup.name}
                  onChange={(e) => setEditingGroup({ ...editingGroup, name: e.target.value })}
                  className="w-full bg-transparent outline-none text-[14px] font-medium"
                  style={{ color: 'var(--hb-text)' }}
                />
              </label>
              {editingGroup.type === 'SUBSCRIPTION' && (
                <>
                  <PrismHairlineDivider startIndent={14} endIndent={14} />
                  <label className="block px-3.5 py-2.5 focus-within:[&>span]:text-[var(--hb-primary)]">
                    <span
                      className="block text-[11.5px] font-medium mb-1 transition-colors"
                      style={{ color: 'var(--hb-text-muted)' }}
                    >
                      {strings.subUrlLabel}
                    </span>
                    <textarea
                      rows={2}
                      value={editingGroup.subscriptionUrl || ''}
                      onChange={(e) => setEditingGroup({ ...editingGroup, subscriptionUrl: e.target.value })}
                      className="w-full bg-transparent outline-none text-[12.5px] hb-mono resize-none leading-relaxed break-all"
                      style={{ color: 'var(--hb-text)' }}
                    />
                  </label>
                </>
              )}
            </div>

            {/* Unified Prism grouped settings card (matches Android EditProfileGroupSheet) */}
            <div className="rounded-[18px] overflow-hidden" style={{ backgroundColor: 'var(--hb-block)' }}>
              {/* Bound Routing Profile */}
              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <span className="text-[13.5px] font-medium">{strings.subRoutingProfileLabel}</span>
                <PrismSelect
                  size="compact"
                  surface="card"
                  align="right"
                  value={
                    editingGroup.routingProfileId &&
                    effectiveRoutingProfiles.some((rp) => rp.id === editingGroup.routingProfileId)
                      ? editingGroup.routingProfileId
                      : ''
                  }
                  options={[
                    { value: '', label: strings.routingProfileFollowGlobal },
                    ...effectiveRoutingProfiles.map((rp) => ({
                      value: rp.id,
                      label: displayRoutingProfileName(rp.id, rp.name)
                    }))
                  ]}
                  onChange={(v) => setEditingGroup({ ...editingGroup, routingProfileId: v })}
                />
              </div>

              {editingGroup.type === 'SUBSCRIPTION' && (
                <>
                  {policyGroupsEnabled && (
                    <>
                      <PrismHairlineDivider startIndent={14} endIndent={14} />
                      <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                        <span className="text-[13.5px] font-medium">
                          {isEn ? 'Import Mode' : isZhTw ? '匯入模式' : '导入模式'}
                        </span>
                        <PrismSelect
                          size="compact"
                          surface="card"
                          align="right"
                          value={editingGroup.importMode === 'FULL_CONFIG' ? 'FULL_CONFIG' : 'NODES_ONLY'}
                          options={[
                            { value: 'NODES_ONLY', label: isEn ? 'Nodes Only' : isZhTw ? '僅節點' : '仅节点' },
                            { value: 'FULL_CONFIG', label: isEn ? 'Full Config' : isZhTw ? '完整配置' : '完整配置' }
                          ]}
                          onChange={(v) =>
                            setEditingGroup({ ...editingGroup, importMode: v as 'NODES_ONLY' | 'FULL_CONFIG' })
                          }
                        />
                      </div>
                    </>
                  )}

                  <PrismHairlineDivider startIndent={14} endIndent={14} />
                  <div className="px-3.5 py-2.5 space-y-2.5">
                    {proxyOnlyRow(!!editingGroup.proxyOnly, proxyOnly => setEditingGroup({ ...editingGroup, proxyOnly }))}
                    <div className="flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="text-[13.5px] font-medium">{strings.autoUpdateLabel}</div>
                        {editingGroup.autoUpdate && (
                          <div className="text-[11.5px]" style={{ color: 'var(--hb-text-muted)' }}>
                            {strings.autoUpdateEveryH(
                              clampIntervalHr(editIntervalDraft, editingGroup.autoUpdateIntervalHr || 24)
                            )}
                          </div>
                        )}
                      </div>
                      <PrismSwitch
                        checked={editingGroup.autoUpdate}
                        onChange={(v) => setEditingGroup({ ...editingGroup, autoUpdate: v })}
                      />
                    </div>
                    {editingGroup.autoUpdate && (
                      <div className="space-y-2 pt-0.5">
                        <div className="flex flex-wrap gap-1.5">
                          {intervalPresets.map((hr) => {
                            const selected = Number.parseInt(editIntervalDraft.trim(), 10) === hr
                            const label = hr >= 24 && hr % 24 === 0 ? `${hr / 24}d` : `${hr}h`
                            return (
                              <button
                                key={hr}
                                type="button"
                                onClick={() => setEditIntervalDraft(String(hr))}
                                className="px-2.5 py-1 rounded-full text-[11.5px] font-medium cursor-pointer transition-colors"
                                style={{
                                  backgroundColor: selected ? 'var(--hb-primary)' : 'var(--hb-card)',
                                  color: selected ? 'var(--hb-on-primary)' : 'var(--hb-text)'
                                }}
                              >
                                {label}
                              </button>
                            )
                          })}
                        </div>
                        <PrismTextField
                          surface="card"
                          mono
                          label={strings.autoUpdateIntervalLabel}
                          value={editIntervalDraft}
                          onChange={(v) => setEditIntervalDraft(v.replace(/\D/g, '').slice(0, 3))}
                        />
                      </div>
                    )}
                  </div>

                  <PrismHairlineDivider startIndent={14} endIndent={14} />
                  <div className="px-3.5 py-2.5 space-y-2.5">
                    <div className="flex items-center justify-between gap-3">
                      <span className="text-[13.5px] font-medium">User-Agent</span>
                      <PrismSelect
                        size="compact"
                        surface="card"
                        align="right"
                        value={
                          editCustomUa
                            ? '__custom__'
                            : uaPresets.some((p) => p.value === (editingGroup.userAgent || '').trim())
                              ? (editingGroup.userAgent || '').trim()
                              : '__custom__'
                        }
                        options={[
                          ...uaPresets.map((p) => ({ value: p.value, label: p.label })),
                          { value: '__custom__', label: customOptionLabel }
                        ]}
                        onChange={(v) => {
                          if (v === '__custom__') {
                            setEditCustomUa(true)
                          } else {
                            setEditCustomUa(false)
                            setEditingGroup({ ...editingGroup, userAgent: v })
                          }
                        }}
                      />
                    </div>
                    {editCustomUa && (
                      <PrismTextField
                        surface="card"
                        mono
                        label={strings.customUserAgentLabel}
                        value={editingGroup.userAgent || ''}
                        onChange={(v) => setEditingGroup({ ...editingGroup, userAgent: v })}
                      />
                    )}
                  </div>
                </>
              )}
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <PrismPillButton variant="ghost" disabled={savingGroup} onClick={() => setEditingGroup(null)}>
                {strings.cancel}
              </PrismPillButton>
              <PrismPillButton type="submit" variant="primary" disabled={savingGroup}>
                {strings.save}
              </PrismPillButton>
            </div>
          </form>
        )}
      </PrismDialog>
      {pendingChange && <GroupChangeDialog change={pendingChange} busy={savingGroup}
        onClose={() => !savingGroup && setPendingChange(null)}
        onConfirm={(discard) => void submitGroupChange(pendingChange.base, pendingChange.draft, pendingChange, discard)} />}
      <OverridesDialog open={showOverrides} onClose={() => setShowOverrides(false)} />
      {share && <ShareDialog target={share} close={()=>setShare(null)} />}
      {configOpen && <ConfigDialog close={()=>setConfigOpen(false)} />}
      <QrImportDialog
        open={qrTargetGroupId !== null}
        isEnglish={isEn}
        onClose={() => setQrTargetGroupId(null)}
        onDecoded={async (text) => {
          try {
            const n = await importText(text, qrTargetGroupId || undefined)
            toast(strings.importedNodes(n), 'success')
          } catch (err) {
            throw new Error(subscriptionFailure(err, 'import', settings?.language))
          }
        }}
      />
    </PrismPageShell>
  )
}
