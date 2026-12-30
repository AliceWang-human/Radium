import { resolvedLanguage } from '@/i18n/locale'
import React, { useEffect, useMemo, useRef, useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import { RouteExplanation } from '@/components/RouteExplanation'
import { OverridesDialog } from '@/components/OverridesDialog'
import { RuleSetsDialog } from '@/components/RuleSetsDialog'
import { PrismFluidGrid, PrismPageShell, usePrismDetailDraft } from '@/prism/PrismLayout'
import {
  PrismCard,
  PrismConfirmDialog,
  PrismDialog,
  PrismHairlineDivider,
  PrismPillButton,
  PrismPopoverMenu,
  PrismSearchBar,
  PrismSegmentedControl,
  PrismSwitch,
  PrismTextField,
  PrismTooltip,
  PrismTopIconButton,
  TinyTagPill
} from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { macActiveModes, macText } from '@/utils/macAccess'
import { routingScope, ruleDelta, validRulePorts, type RoutingProfile, type RoutingRule } from '@shared/types'

function emptyRule(orderIndex: number, profileId = 'default'): RoutingRule {
  return {
    id: 0,
    name: '',
    enabled: true,
    orderIndex,
    domains: '',
    domainSuffixes: '',
    domainKeywords: '',
    domainRegexes: '',
    ipCidrs: '',
    ruleSets: '',
    ports: '',
    network: '',
    processNames: '',
    processPaths: '',
    processPathRegexes: '',
    outbound: 'direct',
    profileId
  }
}

export const RoutingPage: React.FC<{
  embedded?: boolean
  onRuleCount?: (count: number | null) => void
}> = ({ embedded = false, onRuleCount }) => {
  const settings = useAppStore((s) => s.settings)
  const groups = useAppStore((s) => s.groups)
  const allRules = useAppStore((s) => s.rules)
  const routingProfiles = useAppStore((s) => s.routingProfiles)
  const ruleSetEntries = useAppStore((s) => s.ruleSetEntries)
  const loadRuleSets = useAppStore((s) => s.loadRuleSets)
  const allPolicyGroups = useAppStore((s) => s.policyGroups)
  const profiles = useAppStore((s) => s.profiles)
  const installedApps = useAppStore((s) => s.installedApps)
  const appsLoading = useAppStore((s) => s.appsLoading)
  const processesLoading = useAppStore((s) => s.processesLoading)
  const runningProcesses = useAppStore((s) => s.runningProcesses)
  const loadInstalledApps = useAppStore((s) => s.loadInstalledApps)
  const loadRunningProcesses = useAppStore((s) => s.loadRunningProcesses)
  const saveRule = useAppStore((s) => s.saveRule)
  const swapRuleOrder = useAppStore(s => s.swapRuleOrder)
  const explainTun = useAppStore(s => s.status?.state === 'RUNNING' ? macActiveModes(s.status).tunActive : !!s.settings?.tunEnabled)
  const ruleInstance = useAppStore(s => s.status?.serverInstanceId)
  const deleteRule = useAppStore((s) => s.deleteRule)
  const revision = useAppStore(s => s.configRevision)
  const canUndo = useAppStore(s => s.undoKind === 'rules')
  const undo = useAppStore(s => s.undoChange)
  const [reset, setReset] = useState<{id:string; name:string; count:number; kept:number; revision?:number} | null>(null)
  const resetDefaultRules = useAppStore((s) => s.resetDefaultRules)
  const saveRoutingProfile = useAppStore((s) => s.saveRoutingProfile)
  const duplicateRoutingProfile = useAppStore((s) => s.duplicateRoutingProfile)
  const deleteRoutingProfile = useAppStore((s) => s.deleteRoutingProfile)
  const selectRoutingProfile = useAppStore((s) => s.selectRoutingProfile)
  const updateRuleSets = useAppStore((s) => s.updateRuleSets)
  const goBack = useAppStore((s) => s.goBack)

  const [viewedProfileId, setViewedProfileId] = useState<string | null>(null)
  const {
    activeGroupId, activeGroup, policyMode, isFullSub, effectiveProfiles, activeRoutingProfileId,
    boundRoutingProfile, currentProfile, isFullSubOwned, rules, activeRuleOriginId
  } = useMemo(() => routingScope(settings, groups, profiles, routingProfiles, allRules, viewedProfileId),
    [settings, groups, profiles, routingProfiles, allRules, viewedProfileId])
  useEffect(() => {
    setViewedProfileId(null)
  }, [activeGroupId, boundRoutingProfile?.id])
  const ruleCountByProfile = useMemo(() => {
    const counts: Record<string, number> = {}
    for (const r of allRules) {
      if ((r.originGroupId || 0) !== 0) continue
      const pid = r.profileId || 'default'
      counts[pid] = (counts[pid] || 0) + 1
    }
    return counts
  }, [allRules])
  const policyGroups = useMemo(() => {
    if (!policyMode) return []
    if (isFullSub && activeGroup) {
      const owned = allPolicyGroups.filter((pg) => (pg.originGroupId || 0) === activeGroup.id)
      if (owned.length > 0) return owned
    }
    return allPolicyGroups.filter((pg) => (pg.originGroupId || 0) === 0)
  }, [policyMode, allPolicyGroups, isFullSub, activeGroup])
  const showPolicyTargets = policyMode && policyGroups.length > 0

  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const stripEmojis = settings?.stripGroupEmojis !== false
  const [editing, setEditing] = useState<RoutingRule | null>(null)
  const t = macText(settings?.language)
  const instance = useAppStore(s => s.status?.serverInstanceId)
  const disconnected = useAppStore(s => s.coreDisconnected)
  const [base, setBase] = useState<RoutingRule | null>(null)
  const [editorInstance, setEditorInstance] = useState<string>()
  const [saving, setSaving] = useState(false)
  const portField = useRef<HTMLDivElement>(null)
  const [portError, setPortError] = useState(false)
  const beginEdit = (rule: RoutingRule) => {
    setPortError(false)
    setEditorInstance(instance)
    setBase(rule.id ? rule : null)
    setEditing({ ...rule })
  }
  const endEdit = () => {
    setEditing(null)
    setBase(null)
    setEditorInstance(undefined)
  }
  const changedInstance = Boolean(editing && instance && editorInstance !== instance)
  const copyDraft = async () => {
    const { toast } = useAppStore.getState()
    try {
      await window.hacbox.writeClipboard(JSON.stringify(editing, null, 2), true)
      toast(strings.copied, 'success')
    } catch {
      toast(t('无法复制草稿，请手动选择内容。', '無法複製草稿，請手動選取內容。', 'Could not copy the draft. Select its fields manually.'), 'error')
    }
  }
  const latest = base && !changedInstance ? allRules.find(r => r.id === base.id) : undefined
  const delta = base && editing ? ruleDelta(base, editing, latest ?? undefined) : null
  const conflict = Boolean(delta?.conflicts.length)
  const removed = base && (!latest || latest.originGroupId !== base.originGroupId ||
    latest.profileId !== base.profileId || latest.userManaged !== base.userManaged)
  const expiredScope = editing && (editing.originGroupId
    ? !groups.some(g => g.id === editing.originGroupId && g.importMode === 'FULL_CONFIG')
    : !effectiveProfiles.some(p => p.id === (editing.profileId || 'default')))
  const cannotSave = Boolean(removed || expiredScope || conflict || saving || disconnected || editorInstance !== instance)
  const rebase = (keepMine: boolean) => {
    if (!latest || !delta || removed || expiredScope) return
    const changes = { ...delta.changes }
    if (!keepMine) for (const key of delta.conflicts) delete changes[key]
    setEditing({ ...latest, ...changes })
    setBase(latest)
  }
  usePrismDetailDraft(Boolean(editing))
  const [pendingDelete, setPendingDelete] = useState<RoutingRule | null>(null)
  const updatingSrs = useAppStore(s => s.ruleSetUpdating)

  const enabledCount = rules.filter((r) => r.enabled).length
  // A bound subscription can temporarily preview another profile.
  React.useLayoutEffect(() => {
    onRuleCount?.(enabledCount)
    return () => onRuleCount?.(null)
  }, [enabledCount, onRuleCount])
  const stripLabel = (raw: string) =>
    stripEmojis
      ? raw.replace(/^[\p{Emoji_Presentation}\p{Extended_Pictographic}\u{1F1E6}-\u{1F1FF}\uFE0F\uFE0E\u200D\s|｜\-–—•·]+/gu, '').trim() || raw
      : raw

  const outboundBadgeMeta = (ob: string) => {
    const o = ob.toLowerCase()
    if (o === 'proxy') return { label: strings.outboundProxy, color: 'var(--hb-primary)' }
    if (o === 'block') return { label: strings.outboundBlock, color: 'var(--hb-red)' }
    if (o === 'direct') return { label: strings.outboundDirect, color: 'var(--hb-green)' }
    if (o === 'tailscale') return { label: strings.tailscaleOutboundLabel, color: 'var(--hb-primary)' }
    if (ob.startsWith('pg:')) return { label: stripLabel(ob.slice(3)), color: 'var(--hb-primary)' }
    if (ob.startsWith('node:')) {
      const p = profiles.find((x) => x.id === Number(ob.slice(5)))
      return { label: p ? stripLabel(p.name) : ob, color: 'var(--hb-primary)' }
    }
    return { label: stripLabel(ob), color: 'var(--hb-primary)' }
  }

  const [explain, setExplain] = useState(false)
  const [showOverrides, setShowOverrides] = useState(false)
  const [showRuleSets, setShowRuleSets] = useState(false)
  const [manageProfilesOpen, setManageProfilesOpen] = useState(false)
  const [editingProfile, setEditingProfile] = useState<RoutingProfile | null>(null)
  const [editProfileName, setEditProfileName] = useState('')
  const [editProfileFallback, setEditProfileFallback] = useState<'proxy' | 'direct'>('proxy')
  const [editProfileSeedDefaults, setEditProfileSeedDefaults] = useState(true)
  const [pendingDeleteProfile, setPendingDeleteProfile] = useState<RoutingProfile | null>(null)
  const [appPickerOpen, setAppPickerOpen] = useState(false)
  const [appPickerQuery, setAppPickerQuery] = useState('')
  const isEn = resolvedLanguage(settings?.language) === 'EN'

  const displayProfileName = (p: RoutingProfile) =>
    p.id === 'default' && !p.name.trim()
      ? strings.routingProfileDefaultName
      : p.name.trim() || strings.routingProfileDefaultName

  const openProfileEditor = (target: RoutingProfile) => {
    const isNew = !target.id
    setEditingProfile(target)
    setEditProfileName(isNew ? '' : displayProfileName(target))
    setEditProfileFallback(target.defaultOutbound === 'direct' ? 'direct' : 'proxy')
    setEditProfileSeedDefaults(isNew)
  }

  useEffect(() => {
    void loadRuleSets()
  }, [loadRuleSets])

  const selectedRuleSetList = useMemo(
    () =>
      (editing?.ruleSets || '')
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    [editing?.ruleSets]
  )
  const selectedRuleSetSet = useMemo(() => new Set(selectedRuleSetList), [selectedRuleSetList])

  const toggleRuleSetTag = (tag: string) => {
    if (!editing) return
    const next = selectedRuleSetSet.has(tag)
      ? selectedRuleSetList.filter((t) => t !== tag)
      : [...selectedRuleSetList, tag]
    setEditing({ ...editing, ruleSets: next.join(', ') })
  }

  const appMetaByExe = useMemo(() => {
    const map = new Map<string, { exe: string; label: string; iconData?: string }>()
    const extractExe = (raw: string) => {
      const norm = raw.replace(/\\/g, '/').trim()
      const idx = norm.lastIndexOf('/')
      return idx >= 0 ? norm.slice(idx + 1) : norm
    }
    for (const app of installedApps) {
      const exe = extractExe(app.execPath || '')
      if (!exe) continue
      const key = exe.toLowerCase()
      if (!map.has(key)) {
        map.set(key, { exe, label: app.name || exe, iconData: app.iconData })
      }
    }
    for (const proc of runningProcesses) {
      const exe = extractExe(proc.name || proc.execPath || '')
      if (!exe) continue
      const key = exe.toLowerCase()
      if (!map.has(key)) {
        map.set(key, { exe, label: exe, iconData: proc.iconData })
      }
    }
    return map
  }, [installedApps, runningProcesses])

  const pickableApps = useMemo(() => {
    const q = appPickerQuery.trim().toLowerCase()
    return Array.from(appMetaByExe.values())
      .filter((item) => !q || item.label.toLowerCase().includes(q) || item.exe.toLowerCase().includes(q))
      .sort((a, b) => a.label.localeCompare(b.label))
  }, [appMetaByExe, appPickerQuery])

  const selectedProcList = useMemo(
    () =>
      (editing?.processNames || '')
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    [editing?.processNames]
  )
  const selectedProcLower = useMemo(
    () => new Set(selectedProcList.map((s) => s.toLowerCase())),
    [selectedProcList]
  )

  const refreshedForOpenEditorRef = useRef(false)
  const editorOpen = Boolean(editing)
  useEffect(() => {
    if (!editorOpen) {
      refreshedForOpenEditorRef.current = false
      return
    }
    if (refreshedForOpenEditorRef.current || selectedProcList.length === 0) return
    if (installedApps.length === 0) {
      refreshedForOpenEditorRef.current = true
      void loadInstalledApps({ silent: true })
      return
    }
    const hasUnknown = selectedProcList.some((proc) => !appMetaByExe.has(proc.toLowerCase()))
    if (hasUnknown) {
      refreshedForOpenEditorRef.current = true
      void loadInstalledApps({ silent: true, force: true })
    }
  }, [editorOpen, selectedProcList, installedApps.length, appMetaByExe, loadInstalledApps])

  const openAppPicker = () => {
    setAppPickerQuery('')
    setAppPickerOpen(true)
    void loadInstalledApps({ silent: installedApps.length > 0, force: true })
    void loadRunningProcesses()
  }

  const togglePickedProcess = (exe: string) => {
    if (!editing) return
    const key = exe.toLowerCase()
    const next = selectedProcLower.has(key)
      ? selectedProcList.filter((s) => s.toLowerCase() !== key)
      : [...selectedProcList, exe]
    setEditing({ ...editing, processNames: next.join(', ') })
  }

  return (
    <PrismPageShell
      title={strings.rulesTitle}
      subtitle={strings.rulesActiveSummary(enabledCount, rules.length)}
      showBack={!embedded}
      onBack={goBack}
      embedded={embedded}
      stackActions
      actions={
        <div className="flex flex-wrap items-center gap-2">
          {policyMode && (
            <PrismPillButton size="sm" glyph="Tune" onClick={() => setShowOverrides(true)}>
              {isEn ? 'Overrides' : '配置覆写'}
            </PrismPillButton>
          )}
          <PrismPillButton size="sm" onClick={() => setExplain(true)}>
            {t('路由解释', '路由解釋', 'Explain route')}
          </PrismPillButton>
          <PrismPillButton size="sm" glyph="RuleSets" onClick={() => setShowRuleSets(true)}>
            {strings.ruleSetsManagerTitle}
          </PrismPillButton>
          <PrismPillButton
            size="sm"
            glyph="Sync"
            disabled={updatingSrs}
            onClick={() => void updateRuleSets()}
          >
            {updatingSrs ? strings.updatingRulesets : strings.updateRulesets}
          </PrismPillButton>
          {canUndo && <PrismPillButton size="sm" onClick={() => void undo()}>{isEn ? 'Undo change' : '撤销规则操作'}</PrismPillButton>}
          {!isFullSubOwned && (
            <PrismPillButton
              size="sm"
              glyph="Reset"
              onClick={() => setReset({id:currentProfile.id, name:displayProfileName(currentProfile), count:rules.length, kept:allRules.length-rules.length, revision})}
            >
              {strings.resetDefaults}
            </PrismPillButton>
          )}
          <PrismPillButton
            size="sm"
            variant="primary"
            glyph="Add"
            onClick={() =>
              beginEdit({
                ...emptyRule(0, isFullSubOwned ? 'default' : currentProfile.id),
                originGroupId: activeRuleOriginId
              })
            }
          >
            {strings.addRule}
          </PrismPillButton>
        </div>
      }
    >
      {!isFullSubOwned && (
        <PrismCard padding="px-5 py-3" radius={22} className="mb-3.5">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2 min-w-0">
              <span className="text-[14px] font-medium whitespace-nowrap">
                {strings.routingProfileLabel}
              </span>
              {boundRoutingProfile && (
                <button
                  type="button"
                  onClick={() => setViewedProfileId(null)}
                  className="text-[11px] font-medium px-2 py-0.5 rounded-full truncate cursor-pointer"
                  style={{
                    backgroundColor: 'var(--hb-primary-soft)',
                    color: 'var(--hb-primary)'
                  }}
                >
                  {currentProfile.id === boundRoutingProfile.id
                    ? isEn
                      ? 'Subscription bound'
                      : '当前订阅绑定'
                    : isEn
                      ? `Active: ${displayProfileName(boundRoutingProfile)}`
                      : `当前生效：${displayProfileName(boundRoutingProfile)}`}
                </button>
              )}
            </div>
            <div className="flex items-center gap-2 min-w-0">
              <PrismPopoverMenu
                trigger={
                  <button
                    type="button"
                    className="h-8 px-2.5 rounded-[10px] inline-flex items-center gap-1.5 text-[13.5px] font-medium cursor-pointer hb-interactive hover:bg-black/[0.04] dark:hover:bg-white/[0.06] transition-colors min-w-0"
                    style={{ color: 'var(--hb-text-muted)' }}
                  >
                    <span className="truncate">{displayProfileName(currentProfile)}</span>
                    <HacIcon glyph="ChevronDown" size={14} color="var(--hb-text-faint)" className="shrink-0" />
                  </button>
                }
                actions={effectiveProfiles.map((p) => ({
                  label: displayProfileName(p),
                  selected: p.id === currentProfile.id,
                  onClick: () => {
                    if (boundRoutingProfile) {
                      setViewedProfileId(p.id === boundRoutingProfile.id ? null : p.id)
                    } else {
                      setViewedProfileId(null)
                      void selectRoutingProfile(p.id)
                    }
                  }
                }))}
              />
              <PrismTooltip content={strings.routingProfileManageTitle}>
                <button
                  type="button"
                  aria-label={strings.routingProfileManageTitle}
                  onClick={() => setManageProfilesOpen(true)}
                  className="h-8 w-8 rounded-full flex items-center justify-center shrink-0 cursor-pointer hb-interactive hover:bg-black/[0.05] dark:hover:bg-white/[0.08] active:scale-90 transition-all"
                  style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
                >
                  <HacIcon glyph="Tune" size={15} />
                </button>
              </PrismTooltip>
            </div>
          </div>
        </PrismCard>
      )}
      {isFullSubOwned && activeGroup?.defaultOutbound && (
        <PrismCard padding="px-5 py-3" radius={22} className="mb-3.5">
          <div className="flex items-center gap-2 text-[14px]">
            <span>{strings.routingProfileDefaultOutbound}</span>
            <span className="truncate">{outboundBadgeMeta(activeGroup.defaultOutbound).label}</span>
          </div>
        </PrismCard>
      )}
      <PrismFluidGrid minItemWidth={440} maxCols={2} gap={12}>
        {rules.map((r, index) => {
          const badge = outboundBadgeMeta(r.outbound)
          const summaries = [
            r.invert && 'invert: true',
            r.ruleSets && `rule_set: ${r.ruleSets}`,
            r.domainSuffixes && `suffix: ${r.domainSuffixes}`,
            r.domains && `domain: ${r.domains}`,
            r.domainKeywords && `keyword: ${r.domainKeywords}`,
            r.domainRegexes && `regex: ${r.domainRegexes}`,
            r.ipCidrs && `ip_cidr: ${r.ipCidrs}`,
            r.ports && `port: ${r.ports}`,
            r.network && `net: ${r.network.toUpperCase()}`,
            r.processNames && `process: ${r.processNames}`,
            r.processPaths && `process_path: ${r.processPaths}`,
            r.processPathRegexes && `proc_regex: ${r.processPathRegexes}`
          ].filter(Boolean)

          return (
            <PrismCard
              key={r.id}
              padding="px-4 py-3.5"
              radius={22}
              className={r.enabled ? '' : 'opacity-60'}
            >
              <div className="flex items-center justify-between gap-4">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="text-[14px] font-semibold truncate">
                      {r.name ? strings.presetRuleName(r.name) : strings.unnamedRule}
                    </span>
                    <TinyTagPill text={badge.label} accentColor={badge.color} />
                  </div>
                  <div className="text-[11.5px] hb-mono truncate mt-1" style={{ color: 'var(--hb-text-muted)' }}>
                    {summaries.join(', ') || strings.noMatchersHint}
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  {rules.length > 1 && <div className="flex flex-col">
                    {([-1, 1] as const).map(step => {
                      const other = rules[index + step]
                      const label = step < 0 ? (isEn ? 'Move up' : '上移') : (isEn ? 'Move down' : '下移')
                      return <button key={step} type="button" title={label} aria-label={label}
                        className="flex h-5 w-6 items-center justify-center cursor-pointer hb-interactive disabled:opacity-25"
                        disabled={!other || !ruleInstance || revision == null}
                        onClick={() => other && ruleInstance && revision != null && void swapRuleOrder(r.id, other.id, revision, ruleInstance)}>
                        <HacIcon glyph={step < 0 ? 'ArrowUp' : 'ArrowDown'} size={12} />
                      </button>
                    })}
                  </div>}
                  <PrismSwitch
                    checked={r.enabled}
                    onChange={(enabled) => void saveRule({ ...r, enabled }, r)}
                  />
                  <PrismTooltip content={strings.edit}>
                    <button
                      type="button"
                      aria-label={strings.edit}
                      onClick={() => beginEdit(r)}
                      className="h-8 w-8 rounded-full flex items-center justify-center cursor-pointer hb-interactive hover:opacity-85 active:scale-90"
                      style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
                    >
                      <HacIcon glyph="Edit" size={14} />
                    </button>
                  </PrismTooltip>
                  <PrismTooltip content={strings.delete}>
                    <button
                      type="button"
                      aria-label={strings.delete}
                      onClick={() => setPendingDelete(r)}
                      className="h-8 w-8 rounded-full flex items-center justify-center cursor-pointer hb-interactive hover:opacity-85 active:scale-90"
                      style={{ backgroundColor: 'rgba(255,59,48,0.12)', color: 'var(--hb-red)' }}
                    >
                      <HacIcon glyph="Delete" size={14} />
                    </button>
                  </PrismTooltip>
                </div>
              </div>
            </PrismCard>
          )
        })}
      </PrismFluidGrid>

      <PrismDialog
        open={Boolean(editing)}
        title={editing?.id ? strings.editRule : strings.addRule}
        onClose={() => { if (!saving) endEdit() }}
        widthClass="max-w-xl"
      >
        {editing && (
          <form
            className="space-y-3.5"
            onSubmit={async (e) => {
              e.preventDefault()
              if (cannotSave) return
              if (!validRulePorts(editing.ports)) {
                setPortError(true)
                portField.current?.querySelector('input')?.focus()
                return
              }
              setSaving(true)
              try {
                if (await saveRule(editing, base, editorInstance)) endEdit()
              } finally {
                setSaving(false)
              }
            }}
          >
            {changedInstance ? (
              <div role="alert" className="rounded-2xl px-4 py-3 text-[13px] space-y-2" style={{ background: 'var(--hb-block)' }}>
                <p>{t('内核已重启，草稿已保留。请复制后重新打开规则，核对目标再保存。', '核心已重新啟動，草稿已保留。請複製後重新開啟規則，核對目標再儲存。', 'The core restarted. Copy your draft and reopen the rule to verify its target before saving.')}</p>
                <PrismPillButton size="sm" onClick={() => void copyDraft()}>{t('复制草稿', '複製草稿', 'Copy draft')}</PrismPillButton>
              </div>
            ) : (removed || expiredScope) ? (
              <p role="alert" className="text-[13px]" style={{ color: 'var(--hb-red)' }}>
                {t('原规则或所属方案已移除，无法保存。', '原規則或所屬方案已移除，無法儲存。', 'The rule or its scope is no longer available.')}
              </p>
            ) : conflict && latest && delta && (
              <div role="alert" className="rounded-2xl px-4 py-3 text-[13px] space-y-2" style={{ background: 'var(--hb-block)' }}>
                <p>{t('以下内容已在其他地方修改，请选择保留的值。', '以下內容已在其他地方修改，請選擇保留的值。', 'These fields changed elsewhere. Choose which values to keep.')}</p>
                {delta.conflicts.map(key => <div key={key} className="break-all">
                  <strong>{key}</strong>
                  <div>{t('最新值', '最新值', 'Current')} · {String(latest[key] ?? '')}</div>
                  <div>{t('草稿', '草稿', 'Draft')} · {String(editing[key] ?? '')}</div>
                </div>)}
                <div className="flex gap-2 flex-wrap">
                  <PrismPillButton size="sm" onClick={() => rebase(false)}>{t('使用最新值', '使用最新值', 'Use current')}</PrismPillButton>
                  <PrismPillButton size="sm" onClick={() => rebase(true)}>{t('保留草稿', '保留草稿', 'Keep draft')}</PrismPillButton>
                </div>
              </div>
            )}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
              <PrismTextField
                label={strings.ruleNameLabel}
                required
                value={editing.name}
                onChange={(v) => setEditing({ ...editing, name: v })}
              />
              <div>
                <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                  {strings.ruleOutboundLabel}
                </label>
                <PrismSegmentedControl
                  fullWidth
                  value={['direct', 'proxy', 'block'].includes(editing.outbound) ? editing.outbound : ''}
                  options={[
                    { value: 'direct', label: strings.outboundDirect },
                    { value: 'proxy', label: strings.outboundProxy },
                    { value: 'block', label: strings.outboundBlock }
                  ]}
                  onChange={(v) => setEditing({ ...editing, outbound: v })}
                />
              </div>
            </div>

            {(settings?.tailscale?.enabled ||
              editing.outbound.toLowerCase() === 'tailscale' ||
              (showPolicyTargets && policyGroups.length > 0) ||
              profiles.some((p) => p.protocol === 'CHAIN')) && (
              <div className="flex flex-wrap gap-1.5">
                {(settings?.tailscale?.enabled || editing.outbound.toLowerCase() === 'tailscale') && (() => {
                  const active = editing.outbound.toLowerCase() === 'tailscale'
                  return (
                    <button
                      key="tailscale"
                      type="button"
                      onClick={() => setEditing({ ...editing, outbound: 'tailscale' })}
                      className="px-2.5 py-1 rounded-[9px] text-[11.5px] cursor-pointer"
                      style={{
                        backgroundColor: active ? 'rgba(var(--hb-primary-rgb), 0.15)' : 'var(--hb-block)',
                        color: active ? 'var(--hb-primary)' : 'var(--hb-text-muted)',
                        fontWeight: active ? 600 : 500
                      }}
                    >
                      {strings.tailscaleOutboundLabel}
                    </button>
                  )
                })()}
                {(showPolicyTargets ? policyGroups : []).map((pg) => {
                  const ref = `pg:${pg.tag}`
                  const active = editing.outbound === ref || editing.outbound === pg.tag
                  return (
                    <button
                      key={ref}
                      type="button"
                      onClick={() => setEditing({ ...editing, outbound: ref })}
                      className="px-2.5 py-1 rounded-[9px] text-[11.5px] cursor-pointer"
                      style={{
                        backgroundColor: active ? 'rgba(var(--hb-primary-rgb), 0.15)' : 'var(--hb-block)',
                        color: active ? 'var(--hb-primary)' : 'var(--hb-text-muted)',
                        fontWeight: active ? 600 : 500
                      }}
                    >
                      {stripLabel(pg.tag)}
                    </button>
                  )
                })}
                {profiles
                  .filter((p) => p.protocol === 'CHAIN')
                  .slice(0, 16)
                  .map((n) => {
                    const ref = `node:${n.id}`
                    const active = editing.outbound === ref
                    return (
                      <button
                        key={ref}
                        type="button"
                        onClick={() => setEditing({ ...editing, outbound: ref })}
                        className="px-2.5 py-1 rounded-[9px] text-[11.5px] cursor-pointer"
                        style={{
                          backgroundColor: active ? 'rgba(var(--hb-primary-rgb), 0.15)' : 'var(--hb-block)',
                          color: active ? 'var(--hb-primary)' : 'var(--hb-text-muted)',
                          fontWeight: active ? 600 : 500
                        }}
                      >
                        [CHAIN] {stripLabel(n.name)}
                      </button>
                    )
                  })}
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <PrismTextField
                label={strings.ruleSetsLabel}
                mono
                value={editing.ruleSets}
                onChange={(v) => setEditing({ ...editing, ruleSets: v })}
                placeholder="geosite-cn, geoip-cn"
              />
              <PrismTextField
                label={strings.ruleSuffixesLabel}
                mono
                value={editing.domainSuffixes}
                onChange={(v) => setEditing({ ...editing, domainSuffixes: v })}
                placeholder="example.com, github.com"
              />
            </div>

            {ruleSetEntries.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {ruleSetEntries.map((rs) => {
                  const active = selectedRuleSetSet.has(rs.tag)
                  return (
                    <button
                      key={rs.tag}
                      type="button"
                      onClick={() => toggleRuleSetTag(rs.tag)}
                      className="px-2.5 py-1 rounded-[9px] text-[11px] hb-mono cursor-pointer transition-colors"
                      style={{
                        backgroundColor: active ? 'rgba(var(--hb-primary-rgb), 0.15)' : 'var(--hb-block)',
                        color: active ? 'var(--hb-primary)' : 'var(--hb-text-muted)',
                        fontWeight: active ? 600 : 500
                      }}
                    >
                      {rs.tag}
                    </button>
                  )
                })}
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <PrismTextField
                label={strings.ruleDomainsLabel}
                mono
                value={editing.domains}
                onChange={(v) => setEditing({ ...editing, domains: v })}
                placeholder="api.example.com"
              />
              <PrismTextField
                label={strings.ruleKeywordsLabel}
                mono
                value={editing.domainKeywords}
                onChange={(v) => setEditing({ ...editing, domainKeywords: v })}
                placeholder="google, github"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <PrismTextField
                label={isEn ? 'Domain regex · One per line' : '域名正则 · 每行一条'}
                multiline rows={2}
                mono
                value={editing.domainRegexes ?? ''}
                onChange={(v) => setEditing({ ...editing, domainRegexes: v })}
                placeholder="^api[0-9]+[.]example[.]com$"
              />
              <PrismTextField
                label={strings.ruleCidrsLabel}
                mono
                value={editing.ipCidrs}
                onChange={(v) => setEditing({ ...editing, ipCidrs: v })}
                placeholder="10.0.0.0/8, 192.168.0.0/16"
              />
              <div ref={portField}>
                <PrismTextField
                  label={strings.rulePortsLabel}
                  mono
                  value={editing.ports}
                  onChange={(ports) => { setPortError(false); setEditing({ ...editing, ports }) }}
                  placeholder="80, 443, 1000-1030"
                />
                {portError && <p role="alert" className="mt-1 pl-1 text-[12px]" style={{ color: 'var(--hb-red)' }}>
                  {t('端口为 1–65535，范围按从小到大填写，如 1000-1030。', '連接埠為 1–65535，範圍由小到大填寫，如 1000-1030。', 'Use ports 1–65535 and ascending ranges, such as 1000-1030.')}
                </p>}
              </div>
            </div>

            <div>
              <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                {strings.ruleNetworkLabel}
              </label>
              <PrismSegmentedControl
                fullWidth
                value={editing.network}
                options={[
                  { value: '', label: strings.ruleNetworkAny },
                  { value: 'tcp', label: 'TCP' },
                  { value: 'udp', label: 'UDP' },
                  ...(!['', 'tcp', 'udp'].includes(editing.network)
                    ? [{ value: editing.network, label: editing.network.toUpperCase() }]
                    : [])
                ]}
                onChange={(v) => setEditing({ ...editing, network: v })}
              />
            </div>

            <div className="rounded-[16px] overflow-hidden" style={{ backgroundColor: 'var(--hb-block)' }}>
              <button
                type="button"
                onClick={openAppPicker}
                className="w-full px-3.5 py-2.5 flex items-center justify-between gap-2 text-left cursor-pointer hover:bg-black/[0.03] dark:hover:bg-white/[0.04] transition-colors"
              >
                <span className="text-[13px] font-medium">{strings.rulePickAppsBtn}</span>
                <span className="flex items-center gap-1 text-[12px]" style={{ color: 'var(--hb-text-muted)' }}>
                  {selectedProcList.length > 0 ? `${selectedProcList.length}` : strings.ruleNetworkAny}
                  <HacIcon glyph="ChevronRight" size={12} color="var(--hb-text-faint)" />
                </span>
              </button>
              {selectedProcList.length > 0 && (
                <>
                  <PrismHairlineDivider startIndent={12} endIndent={12} />
                  <div className="px-3 py-2.5 flex flex-wrap gap-1.5">
                    {selectedProcList.map((proc) => {
                      const meta = appMetaByExe.get(proc.toLowerCase())
                      return (
                        <button
                          key={proc.toLowerCase()}
                          type="button"
                          onClick={() => togglePickedProcess(proc)}
                          className="inline-flex items-center gap-1.5 pl-1.5 pr-2 py-1 rounded-[10px] text-[12px] font-medium cursor-pointer transition-opacity hover:opacity-80"
                          style={{
                            backgroundColor: 'var(--hb-card)',
                            border: '1px solid var(--hb-divider)',
                            color: 'var(--hb-text)'
                          }}
                        >
                          <span
                            className="h-4 w-4 rounded-[5px] flex items-center justify-center overflow-hidden shrink-0"
                            style={{ backgroundColor: 'var(--hb-block)' }}
                          >
                            {meta?.iconData ? (
                              <img src={meta.iconData} alt="" className="h-3.5 w-3.5 object-contain" />
                            ) : (
                              <HacIcon glyph="Apps" size={10} color="var(--hb-text-muted)" />
                            )}
                          </span>
                          <span className="max-w-[140px] truncate">{meta?.label || proc}</span>
                          <HacIcon glyph="Close" size={10} color="var(--hb-text-muted)" />
                        </button>
                      )
                    })}
                  </div>
                </>
              )}
            </div>

            {editing.invert && (
              <div className="text-[13px] font-medium" role="note">
                {isEn ? 'This rule applies when the combined conditions do not match.' : '此规则已取反，在组合条件不匹配时生效。'}
              </div>
            )}
            <PrismTextField
              label={isEn ? 'Process path' : '进程路径'}
              mono
              value={editing.processPaths}
              onChange={(v) => setEditing({ ...editing, processPaths: v })}
              placeholder="/Applications/Example.app/Contents/MacOS/Example"
            />
            <PrismTextField
              label={strings.ruleProcessRegexLabel + (isEn ? ' · One per line' : ' · 每行一条')}
              multiline
              rows={2}
              mono
              value={editing.processPathRegexes}
              onChange={(v) => setEditing({ ...editing, processPathRegexes: v })}
              placeholder="(?i)^C:\\\\Program Files\\\\.*"
            />

            <div className="flex justify-end gap-2 pt-2">
              <PrismPillButton variant="ghost" disabled={saving} onClick={endEdit}>
                {strings.cancel}
              </PrismPillButton>
              <PrismPillButton type="submit" disabled={cannotSave} variant="primary">
                {strings.save}
              </PrismPillButton>
            </div>
          </form>
        )}
      </PrismDialog>
      {reset && <PrismConfirmDialog open title={strings.resetDefaults} destructive
        confirmText={strings.resetDefaults} cancelText={strings.cancel} onClose={() => setReset(null)}
        onConfirm={() => { setReset(null); void resetDefaultRules(reset.id,reset.revision) }}>
        <p>{reset.name} · {isEn ? 'Rules to replace' : '将替换的规则'} {reset.count}</p>
        <p>{isEn ? 'Other rules kept, including subscription rules' : '保留其他方案和订阅规则'} {reset.kept}</p>
      </PrismConfirmDialog>}
      <PrismConfirmDialog
        open={Boolean(pendingDelete)}
        title={strings.deleteRuleConfirmTitle}
        glyph="Delete"
        confirmText={strings.delete}
        cancelText={strings.cancel}
        destructive
        hint={strings.deleteRuleConfirmHint}
        onClose={() => setPendingDelete(null)}
        onConfirm={() => {
          if (!pendingDelete) return
          const targetId = pendingDelete.id
          setPendingDelete(null)
          void deleteRule(targetId)
        }}
      >
        {pendingDelete && (() => {
          const badge = outboundBadgeMeta(pendingDelete.outbound)
          const summaries = [
            pendingDelete.invert && 'invert: true',
            pendingDelete.ruleSets && `rule_set: ${pendingDelete.ruleSets}`,
            pendingDelete.domainSuffixes && `suffix: ${pendingDelete.domainSuffixes}`,
            pendingDelete.domains && `domain: ${pendingDelete.domains}`,
            pendingDelete.domainKeywords && `keyword: ${pendingDelete.domainKeywords}`,
            pendingDelete.domainRegexes && `regex: ${pendingDelete.domainRegexes}`,
            pendingDelete.ipCidrs && `ip_cidr: ${pendingDelete.ipCidrs}`,
            pendingDelete.ports && `port: ${pendingDelete.ports}`,
            pendingDelete.network && `net: ${pendingDelete.network.toUpperCase()}`,
            pendingDelete.processNames && `process: ${pendingDelete.processNames}`,
            pendingDelete.processPaths && `process_path: ${pendingDelete.processPaths}`,
            pendingDelete.processPathRegexes && `proc_regex: ${pendingDelete.processPathRegexes}`
          ].filter(Boolean)
          return (
            <div
              className="rounded-[16px] px-3.5 py-3"
              style={{ backgroundColor: 'var(--hb-block)' }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[13.5px] font-semibold truncate">
                  {pendingDelete.name ? strings.presetRuleName(pendingDelete.name) : strings.unnamedRule}
                </span>
                <TinyTagPill text={badge.label} accentColor={badge.color} />
              </div>
              {summaries.length > 0 && (
                <div
                  className="text-[11.5px] hb-mono mt-1.5 line-clamp-2 break-all"
                  style={{ color: 'var(--hb-text-muted)' }}
                >
                  {summaries.join(', ')}
                </div>
              )}
            </div>
          )
        })()}
      </PrismConfirmDialog>
      {explain && <RouteExplanation language={settings?.language} tun={explainTun} close={() => setExplain(false)} />}
      <OverridesDialog open={showOverrides} onClose={() => setShowOverrides(false)} />
      <RuleSetsDialog open={showRuleSets} onClose={() => setShowRuleSets(false)} />
      <PrismDialog
        open={manageProfilesOpen}
        title={strings.routingProfileManageTitle}
        onClose={() => setManageProfilesOpen(false)}
        widthClass="max-w-md"
      >
        <div className="space-y-3.5">
          {boundRoutingProfile && (
            <div className="text-[12px] px-1" style={{ color: 'var(--hb-text-muted)' }}>
              {isEn
                ? 'Tap a profile to change the global default for unbound subscriptions. Subscription binding is configured in Profiles.'
                : '点击方案可更改未绑定订阅的全局默认方案；当前订阅的独立绑定请在订阅编辑中修改。'}
            </div>
          )}
          <div
            className="rounded-[18px] overflow-hidden"
            style={{ backgroundColor: 'var(--hb-block)' }}
          >
            {effectiveProfiles.map((rp, idx) => {
              const isGlobalActive = rp.id === activeRoutingProfileId
              const isBoundHere = boundRoutingProfile?.id === rp.id
              const isHighlighted = isGlobalActive || isBoundHere
              const isDefault = rp.id === 'default'
              const fallbackLabel =
                rp.defaultOutbound === 'direct' ? strings.outboundDirect : strings.outboundProxy
              const count = ruleCountByProfile[rp.id] || 0
              return (
                <React.Fragment key={rp.id}>
                  <div
                    role="button"
                    tabIndex={0}
                    onClick={() => void selectRoutingProfile(rp.id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault()
                        void selectRoutingProfile(rp.id)
                      }
                    }}
                    className="flex items-center justify-between gap-3 px-3.5 py-3 cursor-pointer hover:bg-black/[0.03] dark:hover:bg-white/[0.04] transition-colors"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5 min-w-0 flex-wrap">
                        <span
                          className="text-[13.5px] font-semibold truncate"
                          style={{ color: isHighlighted ? 'var(--hb-primary)' : 'var(--hb-text)' }}
                        >
                          {displayProfileName(rp)}
                        </span>
                        {isBoundHere && (
                          <TinyTagPill
                            text={isEn ? 'Sub bound' : '订阅绑定'}
                            accentColor="var(--hb-primary)"
                          />
                        )}
                        {isGlobalActive && (
                          <TinyTagPill
                            text={
                              boundRoutingProfile
                                ? isEn
                                  ? 'Global default'
                                  : '全局默认'
                                : strings.activeProfileBadge
                            }
                            accentColor="var(--hb-primary)"
                          />
                        )}
                      </div>
                      <div className="flex items-center gap-2 mt-1 text-[11.5px]" style={{ color: 'var(--hb-text-muted)' }}>
                        <span>{strings.routingProfileRuleCount(count)}</span>
                        <span>
                          {strings.routingProfileDefaultOutbound} {fallbackLabel}
                        </span>
                      </div>
                    </div>
                    <div className="flex items-center gap-1 shrink-0" onClick={(e) => e.stopPropagation()}>
                      <PrismTooltip content={strings.edit}>
                        <button
                          type="button"
                          aria-label={strings.edit}
                          onClick={() => openProfileEditor(rp)}
                          className="h-7 w-7 rounded-full flex items-center justify-center cursor-pointer hb-interactive hover:opacity-85 active:scale-90"
                          style={{ backgroundColor: 'var(--hb-card)', color: 'var(--hb-text-muted)' }}
                        >
                          <HacIcon glyph="Edit" size={13} />
                        </button>
                      </PrismTooltip>
                      <PrismTooltip content={strings.routingProfileDuplicate}>
                        <button
                          type="button"
                          aria-label={strings.routingProfileDuplicate}
                          onClick={async () => {
                            const created = await duplicateRoutingProfile(rp.id, `${displayProfileName(rp)} 2`)
                            if (created?.id) await selectRoutingProfile(created.id)
                          }}
                          className="h-7 w-7 rounded-full flex items-center justify-center cursor-pointer hb-interactive hover:opacity-85 active:scale-90"
                          style={{ backgroundColor: 'var(--hb-card)', color: 'var(--hb-text-muted)' }}
                        >
                          <HacIcon glyph="Copy" size={13} />
                        </button>
                      </PrismTooltip>
                      {!isDefault && (
                        <PrismTooltip content={strings.delete}>
                          <button
                            type="button"
                            aria-label={strings.delete}
                            onClick={() => setPendingDeleteProfile(rp)}
                            className="h-7 w-7 rounded-full flex items-center justify-center cursor-pointer hb-interactive hover:opacity-85 active:scale-90"
                            style={{ backgroundColor: 'var(--hb-card)', color: 'var(--hb-text-muted)' }}
                          >
                            <HacIcon glyph="Delete" size={13} />
                          </button>
                        </PrismTooltip>
                      )}
                    </div>
                  </div>
                  {idx < effectiveProfiles.length - 1 && <PrismHairlineDivider startIndent={14} endIndent={14} />}
                </React.Fragment>
              )
            })}
          </div>
          <div className="flex justify-end">
            <PrismPillButton
              variant="primary"
              glyph="Add"
              onClick={() =>
                openProfileEditor({
                  id: '',
                  name: '',
                  defaultOutbound: 'proxy',
                  orderIndex: effectiveProfiles.length
                })
              }
            >
              {strings.routingProfileNewTitle}
            </PrismPillButton>
          </div>
        </div>
      </PrismDialog>
      <PrismDialog
        open={Boolean(editingProfile)}
        title={editingProfile?.id ? strings.routingProfileEditTitle : strings.routingProfileNewTitle}
        onClose={() => setEditingProfile(null)}
        widthClass="max-w-sm"
      >
        {editingProfile && (
          <form
            className="space-y-3.5"
            onSubmit={async (e) => {
              e.preventDefault()
              const trimmed = editProfileName.trim()
              if (!trimmed) return
              const isNew = !editingProfile.id
              const saved = await saveRoutingProfile(
                {
                  ...editingProfile,
                  name: trimmed,
                  defaultOutbound: editProfileFallback
                },
                isNew && editProfileSeedDefaults
              )
              if (isNew && saved?.id) {
                await selectRoutingProfile(saved.id)
              }
              setEditingProfile(null)
            }}
          >
            <PrismTextField
              label={strings.ruleNameLabel}
              required
              value={editProfileName}
              onChange={setEditProfileName}
            />
            <div>
              <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                {strings.routingProfileDefaultOutbound}
              </label>
              <PrismSegmentedControl
                fullWidth
                value={editProfileFallback}
                options={[
                  { value: 'proxy', label: strings.outboundProxy },
                  { value: 'direct', label: strings.outboundDirect }
                ]}
                onChange={(v) => setEditProfileFallback(v as 'proxy' | 'direct')}
              />
            </div>
            {!editingProfile.id && (
              <div
                className="flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-[14px]"
                style={{ backgroundColor: 'var(--hb-block)' }}
              >
                <span className="text-[13px] font-medium">{strings.resetDefaults}</span>
                <PrismSwitch checked={editProfileSeedDefaults} onChange={setEditProfileSeedDefaults} />
              </div>
            )}
            <div className="flex justify-end gap-2 pt-1">
              <PrismPillButton variant="ghost" onClick={() => setEditingProfile(null)}>
                {strings.cancel}
              </PrismPillButton>
              <PrismPillButton type="submit" variant="primary" disabled={!editProfileName.trim()}>
                {strings.save}
              </PrismPillButton>
            </div>
          </form>
        )}
      </PrismDialog>
      <PrismConfirmDialog
        destructive
        open={Boolean(pendingDeleteProfile)}
        title={strings.routingProfileDeleteTitle}
        confirmText={strings.delete}
        cancelText={strings.cancel}
        hint={strings.routingProfileDeleteHint}
        onClose={() => setPendingDeleteProfile(null)}
        onConfirm={() => {
          if (!pendingDeleteProfile) return
          const targetId = pendingDeleteProfile.id
          setPendingDeleteProfile(null)
          if (viewedProfileId === targetId) {
            setViewedProfileId(null)
          }
          void deleteRoutingProfile(targetId)
        }}
      >
        {pendingDeleteProfile && (
          <div className="rounded-[14px] px-3.5 py-2.5" style={{ backgroundColor: 'var(--hb-block)' }}>
            <div className="text-[13.5px] font-semibold truncate">
              {displayProfileName(pendingDeleteProfile)}
            </div>
            <div className="text-[11.5px] mt-0.5" style={{ color: 'var(--hb-text-muted)' }}>
              {strings.routingProfileRuleCount(ruleCountByProfile[pendingDeleteProfile.id] || 0)}
            </div>
          </div>
        )}
      </PrismConfirmDialog>
      <PrismDialog
        open={appPickerOpen}
        title={strings.rulePickerTitle}
        onClose={() => setAppPickerOpen(false)}
        widthClass="max-w-md"
      >
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <PrismSearchBar
              value={appPickerQuery}
              onChange={setAppPickerQuery}
              placeholder={strings.searchPlaceholder}
              surface="block"
              className="flex-1 min-w-0"
            />
            <PrismTopIconButton
              glyph="Sync"
              title={strings.refresh}
              spinning={appsLoading || processesLoading}
              onClick={() => {
                void loadInstalledApps({ force: true })
                void loadRunningProcesses()
              }}
            />
          </div>
          <div className="max-h-[340px] overflow-y-auto space-y-1.5 pr-0.5">
            {pickableApps.length === 0 ? (
              <div className="py-10 text-center text-[12.5px]" style={{ color: 'var(--hb-text-muted)' }}>
                {appsLoading || processesLoading
                  ? (isEn ? 'Scanning installed apps…' : '正在扫描已安装应用…')
                  : strings.searchPlaceholder}
              </div>
            ) : (
              pickableApps.map((item) => {
                const selected = selectedProcLower.has(item.exe.toLowerCase())
                return (
                  <button
                    key={item.exe.toLowerCase()}
                    type="button"
                    onClick={() => togglePickedProcess(item.exe)}
                    className="w-full flex items-center gap-2.5 px-3 py-2 rounded-[13px] text-left cursor-pointer transition-colors"
                    style={{
                      backgroundColor: selected ? 'rgba(var(--hb-primary-rgb), 0.14)' : 'var(--hb-block)'
                    }}
                  >
                    <div
                      className="h-7 w-7 rounded-[8px] shrink-0 flex items-center justify-center overflow-hidden"
                      style={{ backgroundColor: 'var(--hb-card)' }}
                    >
                      {item.iconData ? (
                        <img src={item.iconData} alt="" className="h-5 w-5 object-contain" />
                      ) : (
                        <HacIcon glyph="Apps" size={14} color="var(--hb-text-muted)" />
                      )}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div
                        className="text-[12.5px] font-medium truncate"
                        style={{ color: selected ? 'var(--hb-primary)' : 'var(--hb-text)' }}
                      >
                        {item.label}
                      </div>
                      <div className="text-[11px] hb-mono truncate" style={{ color: 'var(--hb-text-muted)' }}>
                        {item.exe}
                      </div>
                    </div>
                    {selected && <HacIcon glyph="Check" size={15} color="var(--hb-primary)" />}
                  </button>
                )
              })
            )}
          </div>
          <div className="flex justify-end pt-1">
            <PrismPillButton size="sm" variant="primary" onClick={() => setAppPickerOpen(false)}>
              {strings.done}
            </PrismPillButton>
          </div>
        </div>
      </PrismDialog>
    </PrismPageShell>
  )
}
