import React, { useEffect, useState } from 'react'
import { HacIcon } from '@/prism/HacIcon'
import { protocolShortTag } from '@/utils/format'
import { PrismGridRows } from '@/prism/PrismGridRows'
import { PrismFluidGrid } from '@/prism/PrismLayout'
import {
  PrismCard,
  PrismDialog,
  PrismPillButton,
  PrismPopoverMenu,
  PrismSelect,
  PrismSwitch,
  PrismTextField
} from '@/prism/PrismKit'
import { missingPolicyNodes } from '@shared/mac-backup'
import type { OutboundGroupSnapshot, PolicyGroup, ProxyGroup, ProxyProfile, RoutingRule } from '@shared/types'

export const DEFAULT_INFO_EXCLUDE_REGEX =
  '(?i)剩余|流量|到期|过期|重置|官网|网址|订阅|通知|公告|客服|群组|expire|traffic|reset'

/**
 * Strips leading emoji, regional flags, and noisy separators for pure Prism typographic display.
 * Underlying sing-box tags stay 100% untouched for routing, hot-switching, and CloudSync.
 */
export function stripLeadingGroupEmoji(raw: string, enabled = true): string {
  const s = (raw || '').trim()
  if (!enabled || !s) return s
  const cleaned = s
    .replace(/^[\p{Emoji_Presentation}\p{Extended_Pictographic}\u{1F1E6}-\u{1F1FF}\uFE0F\uFE0E\u200D\s|｜\-–—•·]+/gu, '')
    .trim()
  return cleaned || s
}

export interface PolicyCandidateDisplay {
  targetTag: string
  displayName: string
  badgeText: string
  badgeColor?: string
  subLine: string
  latencyMs: number
  failureReason?: string
  isBuiltIn: boolean
  isDirect: boolean
  isBlock: boolean
  profile?: ProxyProfile
}

export interface PolicyGroupDisplay {
  tag: string
  displayName: string
  type: string
  typePillText: string
  selectable: boolean
  selectedTag: string
  resolvedName: string
  chainText: string
  dotColor: string
  resolvedLatencyMs: number
  failureReason?: string
  candidates: PolicyCandidateDisplay[]
  persisted?: PolicyGroup
  isPrimary?: boolean
  ruleCount?: number
  isResolvedDirect?: boolean
  previewUnavailable?: boolean
}

// Search and group actions must agree on which members are visible.
export function filterPolicyGroups(models: PolicyGroupDisplay[], query: string): PolicyGroupDisplay[] {
  const q = query.trim().toLowerCase()
  if (!q) return models
  return models.flatMap(group => {
    if (group.displayName.toLowerCase().includes(q) || group.tag.toLowerCase().includes(q)) return [group]
    const candidates = group.candidates.filter(c =>
      [c.displayName, c.badgeText, c.profile?.name, c.profile?.config?.server].some(label => label?.toLowerCase().includes(q))
    )
    return candidates.length ? [{ ...group, candidates }] : []
  })
}

export function policyProfileIds(groups: PolicyGroupDisplay[]): number[] {
  const ids = new Set<number>()
  for (const group of groups) {
    for (const { profile } of group.candidates) if (profile && profile.id > 0) ids.add(profile.id)
  }
  return [...ids]
}

export function buildDesktopPolicyModels(
  persistedGroups: PolicyGroup[],
  runtimeGroups: OutboundGroupSnapshot[],
  profiles: ProxyProfile[],
  stripEmojis: boolean,
  isEnglish: boolean,
  activeSubGroupId: number,
  options: { ruleCountByGroupTag?: Record<string, number>; summaryOnly?: boolean; selectionPending?: boolean } = {}
): PolicyGroupDisplay[] {
  const { ruleCountByGroupTag = {}, summaryOnly = false } = options
  const profileById = new Map(profiles.map((p) => [p.id, p]))
  const persistedByTag = new Map(persistedGroups.map((g) => [g.tag, g]))
  const runtimeByTag = new Map(runtimeGroups.map((g) => [g.tag, g]))

  const orderedTags: string[] = []
  const seenTag = new Set<string>()
  const pushTag = (t: string) => {
    if (t && !seenTag.has(t)) {
      seenTag.add(t)
      orderedTags.push(t)
    }
  }
  runtimeGroups.forEach((g) => pushTag(g.tag))
  persistedGroups.filter((g) => !g.hidden).forEach((g) => pushTag(g.tag))

  const displayTag = (raw: string): string => {
    const low = raw.toLowerCase()
    if (low === 'direct') return isEnglish ? 'Direct' : '直连'
    if (low === 'block' || low === 'reject') return isEnglish ? 'Reject' : '拦截'
    return stripLeadingGroupEmoji(raw, stripEmojis)
  }

  const refToTag = (ref: string): string => {
    const r = (ref || '').trim()
    const low = r.toLowerCase()
    if (low === 'direct') return 'direct'
    if (low === 'block' || low === 'reject') return 'block'
    if (r.startsWith('pg:')) return r.slice(3).trim()
    if (r.startsWith('node:')) {
      const id = Number(r.slice(5).trim())
      return Number.isFinite(id) && id > 0 ? `node_${id}` : r
    }
    return r
  }

  const safeRegex = (pattern: string): RegExp | null => {
    let raw = (pattern || '').trim()
    if (!raw) return null
    try {
      let flags = ''
      const flagMatch = raw.match(/^\(\?([ims]+)\)/)
      if (flagMatch) {
        flags = flagMatch[1]
        raw = raw.slice(flagMatch[0].length)
      }
      // Translate Go RE2 \Q...\E literal quotes and named captures (?P<name>...) to JS syntax
      raw = raw.replace(/\\Q([\s\S]*?)(?:\\E|$)/g, (_, lit: string) =>
        lit.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      )
      raw = raw.replace(/\(\?P<([A-Za-z_][A-Za-z0-9_]*)>/g, '(?<$1>')
      if (/(?:^|[^\\])\\[pP]\{/.test(raw) && !flags.includes('u')) {
        flags += 'u'
      }
      return new RegExp(raw, flags)
    } catch {
      return null
    }
  }

  // Parent chains may visit the same selector several times.
  const expanded = new Map<string, string[]>()
  const unavailable = new Set<string>()
  const expandOfflineMembers = (g: PolicyGroup): string[] => {
    const cached = expanded.get(g.tag)
    if (cached) return cached
    const out: string[] = []
    expanded.set(g.tag, out)
    const seen = new Set<string>()
    const add = (t: string) => {
      if (t && t !== g.tag && !seen.has(t)) {
        seen.add(t)
        out.push(t)
      }
    }
    ;(g.memberRefs || []).forEach((ref) => {
      const tag = refToTag(ref)
      if (tag.startsWith('node_')) {
        const id = Number(tag.slice(5))
        if (profileById.has(id)) add(tag)
      } else {
        add(tag)
      }
    })
    if (g.includeAllNodes || (g.sourceGroupIds && g.sourceGroupIds.length > 0)) {
      const incRe = safeRegex(g.includeRegex)
      const excRe = safeRegex(g.excludeRegex)
      // Keep only explicit members if WebKit cannot preview a Go filter.
      if ((g.includeRegex?.trim() && !incRe) || (g.excludeRegex?.trim() && !excRe)) {
        unavailable.add(g.tag)
        return out
      }
      const allowed = new Set<number>()
      const source = g.originGroupId && g.originGroupId > 0 ? g.originGroupId : activeSubGroupId
      ;(g.sourceGroupIds || []).forEach((gid) => {
        if (gid === -1 && source > 0) allowed.add(source)
        else if (gid > 0) allowed.add(gid)
      })
      const isImported = (g.originGroupId ?? 0) > 0
      profiles.forEach((p) => {
        if (p.protocol === 'CUSTOM') return
        if (g.sourceGroupIds?.length && !allowed.has(p.groupId)) return
        const matchName = isImported ? (p.config?.sourceName || '').trim() || p.name : p.name
        if (incRe && !incRe.test(matchName)) return
        if (excRe && excRe.test(matchName)) return
        add(`node_${p.id}`)
      })
    }
    return out
  }

  const nameForTag = (tag: string): string => {
    const low = tag.toLowerCase()
    if (low === 'direct' || low === 'block') return displayTag(tag)
    if (tag.startsWith('node_')) {
      const p = profileById.get(Number(tag.slice(5)))
      if (p) return stripLeadingGroupEmoji(p.name, stripEmojis)
    }
    return displayTag(tag)
  }

  const formatChainSummary = (hops?: string[]): string => {
    if (!hops || hops.length === 0) return ''
    const missing = isEnglish ? 'Missing node' : '已失效节点'
    return hops
      .map((h) => {
        const t = h.trim()
        if (t.startsWith('node:')) {
          const p = profileById.get(Number(t.slice(5)))
          return p ? stripLeadingGroupEmoji(p.name, stripEmojis) : missing
        }
        if (t.startsWith('pg:')) return displayTag(t.slice(3))
        return displayTag(t)
      })
      .join(' → ')
  }

  const memberProfile = (tag: string) =>
    tag.startsWith('node_') ? profileById.get(Number(tag.slice(5))) : undefined
  const cachedMemberDelay = (tag: string) => memberProfile(tag)?.latencyMs ?? -1

  const pickOfflineSelected = (dto: PolicyGroup, members: string[]): string => {
    if (members.length === 0) return ''
    const kind = (dto.type || 'selector').toLowerCase()
    if (kind === 'urltest') {
      let best = ''
      let bestDelay = Number.POSITIVE_INFINITY
      for (const m of members) {
        const d = cachedMemberDelay(m)
        if (d > 0 && d < bestDelay) {
          best = m
          bestDelay = d
        }
      }
      return best || members[0]
    }
    if (kind === 'fallback') {
      const firstOk = members.find((m) => cachedMemberDelay(m) > 0)
      return firstOk || members[0]
    }
    const selTag = refToTag(dto.selected)
    return selTag && members.includes(selTag) ? selTag : members[0]
  }

  const resolveChain = (startTag: string, depth = 0): { chain: string[]; delay: number } => {
    if (depth > 5) return { chain: [startTag], delay: -1 }
    const rt = runtimeByTag.get(startTag)
    if (rt) {
      const chain = rt.chain?.length ? rt.chain : rt.selected ? [rt.selected] : []
      const leaf = chain[chain.length - 1] || ''
      const delay = rt.delayMs >= 0 ? rt.delayMs : cachedMemberDelay(leaf)
      return { chain, delay }
    }
    const dto = persistedByTag.get(startTag)
    if (dto) {
      const members = expandOfflineMembers(dto)
      const chosen = pickOfflineSelected(dto, members)
      if (!chosen) return { chain: [], delay: -1 }
      if (persistedByTag.has(chosen) || runtimeByTag.has(chosen)) {
        const sub = resolveChain(chosen, depth + 1)
        return { chain: [chosen, ...sub.chain], delay: sub.delay }
      }
      return { chain: [chosen], delay: cachedMemberDelay(chosen) }
    }
    return { chain: [startTag], delay: cachedMemberDelay(startTag) }
  }

  const formatTypeLabel = (type: string, intervalSec: number): string => {
    const t = type.toLowerCase()
    if (t === 'urltest') {
      const mins = Math.floor((intervalSec > 0 ? intervalSec : 600) / 60)
      const base = isEnglish ? 'Auto' : '自动'
      return mins > 0 ? `${base} · ${mins}m` : base
    }
    if (t === 'fallback') return isEnglish ? 'Fallback' : '备选'
    return isEnglish ? 'Manual' : '手动'
  }

  return orderedTags.map((tag, idx) => {
    const rt = runtimeByTag.get(tag)
    const dto = persistedByTag.get(tag)
    const gType = (rt?.type || dto?.type || 'selector').toLowerCase()
    const selectable = !options.selectionPending && (rt ? rt.selectable : gType === 'selector')
    const members = rt?.all || (dto ? expandOfflineMembers(dto) : [])
    const selectedTag = options.selectionPending ? '' : rt?.selected || (dto ? pickOfflineSelected(dto, members) : members[0] || '')

    const resolved = resolveChain(tag)
    const leaf = options.selectionPending ? '' : resolved.chain[resolved.chain.length - 1] || ''
    const resolvedName = options.selectionPending ? (isEnglish ? 'Check selection' : '选择待核对')
      : leaf ? nameForTag(leaf) : isEnglish ? 'Unassigned' : '未选择'
    // Accordion header subtitle displays ONLY direct selection (no redundant `→ leaf` suffix).
    const chainText = selectedTag ? nameForTag(selectedTag) : resolvedName
    const dotColor =
      leaf.toLowerCase() === 'direct'
        ? 'var(--hb-green)'
        : leaf.toLowerCase() === 'block'
          ? 'var(--hb-red)'
          : 'var(--hb-primary)'

    // Dashboard selectors need the resolved target and delay, but no candidate cards.
    const candidates: PolicyCandidateDisplay[] = summaryOnly ? [] : members.map((mTag) => {
      const low = mTag.toLowerCase()
      const measured = rt?.delays?.[mTag]
      const rtDelay = measured != null && measured >= 0 ? measured : undefined
      if (low === 'direct') {
        return {
          targetTag: 'direct',
          displayName: displayTag('direct'),
          badgeText: 'DIRECT',
          badgeColor: 'var(--hb-green)',
          subLine: '',
          latencyMs: -1,
          isBuiltIn: true,
          isDirect: true,
          isBlock: false
        }
      }
      if (low === 'block' || low === 'reject') {
        return {
          targetTag: 'block',
          displayName: displayTag('block'),
          badgeText: 'REJECT',
          badgeColor: 'var(--hb-red)',
          subLine: '',
          latencyMs: -1,
          isBuiltIn: true,
          isDirect: false,
          isBlock: true
        }
      }
      if (runtimeByTag.has(mTag) || persistedByTag.has(mTag)) {
        const st = (runtimeByTag.get(mTag)?.type || persistedByTag.get(mTag)?.type || 'selector').toLowerCase()
        const sub = resolveChain(mTag)
        const subLeaf = sub.chain[sub.chain.length - 1]
        return {
          targetTag: mTag,
          displayName: displayTag(mTag),
          badgeText: st === 'urltest' ? 'AUTO' : st === 'fallback' ? 'FALLBACK' : 'GROUP',
          badgeColor: st === 'urltest' ? 'var(--hb-primary)' : undefined,
          subLine: subLeaf ? `→ ${nameForTag(subLeaf)}` : '',
          latencyMs: rtDelay ?? sub.delay,
          failureReason: memberProfile(sub.chain.at(-1) ?? '')?.measurement?.reason,
          isBuiltIn: false,
          isDirect: false,
          isBlock: false
        }
      }
      const p = memberProfile(mTag)
      if (p) {
        const isChain = p.protocol === 'CHAIN'
        return {
          targetTag: mTag,
          displayName: stripLeadingGroupEmoji(p.name, stripEmojis),
          badgeText: isChain ? 'CHAIN' : protocolShortTag(p.protocol),
          subLine: isChain ? formatChainSummary(p.config.chainHops) : '',
          latencyMs: rtDelay ?? p.latencyMs,
          failureReason: p.measurement?.reason,
          isBuiltIn: false,
          isDirect: false,
          isBlock: false,
          profile: p
        }
      }
      return {
        targetTag: mTag,
        displayName: displayTag(mTag),
        badgeText: 'OUT',
        subLine: '',
        latencyMs: rtDelay ?? -1,
        isBuiltIn: false,
        isDirect: false,
        isBlock: false
      }
    })

    return {
      tag,
      displayName: displayTag(tag),
      type: gType,
      typePillText: formatTypeLabel(gType, dto?.intervalSec || 600),
      selectable,
      selectedTag,
      resolvedName,
      chainText,
      dotColor,
      resolvedLatencyMs: options.selectionPending ? -1 : resolved.delay,
      failureReason: memberProfile(leaf)?.measurement?.reason,
      candidates,
      persisted: dto,
      previewUnavailable: !rt && unavailable.has(tag),
      isPrimary: idx === 0,
      ruleCount: ruleCountByGroupTag[tag] || 0,
      isResolvedDirect: leaf.toLowerCase() === 'direct'
    }
  })
}

// A zero latency alone does not distinguish a missing result from a failed probe.
export function probeFailureLabel(timeout: string, t: (cn: string, tw: string, en: string) => string) {
  const config = t('配置错误', '設定錯誤', 'Invalid config')
  const failed = t('失败', '失敗', 'Failed')
  return (reason?: string) => {
    switch (reason) {
      case 'timeout': return timeout
      case 'configuration': return config
      case 'failed': return failed
      default: return '--'
    }
  }
}

export const QuietLatencySpan: React.FC<{ latencyMs: number; testing: boolean; failureLabel: string; fallback?: string }> = ({
  latencyMs,
  testing,
  failureLabel,
  fallback = ''
}) => {
  if (testing) {
    return (
      <span className="inline-flex items-center justify-center w-[14px] h-[14px] shrink-0" aria-label="Testing">
        <span
          className="w-[12px] h-[12px] rounded-full border-[1.7px] animate-spin"
          style={{
            borderColor: 'rgba(var(--hb-primary-rgb), 0.22)',
            borderTopColor: 'var(--hb-primary)'
          }}
        />
      </span>
    )
  }
  if (latencyMs > 0) {
    const color = latencyMs < 350 ? 'var(--hb-green)' : latencyMs < 800 ? 'var(--hb-amber)' : 'var(--hb-red)'
    return (
      <span className="text-[12.5px] hb-mono font-semibold tabular-nums whitespace-nowrap" style={{ color }}>
        {latencyMs}ms
      </span>
    )
  }
  if (latencyMs === 0) {
    return (
      <span className="text-[12px] font-medium whitespace-nowrap" style={{ color: 'var(--hb-text-faint)' }}>
        {failureLabel}
      </span>
    )
  }
  if (!fallback) return null
  return (
    <span className="text-[12px] hb-mono whitespace-nowrap" style={{ color: 'var(--hb-text-faint)' }}>
      {fallback}
    </span>
  )
}

// Keep children through the fold animation, then release closed groups.
const CandidateFold: React.FC<{ open: boolean; children: React.ReactNode }> = ({ open, children }) => {
  const [mounted, setMounted] = useState(open)
  useEffect(() => {
    if (open) {
      setMounted(true)
      return
    }
    if (!mounted) return
    // Fallback when a same-frame toggle or reduced-motion skips transitionend.
    const timer = window.setTimeout(() => setMounted(false), 360)
    return () => window.clearTimeout(timer)
  }, [open, mounted])

  const releaseIfClosed = (event: React.TransitionEvent<HTMLDivElement>) => {
    if (!open && event.target === event.currentTarget && event.propertyName === 'grid-template-rows') {
      setMounted(false)
    }
  }

  return (
    <div
      onTransitionEnd={releaseIfClosed}
      onTransitionCancel={releaseIfClosed}
      style={{
        display: 'grid',
        gridTemplateRows: open ? '1fr' : '0fr',
        opacity: open ? 1 : 0,
        transition: 'grid-template-rows 280ms cubic-bezier(0.22, 1, 0.36, 1), opacity 220ms ease'
      }}
    >
      <div className="overflow-hidden">{(open || mounted) && children}</div>
    </div>
  )
}

export const PolicyGroupsPanel: React.FC<{
  models: PolicyGroupDisplay[]
  probeBusy: boolean
  previewWarning: string
  isCoreRunning: boolean
  isDirectMode: boolean
  preferredCols: number
  query: string
  testingGroupTags: Record<string, boolean>
  testingProfileIds?: Record<number, boolean>
  focusedTag: string | null
  onConsumeFocusedTag: () => void
  isEnglish: boolean
  failureLabel: (reason?: string) => string
  onSelectOutbound: (groupTag: string, targetTag: string) => void
  onTestGroup: (groupTag: string) => void
  onApplyTemplate?: () => void
  onCreateGroup: () => void
  onEditGroup: (g: PolicyGroup) => void
  onDeleteGroup: (g: PolicyGroup) => void
  onTestProfile?: (profile: ProxyProfile) => void
  onEditProfile?: (profile: ProxyProfile) => void
  onDeleteProfile?: (profile: ProxyProfile) => void
  onDirectModeHint: () => void
}> = ({
  models,
  probeBusy,
  previewWarning,
  isCoreRunning,
  isDirectMode,
  preferredCols,
  query,
  testingGroupTags,
  testingProfileIds = {},
  focusedTag,
  onConsumeFocusedTag,
  isEnglish,
  failureLabel,
  onSelectOutbound,
  onTestGroup,
  onApplyTemplate,
  onCreateGroup,
  onEditGroup,
  onDeleteGroup,
  onTestProfile,
  onEditProfile,
  onDeleteProfile,
  onDirectModeHint
}) => {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})
  const [ctxMenu, setCtxMenu] = useState<{ tag: string; x: number; y: number } | null>(null)

  useEffect(() => {
    if (!ctxMenu) return
    const close = () => setCtxMenu(null)
    window.addEventListener('click', close)
    window.addEventListener('contextmenu', close)
    return () => {
      window.removeEventListener('click', close)
      window.removeEventListener('contextmenu', close)
    }
  }, [ctxMenu])

  useEffect(() => {
    if (models.length > 0 && Object.keys(expanded).length === 0) {
      setExpanded({ [models[0].tag]: true })
    }
  }, [models])

  useEffect(() => {
    if (focusedTag) {
      setExpanded((prev) => ({ ...prev, [focusedTag]: true }))
      onConsumeFocusedTag()
    }
  }, [focusedTag, onConsumeFocusedTag])

  if (!models.length && query.trim()) {
    return <PrismCard className="text-center py-10">{isEnglish ? 'No matching groups or members' : '没有匹配的策略组或成员'}</PrismCard>
  }

  if (models.length === 0) {
    return (
      <PrismCard className="text-center py-14" radius={26}>
        <div
          className="h-11 w-11 rounded-[14px] mx-auto mb-3.5 flex items-center justify-center"
          style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
        >
          <HacIcon glyph="Route" size={21} />
        </div>
        <div className="text-[15.5px] font-semibold mb-5">
          {isEnglish ? 'No Policy Groups' : '暂无策略组'}
        </div>
        <div className="flex justify-center gap-2.5">
          {onApplyTemplate && <PrismPillButton variant="primary" glyph="Route" onClick={onApplyTemplate}>
            {isEnglish ? 'Use Preset' : '启用默认模板'}
          </PrismPillButton>}
          <PrismPillButton glyph="Add" onClick={onCreateGroup}>
            {isEnglish ? 'New Group' : '新建策略组'}
          </PrismPillButton>
        </div>
      </PrismCard>
    )
  }

  const renderCandidate = (group: PolicyGroupDisplay, cand: PolicyCandidateDisplay) => {
    const selected = !isDirectMode && group.selectedTag === cand.targetTag
    const testing = cand.profile
      ? Boolean(testingProfileIds[cand.profile.id])
      : Boolean(testingGroupTags[group.tag]) && !cand.isBuiltIn
    const prof = cand.profile
    const detailLine = preferredCols === 1 && cand.subLine ? cand.subLine.replace(/^→\s*/, '') : ''
    return (
      <div
        key={cand.targetTag}
        onClick={() => {
          if (isDirectMode) {
            onDirectModeHint()
            return
          }
          if (group.selectable) {
            onSelectOutbound(group.tag, cand.targetTag)
          }
        }}
        className="text-left rounded-[16px] px-3 py-2.5 transition-all select-none"
        style={{
          cursor: group.selectable || isDirectMode ? 'pointer' : 'default',
          backgroundColor: selected
            ? 'color-mix(in srgb, var(--hb-primary) 11%, var(--hb-block))'
            : 'var(--hb-block)'
        }}
      >
        <div className="flex items-center justify-between gap-1.5 min-w-0">
          <div className="flex items-center gap-1.5 min-w-0 flex-1">
            {selected && (
              <span className="h-[5px] w-[5px] rounded-full shrink-0" style={{ backgroundColor: 'var(--hb-primary)' }} />
            )}
            <span
              className="text-[13px] truncate"
              style={{ color: selected ? 'var(--hb-primary)' : 'var(--hb-text)', fontWeight: selected ? 600 : 500 }}
            >
              {cand.displayName}
            </span>
          </div>
          {prof && onEditProfile && (
            <div onClick={(e) => e.stopPropagation()} className="shrink-0">
              <PrismPopoverMenu
                trigger={
                  <button
                    type="button"
                    className="h-5 w-5 rounded-full flex items-center justify-center cursor-pointer opacity-55 hover:opacity-100"
                    style={{ color: 'var(--hb-text-muted)' }}
                  >
                    <HacIcon glyph="More" size={12} />
                  </button>
                }
                actions={[
                  ...(onTestProfile
                    ? [{ label: isEnglish ? 'Test Latency' : '测试延迟', glyph: 'Bolt' as const, onClick: () => onTestProfile(prof) }]
                    : []),
                  { label: isEnglish ? 'Edit' : '编辑', glyph: 'Edit' as const, onClick: () => onEditProfile(prof) },
                  ...(onDeleteProfile
                    ? [{ label: isEnglish ? 'Delete' : '删除', glyph: 'Delete' as const, danger: true, onClick: () => onDeleteProfile(prof) }]
                    : [])
                ]}
              />
            </div>
          )}
        </div>
        <div className="flex items-center justify-between gap-2 mt-2.5">
          <div className="flex items-center gap-1.5 min-w-0">
            <span
              className="text-[11.5px] font-semibold shrink-0"
              style={{ color: 'var(--hb-text-muted)' }}
            >
              {cand.badgeText}
            </span>
            {detailLine && (
              <span
                className="text-[11.5px] truncate opacity-80"
                style={{ color: 'var(--hb-text-muted)' }}
              >
                {detailLine}
              </span>
            )}
          </div>
          {cand.isBuiltIn ? (
            <span className="text-[12px] whitespace-nowrap" style={{ color: 'var(--hb-text-muted)' }}>
              {cand.isDirect ? (isEnglish ? 'Local' : '本地') : isEnglish ? 'Drop' : '丢弃'}
            </span>
          ) : prof && onTestProfile ? (
            <button
              type="button"
              disabled={testing}
              onClick={(e) => {
                e.stopPropagation()
                onTestProfile(prof)
              }}
              className="px-1 py-0.5 rounded-[6px] cursor-pointer hover:opacity-80 shrink-0"
              title={isEnglish ? 'Test latency' : '测试延迟'}
            >
              <QuietLatencySpan latencyMs={cand.latencyMs} testing={testing} failureLabel={failureLabel(cand.failureReason)} />
            </button>
          ) : (
            <QuietLatencySpan latencyMs={cand.latencyMs} testing={testing} failureLabel={failureLabel(cand.failureReason)} />
          )}
        </div>
      </div>
    )
  }

  const activeCtxGroup = ctxMenu ? models.find((m) => m.tag === ctxMenu.tag) : undefined

  return (
    <div className="space-y-3" style={{ opacity: isDirectMode ? 0.72 : 1 }}>
      {models.map((g) => {
        const isOpen = Boolean(query.trim()) || Boolean(expanded[g.tag])
        const isTesting = Boolean(testingGroupTags[g.tag])
        return (
          <PrismCard key={g.tag} padding="p-0" radius={24}>
            <div
              onClick={() => setExpanded((prev) => ({ ...prev, [g.tag]: !prev[g.tag] }))}
              onContextMenu={(e) => {
                if (!g.persisted) return
                e.preventDefault()
                e.stopPropagation()
                setCtxMenu({ tag: g.tag, x: e.clientX, y: e.clientY })
              }}
              className="flex items-center justify-between gap-3 px-4 py-3.5 cursor-pointer select-none"
              title={g.persisted ? (isEnglish ? 'Right-click for group actions' : '右键打开策略组菜单') : undefined}
            >
              <div className="min-w-0 flex-1">
                <div className="text-[15px] font-semibold truncate">{g.displayName}</div>
                <div className="flex items-center gap-1.5 mt-1 min-w-0">
                  <span className="h-[5.5px] w-[5.5px] rounded-full shrink-0" style={{ backgroundColor: g.dotColor }} />
                  <span className="text-[12px] truncate" style={{ color: 'var(--hb-text-muted)' }}>
                    {g.previewUnavailable ? previewWarning : g.chainText}
                  </span>
                </div>
              </div>

              <div className="flex items-center gap-1 shrink-0" onClick={(e) => e.stopPropagation()}>
                {g.dotColor === 'var(--hb-primary)' && (
                  <button
                    type="button"
                    disabled={probeBusy}
                    onClick={() => onTestGroup(g.tag)}
                    className="px-1.5 py-1 rounded-[8px] cursor-pointer hover:opacity-80"
                    title={isEnglish ? 'Test group' : '测速本组'}
                  >
                    <QuietLatencySpan
                      latencyMs={g.resolvedLatencyMs}
                      testing={isTesting}
                      failureLabel={failureLabel(g.failureReason)}
                      fallback={isCoreRunning ? '--' : ''}
                    />
                  </button>
                )}
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation()
                    setExpanded((prev) => ({ ...prev, [g.tag]: !prev[g.tag] }))
                  }}
                  className="h-6 w-6 flex items-center justify-center cursor-pointer"
                  style={{
                    color: 'var(--hb-text-muted)',
                    transform: isOpen ? 'rotate(180deg)' : 'rotate(0deg)',
                    transition: 'transform 260ms cubic-bezier(0.22, 1, 0.36, 1)'
                  }}
                >
                  <HacIcon glyph="ChevronDown" size={15} />
                </button>
              </div>
            </div>

            <CandidateFold open={isOpen}>
              <div className="px-3.5 pb-3.5 pt-0.5">
                <div className="h-px mb-3" style={{ backgroundColor: 'var(--hb-divider)' }} />
                <PrismFluidGrid minItemWidth={195} fixedCols={preferredCols} maxCols={4} gap={9}>
                  {(columns) => (
                    <PrismGridRows
                      columns={columns}
                      items={g.candidates}
                      rowKind={(row) => {
                        // Nested groups and built-ins have their own height and controls.
                        if (row.some((c) => !c.profile)) return ''
                        const hasDelay = row.some((c) => c.latencyMs >= 0 || testingProfileIds[c.profile!.id])
                        return hasDelay ? 'delay' : 'pending'
                      }}
                    >
                      {(c) => renderCandidate(g, c)}
                    </PrismGridRows>
                  )}
                </PrismFluidGrid>
              </div>
            </CandidateFold>
          </PrismCard>
        )
      })}
      {ctxMenu && activeCtxGroup?.persisted && (
        <div
          className="fixed z-50 min-w-[152px] rounded-[16px] p-1.5 shadow-xl"
          style={{
            left: Math.min(ctxMenu.x, window.innerWidth - 176),
            top: Math.min(ctxMenu.y, window.innerHeight - 140),
            backgroundColor: 'var(--hb-card)',
            border: '1px solid var(--hb-divider)'
          }}
          onClick={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            disabled={probeBusy}
            onClick={() => {
              onTestGroup(activeCtxGroup.tag)
              setCtxMenu(null)
            }}
            className="w-full flex items-center gap-2 px-3 py-2 rounded-[10px] text-[12.5px] cursor-pointer hover:bg-black/[0.05] dark:hover:bg-white/[0.07]"
          >
            <HacIcon glyph="Bolt" size={13} color="var(--hb-text-muted)" />
            <span>{isEnglish ? 'Test Latency' : '测速本组'}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              if (activeCtxGroup.persisted) onEditGroup(activeCtxGroup.persisted)
              setCtxMenu(null)
            }}
            className="w-full flex items-center gap-2 px-3 py-2 rounded-[10px] text-[12.5px] cursor-pointer hover:bg-black/[0.05] dark:hover:bg-white/[0.07]"
          >
            <HacIcon glyph="Edit" size={13} color="var(--hb-text-muted)" />
            <span>{isEnglish ? 'Edit Group' : '编辑策略组'}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              if (activeCtxGroup.persisted) onDeleteGroup(activeCtxGroup.persisted)
              setCtxMenu(null)
            }}
            className="w-full flex items-center gap-2 px-3 py-2 rounded-[10px] text-[12.5px] cursor-pointer hover:bg-black/[0.05] dark:hover:bg-white/[0.07]"
            style={{ color: 'var(--hb-red)' }}
          >
            <HacIcon glyph="Delete" size={13} color="var(--hb-red)" />
            <span>{isEnglish ? 'Delete' : '删除'}</span>
          </button>
        </div>
      )}
    </div>
  )
}

export const PolicyGroupEditorDialog: React.FC<{
  initial: PolicyGroup | null
  allPolicyGroups: PolicyGroup[]
  subscriptionGroups: ProxyGroup[]
  profiles: ProxyProfile[]
  rules?: RoutingRule[]
  stripEmojis: boolean
  isEnglish: boolean
  onClose: () => void
  onSave: (group: PolicyGroup, boundRuleIds: number[]) => Promise<boolean>
}> = ({ initial, allPolicyGroups, subscriptionGroups, profiles, rules = [], stripEmojis, isEnglish, onClose, onSave }) => {
  const [form, setForm] = useState<PolicyGroup | null>(initial)
  const [sourceMode, setSourceMode] = useState<'active' | 'subs' | 'all' | 'manual'>('active')
  const [selectedSubIds, setSelectedSubIds] = useState<number[]>([])
  const [selectedRuleIds, setSelectedRuleIds] = useState<number[]>([])
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [nodePickerOpen, setNodePickerOpen] = useState(false)
  const [rulePickerOpen, setRulePickerOpen] = useState(false)
  const [nodeFilter, setNodeFilter] = useState('')

  useEffect(() => {
    if (!initial) {
      setForm(null)
      return
    }
    const copy = structuredClone(initial)
    copy.memberRefs = (copy.memberRefs || []).map(ref => ref.replace(/^node_(\d+)$/, 'node:$1'))
    if (!copy.id && !copy.excludeRegex) {
      copy.excludeRegex = DEFAULT_INFO_EXCLUDE_REGEX
    }
    setForm(copy)
    const sids = copy.sourceGroupIds || []
    if (!copy.includeAllNodes && sids.length === 0) {
      setSourceMode('manual')
    } else if (sids.includes(-1)) {
      setSourceMode('active')
    } else if (sids.some((id) => id > 0)) {
      setSourceMode('subs')
    } else if (!copy.id) {
      setSourceMode('active')
    } else {
      setSourceMode('all')
    }
    setSelectedSubIds(sids.filter((id) => id > 0))
    const initTag = (copy.tag || '').trim()
    const primary = allPolicyGroups[0]
    const isPrimary = Boolean(initTag && primary && (primary.id === copy.id || primary.tag === initTag))
    setSelectedRuleIds(
      initTag
        ? rules
            .filter((r) => {
              const ob = (r.outbound || '').trim()
              return ob === `pg:${initTag}` || ob === initTag || (isPrimary && ob.toLowerCase() === 'proxy')
            })
            .map((r) => r.id)
        : []
    )
    setAdvancedOpen(false)
    setNodePickerOpen(false)
    setRulePickerOpen(false)
    setNodeFilter('')
  }, [initial, rules, allPolicyGroups])

  if (!form) return null

  const missing = missingPolicyNodes(form, new Set(profiles.map(p => p.id)))
  const toggleRef = (ref: string) => {
    const cur = form.memberRefs || []
    setForm({
      ...form,
      selected: cur.includes(ref) && form.selected?.replace(/^node_/, 'node:') === ref ? '' : form.selected,
      memberRefs: cur.includes(ref) ? cur.filter((x) => x !== ref) : [...cur, ref]
    })
  }
  const toggleSub = (gid: number) => {
    setSelectedSubIds((cur) => (cur.includes(gid) ? cur.filter((x) => x !== gid) : [...cur, gid]))
  }
  const otherGroups = allPolicyGroups.filter((g) => g.id !== form.id && g.tag !== form.tag)
  const nodeQuery = nodeFilter.trim().toLowerCase()
  const matchingProfiles = nodePickerOpen
    ? profiles.filter((p) => (p.protocol !== 'CUSTOM' || form.memberRefs?.includes(`node:${p.id}`)) &&
        (!nodeQuery || p.name.toLowerCase().includes(nodeQuery)))
    : []
  const pinnedNodeCount = (form.memberRefs || []).filter((r) => r.startsWith('node:')).length

  const chipStyle = (on: boolean): React.CSSProperties => ({
    backgroundColor: on ? 'rgba(var(--hb-primary-rgb), 0.14)' : 'var(--hb-block)',
    color: on ? 'var(--hb-primary)' : 'var(--hb-text-muted)',
    fontWeight: on ? 600 : 500
  })

  return (
    <>
      <PrismDialog
        open={Boolean(initial)}
        title={form.id ? (isEnglish ? 'Edit Group' : '编辑策略组') : isEnglish ? 'New Group' : '新建策略组'}
        onClose={onClose}
        widthClass="max-w-md"
      >
        <form
          className="space-y-4 max-h-[72vh] overflow-y-auto pr-0.5"
          onSubmit={async (e) => {
            e.preventDefault()
            if (!form.tag.trim()) return
            const includeAllNodes = sourceMode !== 'manual'
            const sourceGroupIds =
              sourceMode === 'active'
                ? [-1]
                : sourceMode === 'subs'
                  ? selectedSubIds.length > 0
                    ? selectedSubIds
                    : [-1]
                  : []
            const ok = await onSave(
              {
                ...form,
                tag: form.tag.trim(),
                includeAllNodes,
                sourceGroupIds,
                includeRegex: includeAllNodes ? form.includeRegex.trim() : '',
                excludeRegex: includeAllNodes ? form.excludeRegex.trim() : ''
              },
              selectedRuleIds
            )
            if (ok) onClose()
          }}
        >
          {/* 1. Name, Type & Node Source (dropdowns aligned with Node Editor) */}
          <PrismTextField
            required
            label={isEnglish ? 'Name' : '策略组名称'}
            value={form.tag}
            onChange={(tag) => setForm({ ...form, tag })}
            placeholder={isEnglish ? 'e.g. Work / Media' : '如 办公 / 流媒体'}
          />
          <div className="grid grid-cols-2 gap-2.5">
            <div className="space-y-1">
              <div className="text-[11.5px] font-medium pl-0.5" style={{ color: 'var(--hb-text-muted)' }}>
                {isEnglish ? 'Group Type' : '策略类型'}
              </div>
              <PrismSelect
                className="w-full"
                value={form.type}
                options={[
                  { value: 'selector', label: isEnglish ? 'Manual' : '手动选择' },
                  { value: 'urltest', label: isEnglish ? 'Auto (URLTest)' : '自动测速' },
                  { value: 'fallback', label: isEnglish ? 'Fallback' : '故障转移' }
                ]}
                onChange={(type) => setForm({ ...form, type })}
              />
            </div>
            <div className="space-y-1">
              <div className="text-[11.5px] font-medium pl-0.5" style={{ color: 'var(--hb-text-muted)' }}>
                {isEnglish ? 'Node Source' : '节点来源'}
              </div>
              <PrismSelect
                className="w-full"
                value={sourceMode}
                options={[
                  { value: 'active', label: isEnglish ? 'Active Sub' : '当前订阅' },
                  { value: 'subs', label: isEnglish ? 'Selected Subs' : '指定订阅' },
                  { value: 'all', label: isEnglish ? 'All Subs' : '全部订阅' },
                  { value: 'manual', label: isEnglish ? 'Manual Nodes' : '手动节点' }
                ]}
                onChange={(v) => setSourceMode(v as 'active' | 'subs' | 'all' | 'manual')}
              />
            </div>
          </div>
          {sourceMode === 'subs' && subscriptionGroups.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {subscriptionGroups.map((sg) => (
                <button
                  key={sg.id}
                  type="button"
                  onClick={() => toggleSub(sg.id)}
                  className="px-2.5 py-1 rounded-[9px] text-[11.5px] cursor-pointer"
                  style={chipStyle(selectedSubIds.includes(sg.id))}
                >
                  {sg.name}
                </button>
              ))}
            </div>
          )}
          {missing.length > 0 && (
            <div className="text-[12px] break-words">
              <p>{isEnglish ? 'Missing nodes' : '失效节点'} · {missing.join(', ')}</p>
              <button type="button" className="cursor-pointer underline" onClick={() => setForm({
                ...form,
                memberRefs: (form.memberRefs || []).filter(ref => !missing.includes(ref)),
                selected: missing.includes(form.selected) ? '' : form.selected
              })}>
                {isEnglish ? 'Remove these references' : '解除这些引用'}
              </button>
            </div>
          )}
          {/^node[:_]\d+$/.test(form.selected) && !missing.includes(form.selected) && (
            <button type="button" className="text-[12px] cursor-pointer underline"
              onClick={() => setForm({ ...form, selected: '' })}>
              {isEnglish ? 'Clear saved node selection' : '清除已记住的节点选择'}
            </button>
          )}
          {(sourceMode === 'manual' || pinnedNodeCount > 0) && (
            <button
              type="button"
              onClick={() => {
                setNodeFilter('')
                setNodePickerOpen(true)
              }}
              className="w-full flex items-center justify-between px-3.5 py-2.5 rounded-[13px] cursor-pointer text-[13px]"
              style={{ backgroundColor: 'var(--hb-block)' }}
            >
              <span>{isEnglish ? 'Select Nodes' : '已选节点'}</span>
              <span
                className="text-[12px] font-medium flex items-center gap-1"
                style={{ color: pinnedNodeCount > 0 ? 'var(--hb-primary)' : 'var(--hb-text-muted)' }}
              >
                {pinnedNodeCount > 0 ? pinnedNodeCount : isEnglish ? 'None' : '未选'}
                <HacIcon glyph="ChevronRight" size={13} color="var(--hb-text-faint)" />
              </span>
            </button>
          )}

          {rules.length > 0 && (
            <button
              type="button"
              onClick={() => setRulePickerOpen(true)}
              className="w-full flex items-center justify-between px-3.5 py-2.5 rounded-[13px] cursor-pointer text-[13px]"
              style={{ backgroundColor: 'var(--hb-block)' }}
            >
              <span>{isEnglish ? 'Bound Rules' : '关联路由规则'}</span>
              <span
                className="text-[12px] font-medium flex items-center gap-1"
                style={{ color: selectedRuleIds.length > 0 ? 'var(--hb-primary)' : 'var(--hb-text-muted)' }}
              >
                {selectedRuleIds.length > 0
                  ? isEnglish
                    ? `${selectedRuleIds.length} rules`
                    : `${selectedRuleIds.length} 条`
                  : isEnglish
                    ? 'None'
                    : '未绑定'}
                <HacIcon glyph="ChevronRight" size={13} color="var(--hb-text-faint)" />
              </span>
            </button>
          )}

          {/* 3. Built-in & Nested Groups */}
          <div className="space-y-2">
            <div className="text-[12px] font-medium pl-0.5" style={{ color: 'var(--hb-text-muted)' }}>
              {isEnglish ? 'Include Outbounds' : '附加出站'}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {[
                { ref: 'direct', label: isEnglish ? 'Direct' : '直连' },
                { ref: 'block', label: isEnglish ? 'Reject' : '拦截' },
                ...otherGroups.map((g) => ({ ref: `pg:${g.tag}`, label: stripLeadingGroupEmoji(g.tag, stripEmojis) }))
              ].map((it) => (
                <button
                  key={it.ref}
                  type="button"
                  onClick={() => toggleRef(it.ref)}
                  className="px-2.5 py-1 rounded-[9px] text-[11.5px] cursor-pointer"
                  style={chipStyle((form.memberRefs || []).includes(it.ref))}
                >
                  {it.label}
                </button>
              ))}
            </div>
          </div>

          {/* 4. Collapsible Advanced */}
          <div className="rounded-[14px] overflow-hidden" style={{ backgroundColor: 'var(--hb-block)' }}>
            <button
              type="button"
              onClick={() => setAdvancedOpen((v) => !v)}
              className="w-full flex items-center justify-between px-3.5 py-2.5 text-[12.5px] font-medium cursor-pointer"
              style={{ color: 'var(--hb-text-muted)' }}
            >
              <span>{isEnglish ? 'Advanced' : '高级选项'}</span>
              <HacIcon
                glyph="ChevronDown"
                size={13}
                color="var(--hb-text-muted)"
                style={{
                  transform: advancedOpen ? 'rotate(180deg)' : 'rotate(0deg)',
                  transition: 'transform 160ms ease'
                }}
              />
            </button>
            {advancedOpen && (
              <div className="px-3.5 pb-3.5 space-y-2.5">
                {sourceMode !== 'manual' && (
                  <>
                    <div className="flex items-center justify-between py-1">
                      <span className="text-[12.5px]">{isEnglish ? 'Hide info nodes' : '过滤信息节点'}</span>
                      <PrismSwitch
                        checked={form.excludeRegex === DEFAULT_INFO_EXCLUDE_REGEX}
                        onChange={(checked) =>
                          setForm({ ...form, excludeRegex: checked ? DEFAULT_INFO_EXCLUDE_REGEX : '' })
                        }
                      />
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                      <PrismTextField
                        label={isEnglish ? 'Include Regex' : '包含正则'}
                        mono
                        value={form.includeRegex}
                        onChange={(includeRegex) => setForm({ ...form, includeRegex })}
                        placeholder="(?i)HK|US|JP"
                      />
                      <PrismTextField
                        label={isEnglish ? 'Exclude Regex' : '排除正则'}
                        mono
                        value={form.excludeRegex}
                        onChange={(excludeRegex) => setForm({ ...form, excludeRegex })}
                        placeholder="(?i)expire|traffic"
                      />
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setNodeFilter('')
                        setNodePickerOpen(true)
                      }}
                      className="w-full flex items-center justify-between py-1 text-[12.5px] cursor-pointer"
                    >
                      <span>{isEnglish ? 'Pinned Nodes' : '额外固定节点'}</span>
                      <span style={{ color: pinnedNodeCount > 0 ? 'var(--hb-primary)' : 'var(--hb-text-muted)' }}>
                        {pinnedNodeCount} ▸
                      </span>
                    </button>
                  </>
                )}

                {(form.type === 'urltest' || form.type === 'fallback') && (
                  <div className="grid grid-cols-3 gap-2">
                    <PrismTextField
                      label={isEnglish ? 'Interval (s)' : '周期(s)'}
                      mono
                      type="number"
                      value={String(form.intervalSec || 600)}
                      onChange={(v) => setForm({ ...form, intervalSec: Math.max(30, Number(v) || 600) })}
                    />
                    {form.type === 'urltest' && (
                      <PrismTextField
                        label={isEnglish ? 'Tol (ms)' : '容差(ms)'}
                        mono
                        type="number"
                        value={String(form.toleranceMs || 50)}
                        onChange={(v) => setForm({ ...form, toleranceMs: Math.max(0, Number(v) || 50) })}
                      />
                    )}
                    <PrismTextField
                      label={isEnglish ? 'Idle (s)' : '空闲(s)'}
                      mono
                      type="number"
                      value={String(form.idleTimeoutSec || 1800)}
                      onChange={(v) => setForm({ ...form, idleTimeoutSec: Math.max(60, Number(v) || 1800) })}
                    />
                  </div>
                )}

                <div className="flex items-center justify-between py-1">
                  <span className="text-[12.5px]">
                    {isEnglish ? 'Interrupt old connections' : '切换断开旧连接'}
                  </span>
                  <PrismSwitch
                    checked={form.interruptExistConnections}
                    onChange={(interruptExistConnections) => setForm({ ...form, interruptExistConnections })}
                  />
                </div>
              </div>
            )}
          </div>

          <div className="flex justify-end gap-2 pt-1">
            <PrismPillButton variant="ghost" onClick={onClose}>
              {isEnglish ? 'Cancel' : '取消'}
            </PrismPillButton>
            <PrismPillButton type="submit" variant="primary">
              {isEnglish ? 'Save' : '保存'}
            </PrismPillButton>
          </div>
        </form>
      </PrismDialog>

      <PrismDialog
        open={rulePickerOpen}
        title={isEnglish ? 'Bound Rules' : '关联路由规则'}
        onClose={() => setRulePickerOpen(false)}
        widthClass="max-w-md"
      >
        <div className="max-h-72 overflow-y-auto space-y-1.5 pr-0.5">
          {(() => {
            const primary = allPolicyGroups[0]
            const isPrimary = Boolean(form.tag?.trim() && primary && (primary.id === form.id || primary.tag === form.tag.trim()))
            return (
              <>
                {isPrimary && (
                  <div className="text-[11.5px] px-1 pb-1" style={{ color: 'var(--hb-text-muted)' }}>
                    {isEnglish
                      ? 'Primary group handles all default Proxy rules and unmatched fallback traffic.'
                      : '主策略组默认承接所有「代理 (proxy)」规则及未命中规则的兜底流量。'}
                  </div>
                )}
                {rules.map((r) => {
                  const on = selectedRuleIds.includes(r.id)
                  const isDefaultProxy = isPrimary && (r.outbound || '').trim().toLowerCase() === 'proxy'
                  return (
                    <button
                      key={r.id}
                      type="button"
                      onClick={() =>
                        setSelectedRuleIds((cur) => (cur.includes(r.id) ? cur.filter((id) => id !== r.id) : [...cur, r.id]))
                      }
                      className="w-full px-3 py-2 rounded-[12px] flex items-center justify-between gap-2 text-left cursor-pointer text-[13px]"
                      style={{
                        backgroundColor: on ? 'rgba(var(--hb-primary-rgb), 0.14)' : 'var(--hb-block)',
                        color: on ? 'var(--hb-primary)' : 'var(--hb-text)'
                      }}
                    >
                      <span className="truncate">
                        {r.name}
                        {isDefaultProxy && (
                          <span className="ml-1.5 text-[11px] opacity-75">
                            ({isEnglish ? 'Default' : '默认代理'})
                          </span>
                        )}
                      </span>
                      {on && <HacIcon glyph="Check" size={14} color="var(--hb-primary)" />}
                    </button>
                  )
                })}
              </>
            )
          })()}
        </div>
      </PrismDialog>

      <PrismDialog
        open={nodePickerOpen}
        title={isEnglish ? 'Select Nodes' : '选择节点'}
        onClose={() => setNodePickerOpen(false)}
        widthClass="max-w-md"
      >
        <div className="space-y-3">
          <PrismTextField
            value={nodeFilter}
            onChange={setNodeFilter}
            placeholder={isEnglish ? 'Search' : '搜索'}
          />
          <div className="max-h-72 overflow-y-auto space-y-1.5 pr-0.5">
            {matchingProfiles.map((p) => {
              const ref = `node:${p.id}`
              const on = (form.memberRefs || []).includes(ref)
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => toggleRef(ref)}
                  className="w-full px-3 py-2 rounded-[12px] flex items-center justify-between gap-2 text-left cursor-pointer text-[13px]"
                  style={{
                    backgroundColor: on ? 'rgba(var(--hb-primary-rgb), 0.14)' : 'var(--hb-block)',
                    color: on ? 'var(--hb-primary)' : 'var(--hb-text)'
                  }}
                >
                  <span className="truncate">
                    {p.protocol === 'CHAIN' ? '[CHAIN] ' : ''}
                    {stripLeadingGroupEmoji(p.name, stripEmojis)}
                  </span>
                  {on && <HacIcon glyph="Check" size={14} color="var(--hb-primary)" />}
                </button>
              )
            })}
          </div>
        </div>
      </PrismDialog>
    </>
  )
}
