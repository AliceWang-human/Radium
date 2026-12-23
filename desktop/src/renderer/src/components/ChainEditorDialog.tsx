import React, { useMemo, useState } from 'react'
import { stripLeadingGroupEmoji } from '@/components/PolicyGroupsPanel'
import { HacIcon } from '@/prism/HacIcon'
import {
  LatencyBadge,
  PrismDialog,
  PrismPillButton,
  PrismTextField,
  ProtocolBadge,
  TinyTagPill
} from '@/prism/PrismKit'
import type { PolicyGroup, ProxyGroup, ProxyProfile } from '@shared/types'

interface ChainEditorDialogProps {
  open: boolean
  initial: ProxyProfile | null
  groupId: number
  policyGroupsEnabled: boolean
  subscriptionGroups: ProxyGroup[]
  allProfiles: ProxyProfile[]
  policyGroups: PolicyGroup[]
  stripEmojis: boolean
  isEnglish: boolean
  onClose: () => void
  onSave: (profile: ProxyProfile) => Promise<boolean>
}

export const ChainEditorDialog: React.FC<ChainEditorDialogProps> = ({
  open,
  initial,
  groupId,
  policyGroupsEnabled,
  subscriptionGroups,
  allProfiles,
  policyGroups,
  stripEmojis,
  isEnglish,
  onClose,
  onSave
}) => {
  const initSlots = (): string[] => {
    const cleaned = (initial?.config?.chainHops || []).map((h) => h.trim()).filter(Boolean)
    if (cleaned.length >= 2) return cleaned
    if (cleaned.length === 1) return [cleaned[0], '']
    return ['', '']
  }

  const [name, setName] = useState(initial?.name || '')
  const [slots, setSlots] = useState<string[]>(initSlots)
  const [pickingIdx, setPickingIdx] = useState<number>(-1)
  const [insertingRelay, setInsertingRelay] = useState(false)
  const [search, setSearch] = useState('')
  const [scope, setScope] = useState('all')
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const saveInFlight = React.useRef(false)
  const closeEditor = () => { if (!saveInFlight.current) onClose() }

  const profileById = useMemo(() => new Map(allProfiles.map((p) => [p.id, p])), [allProfiles])
  const selectableNodes = useMemo(
    () => allProfiles.filter((p) => p.id !== (initial?.id || 0) && p.protocol !== 'CUSTOM'),
    [allProfiles, initial?.id]
  )
  const defaultScope = useMemo(() => {
    const targetGid = initial?.groupId || groupId
    if (targetGid > 0 && selectableNodes.some((n) => n.groupId === targetGid)) {
      return `sub:${targetGid}`
    }
    return 'all'
  }, [initial?.groupId, groupId, selectableNodes])

  React.useEffect(() => {
    if (!open) return
    setName(initial?.name || '')
    setSlots(initSlots())
    setPickingIdx(-1)
    setInsertingRelay(false)
    setSearch('')
    setScope(defaultScope)
    setError(null)
  }, [open, initial])

  const isMissingNodeRef = (ref: string): boolean => {
    const t = ref.trim()
    if (!t.startsWith('node:')) return false
    return !profileById.has(Number(t.slice(5)))
  }

  const labelForRef = (ref: string): string => {
    const t = ref.trim()
    if (t.startsWith('node:')) {
      const p = profileById.get(Number(t.slice(5)))
      return p ? stripLeadingGroupEmoji(p.name, stripEmojis) : isEnglish ? 'Missing node' : '节点已失效（点击重选）'
    }
    if (t.startsWith('pg:')) {
      return stripLeadingGroupEmoji(t.slice(3), stripEmojis)
    }
    return t
  }

  const filledHops = slots.map((s) => s.trim()).filter(Boolean)
  const ready = filledHops.length >= 2 && !filledHops.some(isMissingNodeRef)

  const openSlotPicker = (idx: number) => {
    setSearch('')
    setScope(defaultScope)
    setInsertingRelay(false)
    setPickingIdx(idx)
  }

  const openRelayInsert = () => {
    setSearch('')
    setScope(defaultScope)
    setPickingIdx(-1)
    setInsertingRelay(true)
  }

  const closePicker = () => {
    setPickingIdx(-1)
    setInsertingRelay(false)
  }

  const commitPick = (ref: string) => {
    if (insertingRelay) {
      const insertAt = Math.max(1, slots.length - 1)
      const next = [...slots]
      next.splice(insertAt, 0, ref)
      setSlots(next)
    } else if (pickingIdx >= 0) {
      setSlots(slots.map((v, i) => (i === pickingIdx ? ref : v)))
    }
    setError(null)
    closePicker()
  }

  const handleSave = async () => {
    if (saveInFlight.current) return
    if (filledHops.length < 2) {
      setError(isEnglish ? 'Select at least 2 hops' : '请至少选择 2 跳节点')
      return
    }
    const finalName =
      name.trim() || `${labelForRef(filledHops[0])} → ${labelForRef(filledHops[filledHops.length - 1])}`
    saveInFlight.current = true
    setSaving(true)
    setError(null)
    try {
      const payload: ProxyProfile = {
        id: initial?.id || 0,
        groupId: initial?.groupId || groupId,
        name: finalName,
        protocol: 'CHAIN',
        config: {
          ...(initial?.config || {
            protocol: 'CHAIN',
            server: '',
            serverPort: 0
          }),
          protocol: 'CHAIN',
          server: '',
          serverPort: 0,
          chainHops: filledHops,
          detourRef: ''
        },
        latencyMs: initial?.latencyMs ?? -1,
        txBytes: initial?.txBytes ?? 0,
        rxBytes: initial?.rxBytes ?? 0,
        orderIndex: initial?.orderIndex ?? 0,
        createdAt: initial?.createdAt ?? 0
      }
      if (await onSave(payload)) onClose()
      else setError(isEnglish ? 'Could not save the chain. Please retry.' : '保存链式代理失败，请重试。')
    } catch (err) {
      setError((err as Error).message)
    } finally {
      saveInFlight.current = false
      setSaving(false)
    }
  }

  const moveSlot = (idx: number, delta: number) => {
    const target = idx + delta
    if (target < 0 || target >= slots.length) return
    const next = [...slots]
    ;[next[idx], next[target]] = [next[target], next[idx]]
    setSlots(next)
    setError(null)
  }

  const removeSlot = (idx: number) => {
    if (slots.length > 2) {
      setSlots(slots.filter((_, i) => i !== idx))
    } else {
      setSlots(slots.map((v, i) => (i === idx ? '' : v)))
    }
    setError(null)
  }

  const pickerOpen = insertingRelay || pickingIdx >= 0
  // Hide policy groups completely in Nodes mode (!policyGroupsEnabled).
  const allowGroup = !insertingRelay && pickingIdx === 0 && policyGroupsEnabled && policyGroups.length > 0
  const effectiveScope = !allowGroup && scope === 'groups' ? 'all' : scope
  const q = search.trim().toLowerCase()
  const subFilterId = effectiveScope.startsWith('sub:') ? Number(effectiveScope.slice(4)) : null
  const matchedGroups =
    pickerOpen && allowGroup && (effectiveScope === 'all' || effectiveScope === 'groups')
      ? policyGroups.filter((g) => !q || g.tag.toLowerCase().includes(q))
      : []
  const matchedNodes =
    pickerOpen && effectiveScope !== 'groups'
      ? selectableNodes.filter(
          (n) =>
            (subFilterId === null || n.groupId === subFilterId) &&
            (!q || n.name.toLowerCase().includes(q) || (n.config.server || '').toLowerCase().includes(q))
        )
      : []

  const stemStyle = (active: boolean) => ({
    backgroundColor: active ? 'rgba(var(--hb-primary-rgb), 0.45)' : 'var(--hb-divider)'
  })

  return (
    <>
      <PrismDialog
        open={open}
        title={isEnglish ? 'Chain Proxy' : '链式代理'}
        onClose={closeEditor}
        widthClass="max-w-md"
      >
        <div className="space-y-4" aria-busy={saving} inert={saving}>
          <PrismTextField
            value={name}
            onChange={(val) => {
              setName(val)
              setError(null)
            }}
            placeholder={isEnglish ? 'Auto-named from entry → exit' : '留空按 入口 → 出口 命名'}
          />

          {error && (
            <div
              className="px-3 py-2 rounded-[12px] text-[12px]"
              style={{
                backgroundColor: 'rgba(255, 59, 48, 0.12)',
                color: '#ff453a'
              }}
            >
              {error}
            </div>
          )}

          {/* Continuous edge-to-edge vertical chain axis (center = 26px: px-3 12px + w-7/2 14px) */}
          <div className="py-1">
            {/* Local start anchor (stem flush from ring bottom) */}
            <div className="flex items-start h-8">
              <div className="w-[52px] flex flex-col items-center shrink-0 h-full">
                <span
                  className="h-2.5 w-2.5 rounded-full shrink-0 mt-1"
                  style={{
                    border: `2px solid ${slots[0] ? 'var(--hb-primary)' : 'var(--hb-text-faint)'}`
                  }}
                />
                <div className="w-[2px] flex-1" style={stemStyle(Boolean(slots[0]))} />
              </div>
              <span
                className="text-[12px] font-medium leading-[18px]"
                style={{ color: slots[0] ? 'var(--hb-primary)' : 'var(--hb-text-muted)' }}
              >
                {isEnglish ? 'Local' : '本机'}
              </span>
            </div>

            {slots.map((ref, idx) => {
              const isFirst = idx === 0
              const isLast = idx === slots.length - 1
              const isFilled = Boolean(ref.trim())
              const isGroup = ref.startsWith('pg:')
              const prof = ref.startsWith('node:') ? profileById.get(Number(ref.slice(5))) : undefined
              const roleLabel = isFirst
                ? isEnglish
                  ? 'Entry'
                  : '入口'
                : isLast
                  ? isEnglish
                    ? 'Exit'
                    : '出口'
                  : isEnglish
                    ? 'Relay'
                    : '中继'
              const placeholderLabel = isFirst
                ? isEnglish
                  ? 'Select entry'
                  : '选择入口'
                : isLast
                  ? isEnglish
                    ? 'Select exit'
                    : '选择出口'
                  : isEnglish
                    ? 'Select relay'
                    : '选择中继'
              const nextFilled = Boolean(slots[idx + 1]?.trim())
              const canRemove = slots.length > 2 || isFilled

              return (
                <React.Fragment key={idx}>
                  <div
                    onClick={() => openSlotPicker(idx)}
                    className="rounded-[18px] px-3 py-2.5 flex items-center gap-2.5 cursor-pointer transition-transform active:scale-[0.985]"
                    style={{ backgroundColor: 'var(--hb-block)' }}
                  >
                    <div
                      className="h-7 w-7 rounded-full flex items-center justify-center shrink-0 hb-mono text-[12px] font-bold"
                      style={{
                        backgroundColor:
                          isFilled && isLast
                            ? 'var(--hb-primary)'
                            : isFilled
                              ? 'rgba(var(--hb-primary-rgb), 0.14)'
                              : 'var(--hb-card)',
                        color:
                          isFilled && isLast
                            ? '#fff'
                            : isFilled
                              ? 'var(--hb-primary)'
                              : 'var(--hb-text-muted)'
                      }}
                    >
                      {idx + 1}
                    </div>

                    <div className="min-w-0 flex-1">
                      <div
                        className="text-[13.5px] truncate"
                        style={{
                          fontWeight: isFilled ? 600 : 500,
                          color: isFilled ? 'var(--hb-text)' : 'var(--hb-text-muted)'
                        }}
                      >
                        {isFilled ? labelForRef(ref) : placeholderLabel}
                      </div>
                      <div className="flex items-center gap-1.5 mt-1">
                        <TinyTagPill
                          text={roleLabel}
                          accentColor={isFilled && isLast ? 'var(--hb-primary)' : undefined}
                        />
                        {isGroup && <TinyTagPill text={isEnglish ? 'GROUP' : '策略组'} />}
                        {prof &&
                          (prof.protocol === 'CHAIN' ? (
                            <TinyTagPill text="CHAIN" />
                          ) : (
                            <ProtocolBadge protocol={prof.protocol} />
                          ))}
                        {prof && prof.latencyMs > 0 && (
                          <span className="text-[11px] hb-mono" style={{ color: 'var(--hb-text-muted)' }}>
                            {prof.latencyMs}ms
                          </span>
                        )}
                      </div>
                    </div>

                    <div
                      className="flex items-center gap-0.5 shrink-0"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {!isFilled ? (
                        <button
                          type="button"
                          onClick={() => openSlotPicker(idx)}
                          className="h-7 w-7 rounded-full flex items-center justify-center cursor-pointer"
                          style={{ backgroundColor: 'var(--hb-card)' }}
                        >
                          <HacIcon glyph="Add" size={14} color="var(--hb-primary)" />
                        </button>
                      ) : (
                        <>
                          {idx > 0 && (
                            <button
                              type="button"
                              onClick={() => moveSlot(idx, -1)}
                              className="h-7 w-7 rounded-full flex items-center justify-center cursor-pointer hover:opacity-75"
                            >
                              <HacIcon glyph="ArrowUp" size={13} color="var(--hb-text-muted)" />
                            </button>
                          )}
                          {idx < slots.length - 1 && (
                            <button
                              type="button"
                              onClick={() => moveSlot(idx, 1)}
                              className="h-7 w-7 rounded-full flex items-center justify-center cursor-pointer hover:opacity-75"
                            >
                              <HacIcon glyph="ArrowDown" size={13} color="var(--hb-text-muted)" />
                            </button>
                          )}
                        </>
                      )}
                      {canRemove && (
                        <button
                          type="button"
                          onClick={() => removeSlot(idx)}
                          className="h-7 w-7 rounded-full flex items-center justify-center cursor-pointer hover:opacity-75"
                        >
                          <HacIcon glyph="Close" size={13} color="var(--hb-text-muted)" />
                        </button>
                      )}
                    </div>
                  </div>

                  {!isLast &&
                    (idx === slots.length - 2 ? (
                      /* Inline relay insertion button centered RIGHT ON the vertical track before Exit */
                      <button
                        type="button"
                        onClick={openRelayInsert}
                        className="w-full h-11 flex items-center cursor-pointer hover:opacity-80 transition-opacity"
                      >
                        <div className="w-[52px] h-full relative flex items-center justify-center shrink-0">
                          <div className="w-[2px] h-full" style={stemStyle(isFilled && nextFilled)} />
                          <span
                            className="absolute h-5 w-5 rounded-full flex items-center justify-center"
                            style={{ backgroundColor: 'var(--hb-block)', boxShadow: '0 0 0 2px var(--hb-card)' }}
                          >
                            <HacIcon glyph="Add" size={10} color="var(--hb-text-muted)" />
                          </span>
                        </div>
                        <span className="text-[12px]" style={{ color: 'var(--hb-text-muted)' }}>
                          {isEnglish ? 'Add relay' : '添加中继'}
                        </span>
                      </button>
                    ) : (
                      <div className="w-[52px] flex justify-center">
                        <div className="w-[2px] h-5" style={stemStyle(isFilled && nextFilled)} />
                      </div>
                    ))}
                </React.Fragment>
              )
            })}

            {/* Internet terminal anchor (stem flush into dot top) */}
            <div className="flex items-end h-8">
              <div className="w-[52px] flex flex-col items-center shrink-0 h-full">
                <div className="w-[2px] flex-1" style={stemStyle(ready)} />
                <span
                  className="h-2.5 w-2.5 rounded-full shrink-0 mb-1"
                  style={{ backgroundColor: ready ? 'var(--hb-primary)' : 'var(--hb-text-faint)' }}
                />
              </div>
              <span
                className="text-[12px] font-medium leading-[18px]"
                style={{ color: ready ? 'var(--hb-primary)' : 'var(--hb-text-muted)' }}
              >
                {isEnglish ? 'Internet' : '目标网络'}
              </span>
            </div>
          </div>

          <div className="flex items-center justify-end gap-2 pt-1">
            <PrismPillButton variant="ghost" disabled={saving} onClick={closeEditor}>
              {isEnglish ? 'Cancel' : '取消'}
            </PrismPillButton>
            <PrismPillButton variant="primary" disabled={!ready || saving} onClick={() => void handleSave()}>
              {isEnglish ? 'Save' : '保存'}
            </PrismPillButton>
          </div>
        </div>
      </PrismDialog>

      {/* Clean single-tap hop picker (zero bottom buttons) */}
      <PrismDialog
        open={pickerOpen}
        title={
          insertingRelay
            ? isEnglish
              ? 'Add Relay'
              : '添加中继'
            : pickingIdx === 0
              ? isEnglish
                ? 'Entry'
                : '选择入口'
              : pickingIdx === slots.length - 1
                ? isEnglish
                  ? 'Exit'
                  : '选择出口'
                : isEnglish
                  ? 'Relay'
                  : '选择中继'
        }
        onClose={closePicker}
        widthClass="max-w-md"
      >
        <div className="space-y-3">
          <PrismTextField
            value={search}
            onChange={setSearch}
            placeholder={isEnglish ? 'Search' : '搜索'}
          />
          {(subscriptionGroups.length > 1 || allowGroup) && (
            <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5">
              {[
                ...subscriptionGroups.map((sg) => ({ key: `sub:${sg.id}`, label: sg.name })),
                ...(allowGroup ? [{ key: 'groups', label: isEnglish ? 'Groups' : '策略组' }] : []),
                { key: 'all', label: isEnglish ? 'All' : '全部' }
              ].map((chip) => {
                const active = effectiveScope === chip.key
                return (
                  <button
                    key={chip.key}
                    type="button"
                    onClick={() => setScope(chip.key)}
                    className="px-2.5 py-1 rounded-[9px] text-[11.5px] shrink-0 cursor-pointer font-medium"
                    style={{
                      backgroundColor: active ? 'rgba(var(--hb-primary-rgb), 0.16)' : 'var(--hb-block)',
                      color: active ? 'var(--hb-primary)' : 'var(--hb-text-muted)'
                    }}
                  >
                    {chip.label}
                  </button>
                )
              })}
            </div>
          )}
          <div className="max-h-72 overflow-y-auto space-y-1.5 pr-0.5">
            {matchedGroups.map((pg) => {
              const ref = `pg:${pg.tag}`
              const active = !insertingRelay && slots[pickingIdx] === ref
              return (
                <button
                  key={ref}
                  type="button"
                  onClick={() => commitPick(ref)}
                  className="w-full px-3 py-2 rounded-[12px] flex items-center justify-between gap-2 text-left cursor-pointer"
                  style={{
                    backgroundColor: active ? 'rgba(var(--hb-primary-rgb), 0.14)' : 'var(--hb-block)'
                  }}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <TinyTagPill text={isEnglish ? 'GROUP' : '策略组'} accentColor="var(--hb-primary)" />
                    <span className="text-[13px] truncate" style={{ color: active ? 'var(--hb-primary)' : 'var(--hb-text)' }}>
                      {stripLeadingGroupEmoji(pg.tag, stripEmojis)}
                    </span>
                  </div>
                </button>
              )
            })}
            {matchedNodes.map((node) => {
              const ref = `node:${node.id}`
              const active = !insertingRelay && slots[pickingIdx] === ref
              return (
                <button
                  key={ref}
                  type="button"
                  onClick={() => commitPick(ref)}
                  className="w-full px-3 py-2 rounded-[12px] flex items-center justify-between gap-2 text-left cursor-pointer"
                  style={{
                    backgroundColor: active ? 'rgba(var(--hb-primary-rgb), 0.14)' : 'var(--hb-block)'
                  }}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    {node.protocol === 'CHAIN' ? (
                      <TinyTagPill text="CHAIN" accentColor="var(--hb-primary)" />
                    ) : (
                      <ProtocolBadge protocol={node.protocol} />
                    )}
                    <span className="text-[13px] truncate" style={{ color: active ? 'var(--hb-primary)' : 'var(--hb-text)' }}>
                      {stripLeadingGroupEmoji(node.name, stripEmojis)}
                    </span>
                  </div>
                  {node.latencyMs > 0 && <LatencyBadge latencyMs={node.latencyMs} testing={false} timeoutLabel="--" />}
                </button>
              )
            })}
          </div>
        </div>
      </PrismDialog>
    </>
  )
}
