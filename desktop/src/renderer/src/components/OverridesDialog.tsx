import { resolvedLanguage } from '@/i18n/locale'
import { ConfigDisclosure, SecretField } from '@/components/SensitiveContent'
import React, { useEffect, useMemo, useRef, useState } from 'react'
import { PrismDialog, PrismPillButton, PrismSelect, PrismSwitch, PrismTextField } from '@/prism/PrismKit'
import { validDnsAddress } from '@/utils/configInputs'
import { HacIcon } from '@/prism/HacIcon'
import { useAppStore } from '@/store/useAppStore'
import type { GroupNodeAppend, OverrideConfig } from '@shared/types'
import { stripLeadingGroupEmoji } from './PolicyGroupsPanel'

function parseOverrideJson(raw?: string): OverrideConfig {
  if (!raw || !raw.trim()) return { enabled: false }
  try {
    const obj = JSON.parse(raw) as OverrideConfig
    return {
      enabled: Boolean(obj.enabled),
      prependRules: Array.isArray(obj.prependRules) ? obj.prependRules : [],
      appendRules: Array.isArray(obj.appendRules) ? obj.appendRules : [],
      hosts: obj.hosts && typeof obj.hosts === 'object' ? obj.hosts : {},
      directDns: obj.directDns || '',
      remoteDns: obj.remoteDns || '',
      appendNodeGroups: Array.isArray(obj.appendNodeGroups) ? obj.appendNodeGroups : [],
      jsonMergePatch: obj.jsonMergePatch || ''
    }
  } catch {
    return { enabled: false }
  }
}

const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/
function looksLikeIp(token: string): boolean {
  const t = token.trim()
  if (IPV4_RE.test(t)) return t.split('.').every((n) => Number(n) >= 0 && Number(n) <= 255)
  return t.includes(':') && /^[0-9a-fA-F:.]+$/.test(t)
}

function hostsToText(hosts?: Record<string, string[]>): string {
  if (!hosts) return ''
  return Object.entries(hosts)
    .filter(([k, v]) => k && Array.isArray(v) && v.length > 0)
    .map(([k, v]) => `${k} ${v.join(' ')}`)
    .join('\n')
}

/**
 * Supports all three standard Hosts line styles uniformly with Android & core-shared:
 *   - `domain = ip1, ip2`
 *   - `domain ip1 ip2`
 *   - `ip domain1 domain2`
 */
function textToHosts(raw: string): Record<string, string[]> {
  const out: Record<string, string[]> = {}
  const add = (host: string, ips: string[]) => {
    if (!host || ips.length === 0) return
    const cur = out[host] || []
    for (const ip of ips) {
      if (!cur.includes(ip)) cur.push(ip)
    }
    out[host] = cur
  }
  for (const rawLine of raw.split('\n')) {
    const s = rawLine.split('#')[0].trim()
    if (!s) continue
    const eq = s.indexOf('=')
    if (eq > 0) {
      const host = s.slice(0, eq).trim()
      const ips = s
        .slice(eq + 1)
        .split(/[,\s]+/)
        .map((x) => x.trim())
        .filter(looksLikeIp)
      add(host, ips)
      continue
    }
    const parts = s.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean)
    if (parts.length < 2) continue
    if (looksLikeIp(parts[0])) {
      const ip = parts[0]
      for (const h of parts.slice(1)) {
        if (!looksLikeIp(h)) add(h, [ip])
      }
    } else {
      add(parts[0], parts.slice(1).filter(looksLikeIp))
    }
  }
  return out
}

function splitLines(raw: string): string[] {
  return raw
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'))
}

type SectionKey = null | 'inject' | 'prepend' | 'append' | 'hosts' | 'dns' | 'patch'

export const OverridesDialog: React.FC<{ open: boolean; onClose: () => void }> = ({ open, onClose }) => {
  const settings = useAppStore((s) => s.settings)
  const profiles = useAppStore((s) => s.profiles)
  const policyGroups = useAppStore((s) => s.policyGroups)
  const updateSettings = useAppStore((s) => s.updateSettings)
  const toast = useAppStore((s) => s.toast)

  const isEn = resolvedLanguage(settings?.language) === 'EN'
  const stripEmojis = settings?.stripGroupEmojis !== false
  const showNodeInject = Boolean(settings?.policyGroupsEnabled)

  const [enabled, setEnabled] = useState(false)
  const [prependText, setPrependText] = useState('')
  const [appendText, setAppendText] = useState('')
  const [hostsText, setHostsText] = useState('')
  const [directDns, setDirectDns] = useState('')
  const [remoteDns, setRemoteDns] = useState('')
  const [appendNodes, setAppendNodes] = useState<GroupNodeAppend[]>([])
  const [jsonPatch, setJsonPatch] = useState('')
  const [section, setSection] = useState<SectionKey>(null)
  const [pickGroupTag, setPickGroupTag] = useState('*')
  const [pickNodeId, setPickNodeId] = useState('')
  const [saving, setSaving] = useState(false)
  // Keep the portal mounted throughout a Mac save, including any reconnect
  // and rollback. A failed save must leave the same draft available to retry.
  const savingOnMac = (window.hacbox.isMacLab || window.hacbox.macEdition !== undefined) && saving
  const [previewing, setPreviewing] = useState(false)
  const [previewState, setPreviewState] = useState<{
    open: boolean
    valid: boolean
    error: string
    warnings: string[]
    configJson: string
  } | null>(null)
  const initializedForOpenRef = useRef(false)

  // Initialize form state once when the dialog opens (never overwrite an active user draft
  // when a failed save reverts store settings or a background snapshot refreshes).
  useEffect(() => {
    if (!open) {
      initializedForOpenRef.current = false
      return
    }
    if (!settings || initializedForOpenRef.current) return
    initializedForOpenRef.current = true
    const parsed = parseOverrideJson(settings.overrideJson)
    setEnabled(parsed.enabled)
    setPrependText((parsed.prependRules || []).join('\n'))
    setAppendText((parsed.appendRules || []).join('\n'))
    setHostsText(hostsToText(parsed.hosts))
    setDirectDns(parsed.directDns || '')
    setRemoteDns(parsed.remoteDns || '')
    setAppendNodes(parsed.appendNodeGroups || [])
    setJsonPatch(parsed.jsonMergePatch || '')
    setSection(null)
    setPickGroupTag('*')
    setPickNodeId('')
    setPreviewState(null)
  }, [open, settings])

  const selectableProfiles = useMemo(
    () => profiles.filter((p) => p.protocol !== 'CUSTOM'),
    [profiles]
  )
  const profileMap = useMemo(() => new Map(profiles.map((p) => [p.id, p])), [profiles])
  const uniqueGroupTags = useMemo(() => {
    const set = new Set<string>()
    for (const g of policyGroups) {
      if (!g.hidden && g.tag && (g.type || 'selector').toLowerCase() === 'selector') set.add(g.tag)
    }
    return Array.from(set)
  }, [policyGroups])

  const buildPayload = (): OverrideConfig => {
    const prependRules = splitLines(prependText)
    const appendRules = splitLines(appendText)
    const hosts = textToHosts(hostsText)
    return {
      enabled,
      ...(prependRules.length > 0 ? { prependRules } : {}),
      ...(appendRules.length > 0 ? { appendRules } : {}),
      ...(Object.keys(hosts).length > 0 ? { hosts } : {}),
      ...(directDns.trim() ? { directDns: directDns.trim() } : {}),
      ...(remoteDns.trim() ? { remoteDns: remoteDns.trim() } : {}),
      ...(appendNodes.length > 0 ? { appendNodeGroups: appendNodes } : {}),
      ...(jsonPatch.trim() ? { jsonMergePatch: jsonPatch.trim() } : {})
    }
  }

  const handleAddAppendedNode = () => {
    const pid = Number(pickNodeId)
    if (!pid) return
    const ref = `node:${pid}`
    setAppendNodes((cur) => {
      const idx = cur.findIndex((x) => x.targetGroupTag === pickGroupTag)
      if (idx >= 0) {
        if (cur[idx].memberRefs.includes(ref)) return cur
        const next = [...cur]
        next[idx] = { ...next[idx], memberRefs: [...next[idx].memberRefs, ref] }
        return next
      }
      return [...cur, { targetGroupTag: pickGroupTag, memberRefs: [ref] }]
    })
    setPickNodeId('')
  }

  const handleRemoveAppendedNode = (targetTag: string, ref: string) => {
    setAppendNodes((cur) =>
      cur
        .map((x) =>
          x.targetGroupTag === targetTag
            ? { ...x, memberRefs: x.memberRefs.filter((r) => r !== ref) }
            : x
        )
        .filter((x) => x.memberRefs.length > 0)
    )
  }

  const invalidDns = () => {
    if (!enabled || [directDns, remoteDns].every(v => !v.trim() || validDnsAddress(v))) return false
    toast(isEn ? 'Invalid DNS override. Check the protocol, host and port.' : 'DNS 覆写地址无效，请检查协议、主机和端口。', 'error')
    return true
  }

  const handlePreview = async () => {
    if (invalidDns()) return
    setPreviewing(true)
    try {
      const ovJson = JSON.stringify(buildPayload())
      const res = await window.hacbox.rpc<{
        configJson: string
        valid: boolean
        error?: string
        warnings?: string[]
      }>('core/previewConfig', { overrideJson: ovJson })
      setPreviewState({
        open: true,
        valid: Boolean(res.valid),
        error: res.error || '',
        warnings: res.warnings || [],
        configJson: res.configJson || ''
      })
    } catch (err) {
      toast((err as Error).message, 'error')
    } finally {
      setPreviewing(false)
    }
  }

  const handleSave = async () => {
    if (invalidDns()) return
    const patchStr = jsonPatch.trim()
    if (patchStr) {
      try {
        const parsed = JSON.parse(patchStr)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          toast(isEn ? 'JSON Patch must be a JSON object' : 'JSON 补丁必须是 JSON 对象', 'error')
          return
        }
      } catch (e) {
        toast(`${isEn ? 'Invalid JSON Patch' : 'JSON 语法错误'}: ${(e as Error).message}`, 'error')
        return
      }
    }
    setSaving(true)
    try {
      const payload = buildPayload()
      const isEmpty =
        !payload.enabled &&
        !payload.prependRules?.length &&
        !payload.appendRules?.length &&
        !payload.hosts &&
        !payload.directDns &&
        !payload.remoteDns &&
        !payload.appendNodeGroups?.length &&
        !payload.jsonMergePatch
      const res = await updateSettings({ overrideJson: isEmpty ? '' : JSON.stringify(payload) }, true)
      if (!res.ok) return
      toast(isEn ? 'Overrides saved' : '配置覆写已保存', 'success')
      onClose()
    } finally {
      setSaving(false)
    }
  }

  const noneLabel = isEn ? 'None' : '未配置'
  const prependCount = splitLines(prependText).length
  const appendCount = splitLines(appendText).length
  const hostsCount = Object.keys(textToHosts(hostsText)).length
  const dnsCount = (directDns.trim() ? 1 : 0) + (remoteDns.trim() ? 1 : 0)
  const injectCount = appendNodes.reduce((sum, x) => sum + x.memberRefs.length, 0)

  const summaryRows: Array<{ key: Exclude<SectionKey, null>; label: string; value: string }> = [
    ...(showNodeInject
      ? [
          {
            key: 'inject' as const,
            label: isEn ? 'Inject Nodes' : '注入节点',
            value: injectCount > 0 ? (isEn ? `${injectCount}` : `${injectCount} 个`) : noneLabel
          }
        ]
      : []),
    {
      key: 'prepend',
      label: isEn ? 'Prepend Rules' : '前置规则',
      value: prependCount > 0 ? (isEn ? `${prependCount}` : `${prependCount} 条`) : noneLabel
    },
    {
      key: 'append',
      label: isEn ? 'Append Rules' : '后置规则',
      value: appendCount > 0 ? (isEn ? `${appendCount}` : `${appendCount} 条`) : noneLabel
    },
    {
      key: 'hosts',
      label: isEn ? 'Static Hosts' : '静态 Hosts',
      value: hostsCount > 0 ? (isEn ? `${hostsCount}` : `${hostsCount} 条`) : noneLabel
    },
    {
      key: 'dns',
      label: isEn ? 'DNS Override' : 'DNS 覆写',
      value: dnsCount > 0 ? (isEn ? `${dnsCount} set` : `${dnsCount} 项`) : isEn ? 'Default' : '默认'
    },
    {
      key: 'patch',
      label: isEn ? 'JSON Patch' : 'JSON 补丁',
      value: jsonPatch.trim() ? (isEn ? 'Set' : '已配置') : noneLabel
    }
  ]

  const activeTitle = section
    ? summaryRows.find((r) => r.key === section)?.label || ''
    : isEn
      ? 'Overrides'
      : '配置覆写'

  return (
    <>
      <PrismDialog
        open={open}
        title={activeTitle}
        onClose={() => {
          if (savingOnMac) return
          if (section) setSection(null)
          else onClose()
        }}
        widthClass="max-w-lg"
      >
        {section === null ? (
          <div className="space-y-3.5" inert={savingOnMac || undefined}>
            {!showNodeInject && <p className="px-1 text-[12px]" style={{color:'var(--hb-text-muted)'}}>
              {isEn ? 'Overrides are saved here and apply when policy groups are enabled.' : '覆写会保留，启用策略组后生效。'}
            </p>}
            <div
              className="flex items-center justify-between px-4 py-3 rounded-[16px]"
              style={{ backgroundColor: 'var(--hb-block)' }}
            >
              <span className="text-[13.5px] font-medium">
                {isEn ? 'Enable Overrides' : '启用覆写'}
              </span>
              <PrismSwitch checked={enabled} onChange={setEnabled} />
            </div>

            <div
              className="rounded-[16px] overflow-hidden transition-opacity"
              style={{ backgroundColor: 'var(--hb-block)', opacity: enabled ? 1 : 0.56 }}
            >
              {summaryRows.map((row, idx) => (
                <button
                  key={row.key}
                  type="button"
                  onClick={() => setSection(row.key)}
                  className="w-full flex items-center justify-between px-4 py-3 text-left cursor-pointer hover:opacity-85 transition-opacity"
                  style={{
                    borderTop: idx > 0 ? '1px solid var(--hb-hairline)' : undefined
                  }}
                >
                  <span className="text-[13.5px] font-medium">{row.label}</span>
                  <span
                    className="inline-flex items-center gap-1 text-[12.5px]"
                    style={{ color: 'var(--hb-text-muted)' }}
                  >
                    <span>{row.value}</span>
                    <HacIcon glyph="ChevronRight" size={14} color="var(--hb-text-faint)" />
                  </span>
                </button>
              ))}
            </div>

            <div className="flex items-center justify-between gap-2 pt-1">
              <PrismPillButton size="sm" glyph="Code" disabled={previewing} onClick={() => void handlePreview()}>
                {previewing ? (isEn ? 'Checking…' : '校验中…') : isEn ? 'Preview' : '校验预览'}
              </PrismPillButton>
              <div className="flex items-center gap-2">
                <PrismPillButton variant="ghost" disabled={savingOnMac} onClick={onClose}>
                  {isEn ? 'Cancel' : '取消'}
                </PrismPillButton>
                <PrismPillButton variant="primary" disabled={saving} onClick={() => void handleSave()}>
                  {isEn ? 'Save' : '保存'}
                </PrismPillButton>
              </div>
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            {section === 'inject' && showNodeInject && (
              <div className="space-y-3">
                <div className="flex items-center gap-2">
                  <PrismSelect
                    className="w-36"
                    value={pickGroupTag}
                    options={[
                      { value: '*', label: isEn ? 'All' : '全部' },
                      ...uniqueGroupTags.map((t) => ({ value: t, label: stripLeadingGroupEmoji(t, stripEmojis) }))
                    ]}
                    onChange={setPickGroupTag}
                  />
                  <PrismSelect
                    className="flex-1"
                    value={pickNodeId}
                    options={[
                      { value: '', label: isEn ? 'Select node…' : '选择节点…' },
                      ...selectableProfiles.map((p) => ({
                        value: String(p.id),
                        label: stripLeadingGroupEmoji(p.name, stripEmojis)
                      }))
                    ]}
                    onChange={setPickNodeId}
                  />
                  <PrismPillButton size="sm" glyph="Add" disabled={!pickNodeId} onClick={handleAddAppendedNode}>
                    {isEn ? 'Add' : '添加'}
                  </PrismPillButton>
                </div>
                {appendNodes.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {appendNodes.flatMap((entry) =>
                      entry.memberRefs.map((ref) => {
                        const pid = ref.startsWith('node:') ? Number(ref.slice(5)) : 0
                        const prof = profileMap.get(pid)
                        const gLabel =
                          entry.targetGroupTag === '*'
                            ? isEn
                              ? 'All'
                              : '全部'
                            : stripLeadingGroupEmoji(entry.targetGroupTag, stripEmojis)
                        const nLabel = prof ? stripLeadingGroupEmoji(prof.name, stripEmojis) : ref
                        return (
                          <span
                            key={`${entry.targetGroupTag}:${ref}`}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11.5px] font-medium"
                            style={{ backgroundColor: 'rgba(var(--hb-primary-rgb), 0.12)', color: 'var(--hb-primary)' }}
                          >
                            <span>
                              {gLabel} · {nLabel}
                            </span>
                            <button
                              type="button"
                              onClick={() => handleRemoveAppendedNode(entry.targetGroupTag, ref)}
                              className="cursor-pointer hover:opacity-70"
                            >
                              <HacIcon glyph="Close" size={10} color="var(--hb-primary)" />
                            </button>
                          </span>
                        )
                      })
                    )}
                  </div>
                )}
              </div>
            )}

            {section === 'prepend' && (
              <PrismTextField
                multiline
                rows={7}
                mono
                value={prependText}
                onChange={setPrependText}
                placeholder={'DOMAIN-SUFFIX,example.com,办公'}
              />
            )}

            {section === 'append' && (
              <PrismTextField
                multiline
                rows={7}
                mono
                value={appendText}
                onChange={setAppendText}
                placeholder={'DOMAIN-KEYWORD,example,DIRECT'}
              />
            )}

            {section === 'hosts' && (
              <PrismTextField
                multiline
                rows={6}
                mono
                value={hostsText}
                onChange={setHostsText}
                placeholder={'nas.lan 192.168.1.10'}
              />
            )}

            {section === 'dns' && (
              <div className="space-y-3">
                <PrismTextField
                  label={isEn ? 'Direct DNS' : '直连 DNS'}
                  mono
                  value={directDns}
                  onChange={setDirectDns}
                  placeholder="https://223.5.5.5/dns-query"
                />
                <PrismTextField
                  label={isEn ? 'Remote DNS' : '远程 DNS'}
                  mono
                  value={remoteDns}
                  onChange={setRemoteDns}
                  placeholder="https://1.1.1.1/dns-query"
                />
              </div>
            )}

            {section === 'patch' && (
              <SecretField
                multiline
                rows={8}
                mono
                value={jsonPatch}
                onChange={setJsonPatch}
                placeholder={'{\n  "log": { "level": "warn" }\n}'}
              />
            )}

            <div className="flex justify-end">
              <PrismPillButton variant="primary" size="sm" onClick={() => setSection(null)}>
                {isEn ? 'Done' : '完成'}
              </PrismPillButton>
            </div>
          </div>
        )}
      </PrismDialog>

      <PrismDialog
        open={Boolean(previewState?.open)}
        title={isEn ? 'Config Preview' : '配置校验与预览'}
        onClose={() => setPreviewState(null)}
        widthClass="max-w-3xl"
      >
        {previewState && (
          <ConfigDisclosure>
            <div className="space-y-3">
              <div
                className="px-3.5 py-2.5 rounded-[12px] text-[12.5px] font-medium"
                style={{
                  backgroundColor: previewState.valid ? 'rgba(52, 199, 89, 0.14)' : 'rgba(255, 59, 48, 0.14)',
                  color: previewState.valid ? 'var(--hb-green)' : 'var(--hb-red)'
                }}
              >
                {previewState.valid
                  ? isEn
                    ? '✓ CheckConfig passed'
                    : '✓ 校验通过'
                  : `✗ ${previewState.error}`}
              </div>
              {previewState.warnings.length > 0 && (
                <div
                  className="px-3.5 py-2 rounded-[12px] text-[11.5px] space-y-0.5"
                  style={{ backgroundColor: 'rgba(255, 149, 0, 0.12)', color: 'var(--hb-amber)' }}
                >
                  {previewState.warnings.map((w, i) => (
                    <div key={i}>• {w}</div>
                  ))}
                </div>
              )}
              <pre
                className="p-3.5 rounded-[14px] text-[11.5px] hb-mono overflow-auto max-h-[55vh] hb-select-text"
                style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text)' }}
              >
                {previewState.configJson || '{}'}
              </pre>
              <div className="flex justify-end gap-2">
                <PrismPillButton
                  size="sm"
                  glyph="Copy"
                  onClick={async () => {
                    await window.hacbox.writeClipboard(previewState.configJson, true)
                    toast(isEn ? 'Copied' : '已复制', 'success')
                  }}
                >
                  {isEn ? 'Copy JSON' : '复制 JSON'}
                </PrismPillButton>
                <PrismPillButton size="sm" variant="primary" onClick={() => setPreviewState(null)}>
                  {isEn ? 'Close' : '关闭'}
                </PrismPillButton>
              </div>
            </div>
          </ConfigDisclosure>
        )}
      </PrismDialog>
    </>
  )
}
