import type { ProxyGroup, ProxyProfile } from '@shared/types'

export type ShareTarget = { groupId: number; nodeId?: number }
export type ShareScope = 'selection' | 'group' | 'subscription'
export type Portable = { links: string; exported: number; skipped: number; fields?: string[] }
export const bytes = (s: string) => new TextEncoder().encode(s).length
export const qrFits = (text: string) => text.length > 0 && text.length <= 2000 && bytes(text) <= 2000

export function members(profiles: ProxyProfile[], groupId: number) {
  if (!Number.isSafeInteger(groupId) || groupId <= 0) throw new Error('group')
  const rows = profiles.filter(p => p.groupId === groupId)
  if (new Set(rows.map(p => p.id)).size !== rows.length ||
      rows.some(p => !Number.isSafeInteger(p.id) || p.id <= 0)) throw new Error('node')
  return rows.sort((a, b) => a.orderIndex - b.orderIndex || a.id - b.id)
}

// Traffic and latency updates must not discard the current selection.
export function sameSource(group: ProxyGroup, rows: ProxyProfile[], groups: ProxyGroup[], profiles: ProxyProfile[],
  scope: ShareScope = 'group', ids: ReadonlySet<number> = new Set()) {
  const live = groups.find(g => g.id === group.id)
  if (!live || live.type !== group.type || live.name !== group.name || live.subscriptionUrl !== group.subscriptionUrl) return false
  if (scope === 'subscription') return true
  const chosen = (list: ProxyProfile[]) => scope === 'selection' ? list.filter(p => ids.has(p.id)) : list
  const expected = chosen(rows)
  if (scope === 'selection' && expected.length !== ids.size) return false
  let next: ProxyProfile[]
  try { next = chosen(members(profiles, group.id)) } catch { return false }
  return next.length === expected.length && expected.every((p, i) => {
    const n = next[i]
    return n.id === p.id && n.name === p.name && n.createdAt === p.createdAt && n.protocol === p.protocol &&
      (n.config === p.config || JSON.stringify(n.config) === JSON.stringify(p.config))
  })
}

function valid(line: string) {
  return /^[a-z][a-z0-9+.\-]*:\/\/.+/i.test(line) && !/[\x00-\x1f\x7f]/.test(line)
}

export async function prepareShare(
  group: ProxyGroup, rows: ProxyProfile[], scope: ShareScope, selected: ReadonlySet<number>,
  api: { group: (id: number) => Promise<Portable>; one: (id: number) => Promise<string | { link: string; fields?: string[] }>; current: () => boolean }
) {
  const check = () => { if (!api.current()) throw new Error('changed') }
  check()
  if (scope === 'subscription') {
    const url = group.subscriptionUrl?.trim()
    if (group.type !== 'SUBSCRIPTION' || !url || !valid(url) || !/^https?:\/\//i.test(url) ||
      !new URL(url).hostname) throw new Error('source')
    return { lines: [url], skipped: 0 }
  }
  const all = members(rows, group.id)
  const chosen = scope === 'group' ? all : all.filter(p => selected.has(p.id))
  if (!chosen.length || (scope === 'selection' && chosen.length !== selected.size)) throw new Error('selection')
  let lines: string[]
  const fields = new Set<string>()
  if (scope === 'group') {
    const result = await api.group(group.id)
    result.fields?.forEach(f => fields.add(f))
    lines = result.links ? result.links.split('\n') : []
    if (result.exported !== lines.length || result.skipped !== chosen.length - lines.length || result.skipped < 0)
      throw new Error('incomplete')
  } else {
    // At most four in flight. Preserve group order even with out-of-order replies.
    lines = []
    for (let i = 0; i < chosen.length; i += 4) {
      check()
      const batch = await Promise.all(chosen.slice(i, i + 4).map(async p => {
        if (['CUSTOM', 'CHAIN'].includes(p.config.protocol) || p.config.detourRef?.trim()) {
          fields.add(p.config.detourRef?.trim() ? 'detourRef' : p.config.protocol === 'CHAIN' ? 'chain' : 'rawSingBoxJson')
          return ''
        }
        try {
          const result = await api.one(p.id)
          if (typeof result === 'string') return result
          result.fields?.forEach(f => fields.add(f))
          return result.link
        }
        catch (e) {
          if (e instanceof Error && e.message === 'profile_not_portable') return ''
          throw e
        }
      }))
      lines.push(...batch.filter(Boolean))
    }
  }
  check()
  if (!lines.every(valid) || bytes(lines.join('\n')) > 8 << 20) throw new Error('invalid')
  return { lines, skipped: chosen.length - lines.length, ...(fields.size ? { fields: [...fields].sort() } : {}) }
}
