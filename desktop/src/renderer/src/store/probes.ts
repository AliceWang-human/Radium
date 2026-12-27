import type { ProxyProfile, OutboundGroupSnapshot } from '@shared/types'

export type ProbeDelta = {
  probeId?: number
  profileId: number
  latencyMs: number
  measurement?: ProxyProfile['measurement']
}
type Rows = { profiles: ProxyProfile[]; runtimeGroups: OutboundGroupSnapshot[] }
type Patch = Partial<Rows> & { testingProfileIds: Record<number,boolean>; probeChanges?: Set<number> }
type Commit = (reduce: (state: Rows) => Patch) => void
type Frame = (callback: () => void) => void

/** Transport-scoped probe ownership. Progress can be lossy; the direct reply
 * supplies a final projection without exposing the endpoint configuration. */
export class Probes {
  private counter = Date.now() * 1000
  readonly pending = new Map<number, Set<number>>()
  private owners = new Map<number, number>()
  private expected = new Map<number, ProxyProfile>()
  private delivered = new Map<number, number>()
  private changes = new Map<number, ProbeDelta>()
  private cleared = new Map<number, number>()
  private frame = 0
  private scheduled = false

  begin(ids: number[], profiles: ProxyProfile[]) {
    const probeId = ++this.counter
    const pending = new Set(ids)
    this.pending.set(probeId, pending)
    for (const p of profiles) if (pending.has(p.id)) {
      this.owners.set(p.id,probeId)
      this.expected.set(p.id,p)
    }
    return probeId
  }

  watermark() { return this.counter }

  // A progress event can be waiting for a paint after the reply has arrived.
  // Retire only rows owned by requests at or before the clear, never an
  // unrelated batch or a later run started while the clear was in flight.
  invalidate(ids: Set<number>, through: number) {
    for (const id of ids) {
      if (this.pending.size) this.cleared.set(id, Math.max(through, this.cleared.get(id) ?? 0))
      if ((this.changes.get(id)?.probeId ?? 0) <= through) this.changes.delete(id)
      if ((this.owners.get(id) ?? 0) <= through) {
        this.owners.delete(id)
        this.expected.delete(id)
      }
    }
    for (const [probe, pending] of this.pending) {
      if (probe <= through) for (const id of ids) pending.delete(id)
    }
  }

  valid(id: number, probe: number) {
    return !this.cleared.has(id) || probe > this.cleared.get(id)!
  }

  testing(): Record<number, boolean> {
    const testing: Record<number,boolean> = {}
    for (const ids of this.pending.values()) for (const id of ids) testing[id] = true
    return testing
  }

  reset() {
    this.frame++
    this.scheduled = false
    this.pending.clear()
    this.owners.clear()
    this.expected.clear()
    this.delivered.clear()
    this.cleared.clear()
    this.changes.clear()
  }

  finish(probeId: number, commit: Commit) {
    if (!this.pending.has(probeId)) return false
    this.flush(commit)
    this.pending.delete(probeId)
    for (const [id, owner] of this.owners) if (owner === probeId) {
      this.expected.delete(id)
      this.owners.delete(id)
    }
    if (!this.pending.size) {
      this.delivered.clear()
      this.cleared.clear()
    }
    return true
  }

  private merge(row: ProbeDelta) {
    const {probeId, profileId} = row
    if (!this.valid(profileId, probeId ?? 0)) return
    if (probeId) {
      const pending = this.pending.get(probeId)
      if (!pending) return
      pending.delete(profileId)
      if (probeId < (this.delivered.get(profileId) ?? 0)) return
      if (row.measurement?.run && this.owners.get(profileId) !== probeId) return
      this.delivered.set(profileId, probeId)
    } else {
      for (const p of this.pending.values()) p.delete(profileId)
    }
    this.changes.set(profileId,row)
  }

  progress(row: ProbeDelta, commit: Commit, frame?: Frame) {
    if (row.probeId && !this.pending.has(row.probeId)) return
    this.merge(row)
    if (this.scheduled) return
    if (!frame) return this.flush(commit)
    this.scheduled = true
    const token = ++this.frame
    frame(() => { if (token === this.frame) this.flush(commit) })
  }

  complete(probeId: number, run: string, deltas: ProbeDelta[]) {
    for (const row of deltas) {
      if (row.measurement?.run === run && run) this.merge({...row, probeId})
    }
  }

  private flush(commit: Commit) {
    this.scheduled = false
    this.frame++
    if (!this.changes.size) return
    const batch = this.changes
    this.changes = new Map()
    commit(prev => {
      const tags = new Map<string, number>()
      const changed = new Set<number>()
      const profiles = prev.profiles.map(p => {
        const row = batch.get(p.id)
        if (!row) return p
        const original = this.expected.get(p.id)
        if (row.probeId && row.measurement?.run && this.owners.get(p.id) !== row.probeId) return p
        if (original && original !== p && (original.groupId !== p.groupId || original.protocol !== p.protocol ||
            (original.config !== p.config && JSON.stringify(original.config) !== JSON.stringify(p.config)))) return p
        if (p.measurement && row.measurement && p.measurement.run !== row.measurement.run &&
            p.measurement.at > row.measurement.at) return p
        tags.set('node_' + p.id,row.latencyMs)
        if (p.latencyMs === row.latencyMs && p.measurement?.at === row.measurement?.at &&
            p.measurement?.run === row.measurement?.run) return p
        changed.add(p.id)
        return {...p, latencyMs:row.latencyMs, measurement:row.measurement}
      })
      let groupChanged = false
      const runtimeGroups = prev.runtimeGroups.map(g => {
        const members = new Set([...(g.all ?? []),...Object.keys(g.delays ?? {}),g.resolved])
        let delays: Record<string,number> | undefined
        let delayMs = g.delayMs
        for (const tag of members) {
          if (!tag) continue
          const value = tags.get(tag)
          if (value === undefined) continue
          delays ??= {...g.delays}
          if (value > 0) delays[tag] = value
          else delete delays[tag]
          if (tag === g.resolved) delayMs = value > 0 ? value : -1
        }
        if (!delays) return g
        groupChanged = true
        return {...g,delays,delayMs}
      })
      return {testingProfileIds:this.testing(), probeChanges:changed,
        ...(changed.size ? {profiles} : {}), ...(groupChanged ? {runtimeGroups} : {})}
    })
  }
}
