import type { AppSettings, EgressIpInfo, OutboundGroupSnapshot, ProxyProfile } from '@shared/types'

export const EGRESS_CONFIRM_RETRY_MS = 1200
export const EGRESS_RESUME_STALE_MS = 60_000
const EGRESS_CACHE_TTL_MS = 5 * 60_000
const MAX_EGRESS_CACHE_ENTRIES = 32
export const EGRESS_RECHECK_DELAYS_MS = [15_000, 45_000]

interface CachedEgressEntry {
  info: EgressIpInfo
  storedAtMs: number
}

export function createEgressCache() {
  const egressCache = new Map<string, CachedEgressEntry>()

  function getFreshEgressCache(
    key: string,
    nowMs: number,
    expectedDirect: boolean
  ): EgressIpInfo | null {
    const entry = egressCache.get(key)
    if (!entry) return null
    if (nowMs - entry.storedAtMs > EGRESS_CACHE_TTL_MS || entry.info.isDirect !== expectedDirect) {
      egressCache.delete(key)
      return null
    }
    return entry.info
  }

  function putEgressCache(key: string, info: EgressIpInfo, nowMs: number): void {
    if (egressCache.size >= MAX_EGRESS_CACHE_ENTRIES && !egressCache.has(key)) {
      let oldestKey: string | null = null
      let oldestTs = Infinity
      for (const [k, v] of egressCache.entries()) {
        if (v.storedAtMs < oldestTs) {
          oldestTs = v.storedAtMs
          oldestKey = k
        }
      }
      if (oldestKey !== null) egressCache.delete(oldestKey)
    }
    egressCache.set(key, { info, storedAtMs: nowMs })
  }
  return { egressCache, getFreshEgressCache, putEgressCache }
}

function hashProfileConfig(profile: ProxyProfile): string {
  const raw = JSON.stringify(profile.config || {})
  let h = 2166136261
  for (let i = 0; i < raw.length; i++) {
    h ^= raw.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  return `${profile.id}:${profile.protocol}:${profile.config?.server || ''}:${profile.config?.serverPort || 0}:${h >>> 0}`
}

export function resolveDesktopEgressRoute(
  settings: AppSettings,
  useProxy: boolean,
  snaps: OutboundGroupSnapshot[],
  profiles: ProxyProfile[],
  targetGroupTag: string,
  probeHostEpoch: number
): { cacheKey: string | null; expectedDirect: boolean; resolvedLeafTag: string } {
  if (!useProxy) {
    return { cacheKey: `direct:h${probeHostEpoch}`, expectedDirect: true, resolvedLeafTag: 'direct' }
  }
  if (settings.policyGroupsEnabled) {
    const snap = targetGroupTag ? snaps.find((g) => g.tag === targetGroupTag) : snaps[0]
    const chain = snap?.chain || []
    const leafTag =
      (chain.length > 0 ? chain[chain.length - 1] : '') ||
      snap?.resolved ||
      snap?.selected ||
      ''
    if (leafTag.toLowerCase() === 'direct') {
      return { cacheKey: `direct:h${probeHostEpoch}`, expectedDirect: true, resolvedLeafTag: 'direct' }
    }
    if (/^node[_:]\d+$/.test(leafTag)) {
      const pid = Number(leafTag.slice(5))
      const profile = Number.isFinite(pid) ? profiles.find((p) => p.id === pid) : undefined
      if (profile) {
        return {
          cacheKey: `proxy:${settings.outboundMode}:group:${JSON.stringify([targetGroupTag, chain])}:node:${hashProfileConfig(profile)}:h${probeHostEpoch}`,
          expectedDirect: false,
          resolvedLeafTag: leafTag
        }
      }
    }
    return { cacheKey: null, expectedDirect: false, resolvedLeafTag: leafTag }
  }
  const profile = profiles.find((p) => p.id === settings.selectedProfileId)
  if (!profile) {
    return { cacheKey: null, expectedDirect: false, resolvedLeafTag: '' }
  }
  return {
    cacheKey: `proxy:${settings.outboundMode}:node:${hashProfileConfig(profile)}:h${probeHostEpoch}`,
    expectedDirect: false,
    resolvedLeafTag: `node_${profile.id}`
  }
}
