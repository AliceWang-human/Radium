import { resolveActiveGroupId, scopedPolicies, type AppSettings, type CoreStatus, type EgressIpInfo } from '@shared/types'
import { isMacDesktop, isRadium, macCommands } from '@/utils/identity'
import { macText } from '@/utils/macAccess'
import type { AppStoreState, AppWrite } from './model'
import type { SessionResources } from './session'
import {
  createEgressCache, resolveDesktopEgressRoute, EGRESS_CONFIRM_RETRY_MS,
  EGRESS_RESUME_STALE_MS, EGRESS_RECHECK_DELAYS_MS
} from './egressCache'

// Older hosts may still send arbitrary placeholder strings. Never put
// those in the cache or replace a useful previous observation with one.
export function validEgressAddress(ip: unknown): boolean {
  if (typeof ip !== 'string' || !ip || ip.length > 45) return false
  if (!ip.includes(':')) {
    const octets = ip.split('.')
    return octets.length === 4 && octets.every(o => /^(0|[1-9]\d{0,2})$/.test(o) && Number(o) < 256)
  }
  if (!/^[a-fA-F0-9:.]+$/.test(ip)) return false
  try { return new URL('https://[' + ip + ']/').hostname.startsWith('[') } catch { return false }
}

export type EgressPreview = { previewId: number; info: EgressIpInfo }

type Egress = Pick<AppStoreState,
  'egressTargetGroupTag' | 'egressIp' | 'egressPreview' | 'egressLoading' | 'egressError' |
  'refreshIdleIp' | 'setRefreshIdleIp' | 'lastDirectCountryCode' | 'setEgressTargetGroupTag' |
  'inspectEgressIp' | 'setAppForeground' | 'setDashboardVisible' | 'onHostNetworkChanged'
>

/** One cache, request sequence and set of timers per renderer session. */
export function createEgressSession(scope: SessionResources, epochOf: () => number,
  macProbeCancelled: (error: unknown) => boolean) {
  const { egressCache, getFreshEgressCache, putEgressCache } = createEgressCache()
  let egressProbeSeq = 0
  let preview: ((id: number, info: EgressIpInfo) => void) | null = null
  let coreEpoch = 0
  let hostEpoch = 0
  let routeEpoch = 0
  let appForeground = typeof document !== 'undefined' ? !document.hidden : true
  let dashboardVisible = true
  let pendingEgressResync = false
  let lastEgressProbeKey: string | null = null
  let inFlightProbeKey: string | null = null
  let limitedProbeKey: string | null = null
  let lastEgressSuccessMs = 0
  let egressDelayTimer: number | null = null
  let egressRetryTimer: number | null = null
  let lastCommittedCoreSig: string | null = null
  let lastCommittedRouteSig: string | null = null
  const IDLE_IP_KEY = 'radium:refreshIdleIp'
  function idleIpPreference() {
    if (!isRadium || macCommands?.idleIp === false) return false
    try { return window.localStorage.getItem(IDLE_IP_KEY) !== 'off' } catch { return false }
  }

  // A fresh launch and a completed live session each grant one lookup.
  // Repeated snapshots, tab changes, wakeups and failed starts cannot grant more.
  let idleScheduled = false
  let hostOffline = false
  let idleIpDue = isRadium
  let sawLiveSession = false
  function canRefreshIdleIp(s: AppStoreState) {
    const st = s.status
    return isRadium && macCommands?.idleIp !== false && !hostOffline && !scope.host.macTrialPending?.() && s.refreshIdleIp && s.ready && !s.coreDisconnected && !!s.settings &&
      !s.installPending && !s.macServiceAction && !s.macNetworkAction &&
      st?.state === 'STOPPED' && st.macNetwork?.edition === 'release' && !!st.serverInstanceId &&
      st.systemProxyActive === false && st.tunActive === false && !st.systemProxyWaiting &&
      !st.proxyRecoveryPending && !st.macStopDeferred && !st.coreCleanupPending &&
      !st.lastError?.includes('core_restart_required')
  }
  function refreshIdleIfDue(s: AppStoreState) {
    if (!idleIpDue || !appForeground || !canRefreshIdleIp(s)) return
    idleIpDue = false
    // Status already confirms restoration. Coalesce a quick stop/start without
    // imposing the former half-second wait on every direct address lookup.
    void s.inspectEgressIp({ idleOnce: true, force: true, delayMs: 120 })
  }

  function clearEgressTimers(): void {
    idleScheduled = false
    if (egressDelayTimer !== null) {
      scope.clear(egressDelayTimer)
      egressDelayTimer = null
    }
    if (egressRetryTimer !== null) {
      scope.clear(egressRetryTimer)
      egressRetryTimer = null
    }
  }

  function cancelMacEgress(keepRoutes = false) {
    egressProbeSeq++
    clearEgressTimers()
    pendingEgressResync = false
    inFlightProbeKey = null
    lastEgressProbeKey = null
    lastEgressSuccessMs = 0
    if (!keepRoutes) egressCache.clear()
    preview = null
    return { egressIp: null, egressPreview: null, egressLoading: false, egressError: null }
  }

  type PathState = Pick<AppStoreState,'runtimeGroups'|'groups'|'profiles'|'policyGroups'|'egressTargetGroupTag'>
  function route(settings: AppSettings, useProxy: boolean, state: PathState) {
    const { runtimeGroups: groups, egressTargetGroupTag: wanted } = state
    let target = ''
    if (useProxy && settings.policyGroupsEnabled) {
      const sources = state.groups ?? []
      const id = resolveActiveGroupId(sources, state.profiles, settings)
      const policies = scopedPolicies(sources.find(g => g.id === id), state.policyGroups).filter(g => !g.hidden)
      target = wanted && (groups.some(g => g.tag === wanted) || policies.some(g => g.tag === wanted))
        ? wanted : groups[0]?.tag || policies[0]?.tag || ''
    }
    return { target, ...resolveDesktopEgressRoute(settings, useProxy, groups, state.profiles, target, hostEpoch) }
  }

  function signature(status: CoreStatus, state: PathState & {settings: AppSettings}, pending = false) {
    if (isMacDesktop && status.state === 'STOPPED') return 'idle'
    const {settings} = state
    const useProxy = status.state === 'RUNNING' && settings.outboundMode !== 'DIRECT'
    // Compare the effective route even if the profile ID and core PID have
    // not changed. Never include latency or volatile traffic readings.
    const path = !pending && useProxy ? route(settings, useProxy, state) : null
    return JSON.stringify([settings.outboundMode, settings.selectedProfileId, settings.selectedGroupId,
      settings.mixedPort, settings.policyGroupsEnabled, pending, path?.target, path?.resolvedLeafTag,
      path?.expectedDirect, path?.cacheKey?.replace(/:h\d+$/, '')])
  }

  // Zustand subscribers run synchronously. Publish the new generation
  // before notifying them so the STOPPED check belongs to the new network.
  function advance(status: CoreStatus, state?: PathState & {settings: AppSettings}, pending = false) {
    const nextCore = JSON.stringify([status.serverInstanceId, status.state, status.connectedSinceMs || 0])
    const first = lastCommittedCoreSig === null
    const coreMoved = !first && lastCommittedCoreSig !== nextCore
    if (coreMoved) coreEpoch++
    lastCommittedCoreSig = nextCore
    if (!state) return { first, coreMoved, routeMoved: false }
    const nextRoute = signature(status, state, pending)
    const routeMoved = lastCommittedRouteSig !== null && lastCommittedRouteSig !== nextRoute
    if (routeMoved) routeEpoch++
    lastCommittedRouteSig = nextRoute
    return { first, coreMoved, routeMoved }
  }

  function watch(s: AppStoreState, prev: AppStoreState) {
    if (s.status === prev.status && s.coreDisconnected === prev.coreDisconnected &&
        s.macNetworkAction === prev.macNetworkAction && s.macServiceAction === prev.macServiceAction &&
        s.refreshIdleIp === prev.refreshIdleIp && s.installPending === prev.installPending &&
        s.ready === prev.ready) return
    if (s.coreDisconnected || !s.refreshIdleIp || s.installPending) {
      idleIpDue = sawLiveSession = false
      return
    }
    if (s.status?.state === 'RUNNING') {
      sawLiveSession = true
      idleIpDue = false
    } else if (s.status?.state === 'STOPPED' && sawLiveSession) {
      sawLiveSession = false
      idleIpDue = true
    }
    refreshIdleIfDue(s)

  }

  function actions(set: AppWrite, get: () => AppStoreState, onResume: () => void): Egress {
    return {
      egressTargetGroupTag: null,
      egressIp: null,
      egressPreview: null,
      egressLoading: false,
      egressError: null,
      refreshIdleIp: idleIpPreference(),
      setRefreshIdleIp: (enabled) => {
        if (!isRadium || macCommands?.idleIp === false) return
        try { window.localStorage.setItem(IDLE_IP_KEY, enabled ? 'on' : 'off') } catch {
          get().toast(macText(get().settings?.language)('仅本次有效，无法保存设置。', '僅本次有效，無法儲存設定。',
            'Could not save this setting for the next launch.'), 'error')
        }
        set({ refreshIdleIp: enabled,
          ...(!enabled && get().status?.state === 'STOPPED' && get().egressLoading && cancelMacEgress()) })
      },
      lastDirectCountryCode: '',
      setEgressTargetGroupTag: (tag) => {
        const clean = tag && tag.trim() ? tag.trim() : null
        if (get().egressTargetGroupTag !== clean) {
          const state = get()
          if (isMacDesktop && state.status?.state === 'STOPPED') {
            set({ egressTargetGroupTag: clean })
            return
          }
          routeEpoch++
          if (state.status && state.settings) lastCommittedRouteSig = signature(state.status, {
            ...state, settings: state.settings, egressTargetGroupTag: clean
          }, state.runtimeSync !== 'ready')
          set({ egressTargetGroupTag: clean, ...cancelMacEgress(true) })
          void get().inspectEgressIp({ force: true })
        }
      },

      inspectEgressIp: async (opts) => {
        if (hostOffline && !opts?.manual) return
        const idleOnce = !!opts?.idleOnce
        if (idleOnce && !canRefreshIdleIp(get())) return
        // Only a manual action or the single lifecycle lookup may use a stopped core.
        if (isMacDesktop) {
          const { status, coreDisconnected, macNetworkAction } = get()
          if (coreDisconnected || macNetworkAction === 'stop' || status?.macStopDeferred ||
              (status?.state !== 'RUNNING' && !(status?.state === 'STOPPED' && (opts?.manual || idleOnce)))) return
          if (status.state === 'STOPPED' && opts?.manual) idleIpDue = false
        }
        const force = Boolean(opts?.force)
        const delayMs = opts?.delayMs ?? 0
        const retryStep = opts?.retryStep ?? 0

        const settings = get().settings
        const status = get().status
        if (!settings) return

        const useProxy = status?.state === 'RUNNING' && settings.outboundMode !== 'DIRECT'
        if (useProxy && get().runtimeSync !== 'ready') return
        const {target: targetGroupTag, cacheKey, expectedDirect, resolvedLeafTag} = route(settings, useProxy, get())
        const epoch = epochOf()
        const probeCore = coreEpoch
        const probeRoute = routeEpoch
        const probeHostEpoch = hostEpoch
        const probeKey = `${useProxy ? 'proxy' : 'direct'}:${settings.outboundMode}:${settings.policyGroupsEnabled ? `pg:${targetGroupTag}:${resolvedLeafTag}` : `node:${useProxy ? settings.selectedProfileId : -1}`}:${settings.mixedPort}:c${coreEpoch}:h${probeHostEpoch}:r${routeEpoch}`

        const existingInfo = get().egressIp
        const existingLoading = get().egressLoading
        const existingError = get().egressError
        const pathFlipped = existingInfo !== null && existingInfo.isDirect !== expectedDirect
        if (probeKey === limitedProbeKey && !opts?.manual) return
        limitedProbeKey = null
        const routeChanged = lastEgressProbeKey !== null && lastEgressProbeKey !== probeKey

        // Never fire non-forced background or off-tab probes; defer until Dashboard is visible
        if (!force && (!appForeground || !dashboardVisible)) {
          if (pathFlipped || (inFlightProbeKey !== null && inFlightProbeKey !== probeKey) || routeChanged) {
            set(cancelMacEgress(true))
          }
          pendingEgressResync = true
          return
        }

        if (!force) {
          if (existingLoading && probeKey === inFlightProbeKey) return
          if (!existingLoading && probeKey === lastEgressProbeKey && existingInfo !== null && existingError === null) {
            return
          }
        }

        clearEgressTimers()
        const seq = ++egressProbeSeq
        preview = null
        inFlightProbeKey = probeKey
        pendingEgressResync = false
        // Revisit a known live route without showing a different node's IP.
        // Cached results are provisional and never suppress the fresh request.
        const clearStaleInfo = pathFlipped || (useProxy && (routeChanged || !existingInfo))
        const cachedPreview =
          clearStaleInfo && !expectedDirect && cacheKey ? getFreshEgressCache(cacheKey, Date.now(), expectedDirect) : null
        set({
          egressIp: clearStaleInfo ? cachedPreview : existingInfo,
          egressPreview: null,
          egressLoading: true,
          egressError: null
        })

        const currentProbe = () => {
          if (egressProbeSeq !== seq) return false
          if (epoch === epochOf() && hostEpoch === probeHostEpoch && coreEpoch === probeCore &&
              routeEpoch === probeRoute && (!idleOnce || canRefreshIdleIp(get()))) return true
          set(cancelMacEgress(true))
          return false
        }
        const runProbe = async () => {
          if (!currentProbe()) return
          idleScheduled = false
          if (idleOnce && !appForeground) {
            idleIpDue = true
            set(cancelMacEgress(true))
            return
          }
          try {
            const target = targetGroupTag ? { outboundTag: targetGroupTag } : undefined
            const inspectParams = idleOnce ? { idleOnce: true } : isRadium ? { ...target, previewId: seq } : target
            if (isRadium && !idleOnce) {
              // The first address can paint while the same lookup waits for an
              // organization. Do not put provisional data in the route cache.
              preview = (id, info) => {
                if (id !== seq || !currentProbe() || !validEgressAddress(info?.ip) ||
                    info.isDirect !== expectedDirect || !get().egressLoading) return
                set({ egressPreview: info })
              }
            }
            let info: EgressIpInfo
            try {
              info = await scope.host.rpc<EgressIpInfo>('egress/inspect', inspectParams)
            } catch (firstErr) {
              // Two-stage failure confirmation (1:1 Android CoreController.kt):
              // transient route-settle failure right after toggle/handoff silently confirms once after 1.2s
              const exhausted = isRadium && /mac_egress_(limited|timeout)/.test(String(firstErr))
              if (!force && !exhausted && !macProbeCancelled(firstErr) && retryStep === 0 && currentProbe()) {
                await scope.wait(EGRESS_CONFIRM_RETRY_MS)
                if (!currentProbe()) return
                info = await scope.host.rpc<EgressIpInfo>('egress/inspect', inspectParams)
              } else {
                throw firstErr
              }
            }
            if (!currentProbe()) return
            if (!validEgressAddress(info?.ip)) throw new Error('mac_egress_unavailable')
            const nowMs = Date.now()
            lastEgressProbeKey = probeKey
            lastEgressSuccessMs = nowMs
            preview = null
            inFlightProbeKey = null
            let nextDirectCountry = get().lastDirectCountryCode
            if (hostEpoch === probeHostEpoch) {
              if (cacheKey && info.isDirect === expectedDirect) {
                putEgressCache(cacheKey, info, nowMs)
              }
              if (info.isDirect) {
                const cc = (info.countryCode || '').trim().toUpperCase()
                if (cc.length === 2) nextDirectCountry = cc
              }
            }
            set({
              egressIp: info,
              egressPreview: null,
              egressLoading: false,
              egressError: null,
              lastDirectCountryCode: nextDirectCountry
            })
          } catch (err) {
            if (!currentProbe()) return
            preview = null
            inFlightProbeKey = null
            if (macProbeCancelled(err)) {
              set(cancelMacEgress(true))
              return
            }
            if (clearStaleInfo && cacheKey) {
              egressCache.delete(cacheKey)
            }
            set((s) => ({
              egressIp: clearStaleInfo ? null : s.egressIp,
              egressPreview: null,
              egressLoading: false,
              egressError: (err as Error)?.message || 'Inspection failed'
            }))
            // Foreground-only backoff recheck (15s -> 45s) while Dashboard is visible
            if (isRadium && /mac_egress_limited/.test(String(err))) {
              limitedProbeKey = probeKey
              return
            }
            const nextDelay = EGRESS_RECHECK_DELAYS_MS[retryStep]
            if (nextDelay && appForeground && dashboardVisible && (!isMacDesktop || get().status?.state === 'RUNNING')) {
              egressRetryTimer = scope.later(() => {
                egressRetryTimer = null
                if (!currentProbe() || !appForeground || !dashboardVisible) return
                void get().inspectEgressIp({ force: false, delayMs: 0, retryStep: retryStep + 1 })
              }, nextDelay)
            }
          }
        }

        if (delayMs > 0) {
          idleScheduled = idleOnce
          egressDelayTimer = scope.later(() => {
            egressDelayTimer = null
            void runProbe()
          }, delayMs)
        } else {
          await runProbe()
        }
      },

      setAppForeground: (foreground) => {
        const prev = appForeground
        appForeground = foreground
        if (foreground) refreshIdleIfDue(get())
        if (!foreground) {
          if (egressRetryTimer !== null) {
            scope.clear(egressRetryTimer)
            egressRetryTimer = null
          }
          return
        }
        if (!prev) onResume()
        const isStale = lastEgressSuccessMs > 0 && Date.now() - lastEgressSuccessMs >= EGRESS_RESUME_STALE_MS
        if (!prev || isStale) {
          const existingInfo = get().egressIp
          const existingError = get().egressError
          if (!dashboardVisible) {
            if (isStale || existingInfo === null || existingError !== null) {
              pendingEgressResync = true
            }
            return
          }
          const wasPending = pendingEgressResync
          pendingEgressResync = false
          const forceStale = isStale || existingError !== null
          if (wasPending || existingInfo === null || forceStale) {
            void get().inspectEgressIp({ force: forceStale, delayMs: 180 })
          } else {
            void get().inspectEgressIp({ force: false, delayMs: 0 })
          }
        }
      },

      setDashboardVisible: (visible) => {
        const prev = dashboardVisible
        dashboardVisible = visible
        if (!visible) {
          if (get().status?.state === 'RUNNING' && inFlightProbeKey) {
            set(cancelMacEgress(true))
            pendingEgressResync = true
          }
          if (egressRetryTimer !== null) {
            scope.clear(egressRetryTimer)
            egressRetryTimer = null
          }
          return
        }
        if (!prev || pendingEgressResync) {
          const wasPending = pendingEgressResync
          pendingEgressResync = false
          const isStale = lastEgressSuccessMs > 0 && Date.now() - lastEgressSuccessMs >= EGRESS_RESUME_STALE_MS
          const existingInfo = get().egressIp
          const existingError = get().egressError
          const forceStale = (wasPending && isStale) || existingError !== null
          if (wasPending || existingInfo === null || forceStale) {
            void get().inspectEgressIp({ force: forceStale, delayMs: 0 })
          } else {
            void get().inspectEgressIp({ force: false, delayMs: 0 })
          }
        }
      },

      onHostNetworkChanged: (offline = false) => {
        // Invalidate first, including hidden views and failed requests. Browser and
        // core resume events share one delayed refresh.
        hostOffline = offline
        if (idleScheduled && get().refreshIdleIp) idleIpDue = true
        hostEpoch++
        set({ ...cancelMacEgress(), lastDirectCountryCode: '' })
        if (offline) { pendingEgressResync = true; return }
        if (get().status?.state === 'STOPPED' && isMacDesktop) {
          refreshIdleIfDue(get())
        } else if (appForeground && dashboardVisible) {
          void get().inspectEgressIp({ force: false, delayMs: 600 })
        } else {
          pendingEgressResync = true
        }
      },
    }
  }

  return {
    actions, advance, watch, refreshIdleIfDue,
    preview(event: EgressPreview) { preview?.(event.previewId, event.info) },
    moveRoute: () => cancelMacEgress(true),
    clear: () => cancelMacEgress(),
    disconnected() { lastCommittedCoreSig = lastCommittedRouteSig = null }
  }
}
