import { cloudResult, ruleSetResult } from '@shared/operations'
import { readProblem } from '@shared/rpc-errors'
import { Probes, type ProbeDelta } from './probes'
import { isMacDesktop, isRadium, macCommands, macEdition } from '@/utils/identity'
import {
  canInstallMacService, canRevokeMacService, macInstallError, macRevokeError, macNetworkError, macPowerState, macProxyWarning,
  macServiceRecovering, macStateError, macText
} from '@/utils/macAccess'
import { create } from 'zustand'
import { resolveStrings } from '@/i18n/strings'
import { canSelectMacProfile, desktopNetwork, macGrantNeeded, macNetworkAuthorized, ruleDelta, SnapshotVersionGuard } from '@shared/types'
import { SessionResources } from './session'
import { createLogFeed } from './logFeed'
import { createNavigation } from './navigation'
import { createEgressSession, type EgressPreview } from './egress'
import { createAppInventory } from './appInventory'
import { createUpdates } from './updates'
import type { ActiveConnection, AppSettings, CoreLogEntry, CoreStatsSnapshot, CoreStatus, SystemProxyCheck, PolicyGroup, ProxyProfile, PrivilegeStatus, RoutingProfile, RuleSetEntry, RuleSetsListResponse, StateSnapshot, TailscaleConfig, TailscalePingResult, TailscaleStatusSnapshot, TrafficStatsResponse } from '@shared/types'
import type { SubscriptionReview, SubscriptionCounts, SubscriptionRefreshReport, AppStoreState, AppWrite } from './model'
export type * from './model'

const emptyStats: CoreStatsSnapshot = {
  running: false,
  uplinkTotal: 0,
  downlinkTotal: 0,
  proxyUplinkTotal: 0,
  proxyDownlinkTotal: 0,
  directUplinkTotal: 0,
  directDownlinkTotal: 0,
  uplinkRate: 0,
  downlinkRate: 0,
  proxyUpRate: 0,
  proxyDownRate: 0,
  directUpRate: 0,
  directDownRate: 0,
  activeConnections: 0,
  memoryBytes: 0,
  goroutines: 0,
  logCount: 0
}

// The core reports IDs only. Look up display names locally, without sending
// subscription names or addresses through error logs.
function referenceIssue(message: string, state: AppStoreState): string | null {
  if (!message.startsWith('rebind or remove dependent references first:') && !message.startsWith('policy rename would ')) return null
  const t = macText(state.settings?.language)
  const hint = message.startsWith('policy rename')
    ? t('此名称会改变已有引用，请换一个名称。', '此名稱會改變既有引用，請換一個名稱。', 'This name would redirect existing references. Choose another name.')
    : t('请先解除或重新绑定引用。', '請先解除或重新綁定引用。', 'Remove or rebind the references first.')
  const refs = new Set<string>()
  for (const [, kind, key] of message.matchAll(/(policy member|policy selection|policy source|subscription default|rule|detour|chain|override group) (\d+)/g)) {
    const id = Number(key)
    if (kind.startsWith('policy ')) {
      const g = state.policyGroups.find(g => g.id === id)
      const owner = state.groups.find(sub => sub.id === g?.originGroupId)?.name
      refs.add(t('策略组', '策略組', 'Policy group') + ' ' + (owner ? owner + ' / ' : '') + (g?.tag || key))
    } else if (kind === 'rule') {
      refs.add(t('规则', '規則', 'Rule') + ' ' + (state.rules.find(r => r.id === id)?.name || key))
    } else if (kind === 'subscription default') {
      refs.add(t('订阅默认出口', '訂閱預設出口', 'Subscription default') + ' ' + (state.groups.find(g => g.id === id)?.name || key))
    } else if (kind === 'override group') {
      refs.add(t('覆写', '覆寫', 'Override') + ' ' + key)
    } else {
      refs.add(t('节点', '節點', 'Node') + ' ' + (state.profiles.find(p => p.id === id)?.name || key))
    }
    if (refs.size >= 3) break
  }
  return [hint, ...refs].join(' ')
}

export { resolveActiveGroupId } from '@shared/types'

/** Store state and callbacks are scoped to this renderer, never the module. */
export function createAppSession(host?: Window['hacbox']) {
  const scope = new SessionResources(host)
  let toastSeq = 1
  let eventsBound = false
  let connectionsReqSeq = 0
  const MAX_SNAPSHOT_RESYNC_ATTEMPTS = 5
  let coreDisconnectNotified = false
  const snapshotGuard = new SnapshotVersionGuard(isMacDesktop)
  function macRouteBusy(state: AppStoreState) {
    return isMacDesktop && (state.coreDisconnected || !!state.macNetworkAction || !!state.status?.macStopDeferred ||
      state.status?.state === 'STARTING' || state.status?.state === 'STOPPING')
  }

  let connectionEpoch = 0
  let snapshotResyncPromise: Promise<void> | null = null
  let snapshotResyncNeedsRetry = false
  let coreDisconnected = false
  let connectionSnapshotSynced = false

  function scheduleSnapshotResync(
    get: () => AppStoreState,
    expectedEpoch = connectionEpoch
  ): Promise<void> {
    if (snapshotResyncPromise) {
      snapshotResyncNeedsRetry = true
      return snapshotResyncPromise
    }
    const epoch = expectedEpoch
    const fullySynced = () => connectionSnapshotSynced && get().runtimeSync === 'ready'
    const task = (async () => {
      let issue: string | null = null
      for (let attempt = 0; attempt < MAX_SNAPSHOT_RESYNC_ATTEMPTS; attempt++) {
        if (epoch !== connectionEpoch) return
        if (attempt > 0 && !fullySynced()) {
          await scope.wait(150 * (2 ** (attempt - 1)))
          if (epoch !== connectionEpoch || fullySynced()) return
        }
        snapshotResyncNeedsRetry = false
        let fresh: StateSnapshot | null = null
        try {
          fresh = await scope.host.rpc<StateSnapshot>('state/get')
        } catch (error) {
          if (epoch !== connectionEpoch || fullySynced()) return
          issue = macStateError((error as Error).message, get().settings?.language)
          if (issue || (!isMacDesktop && !connectionSnapshotSynced)) break
          continue
        }
        if (epoch !== connectionEpoch) return
        if (fresh) {
          get().applySnapshot(fresh)
        }
        if (fullySynced() && get().ready && get().settings && !snapshotResyncNeedsRetry) {
          return
        }
      }
      if (epoch !== connectionEpoch || scope.disposed) return
      if (connectionSnapshotSynced && get().runtimeSync === 'pending') {
        // The editor already has a valid base. A busy runtime reader should
        // not disconnect it or falsely present zero policy groups as current.
        useAppStore.setState({runtimeSync: 'failed'})
      } else if (isMacDesktop && !connectionSnapshotSynced) {
        coreDisconnected = true
        if (!scope.disposed) useAppStore.setState({ coreDisconnected: true, macStateIssue: issue })
        if (!issue) get().toast(macText(get().settings?.language)(
          '核心状态同步失败，请重试连接。','核心狀態同步失敗，請重試連線。','State synchronization failed. Retry the connection.'), 'error')
      }
    })().finally(() => {
      if (snapshotResyncPromise === task) {
        snapshotResyncPromise = null
        snapshotResyncNeedsRetry = false
      }
    })
    snapshotResyncPromise = task
    return task
  }

  const egress = createEgressSession(scope, () => connectionEpoch, macProbeCancelled)

  // A node can be in a batch, a live policy group and an independent single
  // test at once. Only the owning request may clear its pending indicators.
  const probes = new Probes()
  const pendingProbes = probes.pending
  const testingProfiles = () => probes.testing()
  // A response may still be from this core and have been superseded by a
  // newer request in its own domain. A pushed snapshot also supersedes reads.
  let tailscaleRead = 0
  let groupActivation = 0
  let trafficSaveWarning = false
  let ruleSetRead = 0
  let lastProfileProbe = 0
  function macProbeCancelled(error: unknown) {
    return isMacDesktop && String(error).includes('mac_probe_cancelled')
  }

  function resetMacLiveData() {
    // Replies can arrive after the terminal status or a transport loss.
    connectionsReqSeq++
    return {
      stats: emptyStats, trafficHistory: [], connections: [], runtimeGroups: [],
      ...egress.clear()
    }
  }

  async function closeLiveConnections(get: () => AppStoreState, id?: string) {
    const epoch = connectionEpoch
    if (isMacDesktop && (get().coreDisconnected || get().status?.state !== 'RUNNING')) return
    const seq = connectionsReqSeq
    let confirmed = false
    try {
      confirmed = id === undefined
        ? (await scope.host.rpc<{ ok: boolean }>('connections/closeAll')).ok
        : (await scope.host.rpc<{ closed: boolean }>('connections/close', { id })).closed
    } catch {
      // A lost reply does not establish that the connection was closed.
    }
    if (epoch !== connectionEpoch) return
    if (!confirmed) get().toast(macText(get().settings?.language)(
      '无法确认连接已关闭，请检查连接列表后重试。',
      '無法確認連線已關閉，請檢查連線清單後重試。',
      'Could not confirm closure. Check the connection list and retry.'
    ), 'error')
    if (seq === connectionsReqSeq) await get().refreshConnections()
  }

  async function requestSubscription(
    store: AppStoreState,
    method: 'subscription/add' | 'subscription/importRaw' | 'subscription/refresh',
    params: Record<string, unknown>,
    confirmed?: SubscriptionReview
  ): Promise<SubscriptionCounts | SubscriptionReview> {
    const epoch = connectionEpoch
    if (confirmed?.blocked) throw new Error('Blocked subscription review')
    // Send only the identity of the preview actually shown to the user. A second
    // fetch can change the source while producing identical warning text.
    const res = await scope.host.rpc<
      Partial<SubscriptionCounts & SubscriptionReview> & { needsConfirmation?: boolean; state?: StateSnapshot }
    >(method, confirmed ? {
      ...params,
      confirmedWarnings: confirmed.warnings,
      ...(confirmed.previewId ? { confirmedPreviewId: confirmed.previewId } : {})
    } : params)
    if (epoch !== connectionEpoch) throw new Error('disconnected')
    if (res.blocked || res.needsConfirmation) {
      if (!res.warnings?.length) throw new Error('Missing subscription review')
      return {
        blocked: !!res.blocked,
        firstBlock: res.firstBlock,
        conversion: res.conversion,
        warnings: res.warnings,
        previewId: res.previewId,
        changed: !!confirmed && res.previewId !== confirmed.previewId
      }
    }
    if (!res.state || res.count === undefined) throw new Error('Missing subscription result')
    const accepted = store.applySnapshot(res.state)
    // Older daemons can return unsanitized parser text after committing the import.
    // Only the new, uncommitted review response contains display-safe details.
    const n = res.warnings?.length
    if (accepted && n && !confirmed) {
      store.toast(macText(store.settings?.language)(
        `配置已保存，有 ${n} 项兼容性警告，请检查策略和规则。`,
        `設定已儲存，有 ${n} 項相容性警告，請檢查策略和規則。`,
        `Saved with ${n} compatibility warnings. Check policies and rules.`
      ), 'info')
    }
    return { count: res.count, pgCount: res.pgCount ?? 0, ruleCount: res.ruleCount ?? 0, ...(res.impact ? { impact: res.impact } : {}) }
  }

  const clearRuleSetStatus = (tag: string) => (prev: AppStoreState) => ({
    ruleSetFailedTags: prev.ruleSetFailedTags.filter(item => item !== tag),
    ruleSetSkippedTags: prev.ruleSetSkippedTags.filter(item => item !== tag)
  })

  const useAppStore = create<AppStoreState>((write, get) => {
    const set: AppWrite = update => { if (!scope.disposed) write(update) }
    const logs = createLogFeed(scope, set)
    // The transport can replace a session without first emitting disconnect.
    // Drop operation ownership and its visible state in the same store update.
    function resetSession(disconnected: boolean) {
      logs.invalidate()
      scope.unbindOperations()
      connectionEpoch++
      coreDisconnected = disconnected
      connectionSnapshotSynced = false
      snapshotResyncPromise = null
      snapshotResyncNeedsRetry = false
      snapshotGuard.reset()
      if (isMacDesktop) egress.disconnected()
      probes.reset()
      lastProfileProbe = 0
      return {
        connectionEpoch, runtimeSync: 'ready' as const, coreDisconnected: true,
        profileBatch: null, testingProfileIds: {}, testingGroupTags: {},
        latestProbeRun: undefined, retryProfileIds: [], probeChanges: undefined,
        mcpEndpoint: null, mcpBusy: false, macNetworkAction: null, macServiceAction: null,
        ruleSetUpdating: false, coreWritePending: false, operationProtocol: undefined,
        refreshProgress: undefined, undoToken: undefined, undoKind: undefined,
        ...(isMacDesktop && { ...resetMacLiveData(), tunPromptOpen: false, tunPromptTarget: null })
      }
    }

    return {
      runtimeSync: 'ready',
      retryRuntime: async () => {
        if (get().runtimeSync !== 'failed' || coreDisconnected || scope.disposed) return
        set({runtimeSync: 'pending'})
        await scheduleSnapshotResync(get, connectionEpoch)
      },
      ready: false,
      macTrialPending: !!scope.host?.macTrialPending?.(),
      coreDisconnected: false,
      macStateIssue: null,
      macServiceAction: null,
      macServiceIssue: null,
      dismissedMacRecovery: null,
      macNetworkAction: null,
      macCommandId: 0,
      dismissMacRecovery: key => set({ dismissedMacRecovery: key }),
      connectionEpoch: 0,
      activeTab: 'dashboard',
      subPage: null,
      toolsDetail: 'connections',
      mcpEndpoint: null,
      mcpBusy: false,
      mcpAction: async (action) => {
        const bridge = scope.host.macMcp
        if (!bridge || macCommands?.mcp === false || scope.host.macTrialPending?.() || get().coreDisconnected || get().mcpBusy) return
        const epoch = connectionEpoch
        const current = () => connectionEpoch === epoch && !get().coreDisconnected
        const t = macText(get().settings?.language)
        set({ mcpBusy: true })
        try {
          const endpoint = await bridge(action)
          if (!current()) return
          set({ mcpEndpoint: endpoint })
          if (action === 'copy-config' || action === 'copy-token') {
            get().toast(t('已复制，请在 60 秒内粘贴。', '已複製，請在 60 秒內貼上。', 'Copied. Paste within 60 seconds.'), 'success')
          } else if (action === 'rotate') {
            get().toast(t('令牌已重置，请重新复制配置。', '權杖已重設，請重新複製設定。', 'Token reset. Copy the new configuration.'), 'success')
          }
        } catch {
          if (!current()) return
          if (action === 'status') set({ mcpEndpoint: null })
          else get().toast(t('MCP 操作失败，请刷新状态后重试。', 'MCP 操作失敗，請重新整理狀態後重試。', 'MCP request failed. Refresh the status and retry.'), 'error')
        } finally {
          if (current()) set({ mcpBusy: false })
        }
      },
      updateTab: 'app',
      viewingGroupId: null,
      sidebarMode: 'auto',
      tunPromptOpen: false,
      tunPromptTarget: null,
      guideOpen: false,
      onboardingOpen: false,
      meta: null,
      settings: null,
      syncEncryptionPasswordSet: false,
      tailscaleAuthKeySet: false,
      webdavPasswordSet: false,
      groups: [],
      deferredSubscriptionIds: [],
      profiles: [],
      rules: [],
      routingProfiles: [],
      ruleSetEntries: [],
      ruleSetUpdating: false,
      ruleSetListStale: false,
      ruleSetFailedTags: [],
      ruleSetSkippedTags: [],
      ruleSetCatalog: [],
      policyGroups: [],
      runtimeGroups: [],
      testingGroupTags: {},
      focusedPolicyGroupTag: null,
      status: null,
      tailscaleStatus: {
        running: false,
        endpointActive: false,
        backendState: '',
        peers: []
      },
      privilege: null,
      stats: { ...emptyStats },
      trafficHistory: Array.from({ length: 40 }, (_, i) => ({
        ts: Date.now() - (40 - i) * 1000,
        proxyDown: 0,
        proxyUp: 0,
        directDown: 0,
        directUp: 0
      })),
      connections: [],
      logs: [],
      logCount: 0,
      testingProfileIds: {},
      profileBatch: null,
      ...egress.actions(set, get, logs.resume),
      ...createAppInventory(scope, set, get),
      ...createUpdates(scope, set, get),
      toasts: [],

      ...createNavigation(set, get),
      toast: (message, tone = 'info') => {
        const id = toastSeq++
        const cleaned = String(message || '').replace(/^Error invoking remote method '[^']+':\s*(Error:\s*)?/i, '').trim()
        const language = get().settings?.language
        const text = tone === 'error'
          ? referenceIssue(cleaned, get()) ?? macStateError(cleaned, language) ?? macNetworkError(cleaned || message, language)
          : cleaned || message
        set((s) => ({ toasts: [...s.toasts.slice(-3), { id, message: text, tone }] }))
        scope.later(() => {
          set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }))
        }, 3200)
      },

      dismissToast: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),

      undoChange: async () => {
        const { undoToken, coreDisconnected } = get()
        if (!undoToken || coreDisconnected) return
        const epoch = connectionEpoch
        try {
          const snap = await scope.host.rpc<StateSnapshot>('config/undo', {token: undoToken})
          if (epoch === connectionEpoch) get().applySnapshot(snap)
        } catch {
          get().toast(macText(get().settings?.language)('无法撤销，请重新检查当前配置。','無法復原，請重新檢查目前設定。','Cannot undo. Check the current configuration.'), 'error')
        }
      },

      applySnapshot: (snap) => {
        if (scope.disposed) return false
        if (!snapshotGuard.acceptSnapshot(snap)) {
          // If a newer event/coreState advanced statusRevision before the current connection's
          // full snapshot landed (both on cold boot and after reconnect), keep resyncing until synced.
          if (!get().ready || !get().settings || !connectionSnapshotSynced || get().runtimeSync === 'pending') {
            if (snapshotResyncPromise) {
              snapshotResyncNeedsRetry = true
            } else {
              void scheduleSnapshotResync(get, connectionEpoch)
            }
          }
          return false
        }
        coreDisconnectNotified = false
        coreDisconnected = false
        connectionSnapshotSynced = true
        if (snap.tailscaleStatus) tailscaleRead++
        const effectiveStatus = snap.status

        const nextGroups = snap.runtimePending ? [] :
          snap.runtimeGroups ?? (effectiveStatus.state === 'RUNNING' ? get().runtimeGroups : [])
        const { first, coreMoved, routeMoved } = egress.advance(effectiveStatus, {
          settings: snap.settings, runtimeGroups: nextGroups, groups: snap.groups ?? [], profiles: snap.profiles ?? [],
          policyGroups: snap.policyGroups ?? get().policyGroups, egressTargetGroupTag: get().egressTargetGroupTag
        }, snap.runtimePending)

        set({
          ready: true,
          coreDisconnected: false,
          operationProtocol: snap.operationProtocol,
          configRevision: snap.configRevision, undoToken: snap.undoToken, undoKind: snap.undoKind,
          macStateIssue: null,
          connectionEpoch,
          syncEncryptionPasswordSet: !!snap.syncEncryptionPasswordSet,
          tailscaleAuthKeySet: !!snap.tailscaleAuthKeySet,
          webdavPasswordSet: !!snap.webdavPasswordSet,
          settings: isMacDesktop ? { ...snap.settings, syncEncryptionPassword: '', webdavPassword: '' } : snap.settings,
          groups: snap.groups || [],
          deferredSubscriptionIds: snap.deferredSubscriptionIds ?? [],
          profiles: snap.profiles || [],
          rules: snap.rules || [],
          routingProfiles: snap.routingProfiles ?? get().routingProfiles,
          policyGroups: snap.policyGroups ?? get().policyGroups,
          runtimeSync: snap.runtimePending ? 'pending' : 'ready',
          runtimeGroups: nextGroups,
          ...((coreMoved || routeMoved) && effectiveStatus.state === 'RUNNING' &&
            (coreMoved ? egress.clear() : egress.moveRoute())),
          status: effectiveStatus,
          tailscaleStatus: snap.tailscaleStatus ?? get().tailscaleStatus,
          privilege: snap.privilege,
          ...(isMacDesktop && effectiveStatus.state === 'STOPPED' && get().status?.state !== 'STOPPED' && resetMacLiveData())
        })

        const epoch = connectionEpoch
        scope.bindOperations(snap.operationProtocol === 1 ? snap.serverInstanceId ?? '' : '', epoch, notice => {
          if (epoch !== connectionEpoch || coreDisconnected) return
          if (notice.kind === 'pending') {
            set({coreWritePending: notice.active, refreshProgress: notice.batch})
            return
          }
          const t = macText(get().settings?.language)
          if (notice.kind === 'waiting') {
            get().toast(t('正在核对任务结果，请勿重复提交。','正在核對工作結果，請勿重複送出。','Checking the result. Do not submit again.'), 'info')
            return
          }
          const {method, code, result} = notice.status
          if (method === 'ruleset/updateAll') void get().loadRuleSets()
          void scheduleSnapshotResync(get, epoch)
          if (code || !result) {
            get().toast(code === 'sync_remote_written_local_pending'
              ? t('云端已写入，本机记录待核对。','雲端已寫入，本機記錄待核對。','Remote copy saved. The local receipt still needs verification.')
              : t('上次任务未能确认完成，请核对当前状态。','上次工作未能確認完成，請核對目前狀態。','Could not confirm completion. Check the current state.'), 'error')
          } else if (method === 'subscription/refreshAll') {
            const total = result.results?.length ?? notice.status.total
            get().toast(t('上次订阅刷新成功 ', '上次訂閱重新整理成功 ', 'Previous refresh succeeded for ') + (result.updatedGroups ?? 0) + '/' + total, 'info')
          } else if (method === 'ruleset/updateAll') {
            const summary = ruleSetResult(result, t)
            set({ruleSetFailedTags: summary.failed, ruleSetSkippedTags: summary.skipped})
            get().toast(summary.message, summary.tone)
          } else if (method === 'backup/import' || method === 'sync/pull') {
            get().toast(t('已确认上次恢复完成。','已確認上次還原完成。','Previous restore confirmed.'), 'success')
          } else {
            get().toast(cloudResult(result, t), 'info')
          }
        })

        if (snap.runtimePending) {
          void scheduleSnapshotResync(get, connectionEpoch)
          return true
        }
        if (first) {
          // First snapshot at startup
          void get().inspectEgressIp({ force: false, delayMs: 0 })
          return true
        }

        if (coreMoved && (effectiveStatus.state === 'RUNNING' || effectiveStatus.state === 'STOPPED')) {
          void get().inspectEgressIp({
            force: false,
            delayMs: effectiveStatus.state === 'RUNNING' ? 80 : 120
          })
        } else if (routeMoved && effectiveStatus.state !== 'STARTING' && effectiveStatus.state !== 'STOPPING') {
          void get().inspectEgressIp({
            force: false,
            delayMs: effectiveStatus.state === 'RUNNING' ? 120 : 0
          })
        }
        return true
      },

      bootstrap: async () => {
        if (scope.disposed) return
        if (!eventsBound) {
          eventsBound = true
          scope.own(scope.host.onCoreEvent((ev) => {
            if (scope.disposed) return
            if (ev.method === 'event/stateSync') {
              if (isMacDesktop && coreDisconnected) return
              get().applySnapshot(ev.params as StateSnapshot)
            } else if (ev.method === 'event/macGrantRequested') {
              const { status, privilege, settings, macNetworkAction, macServiceAction } = get()
              if (get().coreDisconnected || status?.state !== 'STOPPED' || status.proxyRecoveryPending || status.macStopDeferred ||
                status.coreCleanupPending || macNetworkAction || macServiceAction ||
                (ev.params !== 'systemProxy' && ev.params !== 'tun')) return
              const mode = macGrantNeeded(macEdition, settings, status, privilege, ev.params)
              if (mode) get().openTunPrompt(mode)
            } else if (ev.method === 'event/networkResumed') {
              get().onHostNetworkChanged()
            } else if (ev.method === 'event/updateVerified') {
              set({ macTrialPending: false })
              egress.refreshIdleIfDue(get())
            } else if (ev.method === 'event/systemProxyCheck') {
              set({ systemProxyCheck: ev.params as SystemProxyCheck })
            } else if (ev.method === 'event/tailscaleStatus') {
              const ts = ev.params as TailscaleStatusSnapshot
              if (!coreDisconnected && ts && typeof ts === 'object') {
                tailscaleRead++
                set({ tailscaleStatus: { ...ts, peers: ts.peers || [] } })
              }
            } else if (ev.method === 'event/coreState') {
              if (isMacDesktop && coreDisconnected) return
              const st = ev.params as CoreStatus
              if (!snapshotGuard.acceptStatus(st)) {
                return
              }
              const prevState = get().status?.state
              const { coreMoved } = egress.advance(st)
              set({
                status: st,
                ...(coreMoved && st.state === 'RUNNING' && egress.clear()),
                ...(isMacDesktop && st.state === 'STOPPED' && prevState !== 'STOPPED' && resetMacLiveData()),
                ...(coreDisconnected || !connectionSnapshotSynced ? {} : { coreDisconnected: false, connectionEpoch })
              })
              if (!isMacDesktop && st.state === 'STOPPED') {
                connectionsReqSeq += 1
                set({ stats: emptyStats, connections: [], runtimeGroups: [] })
              }
              if (coreMoved && st.state === 'RUNNING') {
                void get().inspectEgressIp({ force: false, delayMs: 80 })
              } else if (coreMoved && st.state === 'STOPPED' && prevState && prevState !== 'STOPPED') {
                void get().inspectEgressIp({ force: false, delayMs: 120 })
              }
            } else if (ev.method === 'event/stats') {
              if (isMacDesktop && (get().coreDisconnected || get().status?.state === 'STOPPED')) return
              coreDisconnectNotified = false
              const st = ev.params as CoreStatsSnapshot
              set((prev) => ({
                stats: st,
                logCount:
                  typeof st.logCount === 'number'
                    ? logs.active
                      ? Math.max(st.logCount, prev.logs.length)
                      : st.logCount
                    : prev.logCount,
                trafficHistory: [
                  ...prev.trafficHistory.slice(-59),
                  {
                    ts: Date.now(),
                    proxyDown: st.proxyDownRate,
                    proxyUp: st.proxyUpRate,
                    directDown: st.directDownRate,
                    directUp: st.directUpRate
                  }
                ]
              }))
            } else if (ev.method === 'event/logResumed') {
              logs.resume()
            } else if (ev.method === 'event/log') {
              if (!coreDisconnected) logs.push(ev.params as CoreLogEntry)
            } else if (ev.method === 'event/coreDisconnected') {
              const detail = (ev.params as { message?: string } | undefined)?.message
              const macStateIssue = macStateError(detail, get().settings?.language)
              const reset = resetSession(true)
              set((prev) => ({
                ...reset,
                macStateIssue, macServiceIssue: null,
                ruleSetListStale: true, ruleSetFailedTags: [], ruleSetSkippedTags: [],
                syncEncryptionPasswordSet: false, webdavPasswordSet: false, tailscaleAuthKeySet: false,
                status: prev.status
                  ? {
                      ...prev.status,
                      activeClashPort: 0,
                      activeNativePort: 0,
                      nativeDashboardReady: false
                    }
                  : null
              }))
              if (!macStateIssue && !coreDisconnectNotified) {
                coreDisconnectNotified = true
                get().toast(detail ? `Core disconnected: ${detail}` : 'Core disconnected', 'error')
              }
            } else if (ev.method === 'event/coreReconnected') {
              coreDisconnectNotified = false
              // Keep the visible store disconnected until the new snapshot lands.
              set(resetSession(false))
              // Actively hydrate the newly connected daemon's full state even if it stays idle.
              void scheduleSnapshotResync(get, connectionEpoch)
              logs.resume()
            } else if (ev.method === 'event/egressPreview') {
              if (isRadium && !coreDisconnected && ev.params) egress.preview(ev.params as EgressPreview)
            } else if (ev.method === 'event/urlTestResult') {
              if (coreDisconnected) return
              probes.progress(ev.params as ProbeDelta, set,
                typeof requestAnimationFrame === 'function' ? fn => requestAnimationFrame(fn) : undefined)
            }
          }))
          scope.own(scope.host.onUpdateStateChange((u) => {
            if (!scope.disposed) set({ updateState: u })
          }))
        }

        const bootEpoch = connectionEpoch
        const priorUpdate = get().updateState
        try {
          const [meta, snap, updateState] = await Promise.all([
            scope.host.getMeta(),
            scope.host.rpc<StateSnapshot>('state/get'),
            scope.host.updateGetState().catch(() => null)
          ])
          // Desktop metadata & updater state come from Electron Main and remain valid across core reconnects.
          // A restored renderer may have missed a check while hidden. A newer push wins.
          set({
            meta, updateState: get().updateState === priorUpdate ? updateState : get().updateState,
            systemProxyCheck: get().systemProxyCheck ?? meta.systemProxyCheck
          })
          if (bootEpoch !== connectionEpoch) {
            // Core disconnected/reconnected while bootstrap was in flight; discard stale backend snapshot.
            return
          }
          get().applySnapshot(snap)
          if (bootEpoch === connectionEpoch && (!get().ready || !get().settings)) {
            const active = snapshotResyncPromise || scheduleSnapshotResync(get, bootEpoch)
            await active
          }
        } catch (err) {
          if (bootEpoch !== connectionEpoch) return
          // A newly created renderer may have missed the disconnect event.
          if (isMacDesktop && !get().ready) {
            coreDisconnected = true
            const macStateIssue = macStateError((err as Error).message, get().settings?.language)
            set({ coreDisconnected: true, macStateIssue })
            if (macStateIssue) return
          }
          get().toast((err as Error).message || 'Failed to connect core', 'error')
        }
      },

      retryCore: async () => {
        if (!isMacDesktop || !get().coreDisconnected) return
        try {
          const prior = connectionEpoch
          await scope.host.retryCore()
          if (prior === connectionEpoch) {
            // Already connected or a legacy host without generation events.
            await get().bootstrap()
          } else {
            if (!get().meta) {
              const [meta, updateState] = await Promise.all([scope.host.getMeta(), scope.host.updateGetState().catch(() => null)])
              set({meta, updateState: get().updateState ?? updateState})
            }
            await snapshotResyncPromise
          }
        } catch (err) {
          if (!get().coreDisconnected) return
          const macStateIssue = macStateError((err as Error).message, get().settings?.language)
          set({ macStateIssue })
          if (!macStateIssue) get().toast((err as Error).message, 'error')
        }
      },

      toggleCore: async (rendered) => {
        const { status, settings, privilege, macNetworkAction, macCommandId } = get()
        const sameStart = macNetworkAction === 'start' && rendered?.macCommandId === macCommandId &&
          (rendered.status?.state === 'STOPPED' || rendered.status?.state === 'STARTING')
        // A delayed retry from a previous view must never start a stopped core
        // or stop a replacement listener, even when the port is reused.
        if (isMacDesktop && rendered && (
          rendered.connectionEpoch !== connectionEpoch ||
          (rendered.macCommandId !== undefined && rendered.macCommandId !== macCommandId) ||
          rendered.status?.serverInstanceId !== status?.serverInstanceId ||
          (!sameStart && (rendered.status?.state !== status?.state ||
            rendered.status?.connectedSinceMs !== status?.connectedSinceMs ||
            rendered.status?.mixedPort !== status?.mixedPort ||
            Boolean(rendered.status?.macStopDeferred) !== Boolean(status?.macStopDeferred) ||
            Boolean(rendered.status?.proxyRecoveryPending) !== Boolean(status?.proxyRecoveryPending)))
        )) return
        if (isMacDesktop && get().coreDisconnected) return get().retryCore()
        const st = status?.state
        const epoch = connectionEpoch
        // core/stop also retries recovery for a stopped Mac core with a retained record.
        const stop = st === 'RUNNING' || st === 'STARTING' || macNetworkAction === 'start' || macProxyWarning(status, settings)?.recovery
        // Each Mac start chooses its intake atomically. The power button always
        // starts System Proxy, even when the previous session also used TUN.
        const macMode = rendered?.macMode ?? 'systemProxy'
        const command = macCommandId + 1
        const current = () => epoch === connectionEpoch && (!isMacDesktop || get().macCommandId === command)
        if (isMacDesktop) {
          if (!status || (!stop && get().macServiceAction === 'revoke') || macPowerState(status, macNetworkAction).disabled) return
          // An open menu or a different window can change the next mode without
          // changing the core state. Never apply that change via a stale Start.
          if (!stop && rendered?.settings && (
            rendered.settings.systemProxyEnabled !== settings?.systemProxyEnabled ||
            rendered.settings.tunEnabled !== settings?.tunEnabled ||
            rendered.settings.mixedPort !== settings?.mixedPort ||
            rendered.settings.selectedProfileId !== settings?.selectedProfileId
          )) return
          const grant = !stop && macGrantNeeded(macEdition, settings, status, privilege, macMode)
          if (grant) return get().openTunPrompt(grant)
          set({ macCommandId: command, macNetworkAction: stop ? 'stop' : 'start', dismissedMacRecovery: null,
            ...((stop || isRadium) && egress.clear()) })
        }
        try {
          const snap = await scope.host.rpc<StateSnapshot>(stop ? 'core/stop' : 'core/start',
            !stop && macEdition === 'release' ? { macMode } : undefined)
          if (current()) get().applySnapshot(snap)
        } catch (err) {
          if (!current()) return
          const message = (err as Error).message
          if (isMacDesktop && message?.includes('mac_start_cancelled')) {
            get().toast(macNetworkError(message, settings?.language), 'info')
          } else {
            get().toast(message, 'error')
          }
          // A rejected stop can leave the listener up. Only a current snapshot
          // can tell us whether the next click should start or stop the core.
          await scheduleSnapshotResync(get, epoch)
        } finally {
          if (isMacDesktop && current()) set({ macCommandId: command + 1, macNetworkAction: null })
        }
      },

      updateSettings: async (patch, reloadIfRunning = false, tailscaleFields) => {
        if (coreDisconnected) return { ok: false, error: 'disconnected' }
        const startEpoch = connectionEpoch
        const perAppEdit = isMacDesktop && Object.keys(patch).some(k => k === 'tunAppBundles' || k.startsWith('perApp'))
        if (perAppEdit && (macEdition !== 'release' || !desktopNetwork(macEdition, get().status?.macNetwork).perApp)) {
          return { ok: false, error: 'mac_unsupported_mode' }
        }
        const networkEdit = perAppEdit || patch.mixedPort !== undefined || patch.systemProxyEnabled !== undefined ||
          patch.tunEnabled !== undefined || (isMacDesktop && (patch.outboundMode !== undefined ||
            patch.lowOverheadMode !== undefined || patch.campusBootstrapEnabled !== undefined))
        const previousCommand = get().macCommandId
        const command = previousCommand + 1
        // A Stop supersedes an in-flight mode update. Its acknowledgement, not
        // a late reply from the update, ends the busy state.
        const superseded = () => isMacDesktop && networkEdit && get().macCommandId !== command
        if (isMacDesktop && networkEdit && (get().macNetworkAction || get().macServiceAction === 'revoke')) return { ok: false, error: 'busy' }
        if (snapshotResyncPromise) {
          await snapshotResyncPromise
        }
        // If an earlier post-reconnect resync failed transiently, actively re-fetch the current
        // connection's authoritative snapshot on the user's next action instead of silently stalling.
        if (!connectionSnapshotSynced && !coreDisconnected && startEpoch === connectionEpoch) {
          await scheduleSnapshotResync(get, startEpoch)
        }
        if (coreDisconnected || !connectionSnapshotSynced || startEpoch !== connectionEpoch) {
          if (!coreDisconnected && startEpoch === connectionEpoch) {
            get().toast('Core state is still syncing, please retry', 'error')
          }
          return { ok: false, error: 'syncing' }
        }
        const current = get().settings
        if (!current) return { ok: false, error: 'missing settings' }
        if (isMacDesktop && (patch.outboundMode !== undefined || patch.policyGroupsEnabled !== undefined) &&
            (macRouteBusy(get()) || previousCommand !== get().macCommandId)) return { ok: false, error: 'busy' }
        const fields = Object.keys(patch).filter((k) => (patch as Record<string, unknown>)[k] !== undefined)
        const macModeOnly = isMacDesktop && fields.length === 1 && fields[0] === 'outboundMode'
        if (macModeOnly && patch.outboundMode === current.outboundMode) return { ok: true }
        let nextPatch = patch
        if (patch.tailscale && tailscaleFields && tailscaleFields.length > 0 && current.tailscale) {
          const projected: Record<string, unknown> = { ...current.tailscale }
          const incoming = patch.tailscale as unknown as Record<string, unknown>
          for (const key of tailscaleFields) {
            if (key in incoming) projected[key] = incoming[key]
          }
          nextPatch = { ...patch, tailscale: projected as unknown as TailscaleConfig }
        }
        const merged: AppSettings = { ...current, ...nextPatch }
        // Keep Mac takeover switches tied to an acknowledged configuration.
        if (isMacDesktop && networkEdit) {
          if (get().macNetworkAction || get().status?.macStopDeferred || get().macServiceAction === 'revoke' || previousCommand !== get().macCommandId ||
              get().status?.state === 'STARTING' || get().status?.state === 'STOPPING') return { ok: false, error: 'busy' }
          set({ macCommandId: command, macNetworkAction: 'mode', dismissedMacRecovery: null })
        }
        // The two sync passwords travel only in this RPC, never in optimistic
        // state, where unrelated concurrent settings edits could re-send them.
        const syncEdit = isMacDesktop && fields.some(k => k.startsWith('webdav') || k.startsWith('sync'))
        // Only snapshots acknowledge macOS preferences, including when readback fails.
        if (!isMacDesktop) set({ settings: merged })
        try {
          if (typeof patch.launchAtLogin === 'boolean') {
            await scope.host.setLaunchAtLogin(patch.launchAtLogin)
            if (coreDisconnected || !connectionSnapshotSynced || startEpoch !== connectionEpoch) {
              return { ok: false, error: 'disconnected' }
            }
          }
          if (superseded()) return { ok: false, error: 'cancelled' }
          const payload: Record<string, unknown> = {
            settings: merged,
            fields,
            reloadIfRunning
          }
          if (tailscaleFields && tailscaleFields.length > 0) {
            payload.tailscaleFields = tailscaleFields
          }
          const snap = await scope.host.rpc<StateSnapshot>('settings/update', payload)
          if (superseded()) return { ok: false, error: 'cancelled' }
          if (startEpoch !== connectionEpoch) return { ok: false, error:'disconnected' }
          const accepted = get().applySnapshot(snap)
          return accepted && snap.toolSyncWarning ? { ok: true, toolSyncWarning: true } : { ok: true }
        } catch (err) {
          if (superseded()) return { ok: false, error: 'cancelled' }
          if (startEpoch !== connectionEpoch) return { ok: false, error: 'disconnected' }
          const message = macStateError((err as Error).message, current.language) ?? (syncEdit
            ? macText(current.language)('无法保存同步设置，请检查地址和密码。', '無法儲存同步設定，請檢查位址和密碼。',
              'Could not save sync settings. Check the server address and passwords.')
            : (err as Error).message || '')
          const problem = readProblem(err)
          const hostUnavailable = Boolean(patch.externalController && problem.code === 'controller_host_unavailable')
          const controllerBusy = Boolean(patch.externalController && problem.code === 'controller_port_busy')
          const busy = controllerBusy || (isMacDesktop && problem.code === 'local_port_busy')
          const busyKind = hostUnavailable || controllerBusy ? problem.controller : undefined
          const busyPortNum = controllerBusy ? problem.port : undefined
          const toastMsg = hostUnavailable
            ? resolveStrings(current.language).controllerHostUnavailable
            : busy
              ? resolveStrings(current.language).controllerBusy
              : message
          get().toast(toastMsg, 'error')
          const snap = await scope.host.rpc<StateSnapshot>('state/get').catch(() => null)
          if (superseded()) return { ok: false, error: 'cancelled' }
          if (startEpoch !== connectionEpoch) return { ok: false, error: 'disconnected' }
          if (snap) get().applySnapshot(snap)
          return { ok: false, busyPort: busy, hostUnavailable, busyKind, busyPortNum, error: message }
        } finally {
          if (isMacDesktop && networkEdit && startEpoch === connectionEpoch && !superseded()) {
            set({ macCommandId: command + 1, macNetworkAction: null })
          }
        }
      },

      selectProfile: async (profileId) => {
        if (isMacDesktop && (macRouteBusy(get()) || !canSelectMacProfile(get().settings, get().status, profileId))) return
        const epoch = connectionEpoch
        try {
          const snap = await scope.host.rpc<StateSnapshot>('profile/select', { profileId })
          if (epoch === connectionEpoch) get().applySnapshot(snap)
        } catch (err) {
          if (epoch !== connectionEpoch) return
          get().toast((err as Error).message, 'error')
          if (isMacDesktop) await scheduleSnapshotResync(get, epoch)
        }
      },

      activateGroup: async (groupId) => {
        if (macRouteBusy(get())) return null
        const seq = ++groupActivation
        const epoch = connectionEpoch
        const current = () => epoch === connectionEpoch && seq === groupActivation && !coreDisconnected
        try {
          const res = await scope.host.rpc<{
            ok: boolean
            empty?: boolean
            directMode?: boolean
            profile?: ProxyProfile
            state: StateSnapshot
          }>('group/activate', { groupId })
          if (!current() || !res.state || !get().applySnapshot(res.state)) return null
          if (res.empty) {
            const strings = resolveStrings(get().settings?.language || 'ZH_CN')
            get().toast(strings.noNodesYet, 'info')
            return null
          }
          if (!res.ok || !res.profile) return null
          set({ viewingGroupId: groupId })
          return res.profile
        } catch (err) {
          if (current()) get().toast((err as Error).message, 'error')
          return null
        }
      },

      saveProfile: async (profile) => {
        const epoch = connectionEpoch
        try {
          const res = await scope.host.rpc<{ state: StateSnapshot }>('profile/save', profile)
          if (epoch !== connectionEpoch || !get().applySnapshot(res.state)) return false
          const strings = resolveStrings(get().settings?.language || 'ZH_CN')
          get().toast(strings.savedNodeMsg, 'success')
          return true
        } catch (err) {
          get().toast((err as Error).message, 'error')
          return false
        }
      },

      deleteProfile: async (profileId) => {
        try {
          const snap = await scope.host.rpc<StateSnapshot>('profile/delete', { profileId })
          get().applySnapshot(snap)
        } catch (err) {
          get().toast((err as Error).message, 'error')
        }
      },

      importText: async (text, groupId, groupName) => {
        const epoch = connectionEpoch
        const res = await scope.host.rpc<{ count: number; warnings?: string[]; state: StateSnapshot; incompatible?: number; field?: string }>('import/text', {
          review: true,
          text,
          groupId: groupId ?? 0,
          groupName: groupName || ''
        })
        if (epoch !== connectionEpoch) throw new Error("disconnected")
        if (res.incompatible) {
          const field = res.field || 'protocol'
          throw new Error(macText(get().settings?.language)(
            '第 ' + res.incompatible + ' 个节点与内核不兼容，请检查 ' + field + '。本次未导入。',
            '第 ' + res.incompatible + ' 個節點與核心不相容，請檢查 ' + field + '。本次未匯入。',
            'Node ' + res.incompatible + ' is incompatible. Check ' + field + '. Nothing was imported.'
          ))
        }
        get().applySnapshot(res.state)
        if (res.warnings?.includes('import_skipped_lines')) {
          get().toast(macNetworkError('import_skipped_lines', get().settings?.language), 'info')
        }
        return res.count
      },

      addSubscription: async (url, name, importMode = 'NODES_ONLY', options) => {
        const res = await requestSubscription(get(), 'subscription/add', {
          url,
          name: name || '',
          importMode,
          ...(options?.userAgent !== undefined ? { userAgent: options.userAgent } : {}),
          ...(options?.proxyOnly ? { proxyOnly: true } : {}),
          ...(options?.autoUpdate !== undefined ? { autoUpdate: options.autoUpdate } : {}),
          ...(options?.autoUpdateIntervalHr !== undefined ? { autoUpdateIntervalHr: options.autoUpdateIntervalHr } : {})
        }, options?.confirmed)
        return 'count' in res ? res.count : res
      },

      importRawFullConfig: (name, content, importMode, confirmed) =>
        requestSubscription(get(), 'subscription/importRaw', { name, content, importMode }, confirmed),

      refreshSubscription: async (groupId, confirmed, onImpact) => {
        const res = await requestSubscription(get(), 'subscription/refresh', { groupId }, confirmed)
        if ('count' in res && res.impact) onImpact?.(res.impact)
        return 'count' in res ? res.count : res
      },

      saveGroup: async (group, base, review) => {
        if (!group.id) {
          get().applySnapshot(await scope.host.rpc<StateSnapshot>('group/save', group))
          return
        }
        // Never send a partial row to an older group/save handler. It would clear
        // fields omitted by the editor, including the last successful refresh.
        if (base?.id !== group.id || !base.editRevision) throw new Error('Missing group edit revision')
        const changes: Record<string, string | boolean | number> = {}
        for (const key of ['name', 'routingProfileId', 'subscriptionUrl', 'userAgent',
          'autoUpdate', 'autoUpdateIntervalHr', 'proxyOnly', 'importMode'] as const) {
          const value = group[key] ?? ''
          if (value !== (base[key] ?? '')) changes[key] = value
        }
        if (!Object.keys(changes).length) return
        get().applySnapshot(await scope.host.rpc<StateSnapshot>('group/edit', {
          id: base.id, baseRevision: base.editRevision, changes, ...review
        }))
      },

      deleteGroup: async (group, revision) => {
        const epoch = connectionEpoch
        try {
          if (!group.editRevision) throw new Error('Missing group edit revision')
          const snap = await scope.host.rpc<StateSnapshot>('group/delete', {
            groupId: group.id, revision, baseRevision: group.editRevision, confirmed: true
          })
          if (epoch === connectionEpoch) get().applySnapshot(snap)
        } catch (err) {
          if (epoch !== connectionEpoch) return
          void scheduleSnapshotResync(get, epoch)
          get().toast((err as Error).message, 'error')
        }
      },

      stopRefresh: () => {
        const p = get().refreshProgress
        if (p) {
          set({refreshProgress: {...p, stopping: true}})
          scope.host.macOperations?.cancelRefresh()
        }
      },
      refreshAllSubscriptions: async (groupIds) => {
        if (get().refreshProgress) throw new Error('busy')
        const epoch = connectionEpoch
        const ids = Array.from(new Set(groupIds ?? get().groups.filter(g => g.type === 'SUBSCRIPTION').map(g => g.id)))
        const total = ids.length
        const report: SubscriptionRefreshReport = {updatedGroups: 0, totalNodes: 0}
        set({ refreshProgress: {done: 0, total, stopping: false} })
        try {
          if (get().operationProtocol === 1 && scope.host.macOperations) {
            const res = await scope.host.rpc<SubscriptionRefreshReport & {state:StateSnapshot}>(
              'subscription/refreshAll', {groupIds:ids})
            if (epoch !== connectionEpoch) throw new Error('disconnected')
            get().applySnapshot(res.state)
            return {updatedGroups:res.updatedGroups, totalNodes:res.totalNodes, results:res.results}
          }
          // Compatibility with cores that do not advertise operation tracking.
          // One independent deadline per group. An explicitly empty list is a no-op.
          for (let i = 0; i < total; i++) {
            if (epoch !== connectionEpoch || get().refreshProgress?.stopping) {
              for (const groupId of ids.slice(i)) (report.results ??= []).push({groupId, status:'skipped', reasonCode: 'cancelled'})
              break
            }
            try {
              const res = await scope.host.rpc<SubscriptionRefreshReport & { state: StateSnapshot }>(
                'subscription/refreshAll', {groupIds: ids.slice(i, i + 1)}
              )
              if (epoch !== connectionEpoch) throw new Error('disconnected')
              get().applySnapshot(res.state)
              report.updatedGroups += res.updatedGroups
              report.totalNodes += res.totalNodes
              if (res.results) (report.results ??= []).push(...res.results)
            } catch {
              const results = report.results ??= []
              results.push({groupId: ids[i], status: 'failed', reasonCode: 'failed'})
            }
            if (epoch === connectionEpoch) set({refreshProgress:{done: i + 1, total, stopping: !!get().refreshProgress?.stopping}})
          }
          return report
        } finally {
          if (epoch === connectionEpoch) set({refreshProgress: undefined})
        }
      },

      clearLatencies: async (groupId) => {
        const epoch = connectionEpoch
        const cutoff = probes.watermark()
        const targets = new Set(get().profiles.filter(p => !groupId || p.groupId === groupId).map(p => p.id))
        try {
          const snap = await scope.host.rpc<StateSnapshot>('profiles/clearLatencies', { groupId })
          if (epoch !== connectionEpoch) return
          probes.invalidate(targets, cutoff)
          get().applySnapshot(snap)
          set({ testingProfileIds: testingProfiles(), retryProfileIds: (get().retryProfileIds ?? []).filter(id => !targets.has(id)) })
        } catch {
          if (epoch !== connectionEpoch) return
          await scheduleSnapshotResync(get, epoch)
          if (epoch !== connectionEpoch) return
          get().toast(macText(get().settings?.language)('未能确认延迟已清除，请检查后重试。','未能確認延遲已清除，請檢查後重試。','Could not confirm cleared results. Check and retry.'), 'error')
        }
      },

      trafficResetBusy: false,

      fetchTrafficStats: async (range) => {
        const epoch = connectionEpoch
        const report = await scope.host.rpc<TrafficStatsResponse>('traffic/stats', { range })
        if (epoch !== connectionEpoch) throw new Error('disconnected')
        if (report.persistencePending && !trafficSaveWarning) {
          get().toast(macText(get().settings?.language)(
            '部分流量记录尚未保存，稍后会自动重试。','部分流量記錄尚未儲存，稍後會自動重試。','Some traffic data is pending. Saving will retry automatically.'), 'info')
        }
        trafficSaveWarning = !!report.persistencePending
        return report
      },

      resetTraffic: async (target) => {
        if (get().trafficResetBusy || coreDisconnected) return false
        const epoch = connectionEpoch
        const language = get().settings?.language
        const strings = resolveStrings(language || 'ZH_CN')
        const t = macText(language)
        set({ trafficResetBusy: true })
        try {
          if (target === 'profiles') {
            const snap = await scope.host.rpc<StateSnapshot>('profiles/resetTraffic', {})
            if (epoch !== connectionEpoch) return false
            get().applySnapshot(snap)
          } else {
            await scope.host.rpc('traffic/reset', { includeProfiles: target === 'all' })
            if (epoch !== connectionEpoch) return false
            if (target === 'all') {
              try {
                const snap = await scope.host.rpc<StateSnapshot>('state/get')
                if (epoch !== connectionEpoch) return false
                get().applySnapshot(snap)
              } catch {
                if (epoch !== connectionEpoch) return false
                get().toast(t('统计已清空，节点数据刷新失败。', '統計已清空，節點資料重新整理失敗。', 'Statistics cleared. Server totals could not be refreshed.'), 'info')
                return true
              }
            }
          }
          const done = { history: strings.trafficHistoryOnlyDone, profiles: strings.trafficResetDone, all: strings.trafficClearAllDone }
          get().toast(done[target], 'success')
          return true
        } catch {
          if (epoch === connectionEpoch) get().toast(t('流量重置未确认，请刷新后核对。', '流量重設未確認，請重新整理後核對。', 'Traffic reset could not be confirmed. Refresh to verify.'), 'error')
          return false
        } finally {
          set({ trafficResetBusy: false })
        }
      },

      deleteTimedOut: async (groupId, profileIds, run, revision) => {
        const epoch = connectionEpoch
        const res = await scope.host.rpc<{ removed: number; state: StateSnapshot }>('profiles/deleteTimedOut', {
          groupId, profileIds, run, revision
        })
        if (epoch !== connectionEpoch) return 0
        if (!get().applySnapshot(res.state)) return 0
        return res.removed
      },

      deduplicateProfiles: async (groupId) => {
        const epoch = connectionEpoch
        if (!Number.isInteger(groupId) || groupId <= 0) {
          throw new Error('Invalid groupId')
        }
        const res = await scope.host.rpc<{ removed: number; state: StateSnapshot }>('profiles/deduplicate', {
          groupId
        })
        if (epoch !== connectionEpoch || !get().applySnapshot(res.state)) return 0
        return res.removed
      },

      exportGroupLinks: async (groupId) => {
        if (!Number.isInteger(groupId) || groupId <= 0) {
          throw new Error('Invalid groupId')
        }
        return scope.host.rpc<{ links: string; exported: number; skipped: number; fields?: string[] }>('profiles/exportLinks', {
          groupId
        })
      },

      refreshTailscaleStatus: async () => {
        const seq = ++tailscaleRead
        const epoch = connectionEpoch
        const ts = await scope.host.rpc<TailscaleStatusSnapshot>('tailscale/status')
        if (epoch !== connectionEpoch || seq !== tailscaleRead || coreDisconnected) return get().tailscaleStatus
        const normalized = { ...ts, peers: ts?.peers || [] }
        set({ tailscaleStatus: normalized })
        return normalized
      },

      setTailscaleExitNode: async (stableId, exitNode) => {
        const epoch = connectionEpoch
        const res = await scope.host.rpc<{ status: TailscaleStatusSnapshot; state: StateSnapshot }>(
          'tailscale/setExitNode',
          { stableId, exitNode }
        ).catch(async err => {
          if (epoch === connectionEpoch) await get().refreshTailscaleStatus()
          throw err
        })
        if (epoch !== connectionEpoch) return
        if (res.state) get().applySnapshot(res.state)
      },

      pingTailscalePeer: async (peerIp, timeoutMs = 8000) => {
        return scope.host.rpc<TailscalePingResult>('tailscale/ping', { peerIp, timeoutMs })
      },

      logoutTailscale: async () => {
        const epoch = connectionEpoch
        const res = await scope.host.rpc<{ status: TailscaleStatusSnapshot; state: StateSnapshot }>('tailscale/logout')
        if (epoch === connectionEpoch && res.state) get().applySnapshot(res.state)
      },

      testProfiles: async (profileIds) => {
        const multi = profileIds.length > 1
        if (!profileIds.length || coreDisconnected || (multi && get().profileBatch)) return
        const probeId = probes.begin(profileIds, get().profiles)
        if (multi) lastProfileProbe = probeId
        set({
          testingProfileIds: testingProfiles(),
          ...(multi && { latestProbeRun: undefined, retryProfileIds: [], profileBatch: { id: probeId, cancelling: false } })
        })
        try {
          if (!pendingProbes.has(probeId) || (multi && get().profileBatch?.cancelling)) return
          const res = await scope.host.rpc<{
            run?: string; tested?: number; results?: Record<number, number>; incomplete?: number[]
            total?: number; deadlineExceeded?: boolean; skipped?: number[]; failed?: number[]
            probeId?: number; instance?: string; deltas?: ProbeDelta[]; cancelled?: boolean
          }>('urltest/batch', { profileIds, probeId })
          const pending = pendingProbes.get(probeId)
          if (!pending || (res?.instance && res.instance !== get().status?.serverInstanceId) ||
              (res?.probeId && res.probeId !== probeId)) return
          if (res?.run && res.deltas) probes.complete(probeId, res.run, res.deltas)
          else if (res?.run && res.tested && res.tested > new Set(profileIds).size - pending.size) {
            // A previous core may not send deltas. Only fetch a full snapshot if
            // its direct response accounts for more rows than the live events.
            await scheduleSnapshotResync(get,connectionEpoch)
          }
          if (!pendingProbes.has(probeId) || res?.cancelled || (multi && get().profileBatch?.cancelling)) return
          if (!multi) {
            const id = profileIds[0]
            if (res?.tested || res?.results?.[id] !== undefined || res?.deltas?.some(d => d.profileId === id)) {
              set(s => ({ retryProfileIds: (s.retryProfileIds ?? []).filter(item => item !== id) }))
            }
          } else if (res?.run && probeId === lastProfileProbe && profileIds.some(id => probes.valid(id, probeId))) {
            set({ latestProbeRun: res.run })
          }
          if (multi && res?.tested !== undefined && res.tested < (res.total ?? profileIds.length)) {
            const retryProfileIds = (res.incomplete ?? profileIds.filter(id => res.results?.[id] === undefined)).filter(id => probes.valid(id, probeId))
            const t = macText(get().settings?.language)
            const parts = [
              res.deadlineExceeded ? t('批量测速超时','批次測速逾時','Batch timed out') : t('测速进度','測速進度','Probe progress'),
              res.tested + '/' + (res.total ?? profileIds.length)
            ]
            if (res.failed?.length) parts.push(t('失败 ', '失敗 ', 'Failed ') + res.failed.length)
            if (res.skipped?.length) parts.push(t('跳过 ', '略過 ', 'Skipped ') + res.skipped.length)
            if (retryProfileIds.length) parts.push(t('可重试剩余节点 ', '可重試剩餘節點 ', 'Retry remaining nodes ') + retryProfileIds.length)
            set({ retryProfileIds })
            get().toast(parts.join(' · '), 'info')
          }
        } catch (err) {
          if (pendingProbes.has(probeId) && !macProbeCancelled(err)) get().toast((err as Error).message, 'error')
        } finally {
          if (multi && get().profileBatch?.id === probeId && get().profileBatch?.cancelling) {
            set({ retryProfileIds: Array.from(pendingProbes.get(probeId) ?? []) })
          }
          if (probes.finish(probeId, set)) {
            set({
              testingProfileIds: testingProfiles(),
              ...(get().profileBatch?.id === probeId && { profileBatch: null })
            })
          }
        }
      },

      cancelProfileTests: async (probeId) => {
        const batch = get().profileBatch
        if (batch?.id !== probeId || batch.cancelling) return
        set({ profileBatch: { ...batch, cancelling: true } })
        try {
          // Native IPC can deliver a quick cancel before the batch itself.
          // Retry only an explicit miss while the same request is still in flight.
          for (const delay of [0, 25, 100, 250]) {
            if (delay) await scope.wait(delay)
            if (get().profileBatch?.id !== probeId) return
            const res = await scope.host.rpc<{ cancelled?: boolean }>('urltest/cancel', { probeId })
            if (res?.cancelled !== false || get().profileBatch?.id !== probeId) return
          }
          throw new Error('urltest_cancel_pending')
        } catch {
          if (get().profileBatch?.id !== probeId) return
          set({ profileBatch: { id: probeId, cancelling: false } })
          get().toast(macText(get().settings?.language)(
            '未能取消批量测速，请重试。', '未能取消批量測速，請重試。', 'Could not cancel the batch. Please try again.'
          ), 'error')
        }
      },

      saveRule: async (rule, base, instance = get().status?.serverInstanceId) => {
        const epoch = connectionEpoch
        const t = macText(get().settings?.language)
        try {
          if (get().coreDisconnected || instance !== get().status?.serverInstanceId) throw new Error('stale rule')
          let payload: unknown = rule
          if (rule.id) {
            if (!base || base.id !== rule.id || !instance) {
              throw new Error('stale rule')
            }
            const { changes } = ruleDelta(base, rule)
            if (Object.keys(changes).length === 0) return true
            payload = { id: rule.id, instance, base, changes }
          }
          const snap = await scope.host.rpc<StateSnapshot>('rule/save', payload)
          if (epoch !== connectionEpoch) return false
          get().applySnapshot(snap)
          return true
        } catch (err) {
          if (epoch !== connectionEpoch) return false
          void scheduleSnapshotResync(get, epoch)
          get().toast(referenceIssue((err as Error).message, get()) || t(
            '未确认保存，请核对最新规则后再试。', '未確認儲存，請核對最新規則後再試。',
            'Save not confirmed. Check the latest rules before retrying.'), 'error')
          return false
        }
      },

      swapRuleOrder: async (first, second, revision, instance) => {
        const epoch = connectionEpoch
        try {
          const snap = await scope.host.rpc<StateSnapshot>('rule/swapOrder', { first, second, revision, instance })
          if (epoch === connectionEpoch) get().applySnapshot(snap)
        } catch (err) {
          if (epoch !== connectionEpoch) return
          void scheduleSnapshotResync(get, epoch)
          get().toast((err as Error).message, 'error')
        }
      },

      deleteRule: async (ruleId) => {
        try {
          const snap = await scope.host.rpc<StateSnapshot>('rule/delete', { ruleId })
          get().applySnapshot(snap)
        } catch (err) {
          get().toast((err as Error).message, 'error')
        }
      },

      resetDefaultRules: async (profileId, revision = get().configRevision) => {
        const epoch = connectionEpoch
        if (!profileId || !profileId.trim()) return
        try {
          const snap = await scope.host.rpc<StateSnapshot>('rule/resetDefaults', { profileId: profileId.trim(), revision })
          if (epoch !== connectionEpoch || !get().applySnapshot(snap)) return
          get().toast(macText(get().settings?.language)('已恢复默认路由规则','已恢復預設路由規則','Default routing rules restored'), 'success')
        } catch (err) {
          get().toast((err as Error).message, 'error')
        }
      },

      saveRoutingProfile: async (profile, seedDefaultRules = false) => {
        try {
          const res = await scope.host.rpc<{ profile: RoutingProfile; state: StateSnapshot }>('routingProfile/save', {
            profile,
            seedDefaultRules
          })
          get().applySnapshot(res.state)
          return res.profile
        } catch (err) {
          get().toast((err as Error).message, 'error')
          throw err
        }
      },

      duplicateRoutingProfile: async (sourceId, name) => {
        const res = await scope.host.rpc<{ profile: RoutingProfile; state: StateSnapshot }>('routingProfile/duplicate', {
          sourceId,
          name
        })
        get().applySnapshot(res.state)
        return res.profile
      },

      deleteRoutingProfile: async (id) => {
        try {
          const snap = await scope.host.rpc<StateSnapshot>('routingProfile/delete', { id })
          get().applySnapshot(snap)
        } catch (err) {
          get().toast((err as Error).message, 'error')
        }
      },

      selectRoutingProfile: async (id) => {
        try {
          const snap = await scope.host.rpc<StateSnapshot>('routingProfile/select', { id })
          get().applySnapshot(snap)
        } catch (err) {
          get().toast((err as Error).message, 'error')
        }
      },

      updateRuleSets: async () => {
        if (get().ruleSetUpdating || coreDisconnected) return
        const epoch = connectionEpoch
        ++ruleSetRead
        const priorErrors = new Map(get().ruleSetEntries.map(entry => [entry.tag, entry.lastError]))
        set({ ruleSetUpdating: true })
        try {
          const res = await scope.host.rpc<{
            updated: number; failedTags?: string[]; retainedTags?: string[]; skippedTags?: string[]
          }>('ruleset/updateAll')
          if (epoch !== connectionEpoch) return
          await get().loadRuleSets()
          if (epoch !== connectionEpoch) return
          // Older replies only contain the updated count. Only attribute
          // new errors to this run, not an unchanged historical warning.
          const failedTags = res.failedTags ?? get().ruleSetEntries
            .filter(e => e.lastError && priorErrors.get(e.tag) !== e.lastError)
            .map(e => e.tag)
          const summary = ruleSetResult({ ...res, failedTags }, macText(get().settings?.language))
          set({ruleSetFailedTags: summary.failed, ruleSetSkippedTags: summary.skipped})
          get().toast(summary.message, summary.tone)
        } catch (err) {
          if (epoch === connectionEpoch) get().toast((err as Error).message, 'error')
        } finally {
          if (epoch === connectionEpoch) set({ ruleSetUpdating: false })
        }
      },

      loadRuleSets: async () => {
        const seq = ++ruleSetRead
        const epoch = connectionEpoch
        try {
          const res = await scope.host.rpc<RuleSetsListResponse>('ruleset/list')
          if (seq !== ruleSetRead || epoch !== connectionEpoch) return
          set({ ruleSetEntries: res?.entries || [], ruleSetCatalog: res?.catalog || [], ruleSetListStale: false })
        } catch {
          if (seq === ruleSetRead && epoch === connectionEpoch) set({ ruleSetListStale: true })
        }
      },

      saveCustomRuleSet: async (entry) => {
        const epoch = connectionEpoch
        ++ruleSetRead
        const saved = await scope.host.rpc<RuleSetEntry>('ruleset/save', entry)
        if (epoch !== connectionEpoch) throw new Error('disconnected')
        set(clearRuleSetStatus(entry.tag))
        await get().loadRuleSets()
        return saved
      },

      updateSingleRuleSet: async (tag) => {
        const epoch = connectionEpoch
        ++ruleSetRead
        const updated = await scope.host.rpc<RuleSetEntry>('ruleset/update', { tag })
        if (epoch !== connectionEpoch) throw new Error('disconnected')
        set(clearRuleSetStatus(tag))
        await get().loadRuleSets()
        return updated
      },

      deleteCustomRuleSet: async (tag) => {
        const epoch = connectionEpoch
        ++ruleSetRead
        await scope.host.rpc('ruleset/delete', { tag })
        if (epoch !== connectionEpoch) throw new Error('disconnected')
        set(clearRuleSetStatus(tag))
        await get().loadRuleSets()
      },

      setFocusedPolicyGroupTag: (focusedPolicyGroupTag) => set({ focusedPolicyGroupTag }),

      savePolicyGroup: async (group, bindings = [], revision = get().configRevision) => {
        const epoch = connectionEpoch
        try {
          const res = await scope.host.rpc<{ group: PolicyGroup; state: StateSnapshot }>('policy/save', { group: !group.id && group.originGroupId ? {...group, userManaged: true} : group, bindings, revision, enable: true })
          if (epoch !== connectionEpoch) return false
          if (res?.state) get().applySnapshot(res.state)
          return true
        } catch (err) {
          get().toast((err as Error).message, 'error')
          return false
        }
      },

      deletePolicyGroup: async (id) => {
        try {
          const snap = await scope.host.rpc<StateSnapshot>('policy/delete', { id })
          get().applySnapshot(snap)
        } catch (err) {
          get().toast((err as Error).message, 'error')
        }
      },

      applyPolicyTemplate: async (revision = get().configRevision) => {
        const epoch = connectionEpoch
        try {
          const lang = get().settings?.language || 'ZH_CN'
          const snap = await scope.host.rpc<StateSnapshot>('policy/applyTemplate', { language: lang, revision, originGroupId: 0 })
          if (epoch !== connectionEpoch) return false
          get().applySnapshot(snap)
          return true
        } catch (err) {
          get().toast((err as Error).message, 'error')
          return false
        }
      },

      selectPolicyOutbound: async (groupTag, targetTag, subGroupId) => {
        if (get().runtimeSync !== 'ready') return
        if (macRouteBusy(get()) || get().status?.selectionRecoveryPending) return
        const epoch = connectionEpoch
        try {
          const snap = await scope.host.rpc<StateSnapshot>('policy/select', {
            groupTag,
            targetTag,
            ...(subGroupId ? { subGroupId } : {})
          })
          // Authoritative replies and broadcasts take the same route-change
          // path, including resync after a lost acknowledgement.
          if (epoch === connectionEpoch) get().applySnapshot(snap)
        } catch (err) {
          if (epoch !== connectionEpoch) return
          get().toast((err as Error).message, 'error')
          if (isMacDesktop) await scheduleSnapshotResync(get, epoch)
        }
      },

      testPolicyGroup: async (groupTag) => {
        if (get().testingGroupTags[groupTag]) return
        // Mark reachable leaf profile IDs as testing so each card stops spinning and reveals its
        // fresh latency the instant its streamed event/urlTestResult arrives.
        const rgByTag = new Map(get().runtimeGroups.map((g) => [g.tag, g]))
        const visited = new Set<string>()
        const leafIds: number[] = []
        const collectLeaves = (tag: string) => {
          if (visited.has(tag)) return
          visited.add(tag)
          const g = rgByTag.get(tag)
          if (!g) return
          for (const m of g.all || []) {
            if (rgByTag.has(m)) {
              collectLeaves(m)
            } else if (m.startsWith('node_')) {
              const pid = Number(m.slice(5))
              if (Number.isFinite(pid) && pid > 0) leafIds.push(pid)
            }
          }
        }
        collectLeaves(groupTag)
        const probeId = probes.begin(leafIds, get().profiles)
        set((s) => ({
          testingGroupTags: { ...s.testingGroupTags, [groupTag]: true },
          testingProfileIds: testingProfiles()
        }))
        try {
          const res = await scope.host.rpc<{ state?: StateSnapshot }>('policy/testGroup', { groupTag, timeoutMs: 5000, probeId })
          if (pendingProbes.has(probeId) && res?.state) get().applySnapshot(res.state)
        } catch (err) {
          if (pendingProbes.has(probeId) && !macProbeCancelled(err)) get().toast((err as Error).message, 'error')
        } finally {
          if (probes.finish(probeId, set)) {
            set((s) => {
              const nextGroups = { ...s.testingGroupTags }
              delete nextGroups[groupTag]
              return { testingGroupTags: nextGroups, testingProfileIds: testingProfiles() }
            })
          }
        }
      },

      refreshConnections: async () => {
        if (isMacDesktop && (get().coreDisconnected || get().status?.state !== 'RUNNING')) return
        const seq = ++connectionsReqSeq
        try {
          const list = await scope.host.rpc<ActiveConnection[]>('connections/list')
          if (seq !== connectionsReqSeq) return
          set({ connections: list || [] })
        } catch {
          // ignore
        }
      },

      clearConnections: () => {
        connectionsReqSeq += 1
        set({ connections: [] })
      },

      closeConnection: (id) => closeLiveConnections(get, id),
      closeAllConnections: () => closeLiveConnections(get),

      subscribeLogs: logs.subscribeLogs,
      clearLogs: logs.clearLogs,

      manageMacService: async (action) => {
        const { status, privilege, macServiceAction, coreDisconnected } = get()
        const caps = desktopNetwork(macEdition, status?.macNetwork)
        if (macEdition !== 'release' || coreDisconnected || macServiceAction || (!caps.systemProxy && !caps.tun)) return
        const mode = caps.tun ? 'tun' : 'systemProxy'
        if (action === 'install' && !canInstallMacService(status, privilege, get().macNetworkAction)) return
        if (action === 'revoke' && !canRevokeMacService(status, privilege, get().macNetworkAction)) return
        const epoch = connectionEpoch
        const valid = () => epoch === connectionEpoch && !get().coreDisconnected &&
          get().status?.serverInstanceId === status?.serverInstanceId &&
          desktopNetwork(macEdition, get().status?.macNetwork)[mode]
        set({ macServiceAction: action, macServiceIssue: null })
        if (action === 'revoke') {
          // Refresh both saved switches and service state, even if the prompt
          // was cancelled or its reply was lost. Never infer removal from a timeout.
          let failure: unknown
          try {
            await scope.host.rpc<PrivilegeStatus>('privilege/uninstall')
          } catch (err) {
            failure = err
          }
          try {
            if (!valid()) return
            const snap = await scope.host.rpc<StateSnapshot>('state/get')
            if (!valid() || snap.status?.serverInstanceId !== status?.serverInstanceId) return
            get().applySnapshot(snap)
            const current = get().privilege
            if (failure || current?.platform !== 'darwin' || current.serviceInstalled !== false ||
              current.serviceRunning !== false || current.tunReady !== false) throw failure
            const t = macText(get().settings?.language)
            get().toast(t('已撤销系统权限', '已撤銷系統權限', 'System access revoked'), 'success')
          } catch (err) {
            if (valid()) set({ macServiceIssue: macRevokeError(String(((failure || err) as Error)?.message || ''), get().settings?.language) })
          } finally {
            if (epoch === connectionEpoch) set({ macServiceAction: null })
          }
          return
        }
        let installing = action === 'install'
        try {
          if (installing) {
            await scope.host.rpc<PrivilegeStatus>('privilege/install')
            if (!valid()) return
            installing = false
          }
          const previous = get().privilege
          const current = await scope.host.rpc<PrivilegeStatus>('privilege/status')
          if (!valid() || get().privilege !== previous) return
          if (current?.platform !== 'darwin') throw new Error('Unexpected platform')
          set({ privilege: current })
          const t = macText(get().settings?.language)
          if (macNetworkAuthorized(current)) {
            get().closeTunPrompt()
            get().toast(t('已授予网络权限', '已授予網路權限', 'Network access authorized'), 'success')
          } else if (!macServiceRecovering(current)) {
            set({ macServiceIssue: macNetworkError(current.message === 'mac_network_update_required'
              ? current.message : 'mac_network_service_required', get().settings?.language) })
          }
        } catch (err) {
          if (!valid()) return
          const language = get().settings?.language
          set({ macServiceIssue: installing ? macInstallError(String((err as Error)?.message || ''), language)
            : macText(language)('无法检查网络权限，请重试。', '無法檢查網路權限，請重試。', 'Could not check network permissions. Try again.') })
        } finally {
          if (epoch === connectionEpoch) set({ macServiceAction: null })
        }
      },

      installPrivilege: async () => {
        if (isMacDesktop) return false
        try {
          await scope.host.rpc<PrivilegeStatus>('privilege/install')
          // Reconnect Electron Main to the newly installed Windows Service.
          await scope.host.reconnectCore()
          const snap = await scope.host.rpc<StateSnapshot>('state/get')
          get().applySnapshot(snap)
          const strings = resolveStrings(snap.settings?.language || 'ZH_CN')
          get().toast(strings.privReadyToast, 'success')
          return true
        } catch (err) {
          get().toast((err as Error).message, 'error')
          return false
        }
      },

      uninstallPrivilege: async () => {
        if (isMacDesktop) return
        try {
          await scope.host.rpc<PrivilegeStatus>('privilege/uninstall')
          await scope.host.reconnectCore()
          const snap = await scope.host.rpc<StateSnapshot>('state/get')
          get().applySnapshot(snap)
          get().toast('Privileged service removed', 'info')
        } catch (err) {
          get().toast((err as Error).message, 'error')
        }
      },
    }
  })

  if (isRadium) scope.own(useAppStore.subscribe(egress.watch))

  function dispose() {
    if (scope.disposed) return
    connectionEpoch++
    coreDisconnected = true
    snapshotGuard.reset()
    probes.reset()
    egress.clear()
    scope.dispose()
  }
  return Object.assign(useAppStore, { dispose })
}

export const useAppStore = createAppSession()
