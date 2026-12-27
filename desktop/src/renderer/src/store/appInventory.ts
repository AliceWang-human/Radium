import { defaultMixedPort, isMacDesktop } from '@/utils/identity'
import { resolveStrings } from '@/i18n/strings'
import type { AppBundleInfo, InstalledAppInfo, RunningProcessInfo } from '@shared/types'
import type { AppStoreState, AppWrite } from './model'
import type { SessionResources } from './session'

type AppInventory = Pick<AppStoreState,
  'appBundles' | 'bundlesLoading' | 'syncingBundleIds' | 'installedApps' |
  'runningProcesses' | 'appsLoading' | 'processesLoading' | 'loadAppBundles' |
  'toggleAppBundle' | 'syncLocalTool' | 'loadInstalledApps' | 'loadRunningProcesses'
>

export function createAppInventory(scope: SessionResources, set: AppWrite, get: () => AppStoreState): AppInventory {
  let installedAppsInFlight: Promise<void> | null = null
  let installedAppsReqSeq = 0
  let runningProcsReqSeq = 0
  let appBundlesReadSeq = 0
  let toolSyncSeq = 0
  let bundleSyncCommitGen = 0
  const toolSyncWriteSeqById: Record<string, number> = {}
  const toolSyncCommittedById: Record<
    string,
    { commitGen: number; syncActive: boolean; syncTarget?: string }
  > = {}

  return {
    appBundles: [],
    bundlesLoading: false,
    syncingBundleIds: {},
    installedApps: [],
    runningProcesses: [],
    appsLoading: false,
    processesLoading: false,

    loadAppBundles: async (refresh = false, opts) => {
      const silent = Boolean(opts?.silent)
      const readSeq = ++appBundlesReadSeq
      const startCommitGen = bundleSyncCommitGen
      set({ bundlesLoading: true })
      try {
        const bundles = await scope.host.rpc<AppBundleInfo[]>('apps/bundles', { refresh })
        if (readSeq === appBundlesReadSeq) {
          const merged = (bundles || []).map((b) => {
            const committed = toolSyncCommittedById[b.id]
            if (committed && committed.commitGen > startCommitGen) {
              return {
                ...b,
                syncActive: committed.syncActive,
                syncTarget: committed.syncTarget
              }
            }
            return b
          })
          set((s) => ({
            appBundles:
              merged.length === 0 && s.appBundles.length === 0
                ? s.appBundles
                : merged,
            bundlesLoading: false
          }))
        }
      } catch (err) {
        if (readSeq === appBundlesReadSeq) {
          set({ bundlesLoading: false })
          if (!silent) {
            get().toast((err as Error).message, 'error')
          }
        }
      }
    },

    toggleAppBundle: async (target, id) => {
      const current = get().settings
      if (!current) return
      if (target === 'winbridge') {
        const existing = current.winBridgeBundles || []
        const isEnabled = existing.includes(id)
        const next = isEnabled ? existing.filter((x) => x !== id) : [...existing, id]
        await get().updateSettings({ winBridgeBundles: next }, Boolean(current.winBridgeEnabled))
      } else {
        const existing = current.tunAppBundles || []
        const isEnabled = existing.includes(id)
        const next = isEnabled ? existing.filter((x) => x !== id) : [...existing, id]
        await get().updateSettings(
          {
            tunAppBundles: next,
            ...(!isMacDesktop && next.length > 0 && !current.perAppEnabled ? { perAppEnabled: true } : {})
          },
          Boolean(current.tunEnabled && (!isMacDesktop || current.perAppEnabled))
        )
      }
    },

    syncLocalTool: async (id, name, enable) => {
      const writeSeq = ++toolSyncSeq
      toolSyncWriteSeqById[id] = writeSeq
      set((s) => ({ syncingBundleIds: { ...s.syncingBundleIds, [id]: true } }))
      try {
        const bundles = await scope.host.rpc<AppBundleInfo[]>('apps/syncLocalTool', { id, enable })
        const updatedEntry = (bundles || []).find((b) => b.id === id)
        const nextSyncActive = updatedEntry ? Boolean(updatedEntry.syncActive) : enable
        const nextSyncTarget = updatedEntry ? updatedEntry.syncTarget : undefined
        if (toolSyncWriteSeqById[id] === writeSeq) {
          const commitGen = ++bundleSyncCommitGen
          toolSyncCommittedById[id] = {
            commitGen,
            syncActive: nextSyncActive,
            syncTarget: nextSyncTarget
          }
          set((s) => {
            // Merge ONLY this tool's syncActive + syncTarget so concurrent writes for other tools
            // and fresh loadAppBundles install metadata are preserved.
            const nextBundles =
              s.appBundles.length > 0
                ? s.appBundles.map((b) =>
                    b.id === id
                      ? { ...b, syncActive: nextSyncActive, syncTarget: nextSyncTarget }
                      : b
                  )
                : bundles || []
            return { appBundles: nextBundles }
          })
        }
        const settings = get().settings
        const strings = resolveStrings(settings?.language || 'ZH_CN')
        get().toast(
          enable ? strings.syncConfigToast(name, settings?.mixedPort || defaultMixedPort) : strings.syncConfigClearedToast(name),
          'success'
        )
      } catch (err) {
        get().toast((err as Error).message, 'error')
      } finally {
        set((s) => {
          const next = { ...s.syncingBundleIds }
          delete next[id]
          return { syncingBundleIds: next }
        })
      }
    },

    loadInstalledApps: async (opts) => {
      const silent = Boolean(opts?.silent)
      const force = Boolean(opts?.force)
      if (installedAppsInFlight && !force) {
        return installedAppsInFlight
      }
      const seq = ++installedAppsReqSeq
      set({ appsLoading: true })
      const task = (async () => {
        try {
          const apps = await scope.host.rpc<InstalledAppInfo[]>('apps/installed', { refresh: force })
          if (seq === installedAppsReqSeq) {
            set((s) => ({
              installedApps:
                (!apps || apps.length === 0) && s.installedApps.length === 0
                  ? s.installedApps
                  : apps || [],
              appsLoading: false
            }))
          }
        } catch (err) {
          if (seq === installedAppsReqSeq) {
            set({ appsLoading: false })
            if (!silent) {
              get().toast((err as Error).message, 'error')
            }
          }
        } finally {
          if (seq === installedAppsReqSeq) {
            installedAppsInFlight = null
          }
        }
      })()
      installedAppsInFlight = task
      return task
    },

    loadRunningProcesses: async () => {
      const seq = ++runningProcsReqSeq
      set({ processesLoading: true })
      try {
        const procs = await scope.host.rpc<RunningProcessInfo[]>('apps/running')
        if (seq === runningProcsReqSeq) {
          set((s) => ({
            runningProcesses:
              (!procs || procs.length === 0) && s.runningProcesses.length === 0
                ? s.runningProcesses
                : procs || [],
            processesLoading: false
          }))
        }
      } catch {
        if (seq === runningProcsReqSeq) {
          set({ processesLoading: false })
        }
      }
    },

    // Check never prompts. Grants and revocation require separate user actions.
  }
}
