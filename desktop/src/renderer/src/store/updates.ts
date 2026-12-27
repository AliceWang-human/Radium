import { isMacDesktop, macEdition } from '@/utils/identity'
import { canPrepareMacUpdate, macText, macUpdateActions } from '@/utils/macAccess'
import type { AppStoreState, AppWrite } from './model'
import type { SessionResources } from './session'

type DesktopUpdates = Pick<AppStoreState,
  'updateState' | 'setMacAutomatic' | 'checkDesktopUpdate' | 'downloadDesktopUpdate' |
  'pauseDesktopUpdate' | 'cancelDesktopUpdate' | 'installPending' | 'installAndRestartDesktopUpdate'
>

export function createUpdates(scope: SessionResources, set: AppWrite, get: () => AppStoreState): DesktopUpdates {
  return {
    updateState: null,
    setMacAutomatic: async (enabled) => {
      if (macEdition !== 'release') return
      const previous = get().updateState
      try {
        const st = await scope.host.updateSetAutomatic(enabled)
        if (get().updateState === previous) set({ updateState: st })
      } catch {
        get().toast(macText(get().settings?.language)(
          '无法保存自动检查设置。', '無法儲存自動檢查設定。', 'Could not save the update preference.'
        ), 'error')
      }
    },
    checkDesktopUpdate: async () => {
      if (isMacDesktop && macEdition !== 'release') return
      const previous = get().updateState
      try {
        const st = await scope.host.updateCheck()
        if (!isMacDesktop || get().updateState === previous) set({ updateState: st })
      } catch {
        get().toast(macText(get().settings?.language)(
          '检查更新失败，请稍后重试。', '檢查更新失敗，請稍後重試。', 'Update check failed. Please try again later.'
        ), 'error')
      }
    },

    downloadDesktopUpdate: async () => {
      const previous = get().updateState
      if (isMacDesktop && !macUpdateActions(previous).download) return
      try {
        const st = await scope.host.updateDownload()
        // A late reply must never undo a cancel, retry, or verification event.
        if (!isMacDesktop || get().updateState === previous) set({ updateState: st })
      } catch {
        get().toast(macText(get().settings?.language)(
          '下载失败，请重试。', '下載失敗，請重試。', 'Download failed. Try again.'
        ), 'error')
      }
    },

    pauseDesktopUpdate: async () => {
      const previous = get().updateState
      if (isMacDesktop && !macUpdateActions(previous).pause) return
      try {
        const st = await scope.host.updatePause()
        if (!isMacDesktop || get().updateState === previous) set({ updateState: st })
      } catch {
        get().toast(macText(get().settings?.language)(
          '无法暂停下载，请重试。', '無法暫停下載，請重試。', 'Could not pause the download. Try again.'
        ), 'error')
      }
    },

    cancelDesktopUpdate: async () => {
      const previous = get().updateState
      if (isMacDesktop && (get().installPending || !macUpdateActions(previous).cancel)) return
      try {
        const st = await scope.host.updateCancel()
        if (!isMacDesktop || get().updateState === previous) set({ updateState: st })
      } catch {
        get().toast(macText(get().settings?.language)(
          '取消更新失败，请重试。', '取消更新失敗，請重試。', 'Could not cancel the update. Try again.'
        ), 'error')
      }
    },

    installPending: false,
    installAndRestartDesktopUpdate: async () => {
      const previous = get().updateState
      if (isMacDesktop && (get().installPending || !macUpdateActions(previous).ready || !canPrepareMacUpdate(get()))) return
      if (isMacDesktop) set({ installPending: true })
      try {
        await scope.host.updateInstallAndRestart()
      } catch (err) {
        if (!isMacDesktop) get().toast((err as Error).message, 'error')
        else if (get().updateState === previous) get().toast(macText(get().settings?.language)(
          '安装失败，请重试。', '安裝失敗，請重試。', 'Installation failed. Try again.'
        ), 'error')
      } finally {
        if (isMacDesktop) set({ installPending: false })
      }
    }
  }
}
