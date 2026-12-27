import { desktopNetwork } from '@shared/types'
import { isMacDesktop, macEdition } from '@/utils/identity'
import type { AppStoreState, AppWrite } from './model'

type Navigation = Pick<AppStoreState,
  | 'setTab'
  | 'setToolsDetail'
  | 'setUpdateTab'
  | 'setViewingGroupId'
  | 'openUpdateCenter'
  | 'setSidebarMode'
  | 'openTunPrompt'
  | 'closeTunPrompt'
  | 'openGuide'
  | 'closeGuide'
  | 'openOnboarding'
  | 'closeOnboarding'
  | 'cycleSidebarMode'
  | 'openSubPage'
  | 'goBack'
>

export function createNavigation(set: AppWrite, get: () => AppStoreState): Navigation {
  return {
    setTab: (tab) => set({ activeTab: tab, subPage: null }),
    setToolsDetail: (toolsDetail) => set({ toolsDetail }),
    setUpdateTab: (updateTab) => set({ updateTab }),
    setViewingGroupId: (viewingGroupId) => set({ viewingGroupId }),
    openUpdateCenter: (tab = 'app', isSplit = false) =>
      set((s) => ({
        updateTab: tab,
        toolsDetail: 'updates',
        subPage: isSplit ? s.subPage : 'updates'
      })),
    setSidebarMode: (sidebarMode) => set({ sidebarMode }),
    openTunPrompt: (target = null) => {
      const caps = desktopNetwork(macEdition, get().status?.macNetwork)
      if (isMacDesktop
        ? !get().coreDisconnected && (target === 'tun' || target === 'systemProxy') && caps[target]
        : caps.tun && target !== 'systemProxy') {
        set({ tunPromptOpen: true, tunPromptTarget: target })
      }
    },
    closeTunPrompt: () => set({ tunPromptOpen: false, tunPromptTarget: null }),
    openGuide: () => set({ guideOpen: true }),
    closeGuide: () => set({ guideOpen: false }),
    openOnboarding: () => set({ onboardingOpen: true }),
    closeOnboarding: () => set({ onboardingOpen: false }),
    cycleSidebarMode: (currentlyCollapsed) =>
      set((s) => {
        if (isMacDesktop || s.meta?.platform === 'darwin') {
          if (currentlyCollapsed) return s
          return { sidebarMode: s.sidebarMode === 'auto' ? 'hidden' : 'auto' }
        }
        if (s.sidebarMode === 'hidden') return { sidebarMode: 'auto' }
        if (s.sidebarMode === 'collapsed' || currentlyCollapsed) return { sidebarMode: 'hidden' }
        return { sidebarMode: 'collapsed' }
      }),
    openSubPage: (page) =>
      set((s) => ({
        subPage: page,
        toolsDetail: page ?? s.toolsDetail
      })),
    goBack: () => set({ subPage: null }),
  }
}
