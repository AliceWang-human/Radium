import { contextBridge, ipcRenderer } from 'electron'
import * as macBuild from '../shared/mac-lab.json'
import type { MacBackupBridge } from '../shared/mac-backup'
import type { DesktopMeta, DesktopUpdateState, LoginItemState, OutboundMode } from '../shared/types'
import type { TrayMenuState } from '../shared/tray-state'

if (process.platform === 'darwin') {
  ipcRenderer.on('hacbox:window:fullScreen', (_event, fullScreen: boolean) => {
    document.documentElement?.toggleAttribute('data-mac-fullscreen', fullScreen === true)
  })
}

// All Prism dialogs are portals attached directly to body. Inspect only their
// presence, including nested previews and editor summaries without a text field.
// Keep this private to preload: neither form values nor selectors cross IPC.
if (process.platform === 'darwin') {
  let stopWaiting: (() => void) | undefined
  ipcRenderer.on('hacbox:lightweight:check', (_event, request: number) => {
    stopWaiting?.()
    if (!request) return
    const check = () => {
      if (!document.body || document.querySelector('[role="dialog"], dialog[open], [data-lightweight-draft]')) return
      stopWaiting?.()
      ipcRenderer.send('hacbox:lightweight:ready', request)
    }
    const observer = new MutationObserver(check)
    const start = () => {
      observer.observe(document.body, { childList: true })
      check()
    }
    stopWaiting = () => {
      document.removeEventListener('DOMContentLoaded', start)
      observer.disconnect()
      stopWaiting = undefined
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true })
    else start()
  })
}

const macBackup: MacBackupBridge | undefined = process.platform === 'darwin' ? {
  save: password => ipcRenderer.invoke('hacbox:backup:save', password),
  choose: () => ipcRenderer.invoke('hacbox:backup:choose'),
  preview: (id, password) => ipcRenderer.invoke('hacbox:backup:preview', id, password),
  confirm: id => ipcRenderer.invoke('hacbox:backup:confirm', id),
  discard: id => ipcRenderer.invoke('hacbox:backup:discard', id)
} : undefined

const api = {
  macBackup,
  macEdition: process.platform === 'darwin' ? macBuild.edition : undefined,
  isMacLab: process.platform === 'darwin' && macBuild.edition === 'lab',
  rpc: <T = unknown>(method: string, params?: unknown): Promise<T> =>
    ipcRenderer.invoke('hacbox:rpc', { method, params }),

  reconnectCore: (): Promise<{ mode: 'service' | 'stdio' | 'background'; sessionGeneration?: number }> =>
    ipcRenderer.invoke('hacbox:core:reconnect'),

  retryCore: (): Promise<void> => ipcRenderer.invoke('hacbox:core:retry'),

  getMeta: (): Promise<DesktopMeta> =>
    ipcRenderer.invoke('hacbox:meta'),

  windowAction: (action: 'minimize' | 'maximize' | 'close' | 'hide'): Promise<void> =>
    ipcRenderer.invoke('hacbox:window', action),

  isMaximized: (): Promise<boolean> =>
    ipcRenderer.invoke('hacbox:window:isMaximized'),

  readClipboard: (): Promise<string> =>
    ipcRenderer.invoke('hacbox:clipboard:read'),

  readClipboardImage: (): Promise<string | null> =>
    ipcRenderer.invoke('hacbox:clipboard:readImage'),

  writeClipboard: (text: string, _sensitive?: boolean): Promise<void> =>
    ipcRenderer.invoke('hacbox:clipboard:write', text),

  pickPath: (mode: 'file' | 'directory', title?: string): Promise<string | null> =>
    ipcRenderer.invoke('hacbox:dialog:pick', { mode, title }),

  openDataDir: (): Promise<void> =>
    ipcRenderer.invoke('hacbox:shell:openDataDir'),

  openExternal: (url: string): Promise<void> =>
    ipcRenderer.invoke('hacbox:shell:openExternal', url),

  setLaunchAtLogin: (enabled: boolean): Promise<boolean> =>
    ipcRenderer.invoke('hacbox:loginItem:set', enabled),

  setThemeBackground: (hex: string): Promise<void> =>
    ipcRenderer.invoke('hacbox:window:setBg', hex),

  onCoreEvent: (cb: (event: { method: string; params: unknown }) => void): (() => void) => {
    const handler = (_e: Electron.IpcRendererEvent, payload: { method: string; params: unknown }) => {
      cb(payload)
    }
    ipcRenderer.on('hacbox:coreEvent', handler)
    return () => ipcRenderer.removeListener('hacbox:coreEvent', handler)
  },

  onWindowStateChange: (cb: (maximized: boolean) => void): (() => void) => {
    const handler = (_e: Electron.IpcRendererEvent, maximized: boolean) => cb(maximized)
    ipcRenderer.on('hacbox:windowState', handler)
    return () => ipcRenderer.removeListener('hacbox:windowState', handler)
  },

  updateGetState: (): Promise<DesktopUpdateState | null> => ipcRenderer.invoke('hacbox:update:getState'),
  updateCheck: (opts?: { silent?: boolean }): Promise<DesktopUpdateState> =>
    ipcRenderer.invoke('hacbox:update:check', opts),
  updateSetAutomatic: (enabled: boolean): Promise<DesktopUpdateState> =>
    ipcRenderer.invoke('hacbox:update:setAutomatic', enabled),
  updateOpenRelease: (): Promise<void> => ipcRenderer.invoke('hacbox:update:openRelease'),
  updateDownload: (): Promise<DesktopUpdateState> => ipcRenderer.invoke('hacbox:update:download'),
  updatePause: (): Promise<DesktopUpdateState> => ipcRenderer.invoke('hacbox:update:pause'),
  updateCancel: (): Promise<DesktopUpdateState> => ipcRenderer.invoke('hacbox:update:cancel'),
  updateInstallAndRestart: (): Promise<void> => ipcRenderer.invoke('hacbox:update:installAndRestart'),
  onUpdateStateChange: (cb: (state: DesktopUpdateState) => void): (() => void) => {
    const handler = (_e: Electron.IpcRendererEvent, state: DesktopUpdateState) => cb(state)
    ipcRenderer.on('hacbox:updateState', handler)
    return () => ipcRenderer.removeListener('hacbox:updateState', handler)
  },

  consumePendingRoute: (): Promise<string | null> => ipcRenderer.invoke('hacbox:nav:consumePending'),
  onNavigate: (cb: (route: string) => void): (() => void) => {
    const handler = (_e: Electron.IpcRendererEvent, route: string) => cb(route)
    ipcRenderer.on('hacbox:navigate', handler)
    return () => ipcRenderer.removeListener('hacbox:navigate', handler)
  },

  trayGetState: (): Promise<TrayMenuState | null> => ipcRenderer.invoke('hacbox:tray:getState'),
  trayAction: (
    payload:
      | { type: 'showMain' }
      | { type: 'openUpdates' }
      | { type: 'toggleCore' }
      | { type: 'setMode'; mode: OutboundMode }
      | { type: 'selectProfile'; profileId: number }
      | { type: 'toggleFlag'; key: 'systemProxyEnabled' | 'tunEnabled' | 'winBridgeEnabled' }
      | { type: 'quit' }
  ): Promise<void> => ipcRenderer.invoke('hacbox:tray:action', payload),
  trayResize: (width: number, height: number): Promise<void> =>
    ipcRenderer.invoke('hacbox:tray:resize', { width, height }),
  trayFailed: (): Promise<void> => ipcRenderer.invoke('hacbox:tray:failed'),
  trayHide: (): Promise<void> => ipcRenderer.invoke('hacbox:tray:hide'),
  onTrayState: (cb: (snap: TrayMenuState) => void): (() => void) => {
    const handler = (_e: Electron.IpcRendererEvent, snap: TrayMenuState) => cb(snap)
    ipcRenderer.on('hacbox:trayState', handler)
    return () => ipcRenderer.removeListener('hacbox:trayState', handler)
  }
}

contextBridge.exposeInMainWorld('hacbox', api)

export type HacBoxBridge = typeof api & {
  readonly macCapabilities?: Readonly<{
    contract: 1
    platform: 'darwin'
    product: 'Radium'
    handoff: boolean
    perApp: boolean
    ruleSets: boolean
    mcp: boolean
    idleIp: boolean
    loginItem: boolean
  }>
  macTrialPending?: () => boolean
  macRendererReady?: (version:string, epoch:number) => void
  macOperations?: import('../shared/operations').OperationBridge
  macShare?: {
    qr: (payload: string) => Promise<string>
    save: (format: 'png' | 'txt', payload: string) => Promise<boolean>
  }
  /** An explicit request to leave the running proxy in a separate process. */
  macHandoff?: () => Promise<void>
  /** Only the local endpoint is returned. Native code handles the access token. */
  macDashboard?: () => Promise<void>
  macMcp?: (action: 'status' | 'enable' | 'disable' | 'rotate' | 'copy-config' | 'copy-token') => Promise<string>
  /** ServiceManagement owns the Rust desktop login item, independently of the core. */
  macLoginItem?: (enabled?: boolean) => Promise<LoginItemState>
  /** The core resolves tool configuration paths under its private HOME. */
  isolatedToolHome?: boolean
}
