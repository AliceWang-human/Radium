import { app, clipboard, dialog, ipcMain, nativeImage, shell, type BrowserWindow } from 'electron'
import { registerMacBackupHandlers } from './mac-backup'
import { isMacAppFrame } from './mac-window'
import { getAppVersion } from './app-version'
import { openDialogSchema, openExternalSchema, rpcCallSchema, windowActionSchema } from '../shared/schemas'
import type { DesktopMeta, StateSnapshot } from '../shared/types'
import type { CoreClient } from './core-client'
import type { TrayActionPayload, TrayController } from './tray'
import type { MacReleaseChecker } from './mac-updates'
import type { DesktopUpdater } from './updater'

async function readClipboardImage(): Promise<string | null> {
  for (const item of await clipboard.read()) {
    // Prefer the lossless representation when the clipboard offers both.
    for (const type of ['image/png', 'image/jpeg'] as const) {
      if (!item.types.includes(type)) continue
      const blob = await item.getType(type)
      if (!blob.size) continue
      const image = nativeImage.createFromBuffer(Buffer.from(await blob.arrayBuffer()))
      if (image.isEmpty()) continue
      // Limit QR import cost for large Retina screenshots.
      const { width, height } = image.getSize()
      const maxDim = Math.max(width, height)
      if (maxDim <= 1800) return image.toDataURL()
      const scale = 1800 / maxDim
      return image.resize({
        width: Math.max(1, Math.round(width * scale)),
        height: Math.max(1, Math.round(height * scale)),
        quality: 'good'
      }).toDataURL()
    }
  }
  return null
}

export function registerIpcHandlers(
  core: CoreClient,
  getWindow: () => BrowserWindow | null,
  tray: TrayController,
  updater: DesktopUpdater | undefined,
  onSnapshot?: (snap: StateSnapshot) => void,
  onResetSnapshotGuard?: () => void,
  consumePendingRoute?: () => string | null,
  macChecker?: MacReleaseChecker
): void {
  const handle: typeof ipcMain.handle = (channel, listener) => {
    ipcMain.handle(channel, (event, ...args) => {
      if (process.platform === 'darwin' && !isMacAppFrame(event, getWindow())) {
        throw new Error('Untrusted desktop frame')
      }
      return listener(event, ...args)
    })
  }
  const longRunningRpcMethods = new Set([
    'policy/testGroup',
    'urltest/batch',
    'subscription/add',
    'subscription/refresh',
    'subscription/refreshAll',
    'rules/updateRuleSets'
  ])

  handle('hacbox:rpc', async (_event, rawPayload) => {
    const parsed = rpcCallSchema.parse(rawPayload)
    if (process.platform === 'darwin' && parsed.method.startsWith('backup/')) {
      throw new Error('Use the backup file dialog')
    }
    if (['core/prepareBackground', 'core/cancelBackground', 'core/exitBackground'].includes(parsed.method)) {
      throw new Error('Reserved desktop lifecycle operation')
    }
    const timeoutMs = longRunningRpcMethods.has(parsed.method) ? 90000 : 35000
    const result = await core.call(parsed.method, parsed.params, timeoutMs)

    // A service check returns only privilege data. Refresh the native menu
    // from a versioned snapshot without replacing the current transport.
    if (process.platform === 'darwin' && parsed.method === 'privilege/status') {
      const current = await core.call<StateSnapshot>('state/get').catch(() => null)
      if (current) tray.updateState(current)
    }

    // Keep tray and dashboard origin guards synchronized whenever core returns a StateSnapshot
    if (result && typeof result === 'object') {
      const obj = result as Record<string, unknown>
      if (obj.settings && obj.status) {
        const snap = result as StateSnapshot
        tray.updateState(snap)
        onSnapshot?.(snap)
      } else if (obj.state && typeof obj.state === 'object' && (obj.state as Record<string, unknown>).settings) {
        const snap = obj.state as StateSnapshot
        tray.updateState(snap)
        onSnapshot?.(snap)
      }
    }
    return result
  })

  if (process.platform === 'darwin') {
    registerMacBackupHandlers(core, getWindow)
    // A retry may arrive after automatic recovery. Join the current transport
    // instead of replacing a live child or toggling its proxy.
    handle('hacbox:core:retry', async () => { await core.connect({ userRetry: true }) })
  }
  handle('hacbox:core:reconnect', async () => {
    const res = await core.reconnect()
    tray.resetSnapshotGuard()
    onResetSnapshotGuard?.()
    try {
      const snap = await core.call<StateSnapshot>('state/get')
      tray.updateState(snap)
      onSnapshot?.(snap)
    } catch {
      // ignore
    }
    return res
  })

  handle('hacbox:meta', (): DesktopMeta => ({
    appVersion: getAppVersion(),
    systemProxyCheck: tray.getMenuState()?.status.systemProxyCheck,
    platform: process.platform,
    arch: process.arch,
    dataDir: core.dataDir,
    isDev: !app.isPackaged
  }))

  handle('hacbox:window', (_event, rawAction) => {
    const action = windowActionSchema.parse(rawAction)
    const win = getWindow()
    if (!win) return
    switch (action) {
      case 'minimize':
        win.minimize()
        break
      case 'maximize':
        if (win.isMaximized()) {
          win.unmaximize()
        } else {
          win.maximize()
        }
        break
      case 'hide':
        win.hide()
        break
      case 'close':
        win.close()
        break
    }
  })

  handle('hacbox:window:isMaximized', () => {
    return getWindow()?.isMaximized() ?? false
  })

  handle('hacbox:window:setBg', (_event, hex: unknown) => {
    if (typeof hex === 'string' && /^#[0-9a-fA-F]{6}$/.test(hex)) {
      getWindow()?.setBackgroundColor(hex)
    }
  })

  handle('hacbox:clipboard:read', () => clipboard.readText())
  handle('hacbox:clipboard:readImage', readClipboardImage)
  handle('hacbox:clipboard:write', (_event, text: unknown) => {
    if (typeof text === 'string') return clipboard.writeText(text)
  })

  handle('hacbox:dialog:pick', async (_event, rawOpts) => {
    const opts = openDialogSchema.parse(rawOpts)
    const win = getWindow()
    const properties: Array<'openFile' | 'openDirectory' | 'treatPackageAsDirectory'> =
      opts.mode === 'directory' ? ['openDirectory'] : ['openFile']

    const filters =
      opts.mode === 'file'
        ? process.platform === 'win32'
          ? [{ name: 'Executables', extensions: ['exe', 'bat', 'cmd'] }, { name: 'All Files', extensions: ['*'] }]
          : process.platform === 'darwin'
            ? [{ name: 'Applications', extensions: ['app'] }, { name: 'All Files', extensions: ['*'] }]
            : [{ name: 'All Files', extensions: ['*'] }]
        : undefined

    const res = win
      ? await dialog.showOpenDialog(win, { title: opts.title, properties, filters })
      : await dialog.showOpenDialog({ title: opts.title, properties, filters })

    if (res.canceled || res.filePaths.length === 0) return null
    return res.filePaths[0]
  })

  handle('hacbox:shell:openDataDir', async () => {
    await shell.openPath(core.dataDir)
  })

  handle('hacbox:shell:openExternal', async (_event, rawUrl) => {
    const valid = openExternalSchema.parse(rawUrl)
    if (valid.startsWith('https://') || valid.startsWith('http://')) {
      await shell.openExternal(valid)
    }
  })

  handle('hacbox:loginItem:set', (_event, enabled: unknown) => {
    // Only a packaged lab app has a dedicated login item. Never register Electron.app.
    if (process.platform === 'darwin' && !app.isPackaged) return false
    const openAtLogin = Boolean(enabled)
    app.setLoginItemSettings({ openAtLogin })
    return app.getLoginItemSettings().openAtLogin
  })

  const checker = process.platform === 'darwin' ? macChecker : updater
  const requireUpdater = () => {
    if (!checker) throw new Error('App updates are disabled in this build')
    return checker
  }
  handle('hacbox:update:getState', () => checker?.getState() ?? null)
  handle('hacbox:update:check', (_event, opts?: { silent?: boolean }) => {
    if (!checker) throw new Error('App updates are disabled in this build')
    return checker.check({ silent: opts?.silent === true })
  })
  if (process.platform === 'darwin' && macChecker) {
    handle('hacbox:update:setAutomatic', (_event, enabled: boolean) => macChecker.setAutomatic(enabled))
    handle('hacbox:update:openRelease', () => {
      const state = macChecker.getState()
      if (!state.hasUpdate || !state.release) throw new Error('No pending release')
      return shell.openExternal(state.release.htmlUrl)
    })
  }
  handle('hacbox:update:download', () => requireUpdater().download())
  handle('hacbox:update:pause', () => {
    if (process.platform === 'darwin' || !updater) throw new Error('Pausing is disabled in this build')
    return updater.pause()
  })
  handle('hacbox:update:cancel', () => requireUpdater().cancel())
  handle('hacbox:update:installAndRestart', () => requireUpdater().installAndRestart().then(() => undefined))

  handle('hacbox:nav:consumePending', () => consumePendingRoute?.() ?? null)

  handle('hacbox:tray:getState', () => tray.getMenuState())
  handle('hacbox:tray:action', (_event, payload: TrayActionPayload) => tray.performAction(payload))
  handle('hacbox:tray:resize', (event, dims: { width?: number; height?: number }) => {
    if (typeof dims?.width === 'number' && typeof dims?.height === 'number') {
      tray.resizePopup(dims.width, dims.height, event.sender)
    }
  })
  handle('hacbox:tray:failed', (event) => tray.failPopup(event.sender))
  handle('hacbox:tray:hide', (event) => tray.hidePopup(event.sender))
}
