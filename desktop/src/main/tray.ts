import { appendFile, existsSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { app, BrowserWindow, clipboard, dialog, Menu, nativeImage, screen, Tray, type Rectangle } from 'electron'
import type { CoreClient } from './core-client'
import type { UserSessionSysProxy } from './sysproxy'
import { canSelectMacProfile, desktopNetwork, macGrantNeeded, macNetworkAuthorized, type OutboundMode, type StateSnapshot, type SystemProxyCheck } from '../shared/types'
import { buildTrayState, type TrayMenuState, type TrayUpdateNotice } from '../shared/tray-state'
import * as lab from '../shared/mac-lab.json'

const isMacOS = process.platform === 'darwin'
const macEdition = isMacOS ? lab.edition : undefined
const appName = isMacOS ? lab.productName : 'HacBox'

// Preserve the full settings for updates, but release the rest of the core snapshot.
type TraySnapshot = Pick<StateSnapshot, 'settings' | 'status' | 'serverInstanceId' | 'snapshotRevision' | 'privilege'> & {
  menu: TrayMenuState
}

function labEndpoint(snapshot: Pick<StateSnapshot, 'settings' | 'status'> | null): string | null {
  if (!snapshot) return null
  const { settings, status } = snapshot
  const port = status.state === 'RUNNING' ? status.mixedPort : settings.mixedPort
  return Number.isInteger(port) && port >= 1024 && port <= 65535 ? `127.0.0.1:${port}` : null
}

type LabListener = { key: string; port: number; ready: boolean; checking: boolean }

function labListenerKey(status: StateSnapshot['status'], instanceId: string): string {
  return status.state === 'RUNNING' ? [instanceId, status.connectedSinceMs, status.mixedPort].join('/') : ''
}

function proxyWarning(snapshot: TraySnapshot | null) {
  if (macEdition !== 'release' || snapshot?.status.macNetwork?.edition !== 'release') return null
  const { settings, status } = snapshot
  if (status.proxyRecoveryPending || status.macStopDeferred) return 'recovery'
  const failed = status.lastError?.includes('mac_proxy_conflict') || status.lastError?.includes('mac_proxy_apply_failed')
  if (status.state === 'RUNNING' && status.macNetwork?.systemProxy && (settings.systemProxyEnabled || failed) &&
    (!status.systemProxyActive || status.systemProxyWaiting)) return 'unconfirmed'
  return null
}

// Opening the menu while state/get is in flight can replace an otherwise
// identical snapshot. Bind actions to the session rather than object identity.
function sameMacSession(s: TraySnapshot, next: TraySnapshot | null) {
  return next && (s.serverInstanceId || s.status.serverInstanceId) === (next.serverInstanceId || next.status.serverInstanceId) &&
    s.status.state === next.status.state && s.status.connectedSinceMs === next.status.connectedSinceMs &&
    Boolean(s.status.macStopDeferred) === Boolean(next.status.macStopDeferred) &&
    labEndpoint(s) === labEndpoint(next) && proxyWarning(s) === proxyWarning(next)
}

function sameMacStartOptions(s: TraySnapshot, next: TraySnapshot | null) {
  return next && s.settings.systemProxyEnabled === next.settings.systemProxyEnabled &&
    s.settings.tunEnabled === next.settings.tunEnabled &&
    s.status.macNetwork?.edition === next.status.macNetwork?.edition &&
    s.status.macNetwork?.systemProxy === next.status.macNetwork?.systemProxy &&
    s.status.macNetwork?.tun === next.status.macNetwork?.tun &&
    macNetworkAuthorized(s.privilege) === macNetworkAuthorized(next.privilege) &&
    s.settings.selectedProfileId === next.settings.selectedProfileId
}

// The core can change live modes without changing the listener or saved flags.
function sameMacModeOptions(s: TraySnapshot, next: TraySnapshot | null) {
  return next && sameMacSession(s, next) && sameMacStartOptions(s, next) &&
    s.status.systemProxyActive === next.status.systemProxyActive &&
    s.status.systemProxyWaiting === next.status.systemProxyWaiting &&
    s.status.tunActive === next.status.tunActive &&
    s.settings.tunStack === next.settings.tunStack && s.settings.tunMtu === next.settings.tunMtu
}

type MacModeKey = 'systemProxyEnabled' | 'tunEnabled'

function macModeAction(s: TraySnapshot, key: MacModeKey): 'start' | 'stop' | 'mode' | null {
  const caps = desktopNetwork(macEdition, s.status.macNetwork)
  const { status } = s
  if (!(key === 'tunEnabled' ? caps.tun : caps.systemProxy) ||
      status.macStopDeferred || status.coreCleanupPending ||
      (status.state !== 'RUNNING' && status.state !== 'STOPPED')) return null
  // Even after a grant expires, a user can still disconnect or retry recovery.
  if (key === 'systemProxyEnabled' && ((status.state === 'RUNNING' && status.systemProxyActive && !status.systemProxyWaiting) ||
      (proxyWarning(s) && s.settings.systemProxyEnabled))) return 'stop'
  if (status.proxyRecoveryPending) return null
  const ready = macNetworkAuthorized(s.privilege)
  // Turning off a legacy TUN-only session must not enable a new system proxy.
  if (key === 'tunEnabled' && status.state === 'RUNNING' && status.tunActive &&
      (!ready || !caps.systemProxy || !status.systemProxyActive || status.systemProxyWaiting)) return 'stop'
  if (!caps.systemProxy || status.systemProxyWaiting || !ready) return null
  return status.state === 'STOPPED' ? 'start' : 'mode'
}

function nativeLabels(snapshot: TraySnapshot | null) {
  const lang = snapshot?.settings.language || (isMacOS ? 'SYSTEM' : 'ZH_CN')
  const locale = isMacOS && lang === 'SYSTEM' ? app.getLocale() : lang
  const chinese = /^zh/i.test(locale)
  const traditional = /^zh[-_](tw|hk|hant|mo)/i.test(locale)
  return (cn: string, tw: string, en: string) => !chinese ? en : traditional ? tw : cn
}

function labStatus(snapshot: TraySnapshot | null, text: ReturnType<typeof nativeLabels>) {
  const endpoint = labEndpoint(snapshot)
  const state = snapshot?.status.state
  if (!state) return text('正在读取状态', '正在讀取狀態', 'Loading status')
  const warning = proxyWarning(snapshot)
  if (warning) {
    const proxy = warning === 'recovery' ? text('系统代理待恢复', '系統代理待復原', 'Proxy recovery pending')
      : text('系统代理未确认', '系統代理未確認', 'System proxy unconfirmed')
    if (state === 'STOPPED') return text('本地核心已停止', '本機核心已停止', 'Local core stopped') + ' · ' + proxy
    if (state === 'RUNNING') return text('本地核心运行中', '本機核心執行中', 'Local core running') +
      (endpoint ? ` · ${endpoint}` : '') + ' · ' + proxy
  }
  const label = {
    RUNNING: text('运行中', '執行中', 'Running'),
    STOPPED: text('已停止', '已停止', 'Stopped'),
    STARTING: text('正在启动', '正在啟動', 'Starting'),
    STOPPING: text('正在停止', '正在停止', 'Stopping')
  }[state]
  return endpoint ? `${label} · ${endpoint}` : label
}

export type TrayActionPayload =
  | { type: 'showMain' }
  | { type: 'openUpdates' }
  | { type: 'toggleCore' }
  | { type: 'setMode'; mode: OutboundMode }
  | { type: 'selectProfile'; profileId: number }
  | { type: 'toggleFlag'; key: 'systemProxyEnabled' | 'tunEnabled' | 'winBridgeEnabled' }
  | { type: 'quit' }

export class TrayController {
  private tray: Tray | null = null
  private popup: BrowserWindow | null = null
  private popupLoaded = false
  private popupMeasured = false
  private nativeMenuOpen = false
  private macMenu: Menu | null = null
  private macMenuDirty = false
  private pendingShow = false
  private popupShownAt = 0
  private clickId = 0
  private blurTimer: ReturnType<typeof setTimeout> | null = null
  private readyTimer: ReturnType<typeof setTimeout> | null = null
  private idleDestroyTimer: ReturnType<typeof setTimeout> | null = null
  private lastAnchor: { x: number; y: number } | null = null
  private popupSize = { width: 184, height: 296 }

  private lastSnapshot: TraySnapshot | null = null
  private labListener: LabListener | null = null
  // Each request has a distinct identity, even if no new snapshot has arrived.
  // A late Start or mode reply must never release the Stop guard.
  private macToggle: { kind: 'start' | 'stop' | 'mode' } | null = null
  private lastSnapshotRevision = 0
  private hasSeenVersionedSnapshot = false
  private lastServerInstanceId = ''
  private previousServerInstanceId = ''
  private retiredInstanceIds = new Set<string>()
  private updateInfo: { hasUpdate: boolean; version: string; ready: boolean } | null = null

  private static readonly POPUP_READY_TIMEOUT_MS = 5_000
  private static readonly POPUP_OPENING_MS = 200
  private static readonly POPUP_BLUR_RECHECK_MS = 90
  private static readonly POPUP_IDLE_DESTROY_MS = 20_000
  private static readonly MAX_RETIRED_INSTANCES = 32

  constructor(
    private readonly core: CoreClient,
    private readonly getWindow: () => BrowserWindow | null,
    private readonly onQuit: () => void,
    private readonly showMain: () => void,
    private readonly onSnapshot: (snapshot: StateSnapshot) => void,
    private readonly sysProxy?: UserSessionSysProxy,
    private readonly onOpenUpdates?: () => void
  ) {}

  private resolveUpdateNotice(settings?: StateSnapshot['settings']): TrayUpdateNotice | null {
    const info = this.updateInfo
    if (!info || !info.hasUpdate || !info.version) return null
    if (settings?.dismissedUpdateVersion && settings.dismissedUpdateVersion === info.version) {
      return null
    }
    return { version: info.version, ready: info.ready }
  }

  public setUpdateState(info: { hasUpdate: boolean; version: string; ready: boolean } | null): void {
    this.updateInfo = info
    if (!this.lastSnapshot) return
    const nextNotice = this.resolveUpdateNotice(this.lastSnapshot.settings)
    const prevNotice = this.lastSnapshot.menu.updateAvailable || null
    if (prevNotice?.version === nextNotice?.version && Boolean(prevNotice?.ready) === Boolean(nextNotice?.ready)) {
      return
    }
    const menu: TrayMenuState = { ...this.lastSnapshot.menu, updateAvailable: nextNotice }
    this.lastSnapshot = { ...this.lastSnapshot, menu }
    if (this.tray) {
      if (process.platform === 'win32') {
        if (this.popup && !this.popup.isDestroyed()) {
          this.popup.webContents.send('hacbox:trayState', menu)
        }
      } else {
        this.rebuildNativeMenu()
      }
    }
  }

  private resolveIconPath(active: boolean): string {
    if (isMacOS) {
      const dir = app.isPackaged ? join(process.resourcesPath, 'icons') : join(app.getAppPath(), 'build')
      return join(dir, lab.iconName + (active ? '-active.png' : '-idle.png'))
    }
    const isWin = process.platform === 'win32'
    const primaryFile = isWin
      ? active
        ? 'tray-active.ico'
        : 'tray-idle.ico'
      : active
        ? 'tray-active.png'
        : 'tray-idle.png'
    const fallbackFile = active ? 'tray-active.png' : 'tray-idle.png'

    const candidates = app.isPackaged
      ? [
          join(process.resourcesPath, 'icons', primaryFile),
          join(process.resourcesPath, 'icons', fallbackFile),
          join(process.resourcesPath, 'icons', 'icon.ico'),
          join(process.resourcesPath, 'icons', 'icon.png')
        ]
      : [
          resolve(app.getAppPath(), 'build', primaryFile),
          resolve(process.cwd(), 'build', primaryFile),
          resolve(app.getAppPath(), 'build', fallbackFile),
          resolve(process.cwd(), 'build', fallbackFile)
        ]
    for (const c of candidates) {
      if (existsSync(c)) return c
    }
    return candidates[0]
  }

  // On Windows, pass the multi-size .ico directly (zero .resize()!) so Shell_NotifyIcon / LoadImage
  // picks the exact native physical-pixel frame for the monitor's DPI (16/20/24/32/48px).
  // On macOS, nativeImage.createFromPath automatically loads tray-*@2x.png for sharp Retina rendering.
  private loadTrayIcon(active: boolean): Electron.NativeImage | string {
    const iconPath = this.resolveIconPath(active)
    if (process.platform === 'win32' && iconPath.endsWith('.ico')) {
      return iconPath
    }
    return nativeImage.createFromPath(iconPath)
  }

  public init(): void {
    this.tray = new Tray(this.loadTrayIcon(false))
    this.tray.setToolTip(appName)
    // macOS opens the native menu on click. Show the window via its menu item.
    if (!isMacOS) {
      this.tray.on('click', () => {
        this.hidePopup()
        this.showMain()
      })
    }

    if (process.platform === 'win32') {
      // Custom adaptive-width Prism tray popover on Windows (lazily created on right-click and
      // auto-destroyed after idle hide so no second Chromium renderer sits resident in memory).
      this.tray.on('right-click', (_event, bounds) => {
        this.clickId++
        this.tracePopup('right-click')
        this.togglePopup(bounds)
      })
    } else {
      this.rebuildNativeMenu()
    }
  }

  private resolveAppIconPath(): string | undefined {
    const iconFile = process.platform === 'win32' ? 'icon.ico' : 'icon.png'
    const candidates = app.isPackaged
      ? [
          join(process.resourcesPath, 'icons', iconFile),
          join(process.resourcesPath, 'icons', 'icon.png')
        ]
      : [
          resolve(app.getAppPath(), 'build', iconFile),
          resolve(process.cwd(), 'build', iconFile),
          resolve(app.getAppPath(), 'build', 'icon.png')
        ]
    for (const c of candidates) {
      if (existsSync(c)) return c
    }
    return undefined
  }

  // Opt-in diagnostics for focus changes in the taskbar and its overflow panel.
  // Keep profile names, settings and IPC payloads out of the trace.
  private tracePopup(event: string): void {
    if (process.env['HACBOX_TRAY_TRACE'] !== '1') return
    const file = join(app.getPath('userData'), 'tray-debug.jsonl')
    const line = JSON.stringify({ t: Date.now(), click: this.clickId, event })
    appendFile(file, line + '\n', () => {})
  }

  private ensurePopupWindow(): BrowserWindow {
    if (this.popup && !this.popup.isDestroyed()) return this.popup

    const win = new BrowserWindow({
      width: this.popupSize.width,
      height: this.popupSize.height,
      show: false,
      title: appName,
      icon: this.resolveAppIconPath(),
      frame: false,
      thickFrame: false,
      roundedCorners: false,
      transparent: true,
      backgroundColor: '#00000000',
      hasShadow: false,
      resizable: false,
      minimizable: false,
      maximizable: false,
      fullscreenable: false,
      skipTaskbar: true,
      alwaysOnTop: true,
      webPreferences: {
        preload: join(__dirname, '../preload/index.js'),
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: isMacOS
      }
    })

    win.setAlwaysOnTop(true, 'pop-up-menu')
    this.popup = win
    this.popupLoaded = false
    this.popupMeasured = false

    win.on('focus', () => {
      if (this.popup !== win) return
      this.clearBlurTimer()
      this.tracePopup('focus')
    })
    win.on('blur', () => this.onPopupBlur(win))
    win.on('hide', () => {
      if (this.popup !== win) return
      this.clearBlurTimer()
      this.tracePopup('hide')
      this.scheduleIdleDestroy()
    })
    win.on('closed', () => {
      if (this.popup !== win) return
      this.clearReadyTimer()
      this.clearBlurTimer()
      this.clearIdleDestroyTimer()
      this.popup = null
      this.popupLoaded = false
      this.popupMeasured = false
      this.pendingShow = false
    })

    this.loadPopup(win)
    return win
  }

  private onPopupBlur(win: BrowserWindow): void {
    if (this.popup !== win || win.isDestroyed() || !win.isVisible()) return
    this.tracePopup('blur')
    this.clearBlurTimer()

    // The shell can briefly take focus as the popup opens. Recheck once during
    // that handoff, without stealing focus back from a deliberate outside click.
    if (performance.now() - this.popupShownAt >= TrayController.POPUP_OPENING_MS) {
      win.hide()
      return
    }

    this.blurTimer = setTimeout(() => {
      this.blurTimer = null
      if (this.popup !== win || win.isDestroyed() || !win.isVisible() || win.isFocused()) return
      this.tracePopup('blur-confirmed')
      win.hide()
    }, TrayController.POPUP_BLUR_RECHECK_MS)
  }

  private clearBlurTimer(): void {
    if (this.blurTimer) {
      clearTimeout(this.blurTimer)
      this.blurTimer = null
    }
  }

  private loadPopup(win: BrowserWindow): void {
    // Discard a failed renderer so the next right-click creates a clean window.
    // A late rejection from a previous load must leave its replacement alone.
    const fail = (reason: string) => {
      if (this.popup !== win || win.isDestroyed()) return
      this.tracePopup(reason)
      win.destroy()
    }

    win.webContents.on('did-fail-load', (_event, _code, _description, _url, isMainFrame) => {
      if (isMainFrame) fail('load-failed')
    })
    win.webContents.on('preload-error', () => fail('preload-error'))
    win.webContents.on('render-process-gone', () => fail('renderer-gone'))
    win.webContents.on('did-finish-load', () => {
      if (this.popup !== win || win.isDestroyed()) return
      this.tracePopup('loaded')
      this.popupLoaded = true
      this.showPopupWhenReady()
    })

    this.clearReadyTimer()
    this.readyTimer = setTimeout(() => fail('ready-timeout'), TrayController.POPUP_READY_TIMEOUT_MS)
    const url = process.env['ELECTRON_RENDERER_URL']
    const loading =
      !app.isPackaged && url
        ? win.loadURL(`${url.replace(/#.*$/, '')}#tray`)
        : win.loadFile(join(__dirname, '../renderer/index.html'), { hash: 'tray' })
    void loading.catch(() => fail('load-rejected'))
  }

  private clearReadyTimer(): void {
    if (this.readyTimer) {
      clearTimeout(this.readyTimer)
      this.readyTimer = null
    }
  }

  // The document and the first measured menu can arrive in either order.
  // Position once with the real content size before making the window visible.
  private showPopupWhenReady(): void {
    const win = this.popup
    if (!win || win.isDestroyed() || !this.popupLoaded || !this.popupMeasured) return
    this.clearReadyTimer()

    if (!this.pendingShow) {
      if (!win.isVisible()) this.scheduleIdleDestroy()
      return
    }

    this.pendingShow = false
    this.clearBlurTimer()
    this.clearIdleDestroyTimer()
    this.positionPopup(this.popupSize.width, this.popupSize.height)
    this.popupShownAt = performance.now()
    this.tracePopup('show')
    win.show()
    if (!win.isDestroyed() && win.isVisible() && !win.isFocused()) win.focus()
  }

  private clearIdleDestroyTimer(): void {
    if (this.idleDestroyTimer) {
      clearTimeout(this.idleDestroyTimer)
      this.idleDestroyTimer = null
    }
  }

  private scheduleIdleDestroy(): void {
    this.clearIdleDestroyTimer()
    this.idleDestroyTimer = setTimeout(() => {
      this.idleDestroyTimer = null
      if (this.popup && !this.popup.isDestroyed() && !this.popup.isVisible() && !this.pendingShow) {
        this.popup.destroy()
      }
    }, TrayController.POPUP_IDLE_DESTROY_MS)
  }

  private positionPopup(width: number, height: number): void {
    if (!this.popup || this.popup.isDestroyed()) return
    const anchor = this.lastAnchor || screen.getCursorScreenPoint()
    const display = screen.getDisplayNearestPoint(anchor)
    const wa = display.workArea

    // Center horizontally around anchor, clamp cleanly within monitor workArea
    let x = Math.round(anchor.x - width / 2)
    x = Math.max(wa.x + 6, Math.min(wa.x + wa.width - width - 6, x))

    // Prefer opening upward above taskbar with clean gap; fall back downward if taskbar is at top
    let y = Math.round(anchor.y - height - 8)
    if (y < wa.y + 6) {
      y = Math.round(anchor.y + 8)
    }
    y = Math.max(wa.y + 6, Math.min(wa.y + wa.height - height - 6, y))

    this.popup.setBounds({ x, y, width, height }, false)
  }

  private togglePopup(bounds?: Rectangle): void {
    this.clearIdleDestroyTimer()
    const win = this.ensurePopupWindow()
    if (win.isVisible()) {
      this.tracePopup('toggle-hide')
      this.pendingShow = false
      win.hide()
      return
    }
    const cursor = screen.getCursorScreenPoint()
    if (bounds && bounds.width > 0 && bounds.height > 0) {
      this.lastAnchor = {
        x: Math.round(bounds.x + bounds.width / 2),
        y: bounds.y
      }
    } else {
      this.lastAnchor = cursor
    }

    this.pendingShow = true
    if (this.popupLoaded && this.lastSnapshot) {
      win.webContents.send('hacbox:trayState', this.lastSnapshot.menu)
    }
    this.showPopupWhenReady()
  }

  public failPopup(sender: Electron.WebContents): void {
    const win = this.popup
    if (!win || win.isDestroyed() || win.webContents !== sender) return
    this.tracePopup('render-error')
    win.destroy()
  }

  public resizePopup(width: number, height: number, sender: Electron.WebContents): void {
    const win = this.popup
    if (!win || win.isDestroyed() || win.webContents !== sender) return
    if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) return

    const w = Math.max(160, Math.min(256, Math.ceil(width)))
    const h = Math.max(120, Math.min(500, Math.ceil(height)))
    const changed = w !== this.popupSize.width || h !== this.popupSize.height
    this.popupSize = { width: w, height: h }

    // A recreated popup can have the same dimensions as the previous one.
    // Its first measurement still completes the pending show request.
    if (!this.popupMeasured) {
      this.popupMeasured = true
      this.tracePopup(`measured ${w}x${h}`)
      this.showPopupWhenReady()
    } else if (changed && win.isVisible()) {
      this.tracePopup(`resize ${w}x${h}`)
      this.positionPopup(w, h)
    }
  }

  public hidePopup(sender?: Electron.WebContents): void {
    if (sender && this.popup?.webContents !== sender) return
    this.tracePopup('explicit-hide')
    this.pendingShow = false
    if (this.popup && !this.popup.isDestroyed() && this.popup.isVisible()) {
      this.popup.hide()
    }
  }

  public getMenuState(): TrayMenuState | null {
    return this.lastSnapshot?.menu ?? null
  }

  private retireInstance(instanceId: string): void {
    if (!instanceId) return
    this.retiredInstanceIds.add(instanceId)
    while (this.retiredInstanceIds.size > TrayController.MAX_RETIRED_INSTANCES) {
      const oldest = this.retiredInstanceIds.values().next().value
      if (oldest === undefined) break
      this.retiredInstanceIds.delete(oldest)
    }
  }

  private clearSnapshot(): void {
    this.macToggle = null
    this.lastSnapshot = null
    this.labListener = null
    if (isMacOS && this.tray) {
      // During a reconnect the old process no longer vouches for its port.
      this.tray.setImage(this.loadTrayIcon(false))
      this.tray.setToolTip(appName)
      this.rebuildNativeMenu()
    }
  }

  public resetSnapshotGuard(): void {
    // Transport reconnect may land on the exact same surviving Windows service instance
    // (including after a transient stdio fallback A -> B -> A). Clear prior connection's
    // retired set and keep only the immediately preceding instance as candidate to retire
    // once a DIFFERENT instanceId proves replacement on this new connection.
    if (this.lastServerInstanceId) {
      this.previousServerInstanceId = this.lastServerInstanceId
    }
    this.retiredInstanceIds.clear()
    this.clearSnapshot()
    this.lastSnapshotRevision = 0
    this.hasSeenVersionedSnapshot = false
    this.lastServerInstanceId = ''
  }

  public observeStatusVersion(status: StateSnapshot['status'] | null | undefined): void {
    const rev = typeof status?.statusRevision === 'number' && status.statusRevision > 0 ? status.statusRevision : 0
    const instanceId = typeof status?.serverInstanceId === 'string' ? status.serverInstanceId : ''
    if (instanceId && this.retiredInstanceIds.has(instanceId)) {
      return
    }
    if (instanceId && this.previousServerInstanceId) {
      if (instanceId !== this.previousServerInstanceId) {
        this.retireInstance(this.previousServerInstanceId)
      }
      this.previousServerInstanceId = ''
    }
    if (instanceId && this.lastServerInstanceId && instanceId !== this.lastServerInstanceId) {
      this.retireInstance(this.lastServerInstanceId)
      this.clearSnapshot()
      this.lastServerInstanceId = instanceId
      this.lastSnapshotRevision = rev
      this.hasSeenVersionedSnapshot = rev > 0
      return
    }
    if (instanceId && !this.lastServerInstanceId) {
      this.lastServerInstanceId = instanceId
    }
    // A full snapshot may be queued behind a slow start. Expose cancellation
    // immediately, without using a partial event to authorize a new start.
    if (isMacOS && this.lastSnapshot && status && rev > this.lastSnapshotRevision &&
        (status.state === 'STARTING' || status.state === 'STOPPING')) {
      this.lastSnapshot = { ...this.lastSnapshot, status }
      this.labListener = null
      this.rebuildNativeMenu()
    }
    // A stop or restart event can arrive before the next full snapshot.
    if (this.labListener && status && rev >= this.lastSnapshotRevision &&
        this.labListener.key !== labListenerKey(status, this.lastServerInstanceId)) {
      this.labListener = null
      this.rebuildNativeMenu()
    }
    if (rev > 0) {
      this.hasSeenVersionedSnapshot = true
      if (rev > this.lastSnapshotRevision) {
        this.lastSnapshotRevision = rev
      }
    }
  }

  private acceptSnapshotVersion(snapshot: StateSnapshot): boolean {
    const snapRev =
      typeof snapshot?.snapshotRevision === 'number' && snapshot.snapshotRevision > 0
        ? snapshot.snapshotRevision
        : 0
    const statusRev =
      typeof snapshot?.status?.statusRevision === 'number' && snapshot.status.statusRevision > 0
        ? snapshot.status.statusRevision
        : 0
    const revision = Math.max(snapRev, statusRev)
    const instanceId =
      (typeof snapshot?.serverInstanceId === 'string' && snapshot.serverInstanceId) ||
      (typeof snapshot?.status?.serverInstanceId === 'string' && snapshot.status.serverInstanceId) ||
      ''

    if (instanceId && this.retiredInstanceIds.has(instanceId)) {
      return false
    }
    if (instanceId && this.previousServerInstanceId) {
      if (instanceId !== this.previousServerInstanceId) {
        this.retireInstance(this.previousServerInstanceId)
      }
      this.previousServerInstanceId = ''
    }
    if (instanceId && this.lastServerInstanceId && instanceId !== this.lastServerInstanceId) {
      this.retireInstance(this.lastServerInstanceId)
      this.lastServerInstanceId = instanceId
      this.lastSnapshotRevision = revision
      this.hasSeenVersionedSnapshot = revision > 0
      return true
    }
    if (instanceId && !this.lastServerInstanceId) {
      this.lastServerInstanceId = instanceId
    }
    if (revision <= 0) {
      return !this.hasSeenVersionedSnapshot
    }
    if (this.hasSeenVersionedSnapshot && revision < this.lastSnapshotRevision) {
      return false
    }
    this.hasSeenVersionedSnapshot = true
    if (revision > this.lastSnapshotRevision) {
      this.lastSnapshotRevision = revision
    }
    return true
  }

  public updateSystemProxyCheck(check: SystemProxyCheck): void {
    const win = this.getWindow()
    if (win && !win.isDestroyed()) {
      win.webContents.send('hacbox:coreEvent', { method: 'event/systemProxyCheck', params: check })
    }
    if (!this.lastSnapshot) return
    const { menu } = this.lastSnapshot
    menu.status.systemProxyCheck = check
    if (this.popup && !this.popup.isDestroyed()) {
      this.popup.webContents.send('hacbox:trayState', menu)
    }
  }

  public updateState(snapshot: StateSnapshot): boolean {
    if (!this.acceptSnapshotVersion(snapshot)) {
      return false
    }
    const { settings, status, serverInstanceId, snapshotRevision, privilege } = snapshot
    const check = process.platform === 'win32' ? this.sysProxy?.state : undefined
    const menu = buildTrayState(snapshot, this.resolveUpdateNotice(settings), check)
    this.lastSnapshot = { settings, status, serverInstanceId, snapshotRevision, privilege, menu }
    this.onSnapshot(snapshot)
    if (!isMacOS) this.sysProxy?.syncFromSnapshot(snapshot)
    const running = snapshot.status.state === 'RUNNING'
    if (this.tray) {
      if (isMacOS) {
        const key = labEndpoint(this.lastSnapshot) && labListenerKey(status, this.lastServerInstanceId)
        if (!key) this.labListener = null
        else if (key !== this.labListener?.key) {
          this.labListener = { key, port: status.mixedPort, ready: false, checking: false }
          void this.checkLabListener(this.labListener)
        }
      }
      this.tray.setImage(this.loadTrayIcon(running && !proxyWarning(this.lastSnapshot)))
      const tip = running
        ? `${appName} · ${snapshot.status.activeProfileName || 'Connected'} (${snapshot.settings.outboundMode})`
        : `${appName} · Disconnected`
      this.tray.setToolTip(isMacOS ? `${appName} · ${labStatus(this.lastSnapshot, nativeLabels(this.lastSnapshot))}` : tip)
      if (process.platform === 'win32') {
        if (this.popup && !this.popup.isDestroyed()) {
          this.popup.webContents.send('hacbox:trayState', menu)
        }
      } else {
        this.rebuildNativeMenu()
      }
    }
    return true
  }

  private async changeMacMode(s: TraySnapshot, key: MacModeKey): Promise<void> {
    const kind = macModeAction(s, key)
    if (!kind || this.macToggle || !sameMacModeOptions(s, this.lastSnapshot)) return
    const operation = { kind }
    this.macToggle = operation
    this.rebuildNativeMenu()
    const text = nativeLabels(s)
    try {
      if (kind !== 'stop' && !labEndpoint(s)) return
      // A menu can remain open across a port change or a core restart.
      const fresh = await this.core.call<StateSnapshot>('state/get')
      if (!this.tray || this.macToggle !== operation || !this.updateState(fresh) || !this.lastSnapshot ||
          !sameMacModeOptions(s, this.lastSnapshot) || macModeAction(this.lastSnapshot, key) !== kind) return
      let next: StateSnapshot
      if (kind === 'stop') {
        next = await this.core.call<StateSnapshot>('core/stop')
      } else if (kind === 'start') {
        next = await this.core.call<StateSnapshot>('core/start', { macMode: key === 'tunEnabled' ? 'tun' : 'systemProxy' })
      } else {
        // Enabling System Proxy in an existing TUN-only session preserves TUN.
        const tunEnabled = key === 'tunEnabled' ? !fresh.status.tunActive : !!fresh.status.tunActive
        next = await this.core.call<StateSnapshot>('settings/update', {
          fields: ['systemProxyEnabled', 'tunEnabled'], settings: { systemProxyEnabled: true, tunEnabled },
          reloadIfRunning: key === 'tunEnabled' || tunEnabled
        })
      }
      if (this.macToggle === operation && this.updateState(next)) this.getWindow()?.webContents.send('hacbox:coreEvent', { method: 'event/stateSync', params: next })
    } catch (error) {
      if (this.macToggle !== operation) return
      const fresh = await this.core.call<StateSnapshot>('state/get').catch(() => null)
      if (this.macToggle !== operation) return
      if (fresh && this.updateState(fresh)) {
        this.getWindow()?.webContents.send('hacbox:coreEvent', { method: 'event/stateSync', params: fresh })
      }
      if (proxyWarning(this.lastSnapshot) === 'recovery') return this.showMain()
      const reason = error instanceof Error ? error.message : String(error)
      if (kind === 'start' && reason.includes('mac_start_cancelled')) return
      const detail = reason.includes('mac_proxy_conflict')
        ? text('其他程序已启用系统代理。请确认现有连接可以断开后再切换到 Barium。',
            '其他程式已啟用系統代理。請確認現有連線可以中斷後再切換到 Barium。',
            'Another app has enabled a system proxy. Switch to Barium only when you can disconnect the current proxy.')
        : reason.includes('mac_proxy_apply_failed')
          ? text('未能确认系统代理生效。', '無法確認系統代理生效。', 'Could not confirm that System Proxy took effect.')
          : text('请检查 macOS 网络设置后重试。', '請檢查 macOS 網路設定後再試。', 'Check macOS network settings and retry.')
      if (this.tray) void dialog.showMessageBox({
        type: 'warning', message: text('接入模式切换失败', '接入模式切換失敗', 'Could not change network mode'),
        detail
      }).catch(() => this.showMain())
    } finally {
      if (this.macToggle === operation) {
        this.macToggle = null
        this.rebuildNativeMenu()
      }
    }
  }

  private macPowerAction(s: TraySnapshot | null): 'start' | 'stop' | null {
    if (!s || s.status.state === 'STOPPING' || this.macToggle?.kind === 'stop' ||
        (macEdition === 'release' && s.status.coreCleanupPending)) return null
    if (s.status.state === 'STARTING' || this.macToggle?.kind === 'start' ||
        s.status.state === 'RUNNING' || proxyWarning(s) === 'recovery') return 'stop'
    return !this.macToggle && s.status.state === 'STOPPED' ? 'start' : null
  }

  public async performAction(action: TrayActionPayload): Promise<void> {
    const pushState = (next: StateSnapshot) => {
      if (this.updateState(next)) {
        this.getWindow()?.webContents.send('hacbox:coreEvent', { method: 'event/stateSync', params: next })
      }
    }
    const isSnapshotStale = (cur: TraySnapshot | null): boolean => {
      if (!cur) return true
      const curInst =
        (typeof cur.serverInstanceId === 'string' && cur.serverInstanceId) ||
        (typeof cur.status?.serverInstanceId === 'string' && cur.status.serverInstanceId) ||
        ''
      const curRev = Math.max(
        typeof cur.snapshotRevision === 'number' && cur.snapshotRevision > 0 ? cur.snapshotRevision : 0,
        typeof cur.status?.statusRevision === 'number' && cur.status.statusRevision > 0 ? cur.status.statusRevision : 0
      )
      const staleInstance = Boolean(
        this.lastServerInstanceId && curInst && curInst !== this.lastServerInstanceId
      )
      const staleRevision = Boolean(this.hasSeenVersionedSnapshot && curRev < this.lastSnapshotRevision)
      return staleInstance || staleRevision
    }
    const ensureFreshSnapshot = async (): Promise<TraySnapshot | null> => {
      if (!isSnapshotStale(this.lastSnapshot)) {
        return this.lastSnapshot
      }
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          const fresh = await this.core.call<StateSnapshot>('state/get')
          if (fresh) {
            this.updateState(fresh)
          }
        } catch {
          return null
        }
        if (!isSnapshotStale(this.lastSnapshot)) {
          return this.lastSnapshot
        }
      }
      return null
    }

    switch (action.type) {
      case 'showMain': {
        this.hidePopup()
        this.showMain()
        return
      }
      case 'openUpdates': {
        this.hidePopup()
        ;(this.onOpenUpdates || this.showMain)()
        return
      }
      case 'toggleCore': {
        this.hidePopup()
        // On Mac the native action describes a specific state. Never wait for
        // a refresh and then invert a state the user did not see.
        const snap = isMacOS ? this.lastSnapshot : await ensureFreshSnapshot()
        if (!snap) return
        const command = isMacOS ? this.macPowerAction(snap) : snap.status.state === 'RUNNING' ? 'stop' : 'start'
        if (!command) return
        const stop = command === 'stop'
        const operation = { kind: command }
        if (isMacOS) {
          if (!this.tray || (!stop && isSnapshotStale(snap))) return
          const grant = !stop && macGrantNeeded(macEdition, snap.settings, snap.status, snap.privilege)
          if (grant) {
            // Show the same in-app consent dialog as the dashboard. Only
            // the explicit Grant button may ask macOS for approval.
            this.showMain()
            this.getWindow()?.webContents.send('hacbox:coreEvent', { method: 'event/macGrantRequested', params: grant })
            return
          }
          this.macToggle = operation
          this.rebuildNativeMenu()
        }
        try {
          if (isMacOS && isSnapshotStale(snap)) {
            const current = await ensureFreshSnapshot()
            if (this.macToggle !== operation || !sameMacSession(snap, current)) return
          }
          const params = !stop && macEdition === 'release' && desktopNetwork(macEdition, snap.status.macNetwork).systemProxy
            ? { macMode: 'systemProxy' } : undefined
          const next = await this.core.call<StateSnapshot>(stop ? 'core/stop' : 'core/start', params)
          if (!isMacOS || this.macToggle === operation) pushState(next)
        } catch (error) {
          if (isMacOS) {
            if (this.macToggle !== operation) return
            const fresh = await this.core.call<StateSnapshot>('state/get').catch(() => null)
            if (this.macToggle !== operation) return
            if (fresh) pushState(fresh)
            if (!stop && String(error).includes('mac_start_cancelled')) return
          }
          this.showMain()
        } finally {
          if (this.macToggle === operation) {
            this.macToggle = null
            this.rebuildNativeMenu()
          }
        }
        return
      }
      case 'setMode': {
        if (isMacOS && (!this.tray || this.macToggle || !this.lastSnapshot)) return
        const snap = await ensureFreshSnapshot()
        if (!snap || (isMacOS && (snap !== this.lastSnapshot || !this.tray || this.macToggle || snap.status.macStopDeferred ||
            snap.status.state === 'STARTING' || snap.status.state === 'STOPPING'))) {
          if (isMacOS) this.rebuildNativeMenu()
          return
        }
        if (isMacOS && action.mode === snap.settings.outboundMode) return
        const operation = { kind: 'mode' } as const
        if (isMacOS) {
          this.macToggle = operation
          this.rebuildNativeMenu()
        }
        try {
          const next = await this.core.call<StateSnapshot>('settings/update', {
            settings: { ...snap.settings, outboundMode: action.mode },
            fields: ['outboundMode'],
            reloadIfRunning: true
          })
          if (!isMacOS || this.macToggle === operation) pushState(next)
        } catch (error) {
          if (!isMacOS) throw error
          if (this.macToggle === operation && snap.status.state === 'RUNNING') {
            const fresh = await this.core.call<StateSnapshot>('state/get').catch(() => null)
            if (fresh && this.macToggle === operation) pushState(fresh)
          }
        } finally {
          // Electron checks radio items before invoking click. Redisplay only
          // confirmed state, and let a subsequent Stop own its own completion.
          if (isMacOS && this.macToggle === operation) {
            this.macToggle = null
            this.rebuildNativeMenu()
          }
        }
        return
      }
      case 'selectProfile': {
        if (isMacOS) {
          const snap = this.lastSnapshot
          if (!this.tray || this.macToggle || !snap || snap.status.macStopDeferred || isSnapshotStale(snap) ||
              !canSelectMacProfile(snap.settings, snap.status, action.profileId)) return
        }
        try {
          const next = await this.core.call<StateSnapshot>('profile/select', { profileId: action.profileId })
          pushState(next)
        } catch {
          try {
            const fresh = await this.core.call<StateSnapshot>('state/get')
            if (fresh) pushState(fresh)
          } catch {
            // ignore secondary refresh error
          }
        }
        return
      }
      case 'toggleFlag': {
        // A delayed action from an old menu must not enable system-wide modes.
        const allowed = (s: TraySnapshot | null) => {
          const caps = desktopNetwork(macEdition, s?.status.macNetwork)
          return action.key === 'systemProxyEnabled' ? caps.systemProxy : action.key === 'tunEnabled' ? caps.tun : caps.winBridge
        }
        if (!allowed(this.lastSnapshot)) return
        if (isMacOS) {
          // changeMacMode performs its own refresh against this exact intent.
          if (!this.tray || !this.lastSnapshot || action.key === 'winBridgeEnabled') return
          return this.changeMacMode(this.lastSnapshot, action.key)
        }
        const snap = await ensureFreshSnapshot()
        if (!snap || !allowed(snap)) return
        const nextVal = !snap.settings[action.key]
        const patch: Partial<StateSnapshot['settings']> = { [action.key]: nextVal }
        if (action.key === 'winBridgeEnabled' && nextVal) patch.tunEnabled = false
        if (action.key === 'tunEnabled' && nextVal) patch.winBridgeEnabled = false
        const next = await this.core.call<StateSnapshot>('settings/update', {
          settings: { ...snap.settings, ...patch },
          fields: Object.keys(patch),
          reloadIfRunning: action.key !== 'systemProxyEnabled'
        })
        pushState(next)
        return
      }
      case 'quit': {
        // macOS can cancel Quit if its proxy could not be restored. The
        // application destroys the tray after a successful shutdown check.
        if (!isMacOS) this.destroy()
        this.onQuit()
        return
      }
    }
  }

  private async checkLabListener(listener: LabListener, scheme?: 'http' | 'socks5'): Promise<void> {
    if (listener !== this.labListener || listener.checking || (scheme && !listener.ready)) return
    listener.checking = true
    const { port } = listener
    let ready = false
    try {
      const result = await this.core.call<{ port: number; state: string }>('localPort/check', { port }, 2500)
      ready = result.port === port && result.state === 'ready'
    } catch {
      // Fail closed. Reopening the menu retries a failed probe without a timer.
    }
    listener.checking = false
    // Discard delayed replies, including a restart on the same port.
    if (listener !== this.labListener) return
    if (ready !== listener.ready) {
      listener.ready = ready
      this.rebuildNativeMenu()
    }
    if (scheme && ready) {
      try {
        await clipboard.writeText(`${scheme}://127.0.0.1:${port}`)
      } catch {
        if (!this.tray || listener !== this.labListener) return
        const text = nativeLabels(this.lastSnapshot)
        await dialog.showMessageBox({
          type: 'warning',
          message: text('无法将地址复制到剪贴板。', '無法將位址複製到剪貼簿。', 'Could not copy the address to the clipboard.')
        }).catch(() => this.showMain())
      }
    }
  }

  private rebuildNativeMenu(): void {
    if (!this.tray) return
    // Replacing an NSMenu during tracking can lose its close notification.
    // Coalesce changes until AppKit has finished dispatching the selection.
    if (isMacOS && (this.nativeMenuOpen || this.macMenuDirty)) {
      this.macMenuDirty = true
      return
    }
    const snap = this.lastSnapshot
    const text = nativeLabels(snap)
    const running = snap?.status.state === 'RUNNING'
    const outboundMode: OutboundMode = snap?.settings.outboundMode || 'RULE'

    const transition = snap?.status.state === 'STARTING' || snap?.status.state === 'STOPPING'
    const warning = proxyWarning(snap)
    const recovery = warning === 'recovery'
    const busy = transition || !!this.macToggle || !!snap?.status.macStopDeferred
    const proxyOn = isMacOS
      ? Boolean(running && snap.status.systemProxyActive && !snap.status.systemProxyWaiting && !warning)
      : Boolean(snap?.settings.systemProxyEnabled)
    const tunOn = isMacOS ? Boolean(running && snap.status.tunActive) : Boolean(snap?.settings.tunEnabled)
    const needsGrant = isMacOS && !macNetworkAuthorized(snap?.privilege)
    const powerAction = this.macPowerAction(snap)
    const cancellingStart = isMacOS && (snap?.status.state === 'STARTING' || this.macToggle?.kind === 'start')
    const listener = this.labListener
    const canCopy = running && listener?.ready === true
    const localItems: Electron.MenuItemConstructorOptions[] = isMacOS
      ? [
          { label: labStatus(snap, text), enabled: false },
          {
            label: text('复制 HTTP 地址', '複製 HTTP 位址', 'Copy HTTP Address'),
            enabled: canCopy,
            click: () => canCopy && this.checkLabListener(listener, 'http')
          },
          {
            label: text('复制 SOCKS5 地址', '複製 SOCKS5 位址', 'Copy SOCKS5 Address'),
            enabled: canCopy,
            click: () => canCopy && this.checkLabListener(listener, 'socks5')
          },
          { type: 'separator' }
        ]
      : []
    const caps = desktopNetwork(macEdition, snap?.status.macNetwork)
    const systemItems: Electron.MenuItemConstructorOptions[] = []
    if (caps.systemProxy || caps.tun) systemItems.push({ type: 'separator' })
    if (caps.systemProxy) systemItems.push({
      label: warning && snap?.settings.systemProxyEnabled && !snap.status.macStopDeferred
        ? recovery
          ? text('重试关闭系统代理', '重試關閉系統代理', 'Retry turning off System Proxy')
          : text('关闭系统代理', '關閉系統代理', 'Turn off System Proxy')
        : recovery
          ? text('系统代理（待恢复）', '系統代理（待復原）', 'System Proxy (Recovery pending)')
          : needsGrant && !proxyOn
            ? text('系统代理（未授权）', '系統代理（未授權）', 'System Proxy (Not authorized)')
            : text('系统代理', '系統代理', 'System Proxy'),
      type: warning && snap?.settings.systemProxyEnabled ? 'normal' : 'checkbox',
      enabled: !isMacOS || Boolean(snap && !busy && macModeAction(snap, 'systemProxyEnabled')),
      checked: proxyOn,
      click: () => {
        if (isMacOS) {
          if (this.macMenu === menu && snap && !busy) void this.changeMacMode(snap, 'systemProxyEnabled')
          return
        }
        void this.performAction({ type: 'toggleFlag', key: 'systemProxyEnabled' })
      }
    })
    if (caps.tun) systemItems.push({
      label: needsGrant && !tunOn
        ? text('TUN 模式（未授权）', 'TUN 模式（未授權）', 'TUN Mode (Not authorized)')
        : text('TUN 模式', 'TUN 模式', 'TUN Mode'),
      type: 'checkbox',
      enabled: !isMacOS || Boolean(snap && !busy && macModeAction(snap, 'tunEnabled')),
      checked: tunOn,
      click: () => {
        if (isMacOS) {
          if (this.macMenu === menu && snap && !busy) void this.changeMacMode(snap, 'tunEnabled')
          return
        }
        void this.performAction({ type: 'toggleFlag', key: 'tunEnabled' })
      }
    })
    const direct = isMacOS && outboundMode === 'DIRECT'
    const setMode = (mode: OutboundMode) => {
      if (isMacOS && (this.macMenu !== menu || listener !== this.labListener || busy ||
          mode === outboundMode || snap?.settings.outboundMode !== this.lastSnapshot?.settings.outboundMode)) return
      void this.performAction({ type: 'setMode', mode })
    }
    const checkedProfileId = direct ? undefined : snap?.menu.activeProfile?.id
    const recentNodes = snap?.menu.profiles.slice(0, 10) || []
    const nodeSubmenu: Electron.MenuItemConstructorOptions[] =
      recentNodes.length > 0
        ? recentNodes.map((p) => ({
            label: p.latencyMs > 0 ? `${p.name} (${p.latencyMs}ms)` : p.name,
            type: 'radio' as const,
            checked: p.id === checkedProfileId,
            click: () => {
              if (isMacOS && (this.macMenu !== menu || listener !== this.labListener || busy || direct ||
                snap?.settings.selectedProfileId !== this.lastSnapshot?.settings.selectedProfileId)) return
              void this.performAction({ type: 'selectProfile', profileId: p.id })
            }
          }))
        : [{ label: text('暂无节点', '暫無節點', 'No nodes'), enabled: false }]

    const updateNotice = snap?.menu.updateAvailable
    const updateMenuItems: Electron.MenuItemConstructorOptions[] = updateNotice?.version
      ? [
          {
            label: updateNotice.ready
              ? text('更新已就绪', '更新已就緒', 'Update Ready') + ' v' + updateNotice.version
              : text('发现新版本', '發現新版本', 'Update Available') + ' v' + updateNotice.version,
            click: () => void this.performAction({ type: 'openUpdates' })
          }
        ]
      : []

    const menu: Menu = Menu.buildFromTemplate([
      {
        label: text(isMacOS ? '显示 ' + appName : '显示主窗口', '顯示 ' + appName, 'Show ' + appName),
        click: () => void this.performAction({ type: 'showMain' })
      },
      ...updateMenuItems,
      { type: 'separator' },
      ...localItems,
      {
        label: cancellingStart ? text('取消连接', '取消連線', 'Cancel connection') : recovery
          ? running ? text('重试停止', '重試停止', 'Retry stop') : text('重试恢复', '重試復原', 'Retry restore')
          : running || (isMacOS && snap?.status.state === 'STOPPING')
            ? text('停止代理', '停止代理', 'Stop Proxy')
            : text('启动代理', '啟動代理', 'Start Proxy'),
        enabled: !isMacOS || !!powerAction,
        click: () => {
          if (isMacOS && (!powerAction || powerAction !== this.macPowerAction(this.lastSnapshot) ||
              (powerAction === 'start' && snap && !sameMacStartOptions(snap, this.lastSnapshot)) ||
              this.macMenu !== menu || !snap || !sameMacSession(snap, this.lastSnapshot) ||
              listener !== this.labListener)) return
          void this.performAction({ type: 'toggleCore' })
        }
      },
      {
        label: text('出站模式', '出站模式', 'Outbound Mode'),
        enabled: !isMacOS || Boolean(snap && !busy),
        submenu: [
          {
            label: text('规则分流 (Rule)', '規則分流 (Rule)', 'Rule Mode'),
            type: 'radio',
            checked: outboundMode === 'RULE',
            click: () => setMode('RULE')
          },
          {
            label: text('全局代理 (Global)', '全域代理 (Global)', 'Global Proxy'),
            type: 'radio',
            checked: outboundMode === 'GLOBAL',
            click: () => setMode('GLOBAL')
          },
          {
            label: text('全局直连 (Direct)', '全域直連 (Direct)', 'Direct Only'),
            type: 'radio',
            checked: outboundMode === 'DIRECT',
            click: () => setMode('DIRECT')
          }
        ]
      },
      {
        label: text('切换节点', '切換節點', 'Switch Node'),
        enabled: !isMacOS || Boolean(snap && !busy && !direct && recentNodes.length),
        submenu: nodeSubmenu
      },
      ...systemItems,
      { type: 'separator' },
      {
        label: text('退出 ', '結束 ', 'Quit ') + appName,
        click: () => void this.performAction({ type: 'quit' })
      }
    ])
    if (isMacOS) this.macMenu = menu
    menu.on('menu-will-show', () => {
      if (isMacOS && this.macMenu !== menu) return
      this.nativeMenuOpen = true
      if (listener && !listener.ready) void this.checkLabListener(listener)
    })
    menu.on('menu-will-close', () => {
      if (isMacOS && this.macMenu !== menu) return
      this.nativeMenuOpen = false
      if (!this.macMenuDirty) return
      setImmediate(() => {
        if (this.macMenu !== menu || this.nativeMenuOpen) return
        this.macMenuDirty = false
        this.rebuildNativeMenu()
      })
    })
    this.tray.setContextMenu(menu)
  }

  public isMenuOpen(): boolean {
    return this.nativeMenuOpen || this.pendingShow || Boolean(this.popup && !this.popup.isDestroyed() && this.popup.isVisible())
  }

  public destroy(): void {
    this.macToggle = null
    this.labListener = null
    this.macMenu = null
    this.macMenuDirty = false
    if (isMacOS) this.nativeMenuOpen = false
    this.clearReadyTimer()
    this.clearBlurTimer()
    this.clearIdleDestroyTimer()
    this.pendingShow = false
    this.popupLoaded = false
    this.popupMeasured = false
    if (this.popup && !this.popup.isDestroyed()) {
      this.popup.destroy()
    }
    this.popup = null
    this.tray?.destroy()
    this.tray = null
  }
}
