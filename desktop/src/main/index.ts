import { existsSync, lstatSync, mkdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { app, BaseWindow, BrowserWindow, dialog, nativeTheme, powerMonitor, shell } from 'electron'
import { LightweightController, type LightweightMode, type LightweightResult } from './lightweight'
import { CoreClient } from './core-client'
import { getAppVersion } from './app-version'
import { confirmMacNotice } from './mac-disclaimer'
import { MAC_COPYRIGHT } from '../shared/mac-disclaimer'
import { registerIpcHandlers } from './ipc'
import { UserSessionSysProxy } from './sysproxy'
import { TrayController } from './tray'
import { MacReleaseChecker } from './mac-updates'
import { finishMacUpdate, installMacUpdate } from './mac-install'
import { DesktopUpdater, type AutoCheckTrigger } from './updater'
import type { CoreStatus, DesktopUpdateState, StateSnapshot } from '../shared/types'
import { SnapshotVersionGuard } from '../shared/types'
import * as lab from '../shared/mac-lab.json'

const isMacOS = process.platform === 'darwin'
const appName = isMacOS ? lab.productName : 'HacBox'
app.setName(appName)
if (isMacOS) {
  // Set paths before acquiring the single-instance lock or creating any session.
  // Keep the existing encrypted profile and single-instance lock across renames.
  const dataDir = join(app.getPath('appData'), lab.dataName)
  mkdirSync(dataDir, { recursive: true, mode: 0o700 })
  if (!lstatSync(dataDir).isDirectory()) throw new Error(appName + ' requires a separate data directory')
  app.setPath('userData', dataDir)
  app.setPath('sessionData', dataDir)
  const crashDir = join(dataDir, 'Crashpad')
  mkdirSync(crashDir, { recursive: true, mode: 0o700 })
  app.setPath('crashDumps', crashDir)
  app.setAppLogsPath(join(dataDir, 'logs'))
}
if (process.platform === 'win32') {
  app.setAppUserModelId('com.hacrubin.hacbox')
}

let mainWindow: BrowserWindow | null = null
let sessionGuardWindow: BaseWindow | null = null
let mainWindowPainted = false
let rendererNavReady = false
let hiddenTrimTimer: ReturnType<typeof setTimeout> | null = null
let macRendererRetry: ReturnType<typeof setTimeout> | null = null
let lastMacRecoveryAt = -Infinity
let macLogRelease: Promise<void> | undefined
let isQuitting = false
let quitCleanupStarted = false
let awaitingMacConsent = isMacOS
let closeToTray = true
let autoCheckUpdate = !isMacOS
let updater: DesktopUpdater | undefined
let macChecker: MacReleaseChecker | undefined
let updateCommitted = false
let quitAfterStaging = false
let windowReady = false
let showRequested = false
let mainReadyAtMs = 0
let pendingRoute: string | null = null
let lastProxyAvailable = false
let startupUpdateTimer: ReturnType<typeof setTimeout> | null = null
let proxyRetryUpdateTimer: ReturnType<typeof setTimeout> | null = null
let resumeUpdateTimer: ReturnType<typeof setTimeout> | null = null
let periodicUpdateTimer: ReturnType<typeof setTimeout> | null = null

const STARTUP_UPDATE_DELAY_MS = 2_500
const PROXY_RETRY_UPDATE_DELAY_MS = 3_000
const RESUME_UPDATE_DELAY_MS = 3_000
const FOREGROUND_STARTUP_GRACE_MS = 5_000
const PERIODIC_UPDATE_INTERVAL_MS = 24 * 60 * 60 * 1000
const forceShowOnLaunch = process.argv.includes('--show')
const afterMacUpdate = isMacOS && lab.edition === 'release' && process.argv.includes('--after-update')
const lightweight = new LightweightController(enterLightweight)

const DASHBOARD_PARTITION = 'singbox-dashboard'
const dashboardStatusGuard = new SnapshotVersionGuard()
let liveNativeDashboardPort = 0

interface SnapshotRefresh {
  forceProxyResync: boolean
  timer?: ReturnType<typeof setTimeout>
}

let pendingRefresh: SnapshotRefresh | null = null
let macPowerQueue = Promise.resolve()
let macPowerEpoch = 0
let macWakePending: 'reconnect' | 'snapshot' | null = null

function syncLiveDashboardStatus(status: CoreStatus | null | undefined): void {
  if (!status || !dashboardStatusGuard.acceptStatus(status)) return
  if (
    status.state === 'RUNNING' &&
    status.nativeDashboardReady === true &&
    typeof status.activeNativePort === 'number' &&
    status.activeNativePort >= 1024 &&
    status.activeNativePort <= 65535
  ) {
    liveNativeDashboardPort = status.activeNativePort
  } else {
    liveNativeDashboardPort = 0
  }
}

function isAllowedDashboardUrl(raw: string, allowBlank = false): boolean {
  if (allowBlank && raw === 'about:blank') return true
  if (liveNativeDashboardPort <= 0) return false
  try {
    const parsed = new URL(raw)
    return (
      parsed.protocol === 'http:' &&
      parsed.hostname === '127.0.0.1' &&
      parsed.port === String(liveNativeDashboardPort) &&
      (parsed.pathname === '/dashboard' || parsed.pathname.startsWith('/dashboard/'))
    )
  } catch {
    return false
  }
}

const gotLock = app.requestSingleInstanceLock()
if (!gotLock) {
  app.quit()
}

const core = new CoreClient()
const sysProxy = new UserSessionSysProxy(
  () => core.coreBinaryPath,
  (check) => tray.updateSystemProxyCheck(check),
  () => core.dataDir
)

function handleWindowsSessionEnd(): void {
  if (quitCleanupStarted) return
  quitCleanupStarted = true
  isQuitting = true
  clearUpdateTimers()
  finishSnapshotRefresh()
  lightweight.setHidden(false)
  // Clear WinINet synchronously BEFORE any async IPC or teardown so OS termination
  // during Windows shutdown/restart/logoff cannot leave a stale local proxy behind.
  sysProxy.clearSync()
  tray.destroy()
  void core.shutdown().catch(() => undefined)
}

function attachWindowsSessionEndListeners(targetWin: Pick<BaseWindow, 'on'>): void {
  if (process.platform !== 'win32') return
  // Never clear proxy on query-session-end: the user may still cancel shutdown.
  targetWin.on('query-session-end', () => undefined)
  targetWin.on('session-end', () => {
    handleWindowsSessionEnd()
  })
}

function ensureWindowsSessionGuardWindow(): void {
  if (process.platform !== 'win32' || typeof BaseWindow !== 'function') return
  if (sessionGuardWindow && !sessionGuardWindow.isDestroyed()) return
  // Lightweight zero-renderer Win32 window ensures query-session-end / session-end
  // still fire during silent startup and tray lightweight mode when mainWindow is absent.
  const guard = new BaseWindow({
    show: false,
    width: 0,
    height: 0,
    frame: false,
    focusable: false,
    skipTaskbar: true,
    minimizable: false,
    maximizable: false,
    resizable: false,
    closable: false
  })
  guard.on('close', (e) => {
    if (!isQuitting) e.preventDefault()
  })
  guard.on('closed', () => {
    if (sessionGuardWindow === guard) sessionGuardWindow = null
  })
  attachWindowsSessionEndListeners(guard)
  sessionGuardWindow = guard
}

function destroyWindowsSessionGuardWindow(): void {
  if (!sessionGuardWindow) return
  const guard = sessionGuardWindow
  sessionGuardWindow = null
  if (!guard.isDestroyed()) {
    guard.destroy()
  }
}

function clearProxyRetryTimer(): void {
  if (proxyRetryUpdateTimer) {
    clearTimeout(proxyRetryUpdateTimer)
    proxyRetryUpdateTimer = null
  }
}

function clearUpdateTimers(): void {
  if (startupUpdateTimer) {
    clearTimeout(startupUpdateTimer)
    startupUpdateTimer = null
  }
  clearProxyRetryTimer()
  if (resumeUpdateTimer) {
    clearTimeout(resumeUpdateTimer)
    resumeUpdateTimer = null
  }
  if (periodicUpdateTimer) {
    clearTimeout(periodicUpdateTimer)
    periodicUpdateTimer = null
  }
}

function syncTrayUpdateState(state: DesktopUpdateState): void {
  tray.setUpdateState({
    hasUpdate: Boolean(state.hasUpdate && state.release?.latestVersion),
    version: state.release?.latestVersion || '',
    ready: state.phase === 'READY'
  })
}

function triggerAutoUpdate(trigger: AutoCheckTrigger): void {
  const checker = macChecker ?? updater
  if (isQuitting || !autoCheckUpdate || !checker) return
  void checker
    .check({
      silent: true,
      trigger,
      canAutoCheck: () =>
        autoCheckUpdate && !isQuitting && (trigger !== 'proxy_connected' || lastProxyAvailable)
    })
    .catch(() => undefined)
}

function triggerForegroundUpdateIfPastGrace(): void {
  if (windowReady && performance.now() - mainReadyAtMs >= FOREGROUND_STARTUP_GRACE_MS) {
    triggerAutoUpdate('foreground')
  }
}

function scheduleStartupUpdateCheck(): void {
  if (isQuitting || !autoCheckUpdate || startupUpdateTimer) return
  startupUpdateTimer = setTimeout(() => {
    startupUpdateTimer = null
    triggerAutoUpdate('startup')
  }, STARTUP_UPDATE_DELAY_MS)
}

function scheduleProxyConnectedUpdateCheck(): void {
  if (isQuitting || !autoCheckUpdate) return
  clearProxyRetryTimer()
  proxyRetryUpdateTimer = setTimeout(() => {
    proxyRetryUpdateTimer = null
    if (!lastProxyAvailable) return
    triggerAutoUpdate('proxy_connected')
  }, PROXY_RETRY_UPDATE_DELAY_MS)
}

function scheduleResumeUpdateCheck(): void {
  if (isQuitting || !autoCheckUpdate) return
  if (resumeUpdateTimer) clearTimeout(resumeUpdateTimer)
  resumeUpdateTimer = setTimeout(() => {
    resumeUpdateTimer = null
    triggerAutoUpdate('resume')
  }, RESUME_UPDATE_DELAY_MS)
}

function ensurePeriodicUpdateTimer(): void {
  if (isQuitting || !autoCheckUpdate || periodicUpdateTimer) return
  periodicUpdateTimer = setTimeout(() => {
    periodicUpdateTimer = null
    triggerAutoUpdate('periodic')
    ensurePeriodicUpdateTimer()
  }, PERIODIC_UPDATE_INTERVAL_MS)
}

function openUpdatesFromTray(): void {
  if (isQuitting) return
  if (mainWindow && !mainWindow.isDestroyed() && (rendererNavReady || mainWindowPainted)) {
    pendingRoute = null
    showMainWindow()
    mainWindow.webContents.send('hacbox:navigate', 'updates')
    return
  }
  pendingRoute = 'updates'
  showMainWindow()
}

const tray = new TrayController(
  core,
  () => mainWindow,
  () => {
    isQuitting = true
    app.quit()
  },
  showMainWindow,
  (snap) => {
    closeToTray = snap.settings.closeToTray
    const nextAutoCheck = isMacOS ? macChecker?.getState().macAutomatic === true : snap.settings.autoCheckUpdate !== false
    if (autoCheckUpdate !== nextAutoCheck) {
      autoCheckUpdate = nextAutoCheck
      if (!autoCheckUpdate) {
        clearUpdateTimers()
        updater?.clearPendingAutoRetries()
      } else if (windowReady) {
        ensurePeriodicUpdateTimer()
      }
    }
    const proxyAvailable = snap.status.state === 'RUNNING' && snap.settings.outboundMode !== 'DIRECT'
    if (windowReady) {
      if (proxyAvailable && !lastProxyAvailable) {
        scheduleProxyConnectedUpdateCheck()
      } else if (!proxyAvailable) {
        clearProxyRetryTimer()
        updater?.clearPendingAutoRetries()
      }
    }
    lastProxyAvailable = proxyAvailable
    const { themeMode, pureBlackDark } = snap.settings
    if (themeMode !== lastThemeMode || pureBlackDark !== lastPureBlackDark) {
      syncWindowThemeBg(mainWindow, themeMode, pureBlackDark)
    }
    lightweight.configure(snap.settings, snap.status.state === 'RUNNING')
    finishSnapshotRefresh(snap)
    if (macWakePending === 'snapshot' && (snap.status.state === 'RUNNING' || snap.status.state === 'STOPPED')) {
      macWakePending = null
      lightweight.setSuspended(false)
    }
  },
  sysProxy,
  openUpdatesFromTray
)

// A pushed snapshot or an IPC reply can satisfy the same refresh. Only a
// snapshot accepted by the tray's version guard may complete a pending resync.
function finishSnapshotRefresh(snap?: StateSnapshot): void {
  const refresh = pendingRefresh
  if (!refresh) return
  pendingRefresh = null
  if (refresh.timer) clearTimeout(refresh.timer)
  if (snap && refresh.forceProxyResync && !isQuitting) sysProxy.forceResync(snap)
}

function refreshCoreSnapshot(forceProxyResync = false): void {
  if (isQuitting) return
  const refresh: SnapshotRefresh = {
    forceProxyResync: forceProxyResync || Boolean(pendingRefresh?.forceProxyResync)
  }
  finishSnapshotRefresh()
  pendingRefresh = refresh

  // A status event can outlive the renderer. Retry here so a failed state/get
  // cannot leave a connected core in tray mode until the next settings change.
  const fetchSnapshot = async (delay: number): Promise<void> => {
    if (refresh !== pendingRefresh || isQuitting) return
    try {
      const snap = await core.call<StateSnapshot>('state/get', {}, 4000)
      if (refresh !== pendingRefresh || isQuitting) return
      if (tray.updateState(snap)) {
        syncLiveDashboardStatus(snap.status)
        return
      }
    } catch {
      // The core may still be reloading or restoring its transport.
    }
    if (refresh !== pendingRefresh || isQuitting) return
    refresh.timer = setTimeout(() => void fetchSnapshot(Math.min(delay * 2, 30_000)), delay)
  }
  void fetchSnapshot(1000)
}

function resolveWindowIcon(): string | undefined {
  if (isMacOS) {
    const dir = app.isPackaged ? join(process.resourcesPath, 'icons') : join(app.getAppPath(), 'build')
    return join(dir, lab.iconName + '.png')
  }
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

function resolveThemeBg(themeMode?: string, pureBlackDark?: boolean): string {
  const isDark =
    themeMode === 'DARK' || (themeMode !== 'LIGHT' && nativeTheme.shouldUseDarkColors)
  return isDark ? (pureBlackDark ? '#000000' : '#0A0A0B') : '#F3F4F8'
}

let lastThemeMode: string | undefined
let lastPureBlackDark: boolean | undefined

function syncWindowThemeBg(win: BrowserWindow | null, themeMode?: string, pureBlackDark?: boolean): void {
  if (themeMode !== undefined) lastThemeMode = themeMode
  if (pureBlackDark !== undefined) lastPureBlackDark = pureBlackDark
  if (!win || win.isDestroyed()) return
  win.setBackgroundColor(resolveThemeBg(lastThemeMode, lastPureBlackDark))
}

function scheduleMacRendererRecovery(win: BrowserWindow): void {
  if (isQuitting || mainWindow !== win || win.isDestroyed() || macRendererRetry) return
  // A crash while loading can also reject loadFile. Retire the window once,
  // outside Electron's crash callback, and never revive a hidden window.
  macRendererRetry = setTimeout(() => {
    macRendererRetry = null
    if (isQuitting || mainWindow !== win || win.isDestroyed()) return
    const foreground = !lightweight.isHidden() && !win.isMinimized() && (!mainWindowPainted || win.isVisible())
    win.destroy()
    // A broken bundle must not cause a restart loop. The menu and Dock still
    // allow an explicit retry, even if the first replacement failed to paint.
    if (!foreground || mainWindow || isQuitting || performance.now() - lastMacRecoveryAt < 30_000) return
    lastMacRecoveryAt = performance.now()
    showMainWindow()
  }, 0)
}

function createWindow(): BrowserWindow {
  const isMac = process.platform === 'darwin'

  const win = new BrowserWindow({
    width: 1120,
    height: 740,
    minWidth: 540,
    minHeight: 560,
    show: false,
    paintWhenInitiallyHidden: true,
    title: appName,
    icon: resolveWindowIcon(),
    backgroundColor: resolveThemeBg(lastThemeMode, lastPureBlackDark),
    frame: isMac,
    titleBarStyle: isMac ? 'hiddenInset' : 'hidden',
    trafficLightPosition: isMac ? { x: 18, y: 18 } : undefined,
    vibrancy: isMac ? 'sidebar' : undefined,
    visualEffectState: isMac ? 'active' : undefined,
    webPreferences: {
      preload: join(__dirname, '../preload/index.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: isMac,
      webviewTag: true,
      backgroundThrottling: true
    }
  })

  if (isMac) {
    // Native fullscreen hides the traffic lights. Zooming a window does not.
    // Re-send on every document load, including renderer recovery in fullscreen.
    const syncFullScreen = () => {
      if (!win.isDestroyed() && !win.webContents.isDestroyed()) {
        win.webContents.send('hacbox:window:fullScreen', win.isFullScreen())
      }
    }
    win.on('enter-full-screen', syncFullScreen)
    win.on('leave-full-screen', syncFullScreen)
    win.webContents.on('dom-ready', syncFullScreen)

    // In-app routing stays in the same document. The main process loads the
    // entry point and opens approved external links via the system browser.
    win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
    win.webContents.on('will-navigate', event => event.preventDefault())
    win.webContents.on('will-redirect', event => event.preventDefault())
  }

  // Restrict embedded <webview> strictly to the live core-verified sing-box dashboard origin
  // in an in-memory (non-persistent) partition with full sandbox isolation.
  win.webContents.on('will-attach-webview', (event, webPreferences, params) => {
    delete webPreferences.preload
    webPreferences.nodeIntegration = false
    webPreferences.contextIsolation = true
    webPreferences.sandbox = true
    webPreferences.webSecurity = true
    if (isMac) {
      webPreferences.webviewTag = false
      webPreferences.nodeIntegrationInSubFrames = false
      webPreferences.allowRunningInsecureContent = false
    }
    if (params.partition !== DASHBOARD_PARTITION || !isAllowedDashboardUrl(params.src || '', false)) {
      event.preventDefault()
    }
  })

  if (isMacOS) win.on('page-title-updated', (event) => event.preventDefault())
  attachWindowsSessionEndListeners(win)
  win.on('maximize', () => win.webContents.send('hacbox:windowState', true))
  win.on('unmaximize', () => win.webContents.send('hacbox:windowState', false))
  win.on('minimize', () => {
    if (!isQuitting) lightweight.setHidden(true)
  })
  win.on('restore', () => {
    lightweight.setHidden(false)
    triggerForegroundUpdateIfPastGrace()
  })
  win.on('hide', () => {
    if (!isQuitting) lightweight.setHidden(true)
    if (hiddenTrimTimer) clearTimeout(hiddenTrimTimer)
    hiddenTrimTimer = setTimeout(() => {
      hiddenTrimTimer = null
      if (!win.isDestroyed() && !win.isVisible()) {
        void win.webContents.session.clearCache().catch(() => undefined)
      }
    }, 30_000)
  })
  win.on('show', () => {
    const minimized = win.isMinimized()
    lightweight.setHidden(minimized)
    if (hiddenTrimTimer) {
      clearTimeout(hiddenTrimTimer)
      hiddenTrimTimer = null
    }
    if (!minimized) {
      triggerForegroundUpdateIfPastGrace()
    }
  })
  win.on('closed', () => {
    if (mainWindow === win) {
      mainWindow = null
      mainWindowPainted = false
      rendererNavReady = false
      // macOS keeps the application alive even when close doesn't emit hide.
      if (isMac) {
        if (macRendererRetry) clearTimeout(macRendererRetry)
        macRendererRetry = null
        if (!isQuitting) {
          // Native close and process loss bypass the renderer's React cleanup.
          macLogRelease = core.releaseLogStream().catch(() => undefined)
          lightweight.setHidden(true)
        }
      }
    }
    if (hiddenTrimTimer) {
      clearTimeout(hiddenTrimTimer)
      hiddenTrimTimer = null
    }
  })

  win.on('close', (e) => {
    if (isQuitting) return
    if (closeToTray) {
      e.preventDefault()
      win.hide()
    } else {
      // With "close to tray" off, use the same verified quit as Cmd-Q.
      e.preventDefault()
      app.quit()
    }
  })

  const recover = () => scheduleMacRendererRecovery(win)
  if (isMac) {
    const contents = win.webContents
    contents.once('render-process-gone', recover)
    win.once('closed', () => contents.removeListener('render-process-gone', recover))
  }
  const devUrl = !app.isPackaged && process.env['ELECTRON_RENDERER_URL']
  const loading = devUrl ? win.loadURL(devUrl) : win.loadFile(join(__dirname, '../renderer/index.html'))
  if (isMac) void loading.catch(recover)

  return win
}

app.on('web-contents-created', (_event, contents) => {
  if (contents.getType() !== 'webview') return
  contents.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\//i.test(url)) {
      void shell.openExternal(url)
    }
    return { action: 'deny' }
  })
  contents.on('will-navigate', (event, url) => {
    if (!isAllowedDashboardUrl(url, true)) {
      event.preventDefault()
      if (/^https:\/\//i.test(url)) {
        void shell.openExternal(url)
      }
    }
  })
  contents.on('will-redirect', (event, url) => {
    if (!isAllowedDashboardUrl(url, false)) {
      event.preventDefault()
    }
  })
})

function showMainWindow(): void {
  if (isQuitting) return
  if (macRendererRetry && mainWindow && !mainWindow.isDestroyed()) mainWindow.destroy()
  showRequested = true
  lightweight.setHidden(false)
  if (!windowReady) return
  if (!mainWindow || mainWindow.isDestroyed()) {
    mainWindowPainted = false
    rendererNavReady = false
    mainWindow = createWindow()
    const win = mainWindow
    const onReady = () => {
      if (mainWindow !== win || macRendererRetry) return
      mainWindowPainted = true
      if (!isQuitting && !lightweight.isHidden()) {
        win.show()
        win.focus()
      }
      if (pendingRoute && rendererNavReady && !win.isDestroyed()) {
        const route = pendingRoute
        pendingRoute = null
        win.webContents.send('hacbox:navigate', route)
      }
    }
    win.once('ready-to-show', onReady)
    if (isMacOS) win.once('closed', () => win.removeListener('ready-to-show', onReady))
    return
  }
  // Wait for the initial paint so rapid tray clicks during cold start do not flash a blank frame.
  if (!mainWindowPainted) return
  if (mainWindow.isMinimized()) mainWindow.restore()
  mainWindow.show()
  mainWindow.focus()
}

let releaseRequest = 0

// A renderer which is still editing, loading or unresponsive cannot be assumed
// safe to destroy. Only the current window's top frame can grant this request.
function waitForMacEditors(win: BrowserWindow, signal: AbortSignal): Promise<boolean> {
  const contents = win.webContents
  const frame = contents.mainFrame
  const ipc = contents.ipc
  const request = ++releaseRequest
  return new Promise((resolve) => {
    const send = (id: number) => {
      try {
        contents.send('hacbox:lightweight:check', id)
      } catch {
        // A closing frame cannot grant permission to release a window.
        if (id) cancel()
      }
    }
    const finish = (ready: boolean) => {
      ipc.removeListener('hacbox:lightweight:ready', onReady)
      signal.removeEventListener('abort', cancel)
      contents.removeListener('destroyed', cancel)
      contents.removeListener('render-process-gone', cancel)
      contents.removeListener('did-start-loading', cancel)
      resolve(ready)
      if (!ready && !contents.isDestroyed()) send(0)
    }
    const cancel = () => finish(false)
    const onReady = (event: Electron.IpcMainEvent, id: unknown) => {
      if (id === request && event.senderFrame === frame && contents.mainFrame === frame) finish(true)
    }
    ipc.on('hacbox:lightweight:ready', onReady)
    signal.addEventListener('abort', cancel, { once: true })
    contents.once('destroyed', cancel)
    contents.once('render-process-gone', cancel)
    contents.once('did-start-loading', cancel)
    send(request)
  })
}

async function enterLightweight(mode: LightweightMode, current: () => boolean, signal: AbortSignal): Promise<LightweightResult> {
  const idle = () =>
    current() &&
    !isQuitting &&
    (!mainWindow?.isVisible() || mainWindow.isMinimized()) &&
    !tray.isMenuOpen() &&
    !updater?.isPackageBusy() &&
    !macChecker?.isPackageBusy()
  if (!idle()) return 'busy'

  if (mainWindow) {
    const win = mainWindow
    if (isMacOS) {
      if (!(await waitForMacEditors(win, signal))) return 'done'
      if (macRendererRetry) return 'done'
      if (!idle() || win !== mainWindow || win.isDestroyed()) return 'busy'
    }
    // Destroying a renderer does not run React's cleanup hooks.
    win.destroy()
    if (isMacOS) await macLogRelease
    else await core.call('logs/setStream', { enabled: false }, 2500).catch(() => undefined)
  }
  if (mode === 'TRAY') return 'done'
  if (!idle()) return 'busy'

  const snap = await core.call<StateSnapshot>('state/get', {}, 4000)
  if (!idle()) return 'busy'
  if (!tray.updateState(snap) || !current() || snap.status.state !== 'RUNNING') return 'blocked'
  if (!(await sysProxy.readyForBackground(snap)) || pendingRefresh) return 'blocked'
  if (!idle()) return 'busy'
  if (!(await core.prepareBackground())) return 'blocked'
  if (!idle() || pendingRefresh || !core.detachBackground()) {
    core.cancelBackground()
    return idle() ? 'blocked' : 'busy'
  }

  // Normal Quit stops the daemon and clears WinINet. Only the explicit
  // core-only handoff leaves both running for the next desktop launch.
  isQuitting = true
  clearUpdateTimers()
  destroyWindowsSessionGuardWindow()
  tray.destroy()
  app.exit(0)
  return 'done'
}

// Serialize power notifications because the daemon dispatches ordinary RPCs
// concurrently. Invalidate a queued wake immediately, even while waiting for
// the previous suspend or for the transport to become available.
function handleMacPower(event: 'suspend' | 'resume'): void {
  if (isQuitting) return
  const epoch = ++macPowerEpoch
  const current = () => !isQuitting && epoch === macPowerEpoch
  macWakePending = null
  lightweight.setSuspended(true)

  macPowerQueue = macPowerQueue.then(async () => {
    if (isQuitting) return
    if (event === 'suspend') {
      await core.call('core/powerEvent', { event, source: 'electron' }, 3000)
      return
    }
    if (!current()) return
    const notify = () => core.call('core/powerEvent', { event, source: 'electron' }, 5000)
    try {
      // connect() joins an existing startup without replacing a live core.
      await core.connect()
      if (!current()) return
      await notify()
    } catch {
      if (!current()) return
      // A timeout does not prove a stdio child died. reconnect() would kill
      // that child. Only replace a failed socket to an independent daemon.
      if (core.getMode() === 'service') await core.reconnect()
      if (!current()) return
      await notify()
    }
    if (!current()) return
    macWakePending = 'snapshot'
    refreshCoreSnapshot()
  }).catch(() => {
    if (event !== 'resume' || !current()) return
    // Keep Electron attached while wake delivery is uncertain. The next
    // transport recovery can finish it without a separate polling timer.
    macWakePending = 'reconnect'
    refreshCoreSnapshot()
  })
}

app.on('second-instance', showMainWindow)

app.whenReady().then(async () => {
  if (!gotLock || isQuitting) return
  // Silent starts, legacy profiles and relaunches share the same entry point.
  // Do not register IPC, start updates or open a core transport before consent.
  if (isMacOS) {
    const accepted = await confirmMacNotice(lab.edition === 'lab').catch(() => false)
    if (isQuitting) return
    if (!accepted) {
      isQuitting = true
      app.exit(0)
      return
    }
    awaitingMacConsent = false
  }
  app.setAboutPanelOptions({
    applicationName: appName,
    applicationVersion: getAppVersion(),
    copyright: isMacOS ? MAC_COPYRIGHT : 'Copyright © 2026 hacrubin'
  })

  // Only packaged Mac releases may download and install. Lab has no update transport.
  if (isMacOS && lab.edition === 'release' && app.isPackaged) {
    macChecker = new MacReleaseChecker(app.getPath('userData'), getAppVersion(), (state) => {
      const enabled = state.macAutomatic === true
      if (enabled !== autoCheckUpdate) {
        autoCheckUpdate = enabled
        if (!enabled) clearUpdateTimers()
        else if (windowReady) {
          scheduleStartupUpdateCheck()
          ensurePeriodicUpdateTimer()
        }
      }
      if (isQuitting) return
      syncTrayUpdateState(state)
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send('hacbox:updateState', state)
      }
    }, async (file, asset, version) => {
      if (isQuitting || quitCleanupStarted) throw new Error('mac_update_busy')
      try {
        await installMacUpdate(core, file, asset, version, () => quitAfterStaging)
        updateCommitted = true
      } finally {
        // Let the checker discard its private DMG before running quit cleanup.
        if (updateCommitted || quitAfterStaging) setImmediate(() => {
          quitAfterStaging = false
          app.quit()
        })
      }
    })
    autoCheckUpdate = macChecker.getState().macAutomatic === true
  } else if (!isMacOS) {
    updater = new DesktopUpdater(
      core,
      () => mainWindow,
      () => {
        isQuitting = true
        app.quit()
      },
      (state) => syncTrayUpdateState(state)
    )
    syncTrayUpdateState(updater.getState())
  }

  registerIpcHandlers(
    core,
    () => mainWindow,
    tray,
    updater,
    (snap) => {
      syncLiveDashboardStatus(snap.status)
    },
    () => {
      dashboardStatusGuard.reset()
      liveNativeDashboardPort = 0
    },
    () => {
      rendererNavReady = true
      const route = pendingRoute
      pendingRoute = null
      return route
    },
    macChecker
  )
  tray.init()
  ensureWindowsSessionGuardWindow()

  core.on('event', (ev: { method: string; params: unknown }) => {
    if (isQuitting) return
    if (ev.method === 'event/coreDisconnected') {
      finishSnapshotRefresh()
      sysProxy.cancelPending()
      sysProxy.resetStaleRecoveryCycle?.()
      tray.resetSnapshotGuard()
      dashboardStatusGuard.reset()
      liveNativeDashboardPort = 0
    } else if (ev.method === 'event/coreReconnected') {
      tray.resetSnapshotGuard()
      dashboardStatusGuard.reset()
      if (macWakePending === 'reconnect') handleMacPower('resume')
    }
    if (ev.method === 'event/coreState') {
      const status = ev.params as CoreStatus
      tray.observeStatusVersion(status)
      syncLiveDashboardStatus(status)
      sysProxy.observeCoreStatus?.(status)
    }
    if (ev.method === 'event/stateSync' && ev.params && typeof ev.params === 'object') {
      const snap = ev.params as StateSnapshot
      syncLiveDashboardStatus(snap.status)
      tray.updateState(snap)
    }
    if (ev.method === 'event/coreState' || ev.method === 'event/networkResumed' || ev.method === 'event/coreReconnected') {
      // A transport gap can swallow the final networkResumed notification.
      refreshCoreSnapshot(ev.method !== 'event/coreState')
    }
    if (mainWindow && !mainWindow.isDestroyed()) {
      // Keep the renderer asleep while hidden to tray by skipping high-frequency telemetry ticks;
      // stateSync/coreState/urlTestResult still pass through and LogsPage re-hydrates on show.
      const isTelemetry = ev.method === 'event/stats' || ev.method === 'event/log'
      if (!isTelemetry || mainWindow.isVisible()) {
        mainWindow.webContents.send('hacbox:coreEvent', ev)
      }
    }
  })

  powerMonitor.on('suspend', () => {
    if (isMacOS) return handleMacPower('suspend')
    void core.call('core/powerEvent', { event: 'suspend', source: 'electron' }, 3000).catch(() => undefined)
  })

  powerMonitor.on('resume', () => {
    if (isMacOS) {
      scheduleResumeUpdateCheck()
      return handleMacPower('resume')
    }
    void (async () => {
      try {
        await core.call('ping', {}, 2500)
      } catch {
        try {
          await core.reconnect()
        } catch {
          refreshCoreSnapshot(true)
          return
        }
      }
      await core.call('core/powerEvent', { event: 'resume', source: 'electron' }, 5000).catch(() => undefined)
      refreshCoreSnapshot(true)
      scheduleResumeUpdateCheck()
    })()
  })

  nativeTheme.on('updated', () => {
    syncWindowThemeBg(mainWindow)
  })

  let startMinimized = false
  try {
    await core.connect()
    const snap = await core.call<StateSnapshot>('state/get').catch((err) => {
      refreshCoreSnapshot()
      throw err
    })
    syncLiveDashboardStatus(snap.status)
    // A manual relaunch or post-update restart must restore the window even with silent startup enabled.
    const resuming =
      snap.settings.autoLightweight &&
      snap.settings.lightweightMode === 'CORE' &&
      snap.status.state === 'RUNNING'
    startMinimized = snap.settings.startMinimized && !resuming && !forceShowOnLaunch
    tray.updateState(snap)
    if (
      !afterMacUpdate && snap.settings.autoConnect &&
      snap.status.state === 'STOPPED' &&
      (snap.profiles?.length ?? 0) > 0 &&
      !core.isStaleServiceSkipped()
    ) {
      // A new connection starts with System Proxy. Preserve the user's
      // prior opt-out on legacy local-only auto-connect installations.
      const mode = isMacOS && lab.edition === 'release' && snap.status.macNetwork?.systemProxy &&
        (snap.settings.systemProxyEnabled || snap.settings.tunEnabled) ? { macMode: 'systemProxy' } : undefined
      void core.call('core/start', mode).catch(() => {
        if (!isQuitting) {
          sysProxy.resetStaleRecoveryCycle?.()
          refreshCoreSnapshot(false)
        }
      })
    }
    if (afterMacUpdate) void finishMacUpdate().catch(() => undefined)
  } catch (err) {
    console.error('[main] failed to connect hacbox-core:', err)
    sysProxy.recoverStale?.()
  }

  windowReady = true
  mainReadyAtMs = performance.now()
  if (!startMinimized || showRequested) {
    showMainWindow()
  } else {
    // The tray and core already handle background work. Use the same first-show
    // path as restoring from tray-only mode, without starting an unseen renderer.
    lightweight.setHidden(true)
  }
  // Main process owns all automatic update scheduling (startup, proxy-connected retry,
  // foreground/resume recheck, and 24h periodic checks) so tray-only and windowed runs behave identically.
  if (autoCheckUpdate) {
    scheduleStartupUpdateCheck()
    ensurePeriodicUpdateTimer()
  }

  app.on('activate', showMainWindow)
})

app.on('before-quit', async (e) => {
  if (awaitingMacConsent) {
    // There is no owned network state yet. Never contact another running core.
    isQuitting = true
    return
  }
  const safeQuit = isMacOS && lab.edition === 'release'
  if (safeQuit) {
    // Repeated Cmd-Q must not bypass an in-flight proxy restore.
    e.preventDefault()
    if (quitCleanupStarted) return
    if (!updateCommitted && macChecker?.getState().phase === 'INSTALLING') {
      quitAfterStaging = true
      return
    }
  }
  isQuitting = true
  clearUpdateTimers()
  finishSnapshotRefresh()
  lightweight.setHidden(false)
  if (!quitCleanupStarted) {
    quitCleanupStarted = true
    if (safeQuit) {
      try {
        if (!updateCommitted) await core.shutdown()
      } catch (error) {
        // Keep the tray, transport and retry controls available after a rejected quit.
        quitCleanupStarted = false
        isQuitting = false
        ensurePeriodicUpdateTimer()
        showMainWindow()
        refreshCoreSnapshot()
        const locale = app.getLocale()
        const zh = /^zh/i.test(locale)
        const tw = /^zh-(TW|HK|Hant)/i.test(locale)
        const networkPending = /mac_proxy_restore_failed|mac_network_recovery_pending/.test(String(error))
        const message = networkPending
          ? tw ? '系統可能仍在使用 Barium。已取消退出，請檢查系統代理後再試。'
            : zh ? '系统可能仍在使用 Barium。已取消退出，请检查系统代理后重试。'
            : 'macOS may still use the Barium proxy. Check the system proxy before retrying quit.'
          : tw ? '尚未確認核心已停止。請檢查連線狀態後重試退出。'
            : zh ? '尚未确认内核已停止。请检查连接状态后重试退出。'
            : 'Barium could not confirm that the core stopped. Check its status before retrying quit.'
        const result = await dialog.showMessageBox({
          type: 'warning', message, defaultId: 0, cancelId: 0,
          buttons: tw ? ['保留視窗', '重試退出'] : zh ? ['保留窗口', '重试退出'] : ['Keep open', 'Retry quit']
        })
        if (result.response === 1 && !quitCleanupStarted) app.quit()
        return
      }
    } else {
      e.preventDefault()
    }
    macChecker?.shutdown()
    // Release builds keep the window until the core acknowledges a safe stop.
    mainWindow?.destroy()
    destroyWindowsSessionGuardWindow()
    sysProxy.clearSync()
    tray.destroy()
    if (!safeQuit) await core.shutdown()
    app.exit(0)
  }
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin' && !closeToTray && !lightweight.isHidden() && !isQuitting) {
    app.quit()
  }
})
