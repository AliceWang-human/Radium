// Run with node scripts/test-lightweight-main.cjs. Exercise the main process
// and tray revision guard without opening Electron or changing the system proxy.
const assert = require('node:assert/strict')
const { EventEmitter } = require('node:events')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const { setImmediate: flush } = require('node:timers/promises')
const vm = require('node:vm')
const ts = require('typescript')

function compile(name) {
  const source = fs.readFileSync(path.join(__dirname, '../src/main', name + '.ts'), 'utf8')
  return new vm.Script(ts.transpile(source, { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }))
}

const types = compile('../shared/types')
const main = compile('index')
const preload = compile('../preload/index')
const lightweight = compile('lightweight')
const tray = compile('tray')
const trayState = compile('../shared/tray-state')

async function fixture(state = 'RUNNING', overrides = {}, argv = [], platform = 'win32', edition = 'lab', confirmMacNotice = async () => true) {
  const product = require('../src/shared/mac-' + edition + '.json')
  let now = 0
  const timers = new Set()
  const events = []
  const settings = {
    autoLightweight: true,
    lightweightMode: 'CORE',
    lightweightDelaySec: 60,
    autoCheckUpdate: false,
    ...overrides
  }
  const snapshot = (state, revision = 1, settingsOverride = {}) => ({
    settings: { ...settings, ...settingsOverride },
    profiles: [{ id: 1 }],
    status: { state, statusRevision: revision }
  })
  const app = Object.assign(new EventEmitter(), {
    isPackaged: true,
    setName(name) { this.productName = name },
    getLocale: () => 'zh-CN',
    getPath: () => '/sandbox',
    setPath(key, value) { this[key] = value },
    setAppLogsPath(value) { this.logs = value },
    setAppUserModelId() {},
    setAboutPanelOptions() {},
    requestSingleInstanceLock() {
      if (platform === 'darwin') {
        assert.equal(this.productName, product.productName)
        assert.equal(this.userData, path.join('/sandbox', product.dataName))
        assert.equal(this.sessionData, this.userData)
        assert.equal(this.crashDumps, path.join(this.userData, 'Crashpad'))
        assert.equal(this.logs, path.join(this.userData, 'logs'))
      }
      return true
    },
    whenReady: () => Promise.resolve(),
    quit: () => app.emit('before-quit', { preventDefault() {} }),
    exit: () => events.push('exit')
  })
  const sentMessages = []
  const ipcRenderer = new EventEmitter()
  let consumePendingRouteFn = null
  const windows = []
  function mockWindow() {
    let destroyed = false
    const win = Object.assign(new EventEmitter(), {
      webContents: Object.assign(new EventEmitter(), {
        mainFrame: {},
        setWindowOpenHandler(handler) { this.openHandler = handler },
        ipc: new EventEmitter(),
        session: { clearCache: async () => {} },
        isDestroyed: () => destroyed,
        send(channel, payload) {
          sentMessages.push({ channel, payload })
          ipcRenderer.emit(channel, {}, payload)
        }
      }),
      loadFile: () => Promise.resolve().then(() => win.emit('ready-to-show')),
      isDestroyed: () => destroyed,
      isVisible: () => true,
      isMinimized: () => false,
      restore() {
        win.isMinimized = () => false
        win.emit('restore')
      },
      shows: 0,
      show() { win.shows++; win.emit('show') },
      focus() {},
      destroy() {
        if (destroyed) return
        destroyed = true
        events.push('destroy')
        win.emit('closed')
      }
    })
    return win
  }
  const win = mockWindow()
  ipcRenderer.send = (channel, value) => {
    const contents = windows.at(-1).webContents
    contents.ipc.emit(channel, { senderFrame: contents.mainFrame }, value)
  }
  const observers = new Set()
  const document = {
    body: {},
    readyState: 'complete',
    dialogs: 0,
    removeEventListener() {},
    querySelector(selector) {
      assert.match(selector, /\[role="dialog"\]/)
      assert.match(selector, /\[data-lightweight-draft\]/)
      return this.dialogs ? {} : null
    },
    setDialogs(count) {
      this.dialogs = count
      for (const callback of observers) callback()
    }
  }
  class MutationObserver {
    constructor(callback) { this.callback = callback }
    observe(target, options) {
      assert.equal(target, document.body)
      assert.equal(options.childList, true)
      assert(!options.subtree && !options.attributes)
      observers.add(this.callback)
    }
    disconnect() { observers.delete(this.callback) }
  }
  const core = Object.assign(new EventEmitter(), {
    connectCalls: 0,
    connect: async () => { core.connectCalls++ },
    isStaleServiceSkipped: () => false,
    shutdown: async () => {},
    logReleases: 0,
    releaseLogStream: async () => { core.logReleases++ },
    call: async (method) => {
      if (method === 'core/start') events.push('start')
      return method === 'state/get' ? core.read() : true
    },
    read: () => snapshot(state),
    prepareBackground: async () => true,
    cancelBackground: () => events.push('cancel'),
    detachBackground: () => true
  })
  const updater = {
    busy: false,
    checks: 0,
    triggers: [],
    clearedRetries: 0,
    state: { phase: 'IDLE', hasUpdate: false, release: null },
    onStateChange: null,
    getState: () => updater.state,
    clearPendingAutoRetries: () => { updater.clearedRetries++ },
    isPackageBusy: () => updater.busy,
    async check(opts) {
      assert.equal(opts.silent, true)
      updater.checks++
      updater.triggers.push(opts.trigger || 'startup')
    }
  }
  const macChecks = {
    automatic: true, triggers: [], cancelled: false,
    getState() { return { macAutomatic: this.automatic, hasUpdate: false } },
    async check(opts) { this.triggers.push(opts.trigger) },
    shutdown() { this.cancelled = true },
    isPackageBusy() { return !!this.busy },
    setAutomatic(enabled) { this.automatic = enabled; this.notify(this.getState()) }
  }
  let capturedTray = null
  const mocks = {
    electron: {
      app,
      dialog: { showMessageBox: async ({message}) => { events.push(message); return { response: 0 } } },
      contextBridge: { exposeInMainWorld() {} },
      ipcRenderer,
      BrowserWindow: function (options) {
        if (settings.startMinimized) events.push('window')
        const next = windows.length ? mockWindow() : win
        next.preferences = options.webPreferences
        windows.push(next)
        return next
      },
      nativeTheme: new EventEmitter(),
      powerMonitor: new EventEmitter()
    },
    'node:fs': { existsSync: () => false, mkdirSync() {}, lstatSync: () => ({ isDirectory: () => true }) },
    '../shared/mac-lab.json': product,
    './app-version': { getAppVersion: () => '1.0.0' },
    './mac-disclaimer': { confirmMacNotice },
    './mac-install': { finishMacUpdate: async () => events.push('finishUpdate') },
    './mac-updates': {
      MacReleaseChecker: function (_dir, _version, changed) {
        macChecks.notify = changed
        return macChecks
      }
    },
    '../shared/mac-disclaimer': { MAC_COPYRIGHT: 'fixture' },
    './core-client': { CoreClient: function () { return core } },
    './ipc': {
      registerIpcHandlers(_core, _getWin, trayInstance, _updater, _onSnap, _onReset, consumePending) {
        capturedTray = trayInstance
        consumePendingRouteFn = consumePending
      }
    },
    './sysproxy': {
      UserSessionSysProxy: class {
        clearSync() {}
        cancelPending() {}
        syncFromSnapshot() {}
        forceResync() { events.push('resync') }
        async readyForBackground() { return true }
      }
    },
    './updater': {
      DesktopUpdater: function (_core, _getWin, _onQuit, onStateChange) {
        updater.onStateChange = onStateChange
        return updater
      }
    }
  }
  function load(script) {
    const exports = {}
    script.runInNewContext({
      exports, __dirname, URL, AbortController, MutationObserver, document,
      process: { platform, argv, resourcesPath: '.', env: {} },
      require: (name) => mocks[name] || require(name),
      performance: { now: () => now },
      setTimeout(fn, ms) {
        const timer = { fn, due: now + ms }
        timers.add(timer)
        return timer
      },
      clearTimeout: (timer) => timers.delete(timer)
    })
    return exports
  }
  mocks['../shared/types'] = load(types)
  mocks['./lightweight'] = load(lightweight)
  mocks['../shared/tray-state'] = load(trayState)
  mocks['./tray'] = load(tray)
  mocks['./tray'].TrayController.prototype.init = () => {}
  load(preload)
  load(main)
  await flush()
  if (!settings.startMinimized) {
    win.isMinimized = () => true
    win.emit('minimize')
  }

  async function advance(ms) {
    const until = now + ms
    while (timers.size) {
      const next = [...timers].sort((a, b) => a.due - b.due)[0]
      if (next.due > until) break
      timers.delete(next)
      now = next.due
      await next.fn()
      await flush()
    }
    now = until
  }
  async function emit(method, params) {
    core.emit('event', { method: 'event/' + method, params })
    await flush()
  }
  return {
    advance,
    app,
    core,
    document,
    observers,
    ipcRenderer,
    emit,
    events,
    powerMonitor: mocks.electron.powerMonitor,
    sentMessages,
    snapshot,
    timers,
    tray: capturedTray,
    updater,
    macChecks,
    win,
    windows,
    consumePendingRoute: () => consumePendingRouteFn?.()
  }
}

test('Mac sidebar follows native fullscreen across reloads, independently of window zoom', async () => {
  for (const edition of ['release', 'lab']) {
    const { win, document } = await fixture('STOPPED', {}, [], 'darwin', edition)
    const updates = []
    document.documentElement = { toggleAttribute(name, value) {
      assert.equal(name, 'data-mac-fullscreen')
      updates.push(value)
    } }
    let fullscreen = false
    win.isFullScreen = () => fullscreen
    win.webContents.emit('dom-ready')
    win.emit('maximize')
    assert.deepEqual(updates, [false])
    fullscreen = true
    win.emit('enter-full-screen')
    win.webContents.emit('dom-ready')
    win.emit('unmaximize')
    fullscreen = false
    win.emit('leave-full-screen')
    assert.deepEqual(updates, [false, true, true, false])
  }
  const { win } = await fixture()
  assert.equal(win.listenerCount('enter-full-screen'), 0)
})

test('Mac windows keep navigation local and allow only a live isolated dashboard', async () => {
  for (const edition of ['lab', 'release']) {
    const f = await fixture('STOPPED', { autoLightweight: false }, [], 'darwin', edition)
    const { preferences, webContents } = f.win
    assert.equal(preferences.sandbox, true)
    assert.equal(preferences.contextIsolation, true)
    assert.equal(preferences.nodeIntegration, false)
    assert.equal(webContents.openHandler({ url: 'https://example.invalid/' }).action, 'deny')
    function blocked(name, ...args) {
      let prevented = false
      webContents.emit(name, { preventDefault() { prevented = true } }, ...args)
      return prevented
    }
    for (const name of ['will-navigate', 'will-redirect']) {
      assert.equal(blocked(name, 'https://example.invalid/'), true)
    }
    const params = { partition: 'singbox-dashboard', src: 'http://127.0.0.1:33445/dashboard/' }
    const attach = (prefs = {}, overrides = {}) => blocked('will-attach-webview', prefs, { ...params, ...overrides })
    assert.equal(attach(), true)
    await f.emit('coreState', { state: 'RUNNING', statusRevision: 2, activeNativePort: 33445, nativeDashboardReady: true })
    const guest = { preload: 'ignored' }
    assert.equal(attach(guest), false)
    assert.equal(guest.preload, undefined)
    for (const key of ['sandbox', 'contextIsolation', 'webSecurity']) assert.equal(guest[key], true)
    for (const key of ['nodeIntegration', 'nodeIntegrationInSubFrames', 'allowRunningInsecureContent', 'webviewTag']) {
      assert.equal(guest[key], false)
    }
    assert.equal(attach({}, { partition: 'persist:other' }), true)
    assert.equal(attach({}, { src: 'http://127.0.0.1:33446/dashboard/' }), true)
    await f.emit('coreState', { state: 'STOPPED', statusRevision: 3 })
    assert.equal(attach(), true)
  }
})

test('silent Mac startup and relaunch remain offline until the native notice is accepted', async () => {
  const settings = { startMinimized: true, autoConnect: true, autoCheckUpdate: true }
  for (const edition of ['release', 'lab']) {
    for (const choice of ['accept', 'exit', 'error', 'quit-while-pending']) {
      let answer
      const gate = new Promise((resolve, reject) => { answer = () => choice === 'error' ? reject(new Error()) : resolve(choice !== 'exit') })
      const f = await fixture('STOPPED', settings, ['--show'], 'darwin', edition, async lab => {
        assert.equal(lab, edition === 'lab')
        return gate
      })
      f.app.emit('second-instance')
      await f.advance(60000)
      assert.equal(f.core.connectCalls, 0)
      assert.equal(f.tray, null)
      assert.equal(f.updater.onStateChange, null)
      assert.equal(f.windows.length, 0)
      let shutdownCalled = false
      f.core.shutdown = async () => { shutdownCalled = true }
      if (choice === 'quit-while-pending') f.app.quit()
      answer()
      await flush()
      assert.equal(f.core.connectCalls, choice === 'accept' ? 1 : 0)
      assert.equal(f.events.includes('start'), choice === 'accept')
      assert.equal(f.events.includes('exit'), choice === 'exit' || choice === 'error')
      assert.equal(shutdownCalled, false)
    }
  }
})

test('silent startup connects without a renderer and opens once on demand', async () => {
  const { app, events, advance, win } = await fixture('STOPPED', { startMinimized: true, autoConnect: true })
  assert.deepEqual(events, ['start'])
  let releaseReady
  let showCalls = 0
  win.loadFile = () => new Promise((resolve) => { releaseReady = resolve })
  win.show = () => {
    showCalls++
    win.emit('show')
  }
  await advance(59000)
  // Rapid second open before ready-to-show must not flash an unpainted window.
  app.emit('second-instance')
  app.emit('activate')
  assert.equal(showCalls, 0)
  win.emit('ready-to-show')
  releaseReady()
  await flush()
  assert.equal(showCalls, 1)
  await advance(60000)
  assert.deepEqual(events, ['start', 'window'])
})

test('main process schedules startup, proxy-connected, foreground, resume and 24h update checks', async () => {
  const silent = await fixture('STOPPED', { startMinimized: true, autoCheckUpdate: true, autoLightweight: false })
  await silent.advance(2499)
  assert.equal(silent.updater.checks, 0)
  await silent.advance(1)
  assert.deepEqual(silent.updater.triggers, ['startup'])

  // Connecting proxy triggers proxy_connected 3s later
  await silent.emit('stateSync', silent.snapshot('RUNNING', 2, { outboundMode: 'RULE' }))
  await silent.advance(2999)
  assert.equal(silent.updater.triggers.length, 1)
  await silent.advance(1)
  assert.deepEqual(silent.updater.triggers, ['startup', 'proxy_connected'])

  // Switching to DIRECT cancels a pending proxy_connected retry and clears queued retries in updater
  const clearedBefore = silent.updater.clearedRetries
  await silent.emit('stateSync', silent.snapshot('STOPPED', 3, { outboundMode: 'RULE' }))
  await silent.emit('stateSync', silent.snapshot('RUNNING', 4, { outboundMode: 'RULE' }))
  await silent.advance(1000)
  await silent.emit('stateSync', silent.snapshot('RUNNING', 5, { outboundMode: 'DIRECT' }))
  await silent.advance(3000)
  assert.equal(silent.updater.triggers.length, 2)
  assert.ok(silent.updater.clearedRetries > clearedBefore)

  // Resume from sleep triggers resume check 3s later
  silent.powerMonitor.emit('resume')
  await flush()
  await silent.advance(3000)
  assert.deepEqual(silent.updater.triggers, ['startup', 'proxy_connected', 'resume'])

  // 24h idle triggers periodic check
  await silent.advance(24 * 60 * 60 * 1000)
  assert.ok(silent.updater.triggers.includes('periodic'))

  // Disabling autoCheckUpdate clears all update timers and pending retries
  const clearedBeforeDisable = silent.updater.clearedRetries
  await silent.emit('stateSync', silent.snapshot('RUNNING', 6, { autoCheckUpdate: false }))
  assert.equal(silent.timers.size, 0)
  assert.equal(silent.updater.clearedRetries, clearedBeforeDisable + 1)

  const disabled = await fixture('STOPPED', { startMinimized: true, autoCheckUpdate: false, autoLightweight: false })
  await disabled.advance(3000)
  assert.equal(disabled.updater.checks, 0)
  assert.equal(disabled.timers.size, 0)

  // Windowed startup also runs via main and foreground restore past grace triggers foreground check
  const windowed = await fixture('STOPPED', { startMinimized: false, autoCheckUpdate: true, autoLightweight: false })
  await windowed.advance(2500)
  assert.deepEqual(windowed.updater.triggers, ['startup'])
  await windowed.advance(3000)
  windowed.win.isMinimized = () => false
  windowed.win.emit('restore')
  await flush()
  assert.deepEqual(windowed.updater.triggers, ['startup', 'foreground'])
  windowed.app.emit('before-quit', { preventDefault() {} })
  await flush()
  assert.equal(windowed.timers.size, 0)
})

test('tray openUpdates navigates directly on painted windows and queues pending route on cold windows', async () => {
  const cold = await fixture('STOPPED', { startMinimized: true, autoCheckUpdate: false, autoLightweight: false })
  cold.updater.onStateChange({
    phase: 'IDLE',
    hasUpdate: true,
    release: { latestVersion: '0.2.9' }
  })
  assert.equal(cold.tray.getMenuState().updateAvailable.version, '0.2.9')
  assert.equal(cold.tray.getMenuState().updateAvailable.ready, false)
  await cold.tray.performAction({ type: 'openUpdates' })
  assert.equal(cold.consumePendingRoute(), 'updates')
  assert.equal(cold.consumePendingRoute(), null)

  // Dismissing the version hides the tray notice immediately
  await cold.emit('stateSync', cold.snapshot('STOPPED', 2, { dismissedUpdateVersion: '0.2.9' }))
  assert.equal(cold.tray.getMenuState().updateAvailable, null)

  // Hot painted window receives direct IPC navigation message
  const hot = await fixture('STOPPED', { startMinimized: false, autoCheckUpdate: false, autoLightweight: false })
  await hot.tray.performAction({ type: 'openUpdates' })
  assert.ok(hot.sentMessages.some((m) => m.channel === 'hacbox:navigate' && m.payload === 'updates'))

  // Renderer consumes empty pending route BEFORE ready-to-show, then tray openUpdates fires before ready-to-show -> must deliver immediately.
  const race = await fixture('STOPPED', { startMinimized: true, autoCheckUpdate: false, autoLightweight: false })
  let finishLoad
  race.win.loadFile = () => new Promise((resolve) => { finishLoad = resolve })
  race.app.emit('activate')
  assert.equal(race.consumePendingRoute(), null)
  await race.tray.performAction({ type: 'openUpdates' })
  assert.ok(race.sentMessages.some((m) => m.channel === 'hacbox:navigate' && m.payload === 'updates'))
  assert.equal(race.consumePendingRoute(), null)
  race.win.emit('ready-to-show')
  finishLoad()
  await flush()
})

test('silent startup still hands off when the core starts while hidden', async () => {
  const { core, events, emit, snapshot, advance } = await fixture('STOPPED', { startMinimized: true })
  await advance(30000)
  core.read = () => snapshot('RUNNING', 2)
  await emit('stateSync', core.read())
  await advance(29999)
  assert.deepEqual(events, [])
  await advance(1)
  assert.deepEqual(events, ['exit'])
})

test('explicit show and core-only resume override silent startup', async () => {
  const forced = await fixture('STOPPED', { startMinimized: true }, ['--show'])
  const resumed = await fixture('RUNNING', { startMinimized: true })
  assert.deepEqual(forced.events, ['window'])
  assert.deepEqual(resumed.events, ['window'])
})

test('restoring a window during package work cancels its retry', async () => {
  const { advance, events, updater, win } = await fixture()
  updater.busy = true
  await advance(60000)
  win.isMinimized = () => false
  win.emit('restore')
  updater.busy = false
  await advance(90000)
  assert.deepEqual(events, [])
  win.isMinimized = () => true
  win.emit('minimize')
  await advance(59999)
  assert.deepEqual(events, [])
  await advance(1)
  assert.deepEqual(events, ['destroy', 'exit'])
})

test('a retry can promote a released tray to core only without another settings change', async () => {
  const { advance, core, emit, events, snapshot, timers } = await fixture('STOPPED')
  await advance(60000)
  assert.deepEqual(events, ['destroy'])
  assert.equal(timers.size, 0)

  core.read = () => { throw new Error('reloading') }
  await emit('coreState', snapshot('RUNNING', 3).status)
  core.read = () => snapshot('STOPPED', 2)
  await advance(1000)
  assert.deepEqual(events, ['destroy'], 'stale snapshots must not complete a refresh')
  core.read = () => snapshot('RUNNING', 3)
  await advance(2000)
  assert.deepEqual(events, ['destroy', 'exit'])
  assert.equal(timers.size, 0)
})

test('a failed refresh backs off, and quitting cancels both deadlines', async () => {
  const { advance, app, core, emit, events, snapshot, timers } = await fixture('STOPPED')
  let reads = 0
  core.read = () => {
    reads++
    throw new Error('temporarily unavailable')
  }
  await emit('coreState', snapshot('RUNNING', 2).status)
  await advance(32000)
  assert.equal(reads, 6, 'expected reads at seconds 0, 1, 3, 7, 15 and 31')
  assert.equal(timers.size, 2)
  app.emit('before-quit', { preventDefault() {} })
  await flush()
  assert.equal(timers.size, 0)
  assert.deepEqual(events, ['destroy', 'exit'])
})

test('a pushed snapshot completes a pending network resync exactly once', async () => {
  const { advance, core, emit, events, snapshot, timers } = await fixture()
  core.read = () => { throw new Error('reloading') }
  await emit('networkResumed')
  await emit('coreState', snapshot('RUNNING', 2).status)
  await emit('stateSync', snapshot('RUNNING', 2))
  assert.equal(timers.size, 1, 'only the lightweight deadline should remain')
  core.read = () => snapshot('RUNNING', 2)
  await advance(60000)
  assert.deepEqual(events, ['resync', 'destroy', 'exit'])
})

test('reconnect checks the proxy once and ignores a late reply from the previous transport', async () => {
  const { advance, core, emit, events, snapshot } = await fixture()
  let release
  core.read = () => new Promise((resolve) => { release = resolve })
  await emit('networkResumed')
  await emit('coreDisconnected')
  core.read = () => snapshot('RUNNING', 2)
  await emit('coreReconnected')
  release(snapshot('STOPPED', 3))
  await flush()
  await advance(60000)
  assert.deepEqual(events, ['resync', 'destroy', 'exit'])
})

test('package work blocks both window release and the final core handoff', async () => {
  const { advance, core, events, updater } = await fixture()
  updater.busy = true
  await advance(60000)
  assert.deepEqual(events, [])
  updater.busy = false
  core.prepareBackground = async () => {
    updater.busy = true
    return true
  }
  await advance(3000)
  assert.deepEqual(events, ['destroy', 'cancel'])
  updater.busy = false
  core.prepareBackground = async () => true
  await advance(3000)
  assert.deepEqual(events, ['destroy', 'cancel', 'exit'])
})

test('a persistently blocked handoff backs off without losing the next connection', async () => {
  const { advance, core, emit, events, snapshot, updater } = await fixture()
  let attempts = 0
  core.prepareBackground = async () => {
    attempts++
    return false
  }
  updater.busy = true
  await advance(60000)
  assert.equal(attempts, 0)
  updater.busy = false
  await advance(3000)
  assert.equal(attempts, 1, 'waiting for an update must not count as a failed handoff')
  for (const delay of [3, 6, 12, 24, 48, 60, 60]) {
    const before = attempts
    await advance(delay * 1000 - 1)
    assert.equal(attempts, before)
    await advance(1)
    assert.equal(attempts, before + 1)
  }
  assert.deepEqual(events, ['destroy'])
  core.read = () => snapshot('STOPPED', 2)
  await emit('coreState', snapshot('STOPPED', 2).status)
  await advance(1)
  core.prepareBackground = async () => true
  core.read = () => snapshot('RUNNING', 3)
  await emit('coreState', snapshot('RUNNING', 3).status)
  await advance(1)
  assert.deepEqual(events, ['destroy', 'exit'])
})

test('Windows query-session-end is non-destructive and session-end clears proxy in windowed and windowless modes', async () => {
  async function sessionFixture(startMinimized) {
    const log = []
    let guardWin = null
    let mainWin = null
    const app = Object.assign(new EventEmitter(), {
      isPackaged: true,
      setName() {},
      setAppUserModelId() {},
      setAboutPanelOptions() {},
      requestSingleInstanceLock: () => true,
      whenReady: () => Promise.resolve(),
      exit: () => log.push('exit')
    })
    const makeBaseWin = () => {
      let destroyed = false
      const w = Object.assign(new EventEmitter(), {
        isDestroyed: () => destroyed,
        destroy() {
          destroyed = true
          w.emit('closed')
        }
      })
      return w
    }
    const core = Object.assign(new EventEmitter(), {
      coreBinaryPath: 'fixture-core',
      dataDir: 'fixture-data',
      connect: async () => {},
      isStaleServiceSkipped: () => false,
      shutdown: async () => { log.push('shutdown') },
      call: async (method) => (method === 'state/get' ? {
        settings: { startMinimized, autoConnect: false, autoLightweight: false, systemProxyEnabled: true, mixedPort: 7890 },
        profiles: [{ id: 1 }],
        status: { state: 'RUNNING', statusRevision: 1 }
      } : true),
      prepareBackground: async () => true,
      cancelBackground() {},
      detachBackground: () => true
    })
    const mocks = {
      electron: {
        app,
        BaseWindow: function () {
          guardWin = makeBaseWin()
          log.push('baseWindow')
          return guardWin
        },
        BrowserWindow: function () {
          mainWin = Object.assign(makeBaseWin(), {
            webContents: Object.assign(new EventEmitter(), { send() {} }),
            loadFile: () => Promise.resolve().then(() => mainWin.emit('ready-to-show')),
            isVisible: () => true,
            isMinimized: () => false,
            show() {},
            focus() {}
          })
          log.push('browserWindow')
          return mainWin
        },
        nativeTheme: new EventEmitter(),
        powerMonitor: new EventEmitter()
      },
      'node:fs': { existsSync: () => false },
      '../shared/mac-lab.json': require('../src/shared/mac-lab.json'),
      './app-version': { getAppVersion: () => '1.0.0' },
      './mac-disclaimer': { confirmMacNotice: async () => true },
      './mac-updates': {},
      './mac-install': {},
      '../shared/mac-disclaimer': { MAC_COPYRIGHT: '' },
      './core-client': { CoreClient: function () { return core } },
      './ipc': { registerIpcHandlers() {} },
      './sysproxy': {
        UserSessionSysProxy: class {
          clearSync() { log.push('clearSync') }
          cancelPending() {}
          syncFromSnapshot() {}
          forceResync() {}
          recoverStale() { log.push('recoverStale') }
          async readyForBackground() { return true }
        }
      },
      './updater': {
        DesktopUpdater: function () {
          return { getState: () => ({ phase: 'IDLE', hasUpdate: false, release: null }), clearPendingAutoRetries() {}, isPackageBusy: () => false }
        }
      }
    }
    function loadMod(script) {
      const exports = {}
      script.runInNewContext({
        exports, __dirname, AbortController,
        process: { platform: 'win32', argv: [], resourcesPath: '.', env: {} },
        require: (name) => mocks[name] || require(name),
        performance: { now: () => 0 },
        setTimeout: () => ({}),
        clearTimeout: () => {}
      })
      return exports
    }
    mocks['../shared/types'] = loadMod(types)
    mocks['./lightweight'] = loadMod(lightweight)
    mocks['../shared/tray-state'] = loadMod(trayState)
    mocks['./tray'] = loadMod(tray)
    mocks['./tray'].TrayController.prototype.init = () => {}
    loadMod(main)
    await flush()
    return { log, guardWin, mainWin }
  }

  // 1. Windowed mode: query-session-end (cancelled shutdown) does NOT clear; session-end clears strictly once.
  const windowed = await sessionFixture(false)
  assert.ok(windowed.mainWin)
  windowed.mainWin.emit('query-session-end', { preventDefault() {} })
  await flush()
  assert.equal(windowed.log.filter((x) => x === 'clearSync').length, 0)
  assert.equal(windowed.log.filter((x) => x === 'shutdown').length, 0)
  windowed.mainWin.emit('session-end', {})
  windowed.guardWin.emit('session-end', {})
  await flush()
  assert.deepEqual(
    windowed.log.filter((x) => x === 'clearSync' || x === 'shutdown'),
    ['clearSync', 'shutdown']
  )

  // 2. Windowless silent startup: zero BrowserWindow created, yet BaseWindow guard catches session-end.
  const silent = await sessionFixture(true)
  assert.equal(silent.mainWin, null)
  assert.ok(silent.guardWin)
  assert.equal(silent.log.includes('browserWindow'), false)
  silent.guardWin.emit('query-session-end', { preventDefault() {} })
  assert.equal(silent.log.includes('clearSync'), false)
  silent.guardWin.emit('session-end', {})
  await flush()
  assert.deepEqual(
    silent.log.filter((x) => x === 'clearSync' || x === 'shutdown'),
    ['clearSync', 'shutdown']
  )
})

test('packaged Mac release checks on startup, wake and in background independent of upstream settings', async () => {
  const f = await fixture('STOPPED', { autoCheckUpdate: false, startMinimized: true }, [], 'darwin', 'release')
  await f.advance(2499)
  assert.deepEqual(f.macChecks.triggers, [])
  await f.advance(1)
  assert.deepEqual(f.macChecks.triggers, ['startup'])
  f.powerMonitor.emit('resume')
  await f.advance(3000)
  assert(f.macChecks.triggers.includes('resume'))
  await f.advance(24 * 60 * 60 * 1000)
  assert(f.macChecks.triggers.includes('periodic'))
  f.macChecks.setAutomatic(false)
  const before = f.macChecks.triggers.length
  await f.emit('stateSync', f.snapshot('RUNNING', 4, { autoCheckUpdate: true }))
  f.powerMonitor.emit('resume')
  await f.advance(25 * 60 * 60 * 1000)
  assert.equal(f.macChecks.triggers.length, before)
  f.macChecks.setAutomatic(true)
  await f.advance(2500)
  assert.equal(f.macChecks.triggers.length, before + 1)
  assert.deepEqual(f.updater.triggers, [])
  f.app.quit()
  await flush()
  assert.equal(f.macChecks.cancelled, true)
})

test('relaunch after installing a Mac update stays disconnected without changing normal auto-connect', async () => {
  const settings = { autoConnect: true, startMinimized: true }
  const updated = await fixture('STOPPED', settings, ['--show', '--after-update'], 'darwin', 'release')
  assert(updated.events.includes('finishUpdate'))
  assert(!updated.events.includes('start'))
  const normal = await fixture('STOPPED', settings, ['--show'], 'darwin', 'release')
  assert(normal.events.includes('start'))
  assert(!normal.events.includes('finishUpdate'))
})

test('macOS sets isolated session paths before locking and never initializes upstream updates', async () => {
  const lab = await fixture('STOPPED', { startMinimized: true, autoCheckUpdate: true, autoLightweight: false }, [], 'darwin')
  await lab.emit('stateSync', lab.snapshot('RUNNING', 2, { autoCheckUpdate: true }))
  lab.powerMonitor.emit('resume')
  await lab.advance(25 * 60 * 60 * 1000)
  assert.equal(lab.macChecks.notify, undefined)
  assert.equal(lab.updater.onStateChange, null)
  assert.deepEqual(lab.updater.triggers, [])
})

for (const mode of ['TRAY', 'CORE']) {
  test('Mac ' + mode + ' keeps all editor portals until the last closes, with no polling', async () => {
    const f = await fixture('RUNNING', { lightweightMode: mode }, [], 'darwin')
    f.document.setDialogs(2) // Overrides and a nested preview.
    f.win.isVisible = () => false
    f.win.emit('hide')
    await f.advance(59999)
    assert.equal(f.sentMessages.length, 0)
    const waiting = f.advance(1)
    await flush()
    assert.deepEqual(f.events, [])
    assert.equal(f.timers.size, 0)
    assert.equal(f.observers.size, 1)
    assert.equal(f.sentMessages.length, 1)
    assert.equal(typeof f.sentMessages[0].payload, 'number')
    f.document.setDialogs(1) // Editor summary, even when no input is focused.
    await flush()
    assert.deepEqual(f.events, [])
    f.document.setDialogs(0)
    await waiting
    assert.deepEqual(f.events, mode === 'TRAY' ? ['destroy'] : ['destroy', 'exit'])
    assert.equal(f.observers.size, 0)
    assert.equal(f.timers.size, 0)
    assert.equal(f.win.webContents.ipc.listenerCount('hacbox:lightweight:ready'), 0)
  })
}

test('Mac restore invalidates outstanding checks and stale or child-frame replies cannot release a draft', async () => {
  const f = await fixture('RUNNING', {}, [], 'darwin')
  f.document.setDialogs(1)
  const waiting = f.advance(60000)
  await flush()
  const oldId = f.sentMessages.at(-1).payload
  f.win.restore()
  await waiting
  assert.equal(f.observers.size, 0)
  assert.equal(f.timers.size, 0)
  f.win.isMinimized = () => true
  f.win.emit('minimize')
  const next = f.advance(60000)
  await flush()
  const newId = f.sentMessages.at(-1).payload
  assert.notEqual(newId, oldId)
  f.ipcRenderer.send('hacbox:lightweight:ready', oldId)
  f.win.webContents.ipc.emit('hacbox:lightweight:ready', { senderFrame: {} }, newId)
  await flush()
  assert.deepEqual(f.events, [])
  f.document.setDialogs(0)
  f.win.restore() // Restore between a valid reply and the main-process continuation.
  await next
  assert.deepEqual(f.events, [])
  assert.equal(f.timers.size, 0)
  f.win.isMinimized = () => true
  f.win.emit('minimize')
  await f.advance(60000)
  assert.deepEqual(f.events, ['destroy', 'exit'])
})

test('Mac mode changes interrupt a guard and a dead renderer cannot authorize handoff', async () => {
  const f = await fixture('RUNNING', {}, [], 'darwin')
  f.document.setDialogs(1)
  const waiting = f.advance(60000)
  await flush()
  await f.emit('stateSync', f.snapshot('RUNNING', 2, { autoLightweight: false }))
  await waiting
  assert.equal(f.timers.size, 0)
  assert.equal(f.observers.size, 0)
  await f.emit('stateSync', f.snapshot('RUNNING', 3, { lightweightMode: 'TRAY' }))
  const next = f.advance(0)
  await flush()
  assert.equal(f.observers.size, 1)
  f.win.webContents.emit('render-process-gone')
  await next
  assert.deepEqual(f.events, ['destroy'], 'retire the dead window without authorizing a handoff')
  assert.equal(f.observers.size, 0)
  assert.equal(f.win.webContents.ipc.listenerCount('hacbox:lightweight:ready'), 0)
  assert.equal(f.timers.size, 0)
})

async function recoveryFixture() {
  return fixture('RUNNING', { startMinimized: true, autoLightweight: false }, [], 'darwin')
}

test('Mac recovers a visible renderer once per cooldown and allows manual recovery immediately', async () => {
  const f = await recoveryFixture()
  f.app.emit('activate')
  await flush()
  for (let cycle = 0; cycle < 12; cycle++) {
    const old = f.windows.at(-1)
    assert.equal(old.shows, 1)
    const count = f.windows.length
    old.webContents.emit('render-process-gone', {}, { reason: 'killed' })
    await f.advance(0)
    assert.equal(f.windows.length, count + 1)
    assert.equal(old.isDestroyed(), true)
    assert.equal(old.webContents.listenerCount('render-process-gone'), 0)
    assert.equal(old.listenerCount('ready-to-show'), 0)
    const replacement = f.windows.at(-1)
    assert.equal(replacement.shows, 1)
    replacement.webContents.emit('render-process-gone', {}, { reason: 'crashed' })
    await f.advance(0)
    assert.equal(f.windows.length, count + 1)
    assert.equal(replacement.isDestroyed(), true)
    assert.equal(f.timers.size, 0)
    assert.equal(f.core.logReleases, 2 * (cycle + 1))
    assert.equal(f.core.listenerCount('event'), 1)
    assert.equal(f.app.listenerCount('activate'), 1)
    f.app.emit('activate')
    await flush()
    assert.equal(f.windows.length, count + 2)
    await f.advance(30000)
  }
  assert.ok(!f.events.includes('exit'))
})

test('Mac coalesces a startup crash and rejected load, discarding late events from the old window', async () => {
  for (const failure of ['rejection', 'crash', 'both']) {
    const f = await recoveryFixture()
    let fail
    f.win.loadFile = () => new Promise((_resolve, reject) => { fail = reject })
    f.win.isVisible = () => false // cold-start window awaiting first paint
    f.app.emit('activate')
    if (failure !== 'rejection') f.win.webContents.emit('render-process-gone')
    if (failure !== 'crash') fail(new Error('failed to load'))
    await flush()
    f.win.emit('ready-to-show')
    assert.equal(f.win.shows, 0)
    await f.advance(0)
    assert.equal(f.windows.length, 2)
    assert.equal(f.windows[1].shows, 1)
    if (failure === 'crash') fail(new Error('old renderer'))
    f.win.webContents.emit('render-process-gone')
    f.win.emit('ready-to-show')
    await flush()
    await f.advance(0)
    assert.equal(f.windows.length, 2)
    assert.equal(f.core.logReleases, 1)
    assert.equal(f.windows[1].isDestroyed(), false)
  }
})

test('Mac hidden and minimized renderer loss waits for explicit activation, with no stale log stream', async () => {
  for (const hidden of [true, false]) {
    const f = await fixture('RUNNING', { autoLightweight: false }, [], 'darwin')
    if (hidden) {
      f.win.isMinimized = () => false
      f.win.isVisible = () => false
      f.win.emit('hide')
    }
    f.win.webContents.emit('render-process-gone')
    await f.advance(60000)
    assert.equal(f.win.isDestroyed(), true)
    assert.equal(f.windows.length, 1)
    assert.equal(f.core.logReleases, 1)
    assert.equal(f.timers.size, 0)
    f.app.emit('activate')
    await flush()
    assert.equal(f.windows[1].shows, 1)
  }
})

test('Mac native close, user activation and quit supersede pending renderer recovery', async () => {
  for (const action of ['close', 'activate', 'quit']) {
    const f = await recoveryFixture()
    f.app.emit('activate')
    await flush()
    f.win.webContents.emit('render-process-gone')
    if (action === 'close') f.win.destroy()
    if (action === 'activate') f.app.emit('activate')
    if (action === 'quit') f.app.emit('before-quit', { preventDefault() {} })
    await flush()
    await f.advance(60000)
    assert.equal(f.win.isDestroyed(), true)
    assert.equal(f.windows.length, action === 'activate' ? 2 : 1)
    assert.equal(f.core.logReleases, action === 'quit' ? 0 : 1)
    assert.equal(f.events.includes('exit'), action === 'quit')
    assert.equal(f.timers.size, 0)
  }
})

test('Mac waits for released logs before handing off, and ordinary close releases without restarting', async () => {
  const f = await fixture('RUNNING', { lightweightDelaySec: 1 }, [], 'darwin')
  let finish
  f.core.releaseLogStream = () => new Promise(resolve => { finish = resolve })
  const deadline = f.advance(1000)
  await flush()
  assert.deepEqual(f.events, ['destroy'])
  finish()
  await deadline
  assert.deepEqual(f.events, ['destroy', 'exit'])
  const closed = await recoveryFixture()
  closed.app.emit('activate')
  await flush()
  closed.win.destroy()
  closed.win.webContents.emit('render-process-gone')
  await closed.advance(60000)
  assert.equal(closed.windows.length, 1)
  assert.equal(closed.core.logReleases, 1)
})

test('Windows does not subscribe to editor checks or change the existing handoff', async () => {
  const f = await fixture()
  f.document.setDialogs(1)
  assert.equal(f.ipcRenderer.listenerCount('hacbox:lightweight:check'), 0)
  assert.equal(f.win.webContents.listenerCount('render-process-gone'), 0)
  await f.advance(60000)
  assert.deepEqual(f.events, ['destroy', 'exit'])
  assert.equal(f.sentMessages.length, 0)
})

// Render the real OverridesDialog callbacks with minimal hook state. No DOM,
// Electron, configuration storage or daemon is opened by this fixture.
test('Mac Overrides keeps a failed save editable, prevents dismissal mid-save, then closes on success', async () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/renderer/src/components/OverridesDialog.tsx'), 'utf8')
  const script = ts.transpile(source, {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX
  }, 'OverridesDialog.tsx')
  let index = 0
  let finish
  let closed = 0
  const state = []
  const store = {
    settings: {}, profiles: [], policyGroups: [], toast() {},
    updateSettings: () => new Promise(resolve => { finish = resolve })
  }
  const mocks = {
    react: {
      useState(initial) {
        const key = index++
        if (!(key in state)) state[key] = initial
        return [state[key], value => { state[key] = value }]
      },
      useEffect() {},
      useMemo: fn => fn(),
      useRef: current => ({ current })
    },
    'react/jsx-runtime': require('react/jsx-runtime'),
    '@/store/useAppStore': { useAppStore: fn => fn(store) },
    '@/prism/PrismKit': { PrismDialog: 'dialog', PrismPillButton: 'button' },
    '@/prism/HacIcon': {},
    './PolicyGroupsPanel': {},
    '@/i18n/locale': require('./test-support/locale.cjs')()
  }
  const exports = {}
  vm.runInNewContext(script, {
    exports, require: name => mocks[name], window: { hacbox: { isMacLab: true } }
  })
  function render() {
    index = 0
    const modal = exports.OverridesDialog({ open: true, onClose: () => { closed++ } }).props.children[0]
    const body = modal.props.children
    const [cancel, save] = body.props.children.at(-1).props.children[1].props.children
    return { modal, body, cancel, save }
  }
  render().save.props.onClick()
  const pending = render()
  pending.modal.props.onClose()
  assert.equal(closed, 0)
  assert.equal(pending.body.props.inert, true)
  assert.equal(pending.cancel.props.disabled, true)
  assert.equal(pending.save.props.disabled, true)
  finish({ ok: false })
  await flush()
  assert.equal(closed, 0)
  const retry = render()
  assert.equal(retry.save.props.disabled, false)
  assert(!retry.body.props.inert)
  retry.save.props.onClick()
  finish({ ok: true })
  await flush()
  assert.equal(closed, 1)
})

async function powerFixture(platform = 'darwin') {
  const f = await fixture('RUNNING', { lightweightDelaySec: 1 }, [], platform)
  const calls = []
  const call = f.core.call
  f.core.getMode = () => 'stdio'
  f.core.reconnect = async () => { calls.push('reconnect') }
  f.core.call = async (method, params, timeout) => {
    if (method === 'core/powerEvent') {
      assert.equal(params.source, 'electron')
      calls.push(params.event)
      return f.core.power?.(params.event)
    }
    if (method === 'ping') {
      calls.push('ping')
      return f.core.ping?.()
    }
    return call(method, params, timeout)
  }
  const power = async event => {
    f.powerMonitor.emit(event)
    await flush()
  }
  return { ...f, calls, power }
}

test('Mac suspend pauses a pending CORE deadline, wake uses fresh state and a full delay', async () => {
  const f = await powerFixture()
  await f.advance(600)
  await f.power('suspend')
  await f.advance(20000)
  assert.equal(f.timers.size, 0)
  assert.deepEqual(f.events, [])
  let reply
  f.core.read = () => new Promise(resolve => { reply = resolve })
  await f.power('resume')
  assert.deepEqual(f.calls, ['suspend', 'resume'])
  await f.advance(4000)
  assert.deepEqual(f.events, [], 'no handoff before the post-wake snapshot')
  reply(f.snapshot('STOPPED', 2))
  await flush()
  await f.advance(999)
  assert.deepEqual(f.events, [])
  await f.advance(1)
  assert.deepEqual(f.events, ['destroy'], 'a stopped core must keep the tray')
})

test('Mac power RPCs are serialized and queued wakes cannot overtake a newer suspend', async () => {
  const f = await powerFixture()
  let release
  f.core.power = () => new Promise(resolve => { release = resolve })
  await f.power('suspend')
  await f.power('resume')
  await f.power('suspend')
  assert.deepEqual(f.calls, ['suspend'])
  f.core.power = null
  release()
  await flush()
  assert.deepEqual(f.calls, ['suspend', 'suspend'])
  await f.advance(5000)
  assert.deepEqual(f.events, [])
  await f.power('resume')
  await f.advance(1000)
  assert.deepEqual(f.calls, ['suspend', 'suspend', 'resume'])
  assert.deepEqual(f.events, ['destroy', 'exit'])
})

test('Mac invalidates a wake during both startup and socket reconnection', async () => {
  for (const socket of [false, true]) {
    const f = await powerFixture()
    let release
    const delayed = () => new Promise(resolve => { release = resolve })
    if (socket) {
      f.core.getMode = () => 'service'
      f.core.power = async event => { if (event === 'resume') throw new Error('lost socket') }
      f.core.reconnect = delayed
    } else {
      f.core.connect = delayed
    }
    await f.power('resume')
    await f.power('suspend')
    release()
    await flush()
    assert.deepEqual(f.calls, socket ? ['resume', 'suspend'] : ['suspend'])
    await f.advance(5000)
    assert.deepEqual(f.events, [])
  }
})

test('Mac retries a slow stdio wake without replacing the running child', async () => {
  const f = await powerFixture()
  f.core.power = async () => {
    if (f.calls.length === 1) throw new Error('RPC timeout (core/powerEvent)')
  }
  await f.power('resume')
  assert.deepEqual(f.calls, ['resume', 'resume'])
  await f.advance(1000)
  assert.deepEqual(f.events, ['destroy', 'exit'])
})

test('Mac wake failure keeps the UI attached until transport recovery confirms wake', async () => {
  const f = await powerFixture()
  f.core.power = async () => { throw new Error('transport down') }
  await f.power('resume')
  await f.advance(5000)
  assert.deepEqual(f.events, [])
  assert.equal(f.timers.size, 0)
  f.core.power = null
  await f.emit('coreReconnected')
  await f.advance(1000)
  assert.deepEqual(f.calls, ['resume', 'resume', 'resume'])
  assert.deepEqual(f.events.filter(e => e !== 'resync'), ['destroy', 'exit'])
})

test('Mac suspend cancels an in-flight detach and keeps a restored window visible on wake', async () => {
  const f = await powerFixture()
  let release
  f.core.prepareBackground = () => new Promise(resolve => { release = resolve })
  const deadline = f.advance(1000)
  await flush()
  await f.power('suspend')
  release(true)
  await deadline
  assert.deepEqual(f.events, ['destroy', 'cancel'])
  f.core.prepareBackground = async () => true
  f.app.emit('activate')
  await flush()
  await f.power('resume')
  assert.equal(f.timers.size, 0)
  await f.advance(60000)
  assert.deepEqual(f.events, ['destroy', 'cancel'])
})

test('Mac suspending an editor check cancels its observer and rechecks the same draft after waking', async () => {
  const f = await powerFixture()
  f.document.setDialogs(1)
  const waiting = f.advance(1000)
  await flush()
  assert.equal(f.observers.size, 1)
  await f.power('suspend')
  await waiting
  assert.equal(f.observers.size, 0)
  await f.power('resume')
  const next = f.advance(1000)
  await flush()
  assert.equal(f.observers.size, 1)
  assert.deepEqual(f.events, [])
  f.win.restore()
  await next
  assert.deepEqual(f.events, [])
  assert.equal(f.observers.size, 0)
})

test('Mac ignores an old wake snapshot after a second suspend', async () => {
  const f = await powerFixture()
  let release
  f.core.read = () => new Promise(resolve => { release = resolve })
  await f.power('resume')
  await f.power('suspend')
  release(f.snapshot('RUNNING', 2))
  await flush()
  await f.advance(10000)
  assert.deepEqual(f.events, [])
  assert.equal(f.timers.size, 0)
  f.core.read = () => f.snapshot('RUNNING', 3)
  await f.power('resume')
  await f.advance(1000)
  assert.deepEqual(f.events, ['destroy', 'exit'])
})

test('Windows keeps the original resume ping and reconnect behavior', async () => {
  const f = await powerFixture('win32')
  f.core.ping = async () => { throw new Error('unavailable') }
  await f.power('suspend')
  await f.power('resume')
  assert.deepEqual(f.calls, ['suspend', 'ping', 'reconnect', 'resume'])
})

test('Mac explicit close obeys the tray preference and uses safe shutdown otherwise', async () => {
  for (const closeToTray of [true, false]) {
    const f = await fixture('RUNNING', { closeToTray }, [], 'darwin', 'release')
    let prevented = false
    f.win.hide = () => f.events.push('hidden')
    f.win.emit('close', { preventDefault() { prevented = true } })
    await flush()
    assert.ok(prevented)
    assert.equal(f.events.includes('hidden'), closeToTray)
    assert.equal(f.events.includes('exit'), !closeToTray)
  }
})

test('release before-quit rejects duplicate quit while recovering, then permits retry', async () => {
  const f = await fixture('RUNNING', {}, [], 'darwin', 'release')
  let fail
  let attempts = 0
  f.core.shutdown = () => new Promise((_, reject) => { attempts++; fail = reject })
  let cancelled = 0
  const quit = () => f.app.emit('before-quit', { preventDefault() { cancelled++ } })
  quit()
  quit()
  assert.equal(attempts, 1)
  assert.equal(cancelled, 2)
  fail(new Error('mac_proxy_restore_failed'))
  await flush()
  assert.equal(f.win.isDestroyed(), false)
  assert.ok(!f.events.includes('exit'))
  assert.ok(f.events.some(x => String(x).includes('取消退出')))
  f.core.shutdown = async () => { attempts++ }
  quit()
  await flush()
  assert.equal(attempts, 2)
  assert.ok(f.events.includes('exit'))
})
