// Run with node --test scripts/test-mac-lab.cjs. No Electron, network or installed app is used.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const { setImmediate: flush } = require('node:timers/promises')
const { EventEmitter } = require('node:events')
const { PassThrough } = require('node:stream')
const vm = require('node:vm')
const ts = require('typescript')
const lab = require('../src/shared/mac-lab.json')
const release = require('../src/shared/mac-release.json')

const frame = { url: require('node:url').pathToFileURL(path.join(__dirname, '../src/renderer/index.html')).href }
const localWindow = { isDestroyed: () => false, webContents: { mainFrame: frame } }
const invoke = { sender: localWindow.webContents, senderFrame: frame }

function load(file, mocks = {}, globals = {}) {
  const source = fs.readFileSync(path.join(__dirname, '../src', file), 'utf8')
  const code = ts.transpile(source, {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true
  }, file)
  const context = {
    __dirname: path.dirname(path.join(__dirname, '../src', file)), URL,
    exports: {}, process: { platform: 'darwin', resourcesPath: '/bundle', cwd: () => '/cwd', env: {} },
    require(name) {
      if (name === "@/i18n/locale") return require("./test-support/locale.cjs")(globals.navigator)
      if (name === "@shared/operations") return load("shared/operations.ts")
      if (name === "@shared/rpc-errors") return require('./test-support/rpc-errors.cjs')
      if (['./probes', './session', './logFeed', './navigation', './egressCache', './egress', './appInventory', './updates'].includes(name)) return load('renderer/src/store/' + name.slice(2) + '.ts',mocks, globals)
      if (name in mocks) return mocks[name]
      if (name === './mac-window') return load('main/mac-window.ts', mocks, globals)
      if (name === '../shared/mac-lab.json' || name === '@shared/mac-lab.json') return lab
      if (['node:events', 'node:url', 'node:path', 'node:crypto', 'node:readline', 'node:timers/promises'].includes(name)) return require(name)
      throw new Error('Unmocked dependency: ' + name)
    },
    ...globals
  }
  vm.runInNewContext(code, context)
  return context.exports
}

test('Mac core resolves only lab paths and refuses copied production endpoints before any connection', async () => {
  for (const isPackaged of [true, false]) {
    const app = { isPackaged, getPath: () => '/data', getAppPath: () => '/dev' }
    const reads = []
    let endpoint
    const { CoreClient } = load('main/core-client.ts', {
      electron: { app }, '../shared/types': {}, 'node:child_process': {}, 'node:net': {},
      'node:fs': {
        existsSync: () => false,
        readFileSync(file) {
          reads.push(file)
          if (!endpoint) throw Object.assign(new Error('absent'), { code: 'ENOENT' })
          return JSON.stringify(endpoint)
        }
      }
    })
    const core = new CoreClient()
    assert.equal(core.dataDir, path.join('/data', 'Boreal Lab'))
    assert.equal(core.coreBinaryPath, path.join(isPackaged ? '/bundle' : '/dev/resources', 'bin/boreal-lab-core'))
    await assert.rejects(core.connect(), /Core binary not found/)
    assert.deepEqual(reads, [path.join(core.dataDir, 'background-endpoint.json')])
    endpoint = { addr: '127.0.0.1:4567', token: 'test', pid: 1, binaryPath: '/production/hacbox-core' }
    await assert.rejects(core.connect(), /another edition/)
    delete endpoint.binaryPath
    await assert.rejects(core.connect(), /another edition/)
  }
})

test('Mac retry attaches to the current transport without replacing it or starting the proxy', async () => {
  const handlers = {}
  const { registerIpcHandlers } = load('main/ipc.ts', {
    electron: { app: { isPackaged: true }, ipcMain: { handle: (name, fn) => { handlers[name] = fn } } },
    './app-version': {}, '../shared/schemas': {}, './mac-backup': { registerMacBackupHandlers() {} }
  })
  let calls = 0
  registerIpcHandlers({ connect: async options => { assert.equal(options.userRetry, true); calls++ } }, () => localWindow, {}, undefined)
  await handlers['hacbox:core:retry'](invoke)
  assert.equal(calls, 1)
})

// A purely in-memory startup transcript. No child process, Keychain, real
// socket, credentials, filesystem state or wall-clock deadlines are involved.
function encryptedStartup(build) {
  const timers = new Set(), children = [], events = []
  const { CoreClient } = load('main/core-client.ts', {
    electron: { app: { isPackaged: true, getPath: () => '/fixture' } },
    '../shared/types': {}, '../shared/mac-lab.json': build, 'node:net': {},
    'node:fs': {
      existsSync: () => true,
      readFileSync() { throw Object.assign(new Error('absent'), { code: 'ENOENT' }) }
    },
    'node:child_process': {
      spawn() {
        const child = Object.assign(new EventEmitter(), {
          pid: 400 + children.length, requests: [], stdin: new PassThrough(),
          stdout: new PassThrough(), stderr: new PassThrough(),
          kill() { this.signalled = true },
          reply(result) { this.stdout.write(JSON.stringify({ id: this.requests.at(-1).id, result }) + '\n') }
        })
        child.stdin.on('data', b => child.requests.push(JSON.parse(b)))
        children.push(child)
        return child
      }
    }
  }, {
    setTimeout(fn, delay) { const t = { fn, delay }; timers.add(t); return t },
    clearTimeout(timer) { timers.delete(timer) }
  })
  const core = new CoreClient()
  core.on('event', e => events.push(e))
  return { core, children, timers, events }
}

test('Mac unlock outlives the ping deadline, then redacts restored passwords on all snapshot paths', async () => {
  for (const build of [lab, release]) {
    const { core, children, timers, events } = encryptedStartup(build)
    const startup = core.connect()
    await flush()
    const child = children[0]
    assert.deepEqual([...timers].map(t => t.delay), [5000])
    child.stderr.write('mac_state_un')
    child.stderr.write('locking\n')
    assert.equal(timers.size, 0)
    child.stderr.write('mac_state_unlocked\n')
    assert.deepEqual([...timers].map(t => t.delay), [5000])
    child.reply(true)
    await startup
    assert.deepEqual(events, [])
    assert.equal(timers.size, 0)
    const snap = {
      settings: { syncEncryptionPassword: 'private-sync', webdavPassword: 'private-dav' },
      syncEncryptionPasswordSet: true, webdavPasswordSet: true
    }
    const state = core.call('state/get')
    child.reply(snap)
    const nested = core.call('sync/pull')
    child.reply({ state: snap })
    child.stdout.write(JSON.stringify({ method: 'event/stateSync', params: snap }) + '\n')
    for (const result of [await state, (await nested).state, events.at(-1).params]) {
      assert.equal(result.syncEncryptionPasswordSet, true)
      assert.equal(result.webdavPasswordSet, true)
      assert.doesNotMatch(JSON.stringify(result), /private-/)
    }
  }
})

test('Mac state errors suppress automatic and wake retries, even if exit or EOF precedes the last stderr line', async () => {
  for (const [index, code] of ['mac_keychain_unavailable', 'mac_keychain_missing', 'mac_state_invalid',
    'mac_state_busy', 'mac_state_write_failed'].entries()) {
    const { core, children, timers, events } = encryptedStartup(index % 2 ? lab : release)
    const failed = assert.rejects(core.connect(), new RegExp(code))
    await flush()
    const child = children[0]
    child.stderr.write('mac_state_unlocking\nprivate-value\n')
    if (index === 1) child.emit('exit', 78)
    if (index === 2) { child.stdout.end(); await flush() }
    child.stderr.write(code.slice(0, 6))
    child.stderr.end(code.slice(6) + '\n')
    await failed
    child.emit('exit', 78)
    assert.equal(child.signalled, undefined)
    assert.deepEqual(events.map(e => e.method), ['event/coreDisconnected'])
    assert.equal(events[0].params.message, code)
    assert.doesNotMatch(JSON.stringify(events), /private-value/)
    for (const action of [() => core.connect(), () => core.reconnect(), () => core.call('state/get'),
      () => core.call('core/powerEvent'), () => core.call('core/start'), () => core.call('logs/setStream')]) {
      await assert.rejects(action(), new RegExp(code))
    }
    assert.equal(children.length, 1)
    assert.equal(timers.size, 0)
    const recovered = Promise.all([core.connect({ userRetry: true }), core.connect({ userRetry: true })])
    await flush()
    assert.equal(children.length, 2)
    children[1].stderr.write('mac_state_unlocking\nmac_state_unlocked\n')
    children[1].reply(true)
    await recovered
    assert.deepEqual(children[1].requests.map(r => r.method), ['ping'])
    assert.equal(events.at(-1).method, 'event/coreReconnected')
    assert.equal(timers.size, 0)
  }
})

test('exit 78 without a readable diagnostic and quit during Keychain access never signal the child', async () => {
  for (const quit of [false, true]) {
    const { core, children, timers } = encryptedStartup(release)
    const failed = assert.rejects(core.connect(), quit ? /shutting down/ : /mac_keychain_unavailable/)
    await flush()
    const child = children[0]
    if (quit) {
      child.stderr.write('mac_state_unlocking\n')
      await core.shutdown()
    } else {
      child.emit('exit', 78)
      child.stderr.end()
    }
    await failed
    assert.equal(child.signalled, undefined)
    assert.equal(timers.size, 0)
  }
})

test('Mac disables upstream update IPC and refuses login registration in development', () => {
  const handlers = {}
  const { registerIpcHandlers } = load('main/ipc.ts', {
    electron: { app: { isPackaged: false }, ipcMain: { handle: (key, fn) => { handlers[key] = fn } } },
    './app-version': {}, '../shared/schemas': {}, './mac-backup': { registerMacBackupHandlers() {} }
  })
  registerIpcHandlers({}, () => localWindow, {}, undefined)
  assert.equal(handlers['hacbox:loginItem:set'](invoke, true), false)
  assert.equal(handlers['hacbox:update:getState'](invoke), null)
  for (const action of ['check', 'download', 'pause', 'cancel', 'installAndRestart']) {
    assert.throws(() => handlers['hacbox:update:' + action](invoke), /disabled/)
  }
})

function renderWelcome({ language, locale = 'en-US', mac = true, settings = {}, status = null, step = 1 }) {
  const identity = load('renderer/src/utils/identity.ts', {}, { window: { hacbox: { isMacLab: mac } } })
  const storage = new Map()
  const controls = []
  const labels = []
  let closed = false
  const state = {
    settings: { language, ...settings },
    status,
    privilege: { tunReady: false }, onboardingOpen: true,
    closeOnboarding: () => { closed = true },
    updateSettings: () => assert.fail('unexpected settings write'),
    installPrivilege: () => assert.fail('unexpected authorization')
  }
  const jsx = (_, props) => {
    if (props.onClick) controls.push(props)
    for (const field of ['title', 'children']) {
      if (typeof props[field] === 'string') labels.push(props[field])
    }
    return props
  }
  const { OnboardingDialog, ONBOARDING_STORAGE_KEY } = load('renderer/src/components/OnboardingDialog.tsx', {
    '@/utils/identity': identity,
    '@/i18n/strings': { resolveStrings: () => ({}) },
    '@/prism/HacIcon': {}, '@/prism/PrismKit': {},
    '@/store/useAppStore': { useAppStore: select => select(state) },
    'react/jsx-runtime': { jsx, jsxs: jsx },
    react: { useState: value => [value === 1 ? step : typeof value === 'function' ? value() : value, () => {}] }
  }, { navigator: { language: locale }, localStorage: { setItem: (k, v) => storage.set(k, v) } })
  OnboardingDialog()
  return { identity, controls, labels, storage, key: ONBOARDING_STORAGE_KEY, closed: () => closed }
}

test('Mac welcome gives one local-only action, with no privilege or settings writes', () => {
  for (const [language, locale, title] of [
    ['ZH_CN', 'en-US', '仅本地端口'], ['ZH_TW', 'en-US', '僅本機連接埠'], ['EN', 'zh-TW', 'Local port only'],
    ['SYSTEM', 'zh-Hant-TW', '僅本機連接埠'], ['SYSTEM', 'zh-CN', '仅本地端口'], ['SYSTEM', 'en-GB', 'Local port only']
  ]) {
    const screen = renderWelcome({ language, locale, settings: { mixedPort: 19981 } })
    assert.ok(screen.labels.includes(title))
    assert.ok(screen.labels.includes('127.0.0.1:19981'))
    assert.match(screen.labels.join(' '), /HTTP.+SOCKS5/)
    assert.doesNotMatch(screen.labels.join(' '), /TUN|system proxy|UAC|授權|授权|系[统統]代理/i)
    assert.equal(screen.controls.length, 1)
    assert.equal(screen.controls[0].glyph, 'Check')
    assert.equal(screen.storage.size, 0)
    screen.controls[0].onClick()
    assert.equal(screen.closed(), true)
    assert.deepEqual([...screen.storage], [[screen.key, '1']])
  }
  const { identity, labels } = renderWelcome({ language: 'EN' })
  assert.equal(identity.appName, 'Barium Lab')
  assert.equal(identity.defaultMixedPort, 17890)
  assert.equal(identity.syncFolder, 'BorealLab')
  assert.equal(identity.defaultSyncFile, 'boreal-lab-sync-v1.json')
  assert.ok(labels.includes('127.0.0.1:17890'))
  const running = renderWelcome({ language: 'EN', settings: { mixedPort: 17890 }, status: { state: 'RUNNING', mixedPort: 18001 } })
  assert.ok(running.labels.includes('127.0.0.1:18001'))
})

test('Windows retains both onboarding steps, three choices and its authorization path', () => {
  const first = renderWelcome({ language: 'EN', mac: false })
  for (const title of ['System Proxy', 'App Bridge', 'TUN Mode', 'Step 1 of 2']) assert.ok(first.labels.includes(title))
  const second = renderWelcome({ language: 'EN', mac: false, step: 2 })
  for (const title of ['System Proxy + App Bridge', 'System Proxy Only', 'TUN Mode', 'Step 2 of 2']) assert.ok(second.labels.includes(title))
  assert.equal(second.controls.find(button => button.variant === 'primary').glyph, 'Key')
})

function nativeTray(locale = 'en-US', probe = port => ({ port, state: 'ready' }), platform = 'darwin', build = lab, dialog) {
  const copied = []
  const calls = []
  const checks = []
  const installed = []
  let menu, events, tooltip
  const { TrayController } = load('main/tray.ts', {
    '../shared/mac-lab.json': build,
    'node:fs': {}, '../shared/types': load('shared/types.ts'), '../shared/tray-state': load('shared/tray-state.ts'),
    electron: {
      app: { getLocale: () => locale }, dialog,
      clipboard: { writeText: text => copied.push(text) },
      Menu: { buildFromTemplate(items) {
        return { items, handlers: {}, on(key, callback) { this.handlers[key] = callback } }
      } }
    }
  }, { setImmediate, process: { platform, env: {} } })
  const rpc = { reply: () => snapshot }
  const tray = new TrayController(
    { call: async (method, params) => {
      if (method === 'localPort/check') {
        checks.push(params.port)
        return probe(params.port)
      }
      calls.push(method)
      return rpc.reply(method, params, snapshot)
    } },
    () => null, () => calls.push('quit'), () => calls.push('show'), () => {},
    { syncFromSnapshot: () => assert.notEqual(platform, 'darwin', 'system proxy update on Mac') }
  )
  let snapshot
  tray.loadTrayIcon = () => {}
  tray.tray = {
    setContextMenu(next) {
      installed.push(next)
      menu = next.items
      events = next.handlers
    },
    setImage() {}, setToolTip(value) { tooltip = value }, destroy() {}
  }
  tray.rebuildNativeMenu()
  const refresh = (language, state, port, livePort, revision, since = 1, extra = {}) => {
    snapshot = {
      snapshotRevision: revision,
      settings: { language, mixedPort: port, systemProxyEnabled: true, tunEnabled: true, selectedProfileId: 3 },
      profiles: [{ id: 3, name: 'Test node', latencyMs: 14 }],
      status: { state, mixedPort: livePort, connectedSinceMs: since },
      ...extra
    }
    return tray.updateState(snapshot)
  }
  return { tray, refresh, copied, calls, checks, installed, rpc,
    open: () => events['menu-will-show'](), close: () => events['menu-will-close'](),
    menu: () => menu, tooltip: () => tooltip, find: text => menu.find(row => row.label === text) }
}

test('release tray requires a matching core, current endpoint and a valid grant without extra prompts', async () => {
  let response = 0
  const messages = []
  const f = nativeTray('en', undefined, 'darwin', release, { showMessageBox: async options => {
    messages.push(options)
    return { response }
  } })
  let rev = 0
  const refresh = (edition, port, ready, pending = false) => f.refresh('EN','STOPPED',port,0,++rev,0,{
    privilege: { platform: 'darwin', serviceInstalled: ready, serviceRunning: false, tunReady: ready },
    settings: { language: 'EN', mixedPort: port, systemProxyEnabled: false, tunEnabled: false },
    status: { state: 'STOPPED', proxyRecoveryPending: pending, macNetwork: { edition, tun: true, systemProxy: true } }
  })
  const toggle = key => f.tray.performAction({ type: 'toggleFlag', key })
  refresh('lab',17891,true)
  assert.equal(f.find('System Proxy'),undefined)
  refresh('release',17891,false)
  assert.equal(f.find('TUN Mode (Not authorized)').enabled,false)
  assert.equal(f.find('System Proxy (Not authorized)').enabled,false)
  await toggle('tunEnabled')
  assert.equal(messages.length,0)
  await toggle('systemProxyEnabled')
  assert.equal(messages.length, 0)
  assert.deepEqual(f.calls,[])
  refresh('release',17891,true)
  const stale = f.find('System Proxy')
  const open = toggle('systemProxyEnabled')
  refresh('release',17892,true)
  await open
  stale.click()
  await flush()
  assert.deepEqual(f.calls,['state/get'])
  refresh('release',17892,true,true)
  assert.equal(f.find('TUN Mode').enabled,false)
  assert.equal(f.find('System Proxy (Recovery pending)').enabled,false)
  refresh('release',17892,true)
  const starts = []
  f.rpc.reply = (method, params, snap) => {
    if (method === 'core/start') starts.push({ ...params })
    return snap
  }
  await toggle('tunEnabled')
  await toggle('systemProxyEnabled')
  assert.deepEqual(starts,[{macMode:'tun'}, {macMode:'systemProxy'}])
  assert.equal(f.calls.includes('settings/update'),false)
  assert.equal(messages.length,0)
})

test('tray Start requests System Proxy consent regardless of saved mode, never grants, launches or blocks Stop', async () => {
  for (const mode of ['systemProxy', 'tun', null]) {
    const f = nativeTray('en', undefined, 'darwin', release)
    const events = []
    f.tray.getWindow = () => ({ webContents: { send: (_, event) => events.push({ ...event }) } })
    const refresh = (rev, state, authorized) => f.refresh('EN', state, 17891, 17891, rev, 1, {
      settings: { language: 'EN', mixedPort: 17891, systemProxyEnabled: mode === 'systemProxy', tunEnabled: mode === 'tun' },
      status: { state, mixedPort: 17891, macNetwork: { edition: 'release', systemProxy: true, tun: true } },
      privilege: { platform: 'darwin', serviceInstalled: true, serviceRunning: false, tunReady: authorized,
        message: authorized ? '' : 'mac_network_update_required' }
    })
    refresh(1, 'STOPPED', false)
    for (const label of ['TUN Mode (Not authorized)', 'System Proxy (Not authorized)']) {
      assert.equal(f.find(label).enabled, false)
      assert.equal(f.find(label).checked, false)
    }
    const start = f.find('Start Proxy')
    start.click()
    await flush()
    assert.deepEqual(events, [{ method: 'event/macGrantRequested', params: 'systemProxy' }])
    assert.deepEqual(f.calls, ['show'])
    refresh(2, 'STOPPED', true)
    start.click()
    await flush()
    assert.deepEqual(f.calls, ['show'])
    f.find('Start Proxy').click()
    await flush()
    assert.deepEqual(f.calls, ['show', 'core/start'])
    refresh(3, 'RUNNING', false)
    await f.tray.performAction({ type: 'toggleCore' })
    assert.equal(f.calls.at(-1), 'core/stop')
  }
})

test('release tray switches follow the live session, disconnect together and restart with System Proxy', async () => {
  const f = nativeTray('en', undefined, 'darwin', release)
  const writes = []
  let rev = 0
  const sync = (state, systemProxyActive, tunActive, saved = { systemProxyEnabled: false, tunEnabled: false }) => {
    f.refresh('EN', state, 17891, 17891, ++rev, 1, {
      settings: { language: 'EN', mixedPort: 17891, ...saved },
      privilege: { platform: 'darwin', serviceInstalled: true, tunReady: true },
      status: { state, mixedPort: 17891, systemProxyActive, tunActive,
        macNetwork: { edition: 'release', systemProxy: true, tun: true } }
    })
  }
  f.rpc.reply = (method, params, snap) => {
    if (method !== 'state/get') writes.push([method, params && JSON.parse(JSON.stringify(params))])
    return snap
  }
  const click = async (label, method, params) => {
    assert.equal(f.find(label).enabled, true)
    f.find(label).click()
    await flush()
    assert.deepEqual(writes.splice(0), [[method, params]])
  }
  const check = (proxy, tun) => {
    assert.equal(f.find('System Proxy').checked, proxy)
    assert.equal(f.find('TUN Mode').checked, tun)
  }
  const update = (tunEnabled, reloadIfRunning = true) => ({
    fields: ['systemProxyEnabled', 'tunEnabled'], settings: { systemProxyEnabled: true, tunEnabled }, reloadIfRunning
  })
  sync('STOPPED', false, false, { systemProxyEnabled: true, tunEnabled: true })
  check(false, false)
  await click('Start Proxy', 'core/start', { macMode: 'systemProxy' })
  sync('RUNNING', true, false)
  check(true, false)
  await click('TUN Mode', 'settings/update', update(true))
  sync('RUNNING', true, true)
  check(true, true)
  await click('TUN Mode', 'settings/update', update(false))
  await click('System Proxy', 'core/stop')
  sync('STOPPED', true, true, { systemProxyEnabled: true, tunEnabled: true })
  check(false, false)
  await click('Start Proxy', 'core/start', { macMode: 'systemProxy' })
  sync('RUNNING', true, false)
  await click('System Proxy', 'core/stop')
  await click('Stop Proxy', 'core/stop')
  sync('RUNNING', false, false)
  check(false, false)
  await click('System Proxy', 'settings/update', update(false, false))
  sync('RUNNING', false, true)
  check(false, true)
  await click('System Proxy', 'settings/update', update(true))
  await click('TUN Mode', 'core/stop')
})

test('release tray rejects stale live flags, changed grants, pending cleanup and missing System Proxy support', async () => {
  const f = nativeTray('en', undefined, 'darwin', release)
  const sync = (rev, changes = {}) => f.refresh('EN', 'RUNNING', 17891, 17891, rev, 1, {
    settings: { language: 'EN', mixedPort: 17891, systemProxyEnabled: false, tunEnabled: false },
    privilege: { platform: 'darwin', serviceInstalled: true, tunReady: true },
    status: { state: 'RUNNING', mixedPort: 17891, systemProxyActive: true, tunActive: false,
      macNetwork: { edition: 'release', systemProxy: true, tun: true }, ...changes }
  })
  sync(1)
  await flush()
  f.open()
  const stale = f.find('TUN Mode')
  sync(2, { tunActive: true })
  stale.click()
  f.close()
  await flush()
  assert.deepEqual(f.calls, [])
  f.rpc.reply = (_, __, snap) => ({ ...snap, snapshotRevision: 3, privilege: { ...snap.privilege, tunReady: false } })
  f.find('TUN Mode').click()
  await flush()
  assert.deepEqual(f.calls, ['state/get'])
  assert.equal(f.find('System Proxy').enabled, true)
  assert.equal(f.find('TUN Mode').enabled, true)
  sync(4, { coreCleanupPending: true })
  for (const label of ['System Proxy', 'TUN Mode', 'Stop Proxy']) assert.equal(f.find(label).enabled, false)
  sync(5, { systemProxyWaiting: true })
  assert.equal(f.find('TUN Mode').enabled, false)
  assert.equal(f.find('System Proxy').checked, false)
  assert.equal(f.find('System Proxy').enabled, false)
  assert.equal(f.find('Stop Proxy').enabled, true)
  sync(6, { macNetwork: { edition: 'release', tun: true, systemProxy: false } })
  assert.ok(!f.find('TUN Mode')?.enabled)
  await f.tray.performAction({ type: 'toggleFlag', key: 'tunEnabled' })
  assert.deepEqual(f.calls, ['state/get'])
})

test('release package carries only its own native core and identifier', () => {
  const c = require('./mac-release-config.cjs')
  assert.equal(c.productName, 'Barium')
  assert.equal(c.appId,release.appId)
  assert.notEqual(c.appId,lab.appId)
  assert.notEqual(release.defaultMixedPort,lab.defaultMixedPort)
  assert.deepEqual(c.mac.extraResources.find(rule => rule.to === 'bin').filter,['boreal-core','boreal-network'])
})

function appStore(build = release) {
  const settings = { language: 'EN', selectedProfileId: 3, outboundMode: 'RULE', policyGroupsEnabled: false }
  const status = { state: 'RUNNING', activeProfileId: 3, connectedSinceMs: 42 }
  const snapshot = { settings, status, snapshotRevision: 1 }
  const calls = []
  const rpc = { reply: () => snapshot }
  const identity = { macEdition: build.edition, isMacDesktop: true }
  const dependencies = { '@/utils/identity': identity, '@shared/types': load('shared/types.ts') }
  const { useAppStore: store } = load('renderer/src/store/useAppStore.ts', {
    ...dependencies, zustand: require('zustand'), '@/i18n/strings': {},
    // Before a successful bootstrap the only locale available is the OS locale.
    '@/utils/macAccess': load('renderer/src/utils/macAccess.ts', dependencies, { navigator: { language: 'en-US' } })
  }, {
    setTimeout: () => 0,
    window: { hacbox: {
      getMeta: async () => ({}), updateGetState: async () => null, onUpdateStateChange() {},
      retryCore: async () => rpc.retry(),
      onCoreEvent(handler) { rpc.event = handler },
      async rpc(method, params) { calls.push(method); return rpc.reply(method, params) }
    } }
  })
  store.setState({ inspectEgressIp: async () => {} })
  store.getState().applySnapshot(snapshot)
  return { store, calls, settings, status, snapshot, rpc }
}

test('both Mac editions keep a localized error until a successful manual retry restores the password flags', async () => {
  for (const build of [lab, release]) {
    const { store, calls, rpc, snapshot } = appStore(build)
    store.setState({ ready: false, settings: null })
    const reason = "Error invoking remote method 'hacbox:rpc': Error: mac_keychain_unavailable"
    rpc.reply = () => { throw new Error(reason) }
    await store.getState().bootstrap()
    assert.deepEqual(calls, ['state/get'])
    assert.equal(store.getState().coreDisconnected, true)
    assert.match(store.getState().macStateIssue, /Unlock it/)
    assert.deepEqual([...store.getState().toasts], [])
    rpc.retry = () => { throw new Error('mac_keychain_missing') }
    await store.getState().retryCore()
    assert.match(store.getState().macStateIssue, /missing/)
    assert.deepEqual(calls, ['state/get'])
    rpc.retry = () => {}
    rpc.reply = () => ({ ...snapshot, snapshotRevision: 2, syncEncryptionPasswordSet: true, webdavPasswordSet: true })
    await store.getState().retryCore()
    assert.equal(store.getState().coreDisconnected, false)
    assert.equal(store.getState().macStateIssue, null)
    assert.equal(store.getState().syncEncryptionPasswordSet, true)
    assert.equal(store.getState().webdavPasswordSet, true)
    rpc.event({ method: 'event/coreDisconnected', params: { message: 'mac_state_invalid' } })
    assert.match(store.getState().macStateIssue, /damaged/)
    assert.equal(store.getState().syncEncryptionPasswordSet, false)
    assert.equal(store.getState().webdavPasswordSet, false)
  }
})

test('Mac backup and login text follow the system locale for empty legacy preferences', () => {
  for (const [locale, expected] of [['zh-CN', '简'], ['zh-Hant-TW', '繁'], ['en-US', 'EN']]) {
    const { macText } = load('renderer/src/utils/macAccess.ts', {
      '@/utils/identity': { isMacDesktop: true }, '@shared/types': {}
    }, { navigator: { language: locale } })
    for (const language of ['', ' ', 'SYSTEM']) {
      assert.equal(macText(language)('简', '繁', 'EN'), expected)
    }
    assert.equal(macText('ZH_CN')('简', '繁', 'EN'), '简')
    assert.equal(macText('ZH_TW')('简', '繁', 'EN'), '繁')
    assert.equal(macText('EN')('简', '繁', 'EN'), 'EN')
  }
})

test('before settings unlock, Mac state errors follow the system locale and ignore unknown diagnostics', () => {
  for (const [locale, words] of [['en-US', /keychain/], ['zh-CN', /钥匙串/], ['zh-Hant-TW', /鑰匙圈/]]) {
    const { macStateError } = load('renderer/src/utils/macAccess.ts', {
      '@/utils/identity': { isMacDesktop: true }, '@shared/types': {}
    }, { navigator: { language: locale } })
    for (const code of ['mac_keychain_unavailable', 'mac_keychain_missing']) {
      assert.match(macStateError(code), words)
      assert.match(macStateError(code), /migrat|迁移|移轉/i)
    }
    assert.doesNotMatch(macStateError('mac_state_invalid'), words)
    assert.match(macStateError('mac_state_invalid'), /local key|本地密钥|本機金鑰/i)
    assert.match(macStateError('mac_state_busy', 'EN'), /in use/)
    assert.match(macStateError('mac_state_write_failed', 'ZH_TW'), /寫入/)
    assert.equal(macStateError('mac_state_invalid: private'), macStateError('mac_state_invalid'))
    assert.equal(macStateError('mac_state_write_failed: original file preserved'), macStateError('mac_state_write_failed'))
    assert.equal(macStateError('mac_state_unknown: private'), null)
  }
})

test('Mac renderer skips unchanged routes without swallowing mixed patches or selector pinning', async () => {
  for (const build of [lab, release]) {
    const { store, calls, settings, status } = appStore(build)
    const { updateSettings, selectProfile } = store.getState()
    assert.equal((await updateSettings({ outboundMode: 'RULE' }, true)).ok, true)
    await selectProfile(3)
    assert.deepEqual(calls, [])
    await updateSettings({ outboundMode: 'RULE', sniffEnabled: true }, true)
    await updateSettings({ outboundMode: 'GLOBAL' }, true)
    await selectProfile(4)
    status.activeProfileId = 4
    await selectProfile(3)
    status.activeProfileId = 3
    settings.policyGroupsEnabled = true
    await selectProfile(3)
    settings.outboundMode = 'DIRECT'
    await selectProfile(4)
    assert.deepEqual(calls, ['settings/update', 'settings/update', 'profile/select', 'profile/select', 'profile/select'])
  }
})

test('local network options wait for acknowledgement and resend only the intended field after failure', async () => {
  for (const key of ['lowOverheadMode', 'campusBootstrapEnabled']) {
    const { store, calls, rpc, snapshot, settings } = appStore()
    settings[key] = false
    store.setState({ settings: { ...settings } })
    const change = () => store.getState().updateSettings({ [key]: true }, true)
    rpc.reply = (method) => {
      if (method === 'settings/update') throw new Error('simulated reload failure')
      return { ...snapshot, snapshotRevision: 2 }
    }
    const failed = change()
    assert.equal(store.getState().macNetworkAction, 'mode')
    assert.equal(store.getState().settings[key], false)
    assert.equal((await change()).error, 'busy')
    assert.equal((await failed).ok, false)
    assert.equal(store.getState().settings[key], false)
    assert.equal(store.getState().macNetworkAction, null)
    rpc.reply = (_, params) => {
      assert.deepEqual([...params.fields], [key])
      assert.equal(params.reloadIfRunning, true)
      return { ...snapshot, settings: params.settings, snapshotRevision: 3 }
    }
    assert.equal((await change()).ok, true)
    assert.equal(store.getState().settings[key], true)
    assert.deepEqual(calls, ['settings/update', 'state/get', 'settings/update'])
  }
})

test('Mac renderer lets users retry an unconfirmed mode after both RPCs fail', async () => {
  const { store, calls, rpc, snapshot } = appStore()
  const { updateSettings } = store.getState()
  rpc.reply = () => { throw new Error('unavailable') }
  const change = () => updateSettings({ outboundMode: 'GLOBAL' }, true)
  const first = change()
  await change()
  assert.equal((await first).ok, false)
  assert.equal(store.getState().settings.outboundMode, 'RULE')
  rpc.reply = (_method, params) => ({ ...snapshot, settings: params.settings, snapshotRevision: 2 })
  assert.equal((await change()).ok, true)
  assert.equal(store.getState().settings.outboundMode, 'GLOBAL')
  assert.deepEqual(calls, ['settings/update', 'state/get', 'settings/update'])
})

test('Stop supersedes an outbound switch and rejects a delayed RUNNING response', async () => {
  const { store, calls, rpc, snapshot } = appStore()
  let complete
  rpc.reply = method => method === 'settings/update'
    ? new Promise(resolve => { complete = resolve })
    : { ...snapshot, snapshotRevision: 2, status: { state: 'STOPPED' } }
  const action = store.getState().updateSettings({outboundMode: 'GLOBAL'}, true)
  assert.equal(store.getState().settings.outboundMode, 'RULE')
  assert.equal((await store.getState().updateSettings({outboundMode: 'DIRECT'}, true)).ok, false)
  await store.getState().toggleCore()
  complete({ ...snapshot, snapshotRevision: 3 })
  assert.equal((await action).error, 'cancelled')
  assert.deepEqual(calls, ['settings/update', 'core/stop'])
  assert.equal(store.getState().status.state, 'STOPPED')
})

test('Mac renderer coalesces Stop, refreshes on restore failure and permits an explicit retry', async () => {
  const { store, calls, snapshot, rpc } = appStore()
  const { toggleCore } = store.getState()
  const running = { ...snapshot.status, proxyRecoveryPending: true, lastError: 'mac_proxy_restore_failed: mock' }
  rpc.reply = method => {
    if (method === 'core/stop') throw new Error(running.lastError)
    return { ...snapshot, status: running, snapshotRevision: 2 }
  }
  await Promise.all([toggleCore(), toggleCore()])
  assert.deepEqual(calls, ['core/stop', 'state/get'])
  assert.equal(store.getState().status, running)
  assert.match(store.getState().toasts.at(-1).message, /System proxy settings have not been restored/)
  rpc.reply = () => ({ ...snapshot, status: { state: 'STOPPED' }, snapshotRevision: 3 })
  await toggleCore()
  assert.equal(store.getState().status.state, 'STOPPED')
  assert.deepEqual(calls, ['core/stop', 'state/get', 'core/stop'])
  store.setState({ status: { state: 'STOPPING' } })
  await toggleCore()
  assert.equal(calls.length, 3)
  store.setState({ status: { state: 'STARTING' } })
  await toggleCore()
  assert.deepEqual(calls.slice(3), ['core/stop'])
})

test('Mac Stop interrupts pending Start even before the STARTING event, and late replies cannot restart', async () => {
  for (const build of [release, lab]) for (const event of [false, true]) {
    const { store, snapshot, calls, rpc } = appStore(build)
    const idle = { ...snapshot.status, state: 'STOPPED' }
    store.setState({ status: idle })
    let startReply, stopReply
    rpc.reply = method => new Promise(resolve => {
      if (method === 'core/start') startReply = resolve
      if (method === 'core/stop') stopReply = resolve
    })
    const old = store.getState()
    const start = old.toggleCore(old)
    await old.toggleCore(old)
    assert.deepEqual(calls, ['core/start'])
    const cancelButton = store.getState()
    if (event) store.setState({ status: { ...idle, state: 'STARTING' } })
    const stop = cancelButton.toggleCore(cancelButton)
    await cancelButton.toggleCore(cancelButton)
    assert.deepEqual(calls, ['core/start', 'core/stop'])
    assert.equal(store.getState().macNetworkAction, 'stop')
    stopReply({ ...snapshot, status: idle, snapshotRevision: 3 })
    await stop
    startReply({ ...snapshot, snapshotRevision: 4 })
    await start
    await old.toggleCore(old)
    await cancelButton.toggleCore(cancelButton)
    assert.equal(store.getState().status.state, 'STOPPED')
    assert.equal(store.getState().macNetworkAction, null)
    assert.deepEqual(calls, ['core/start', 'core/stop'])
  }
})

test('Mac renderer ignores a delayed Stop from a disconnected core', async () => {
  const { store, calls, rpc, snapshot } = appStore()
  await store.getState().bootstrap()
  let done
  rpc.reply = () => new Promise(resolve => { done = resolve })
  const stopped = store.getState().toggleCore()
  rpc.event({ method: 'event/coreDisconnected' })
  done({ ...snapshot, status: { state: 'STOPPED' }, snapshotRevision: 2 })
  await stopped
  assert.equal(store.getState().coreDisconnected, true)
  assert.equal(store.getState().status.state, 'RUNNING')
  assert.deepEqual(calls, ['state/get', 'core/stop'])
})

test('a stale Mac Start never activates a mode selected through a different window or the menu', async () => {
  for (const field of ['tunEnabled', 'systemProxyEnabled']) {
    const f = appStore()
    const idle = { ...f.snapshot.status, state: 'STOPPED' }
    f.store.setState({ status: idle })
    const start = f.store.getState()
    f.store.setState({ settings: { ...start.settings, [field]: true } })
    await start.toggleCore(start)
    assert.deepEqual(f.calls, [])

    const tray = nativeTray('en', undefined, 'darwin', release)
    const settings = { language: 'EN', mixedPort: 17911, systemProxyEnabled: false, tunEnabled: false }
    tray.refresh('EN', 'STOPPED', 17911, 0, 1, 0, { settings })
    tray.open()
    const oldStart = tray.find('Start Proxy')
    tray.refresh('EN', 'STOPPED', 17911, 0, 2, 0, { settings: { ...settings, [field]: true } })
    oldStart.click()
    tray.close()
    await flush()
    assert.deepEqual(tray.calls, [])
  }
})

test('Mac start cancelled from another surface is informational, sanitized and never retried', async () => {
  for (const build of [release, lab]) {
    const { store, snapshot, calls, rpc } = appStore(build)
    const status = { ...snapshot.status, state: 'STOPPED' }
    store.setState({ status })
    rpc.reply = method => {
      if (method === 'core/start') throw new Error('mac_start_cancelled: sensitive')
      return { ...snapshot, snapshotRevision: 2, status }
    }
    await store.getState().toggleCore()
    assert.deepEqual(calls, ['core/start', 'state/get'])
    assert.equal(store.getState().status.state, 'STOPPED')
    const note = store.getState().toasts.at(-1)
    assert.equal(note.tone, 'info')
    assert.equal(note.message, 'Connection attempt cancelled.')
  }
})

test('a stopped release retries recovery instead of starting or prompting, and a stale retry cannot reconnect', async () => {
  const { store, snapshot, calls, rpc } = appStore()
  const status = {
    ...snapshot.status, state: 'STOPPED', proxyRecoveryPending: true,
    macNetwork: { edition: 'release', tun: true, systemProxy: true }
  }
  const settings = { ...snapshot.settings, systemProxyEnabled: true }
  store.getState().applySnapshot({ ...snapshot, settings, status, snapshotRevision: 2 })
  const { toggleCore, updateSettings, connectionEpoch } = store.getState()
  const click = () => toggleCore({ status, connectionEpoch })
  let reply
  rpc.reply = () => new Promise(resolve => { reply = resolve })
  const pending = click()
  assert.equal(store.getState().macNetworkAction, 'stop')
  assert.equal((await updateSettings({ systemProxyEnabled: false })).ok, false)
  await click()
  assert.deepEqual(calls, ['core/stop'])
  reply({ ...snapshot, settings, status: { ...status, proxyRecoveryPending: false }, snapshotRevision: 3 })
  await pending
  assert.equal(store.getState().macNetworkAction, null)
  await click()
  assert.deepEqual(calls, ['core/stop'])
  assert.equal(store.getState().tunPromptOpen, false)
  assert.equal(store.getState().status.proxyRecoveryPending, false)
})

test('a live mode change is superseded by Stop and cannot re-enable controls or trigger a stale refresh', async () => {
  const { store, snapshot, calls, rpc } = appStore()
  const { toggleCore, updateSettings } = store.getState()
  let finish
  rpc.reply = method => {
    if (method === 'core/stop') return new Promise(resolve => { finish = resolve })
    throw new Error('mac_proxy_restore_failed')
  }
  const change = updateSettings({systemProxyEnabled: false})
  assert.equal(store.getState().macNetworkAction, 'mode')
  const stop = toggleCore()
  assert.equal((await change).error, 'cancelled')
  assert.equal(store.getState().macNetworkAction, 'stop')
  await toggleCore()
  assert.deepEqual(calls, ['settings/update', 'core/stop'])
  finish({ ...snapshot, snapshotRevision: 2, status: { state: 'STOPPED' } })
  await stop
  assert.equal(store.getState().macNetworkAction, null)
  assert.equal(store.getState().status.state, 'STOPPED')
})

test('a failed mode change and failed state refresh still permit an explicit stop', async () => {
  const { store, snapshot, calls, rpc } = appStore()
  rpc.reply = () => { throw new Error('mac_proxy_restore_failed') }
  assert.equal((await store.getState().updateSettings({ systemProxyEnabled: false })).ok, false)
  rpc.reply = () => ({ ...snapshot, snapshotRevision: 2, status: { state: 'STOPPED' } })
  await store.getState().toggleCore()
  assert.deepEqual(calls, ['settings/update', 'state/get', 'core/stop'])
  assert.equal(store.getState().status.state, 'STOPPED')
})

test('Mac prevents route changes while a Stop awaits acknowledgement from a still running core', async () => {
  for (const build of [lab, release]) {
    const { store, calls, rpc, snapshot } = appStore(build)
    let finish
    rpc.reply = method => {
      assert.equal(method, 'core/stop')
      return new Promise(resolve => { finish = resolve })
    }
    const state = store.getState()
    const stop = state.toggleCore()
    await state.selectProfile(4)
    await state.activateGroup(5)
    await state.selectPolicyOutbound('group', 'target')
    assert.equal((await state.updateSettings({ outboundMode: 'DIRECT' }, true)).ok, false)
    assert.deepEqual(calls, ['core/stop'])
    finish({ ...snapshot, status: { state: 'STOPPED' }, snapshotRevision: 2 })
    await stop

    const f = nativeTray('en', undefined, 'darwin', build)
    f.refresh('EN', 'RUNNING', 17911, 17911, 1)
    f.rpc.reply = (method, _, snap) => {
      assert.equal(method, 'core/stop')
      return new Promise(resolve => { finish = () => resolve({ ...snap, status: { state: 'STOPPED' }, snapshotRevision: 2 }) })
    }
    const trayStop = f.tray.performAction({ type: 'toggleCore' })
    assert.equal(f.find('Outbound Mode').enabled, false)
    assert.equal(f.find('Switch Node').enabled, false)
    await f.tray.performAction({ type: 'setMode', mode: 'GLOBAL' })
    await f.tray.performAction({ type: 'selectProfile', profileId: 4 })
    assert.deepEqual(f.calls, ['core/stop'])
    finish()
    await trayStop
  }
})

test('Mac tray skips unchanged routes, permits selector pinning and disables nodes in Direct mode', async () => {
  for (const build of [lab, release]) {
    const { tray, refresh, find, calls } = nativeTray('en', undefined, 'darwin', build)
    const sync = (revision, outboundMode, policyGroupsEnabled) => refresh('EN', 'RUNNING', 18000, 18000, revision, 1, {
      settings: { language: 'EN', selectedProfileId: 3, outboundMode, policyGroupsEnabled },
      status: { state: 'RUNNING', activeProfileId: 3, mixedPort: 18000 }
    })
    sync(1, 'RULE', false)
    await flush()
    const currentMode = find('Outbound Mode').submenu[0]
    currentMode.click()
    find('Switch Node').submenu[0].click()
    await tray.performAction({ type: 'setMode', mode: 'RULE' })
    assert.deepEqual(calls, [])
    sync(2, 'RULE', true)
    find('Switch Node').submenu[0].click()
    await flush()
    sync(3, 'DIRECT', false)
    currentMode.click()
    assert.equal(find('Switch Node').enabled, false)
    await tray.performAction({ type: 'selectProfile', profileId: 3 })
    assert.deepEqual(calls, ['profile/select'])
  }
})

test('Mac menu keeps its controls until the application accepts Quit', async () => {
  const { tray, refresh, calls, find } = nativeTray('en', undefined, 'darwin', release)
  refresh('EN', 'RUNNING', 18000, 18000, 1)
  await flush()
  find('Quit Barium').click()
  await tray.performAction({ type: 'toggleCore' })
  assert.deepEqual(calls, ['quit', 'core/stop'])
  tray.destroy()
  assert.equal(tray.tray, null)
})

test('Mac tray re-reads a rejected Stop and keeps the listener available for a retry', async () => {
  const { tray, refresh, rpc, find, calls } = nativeTray('en', undefined, 'darwin', release)
  refresh('EN', 'RUNNING', 18000, 18000, 1)
  const updates = []
  tray.getWindow = () => ({ webContents: { send: (_, event) => updates.push(event.params) } })
  rpc.reply = (method, params, snap) => {
    if (method === 'core/stop') throw new Error('mac_proxy_restore_failed')
    return { ...snap, snapshotRevision: 2, status: { ...snap.status, proxyRecoveryPending: true,
      macNetwork: { edition: 'release', systemProxy: true, tun: true } } }
  }
  const toggle = () => tray.performAction({ type: 'toggleCore' })
  await Promise.all([toggle(), toggle()])
  assert.deepEqual(calls, ['core/stop', 'state/get', 'show'])
  assert.equal(updates[0].status.proxyRecoveryPending, true)
  assert.equal(find('Retry stop').enabled, true)
  assert.equal(find('Retry turning off System Proxy').enabled, true)
  assert.equal(find('Retry turning off System Proxy').checked, false)
  assert.equal(find('Retry turning off System Proxy').type, 'normal')
  rpc.reply = (_method, _params, snap) => ({ ...snap, snapshotRevision: 3, status: { state: 'STOPPED' } })
  await toggle()
  assert.equal(calls.at(-1), 'core/stop')
  assert.equal(find('Start Proxy').enabled, true)
})

test('Mac tray clears stopped switches and allows only the full stop retry after a deferred disconnect', async () => {
  const f = nativeTray('en', undefined, 'darwin', release)
  const sync = (revision, tunEnabled, deferred = false) => {
    const state = deferred ? 'RUNNING' : 'STOPPED'
    f.refresh('EN', state, 17891, 17891, revision, 1, {
      privilege: { platform: 'darwin', serviceInstalled: true, serviceRunning: deferred, tunReady: true },
      settings: { language: 'EN', mixedPort: 17891, tunEnabled, systemProxyEnabled: !tunEnabled },
      status: { state, mixedPort: 17891, macStopDeferred: deferred, proxyRecoveryPending: deferred,
        macNetwork: { edition: 'release', tun: true, systemProxy: true } }
    })
  }
  sync(1, true)
  assert.equal(f.find('TUN Mode').checked, false)
  sync(2, false)
  const stale = f.find('System Proxy')
  assert.equal(stale.checked, false)
  sync(3, false, true)
  await flush()
  stale.click()
  assert.equal(f.find('System Proxy (Recovery pending)').enabled, false)
  assert.equal(f.find('Retry turning off System Proxy'), undefined)
  f.find('Retry stop').click()
  await flush()
  assert.deepEqual(f.calls, ['core/stop'])
})

test('Mac tray keeps a stop retry bound to the same core when its snapshot is stale', async () => {
  const f = nativeTray('en', undefined, 'darwin', release)
  const status = {
    state: 'RUNNING', mixedPort: 19002, connectedSinceMs: 123, proxyRecoveryPending: true,
    systemProxyActive: true, macNetwork: { edition: 'release', tun: true, systemProxy: true }
  }
  const settings = { language: 'EN', mixedPort: 17891, systemProxyEnabled: true, tunEnabled: false }
  const images = []
  f.tray.loadTrayIcon = active => { images.push(active) }
  f.refresh('EN', status.state, 17891, status.mixedPort, 1, 123, { status, settings })
  await flush()
  assert.equal(images.at(-1), false)
  assert.match(f.tooltip(), /Local core running · 127\.0\.0\.1:19002 · Proxy recovery pending/)
  f.tray.observeStatusVersion({ ...status, statusRevision: 2 })
  const stopped = { ...status, state: 'STOPPED', systemProxyActive: false }
  f.rpc.reply = (method, params, snap) => method === 'state/get' ? { ...snap, snapshotRevision: 2 }
    : { ...snap, snapshotRevision: 3, status: stopped }
  const retry = f.find('Retry stop')
  retry.click()
  retry.click()
  await flush()
  assert.deepEqual(f.calls, ['state/get', 'core/stop'])
  assert.match(f.tooltip(), /Local core stopped · Proxy recovery pending/)
  const restore = f.find('Retry restore')
  f.rpc.reply = (method, params, snap) => ({ ...snap, snapshotRevision: 4, status: { ...stopped, proxyRecoveryPending: false } })
  restore.click()
  await flush()
  retry.click()
  restore.click()
  await flush()
  assert.deepEqual(f.calls, ['state/get', 'core/stop', 'core/stop'])
  assert.ok(f.find('Start Proxy').enabled)
})

test('same-session menu refresh preserves retry-off intent and a failed switch does not block another stop', async () => {
  const f = nativeTray('en', undefined, 'darwin', release)
  const sync = rev => f.refresh('EN', 'RUNNING', 17891, 17891, rev, 1, {
    settings: { language: 'EN', mixedPort: 17891, systemProxyEnabled: true, tunEnabled: false },
    status: { state: 'RUNNING', mixedPort: 17891, proxyRecoveryPending: true,
      macNetwork: { edition: 'release', tun: true, systemProxy: true } }
  })
  sync(1)
  await flush()
  f.open()
  const turnOff = f.find('Retry turning off System Proxy')
  sync(2)
  f.rpc.reply = (method, params, snap) => {
    if (method === 'core/stop') throw new Error('mac_proxy_restore_failed')
    return snap
  }
  turnOff.click()
  turnOff.click()
  f.close()
  await flush()
  assert.deepEqual(f.calls, ['state/get', 'core/stop', 'state/get', 'show'])
  assert.equal(f.find('Retry stop').enabled, true)
  f.rpc.reply = (_method, _params, snap) => snap
  f.find('Retry stop').click()
  await flush()
  assert.equal(f.calls.at(-1), 'core/stop')
})

test('release tray explains conflicts without leaking details or locking Stop on a pending dialog', async () => {
  for (const [code, label] of [['mac_proxy_conflict', '其他程序已启用系统代理'], ['mac_proxy_apply_failed', '未能确认系统代理生效']]) {
    const messages = []
    const f = nativeTray('zh-CN', undefined, 'darwin', release, {
      showMessageBox: options => { messages.push(options); return new Promise(() => {}) }
    })
    f.refresh('ZH_CN', 'RUNNING', 17891, 17891, 1, 1, {
      privilege: { platform: 'darwin', serviceInstalled: true, serviceRunning: false, tunReady: true },
      settings: { language: 'ZH_CN', mixedPort: 17891, systemProxyEnabled: false, tunEnabled: false },
      status: { state: 'RUNNING', mixedPort: 17891, macNetwork: { edition: 'release', tun: true, systemProxy: true } }
    })
    f.rpc.reply = (method, params, snap) => {
      if (method === 'settings/update') throw new Error(code + ': sensitive')
      return snap
    }
    await f.tray.performAction({ type: 'toggleFlag', key: 'systemProxyEnabled' })
    assert.ok(messages[0].detail.includes(label))
    assert.doesNotMatch(messages[0].detail, /sensitive|mac_proxy_|仅使用本地端口/)
    assert.equal(f.find('停止代理').enabled, true)
    f.find('停止代理').click()
    await flush()
    assert.equal(f.calls.at(-1), 'core/stop')
  }
})

test('Mac menu reflects the live port and copies only on request, including after a port change', async () => {
  const fixture = nativeTray()
  const { tray, refresh, copied, calls, checks, menu, find, tooltip } = fixture
  assert.equal(find('Copy HTTP Address').enabled, false)
  refresh('EN', 'STOPPED', 17891, 0, 1)
  assert.equal(find('Stopped · 127.0.0.1:17891').enabled, false)
  assert.ok(find('Start Proxy').enabled)
  assert.equal(copied.length, 0)
  const previousCopy = find('Copy HTTP Address')
  assert.equal(previousCopy.enabled, false)
  previousCopy.click()
  assert.deepEqual(checks, [])
  refresh('EN', 'RUNNING', 17891, 19001, 3)
  assert.equal(find('Copy HTTP Address').enabled, false)
  await flush()
  assert.equal(refresh('EN', 'STOPPED', 2080, 0, 2), false)
  assert.ok(find('Running · 127.0.0.1:19001'))
  assert.match(tooltip(), /Running .*127\.0\.0\.1:19001/)
  previousCopy.click()
  assert.equal(find('Copy HTTP Address').enabled, true)
  assert.equal(copied.length, 0)
  await find('Copy HTTP Address').click()
  await find('Copy SOCKS5 Address').click()
  assert.deepEqual(copied, ['http://127.0.0.1:19001', 'socks5://127.0.0.1:19001'])
  assert.deepEqual(checks, [19001, 19001, 19001])
  assert.ok(find('Stop Proxy').enabled)
  assert.equal(find('Switch Node').submenu[0].checked, true)
  assert.equal(find('Outbound Mode').submenu.length, 3)
  assert.doesNotMatch(JSON.stringify(menu()), /TUN|System Proxy|UAC|privilege/i)
  for (const key of ['systemProxyEnabled', 'tunEnabled', 'winBridgeEnabled']) {
    await tray.performAction({ type: 'toggleFlag', key })
  }
  assert.deepEqual(calls, [])
  find('Show Barium Lab').click()
  assert.deepEqual(calls, ['show'])
  await tray.performAction({ type: 'toggleCore' })
  assert.deepEqual(calls, ['show', 'core/stop'])
  refresh('EN', 'STARTING', 19001, 0, 4)
  assert.ok(find('Starting · 127.0.0.1:19001'))
  assert.equal(find('Cancel connection').enabled, true)
  assert.equal(find('Copy HTTP Address').enabled, false)
  refresh('EN', 'STOPPED', 65536, 0, 5)
  assert.equal(find('Copy HTTP Address').enabled, false)
  refresh('EN', 'STOPPING', 19001, 19001, 6)
  assert.equal(find('Stop Proxy').enabled, false)
  assert.equal(find('Copy SOCKS5 Address').enabled, false)
  tray.resetSnapshotGuard()
  assert.equal(tooltip(), 'Barium Lab')
  assert.equal(find('Copy HTTP Address').enabled, false)
  assert.doesNotMatch(JSON.stringify(menu()), /127\.0\.0\.1/)
  previousCopy.click()
  assert.equal(copied.length, 2)
  find('Quit Barium Lab').click()
  assert.equal(calls.at(-1), 'quit')
})

test('Mac menu rejects unconfirmed listeners, retries on demand, and rechecks before copying', async () => {
  const port = 17890
  let result
  const { refresh, open, close, find, copied, checks } = nativeTray('en-US', () => {
    if (result instanceof Error) throw result
    return result
  })
  for (const invalid of [undefined, 0, 1023, 65536, 1024.5]) {
    refresh('EN', 'RUNNING', port, invalid)
    assert.equal(find('Copy HTTP Address').enabled, false)
  }
  assert.deepEqual(checks, [])
  const sync = () => refresh('EN', 'RUNNING', port, port)
  const reopen = async () => {
    open()
    await flush()
    close()
    await flush()
  }
  sync()
  await reopen()
  for (const state of ['available', 'busy', 'changing', 'custom', 'reserved', 'unreachable', 'unknown']) {
    result = { state, port }
    await reopen()
    assert.equal(find('Copy HTTP Address').enabled, false)
    assert.equal(find('Copy SOCKS5 Address').enabled, false)
  }
  assert.equal(checks.length, 8)
  for (const failure of [{ state: 'ready', port: 2080 }, new Error('timeout'), { state: 'unreachable', port }]) {
    result = { state: 'ready', port }
    await reopen()
    assert.equal(find('Copy HTTP Address').enabled, true)
    const count = checks.length
    sync()
    sync()
    open()
    assert.equal(checks.length, count)
    close()
    result = failure
    await find('Copy HTTP Address').click()
    assert.equal(find('Copy HTTP Address').enabled, false)
    assert.equal(checks.length, count + 1)
    assert.deepEqual(copied, [])
  }
})

test('Mac defers menu replacement until close, coalesces probes and snapshots, and ignores old events', async () => {
  const { tray, refresh, open, close, installed, menu, find } = nativeTray()
  refresh('EN', 'RUNNING', 18000, 18000, 1)
  const original = menu()
  const old = installed.at(-1).handlers
  const count = installed.length
  open()
  await flush()
  assert.ok(tray.isMenuOpen())
  assert.equal(find('Copy HTTP Address').enabled, false)
  refresh('EN', 'STOPPED', 18000, 0, 2)
  refresh('EN', 'RUNNING', 18001, 18001, 3)
  await flush()
  assert.equal(menu(), original)
  assert.equal(installed.length, count)
  close()
  assert.equal(tray.isMenuOpen(), false)
  assert.equal(menu(), original)
  open() // Reopen before the deferred callback has run.
  await flush()
  assert.equal(menu(), original)
  close()
  await flush()
  assert.equal(installed.length, count + 1)
  assert.ok(find('Running · 127.0.0.1:18001'))
  assert.equal(find('Copy HTTP Address').enabled, true)
  old['menu-will-show']()
  assert.equal(tray.isMenuOpen(), false)
  open()
  old['menu-will-close']()
  assert.equal(tray.isMenuOpen(), true)
  tray.resetSnapshotGuard()
  close()
  tray.destroy()
  await flush()
  assert.equal(installed.length, count + 1)
  assert.equal(tray.isMenuOpen(), false)
})

test('Mac stale Start and Stop cannot invert a fresh state or operate on a replacement listener', async () => {
  const { tray, refresh, open, close, find, calls } = nativeTray()
  refresh('EN', 'STOPPED', 18000, 0, 1)
  open()
  const start = find('Start Proxy')
  refresh('EN', 'RUNNING', 18000, 18000, 2)
  start.click()
  close()
  await flush()
  open()
  const stop = find('Stop Proxy')
  refresh('EN', 'RUNNING', 18000, 18000, 3, 2)
  stop.click()
  refresh('EN', 'STOPPED', 18000, 0, 4)
  stop.click()
  close()
  await flush()
  start.click()
  const late = find('Start Proxy')
  tray.observeStatusVersion({ state: 'STARTING', statusRevision: 5 })
  late.click()
  assert.deepEqual(calls, [])
  assert.equal(find('Cancel connection').enabled, true)
  for (const [revision, state] of [[5, 'STARTING'], [6, 'STOPPING']]) {
    refresh('EN', state, 18000, 0, revision)
    await tray.performAction({ type: 'toggleCore' })
  }
  assert.deepEqual(calls.splice(0), ['core/stop'])
  refresh('EN', 'STOPPED', 18000, 0, 7)
  find('Start Proxy').click()
  await flush()
  refresh('EN', 'RUNNING', 18000, 18000, 8)
  await flush()
  find('Stop Proxy').click()
  await flush()
  assert.deepEqual(calls, ['core/start', 'core/stop'])
})

test('native Mac menu can cancel an outstanding start or mode change without waiting for the reply', async () => {
  for (const kind of ['start', 'tunStart', 'mode']) {
    const f = nativeTray('en', undefined, 'darwin', release)
    const state = kind === 'mode' ? 'RUNNING' : 'STOPPED'
    const status = { state, mixedPort: 17911, macNetwork: { edition: 'release', tun: true, systemProxy: true } }
    f.refresh('EN', state, 17911, 17911, 1, 0, {
      settings: { language: 'EN', mixedPort: 17911, tunEnabled: false, systemProxyEnabled: false },
      status, privilege: { platform: 'darwin', serviceInstalled: true, serviceRunning: false, tunReady: true }
    })
    await flush()
    let first, second
    f.rpc.reply = (method, _, snap) => {
      if (method === 'state/get') return snap
      return new Promise(resolve => {
        if (method === 'core/stop') second = () => resolve({ ...snap, snapshotRevision: 2, status: { state: 'STOPPED' } })
        else first = () => resolve({ ...snap, snapshotRevision: 3, status: { state: 'RUNNING' } })
      })
    }
    f.find(kind === 'start' ? 'Start Proxy' : kind === 'tunStart' ? 'TUN Mode' : 'System Proxy').click()
    await flush()
    const stop = f.find(kind === 'mode' ? 'Stop Proxy' : 'Cancel connection')
    assert.ok(stop.enabled)
    stop.click()
    stop.click()
    assert.deepEqual(f.calls, kind === 'start' ? ['core/start', 'core/stop'] :
      ['state/get', kind === 'mode' ? 'settings/update' : 'core/start', 'core/stop'])
    second()
    await flush()
    first()
    await flush()
    assert.ok(f.find('Start Proxy').enabled)
    assert.equal(f.find('Stop Proxy'), undefined)
  }
})

test('Mac mode failures restore the confirmed radio selection after close without losing later changes', async () => {
  const { refresh, rpc, find, open, close, calls, installed } = nativeTray()
  const modes = () => find('Outbound Mode').submenu
  const selected = () => Array.from(modes(), item => item.checked)
  assert.equal(find('Outbound Mode').enabled, false)
  refresh('EN', 'STOPPED', 18000, 0, 1)
  assert.deepEqual(selected(), [true, false, false])
  open()
  const count = installed.length
  rpc.reply = () => { throw new Error('settings/update failed') }
  modes()[0].checked = false
  modes()[1].checked = true // Electron toggles native radio items before invoking click.
  modes()[1].click()
  await flush()
  assert.deepEqual(calls, ['settings/update'])
  assert.equal(installed.length, count)
  close()
  await flush()
  assert.deepEqual(selected(), [true, false, false])
  rpc.reply = (_method, params, snapshot) => ({ ...snapshot, settings: params.settings })
  modes()[2].click()
  await flush()
  assert.deepEqual(selected(), [false, false, true])
})

test('Non-Mac native menus still update immediately and propagate mode errors to their caller', async () => {
  const { tray, refresh, rpc, open, close, menu, find, checks } = nativeTray('en-US', undefined, 'linux')
  refresh('EN', 'STOPPED', 18000, 0, 1)
  const initial = menu()
  open()
  refresh('EN', 'RUNNING', 18000, 18000, 2)
  assert.notEqual(menu(), initial)
  assert.ok(find('System Proxy'))
  assert.ok(find('TUN Mode'))
  close()
  rpc.reply = () => { throw new Error('expected rejection') }
  await assert.rejects(tray.performAction({ type: 'setMode', mode: 'DIRECT' }), /expected rejection/)
  assert.deepEqual(checks, [])
})

test('Mac menu discards delayed replies and stale actions across port changes, restarts and disconnects', async () => {
  const queue = []
  const { tray, refresh, find, copied } = nativeTray('en-US', port => new Promise(resolve => {
    queue.push(() => resolve({ state: 'ready', port }))
  }))
  const sync = (port, revision, since) => refresh('EN', 'RUNNING', port, port, revision, since)
  const confirm = async () => { queue.shift()(); await flush() }
  const http = () => find('Copy HTTP Address')
  sync(17890, 1)
  sync(17891, 2)
  await confirm()
  assert.equal(http().enabled, false)
  await confirm()
  assert.equal(http().enabled, true)
  const stale = http()
  stale.click()
  sync(17891, 3, 2)
  await confirm()
  assert.equal(http().enabled, false)
  await confirm()
  stale.click()
  assert.equal(queue.length, 0)
  http().click()
  tray.observeStatusVersion({ state: 'STOPPING', statusRevision: 4 })
  await confirm()
  assert.equal(http().enabled, false)
  sync(17891, 5, 3)
  await confirm()
  http().click()
  tray.resetSnapshotGuard()
  await confirm()
  assert.equal(http().enabled, false)
  sync(17891, 1)
  await confirm()
  http().click()
  tray.destroy()
  await confirm()
  assert.deepEqual(copied, [])
})

test('Mac menu offers local addresses in both Chinese scripts and follows system locale', async () => {
  const { refresh, copied, find, menu } = nativeTray('zh-Hant-HK')
  for (const [language, label, verb] of [
    ['ZH_CN', '运行中', '复制 HTTP 地址'], ['ZH_TW', '執行中', '複製 HTTP 位址'], ['SYSTEM', '執行中', '複製 HTTP 位址']
  ]) {
    refresh(language, 'RUNNING', 17990, 17990)
    await flush()
    assert.ok(find(label + ' · 127.0.0.1:17990'))
    assert.doesNotMatch(JSON.stringify(menu()), /TUN|系[统統]代理|授[权權]/)
    await find(verb).click()
  }
  assert.deepEqual(copied, Array(3).fill('http://127.0.0.1:17990'))
})

test('builder selects separate Mac and Windows products and core resources', async (t) => {
  // builder-util writes directly to stdout in fragments. Keep that stream
  // separate from the Node test runner's binary child-process protocol.
  const { log } = require('builder-util')
  t.mock.method(log, 'info', () => {})
  const { getConfig } = require('app-builder-lib/out/util/config/config')
  const config = await getConfig(path.resolve(__dirname, '..'), null, null)
  assert.deepEqual(config.mac.extraResources.find(rule => rule.to === 'bin').filter, ['boreal-lab-core'])
  assert.ok(!config.extraResources.some(rule => rule.to === 'bin'))
  assert.ok(config.win.extraResources.find(rule => rule.to === 'bin').filter.includes('hacbox-core.exe'))
  const source = fs.readFileSync(path.join(__dirname, 'desktop-identity.cjs'), 'utf8')
  for (const flag of ['--mac', '--win']) {
    const context = { process: { platform: 'darwin', argv: [flag] }, module: {}, require }
    vm.runInNewContext(source, context)
    const identity = context.module.exports
    assert.equal(identity.productName, flag === '--mac' ? 'Barium Lab' : 'HacBox')
    assert.equal(identity.appId, flag === '--mac' ? 'io.github.beargrandfather.boreallab' : 'com.hacrubin.hacbox')
    if (flag === '--mac') assert.equal(identity.extraMetadata.productName, 'Barium Lab')
  }
})

test('deferred subscriptions follow accepted snapshots and clear after success', () => {
  for (const edition of [release, lab]) {
    const { store, snapshot } = appStore(edition)
    const apply = store.getState().applySnapshot
    apply({ ...snapshot, snapshotRevision: 3, deferredSubscriptionIds: [7] })
    apply({ ...snapshot, snapshotRevision: 2 })
    assert.deepEqual([...store.getState().deferredSubscriptionIds], [7])
    apply({ ...snapshot, snapshotRevision: 4 })
    assert.deepEqual([...store.getState().deferredSubscriptionIds], [])
  }
})

test('admin installation waits for the user without marking the current Mac core for replacement', async () => {
  const { core, children, timers } = encryptedStartup(release)
  const startup = core.connect()
  await flush()
  const child = children[0]
  child.reply(true)
  await startup
  const grant = core.call('privilege/install')
  assert.deepEqual([...timers].map(t => t.delay), [150000])
  child.reply({ platform: 'darwin', serviceInstalled: true, serviceRunning: false, tunReady: true })
  assert.equal((await grant).tunReady, true)
  assert.equal(core.privilegeChanged, false)
  assert.equal(children.length, 1)
  assert.equal(child.signalled, undefined)
  assert.equal(timers.size, 0)
})

test('Mac permission refresh updates the native tray without reconnecting', async () => {
  const handlers = {}, calls = [], snapshots = []
  const { registerIpcHandlers } = load('main/ipc.ts', {
    electron: { app: { isPackaged: true }, ipcMain: { handle: (name, fn) => { handlers[name] = fn } } },
    './app-version': {}, '../shared/schemas': { rpcCallSchema: { parse: v => v } },
    './mac-backup': { registerMacBackupHandlers() {} }
  })
  const privilege = { platform: 'darwin', serviceInstalled: true, serviceRunning: false, tunReady: true }
  const snap = { snapshotRevision: 2, privilege }
  registerIpcHandlers({ call: async method => {
    calls.push(method)
    return method === 'state/get' ? snap : privilege
  } }, () => localWindow, { updateState: s => snapshots.push(s) })
  assert.equal(await handlers['hacbox:rpc'](invoke, { method: 'privilege/status' }), privilege)
  assert.deepEqual(calls, ['privilege/status','state/get'])
  assert.deepEqual(snapshots,[snap])
})

function patchFixture(build = release) {
  const writes = [], calls = []
  const helper = Buffer.from('current helper')
  const pin = require('node:crypto').createHash('sha256').update(helper).digest('hex')
  const f = { busy: false, current: false, running: false, active: false, pending: false, stopError: false }
  const { CoreClient, RpcTimeoutError } = load('main/core-client.ts', {
    electron: { app: { isPackaged: true, getPath: () => '/fake' } },
    '../shared/types': load('shared/types.ts'), '../shared/mac-lab.json': build, 'node:net': {},
    'node:fs': {
      existsSync: () => true,
      statSync(file) {
        assert.equal(file, '/Library/PrivilegedHelperTools/io.github.beargrandfather.boreal.network')
        return { dev: 1, ino: f.current ? 2 : 1, size: helper.length, uid: 0, mode: 0o755, isFile: () => true }
      },
      readFileSync() { return f.current ? helper : Buffer.from('superseded') }
    },
    'node:child_process': {
      spawn(file, args, options) {
        writes.push([file, ...args, options.shell])
        const child = new EventEmitter()
        setImmediate(() => {
          if (!f.busy) f.current = true
          child.emit('exit', f.busy ? 75 : 0)
        })
        return child
      }
    }
  }, { __BOREAL_PATCH_HELPER__: pin, process: { platform: 'darwin', resourcesPath: '/Applications/Barium.app/Contents/Resources' } })
  const core = new CoreClient()
  core.child = {}
  core.sendRawCall = async method => {
    calls.push(method)
    if (method === 'core/stop' && f.stopError) throw new Error('restore failed')
    const privilege = { platform: 'darwin', serviceInstalled: true, serviceRunning: f.active, tunReady: !f.pending,
      message: f.pending ? 'mac_network_recovery_pending' : '' }
    const reply = method === 'state/get' ? { privilege, settings: { systemProxyEnabled: f.active },
      status: { state: f.running ? 'RUNNING' : 'STOPPED', macNetwork: { edition: 'release' }, systemProxyActive: f.active } }
      : method === 'privilege/status' ? privilege : true
    core.checkMacNetwork(reply)
    return reply
  }
  return { f, core, writes, calls, RpcTimeoutError }
}

test('Mac patch blocks old privileged writes, keeps local mode and never installs automatically', async () => {
  const { core, f, writes, calls } = patchFixture()
  const info = await core.call('state/get')
  assert.equal(info.privilege.serviceRunning, false)
  assert.equal(info.privilege.message, 'mac_network_update_required')
  await core.call('core/start')
  for (const macMode of ['systemProxy', 'tun']) {
    await assert.rejects(core.call('core/start', { macMode }), /service_required/)
  }
  f.active = true
  await assert.rejects(core.call('core/start'), /service_required/)
  for (const key of ['systemProxyEnabled', 'tunEnabled']) {
    await assert.rejects(core.call('settings/update', { settings: { [key]: true }, fields: [key] }), /service_required/)
    await core.call('settings/update', { settings: { [key]: false }, fields: [key] })
  }
  assert.equal(calls.filter(x => x === 'core/start').length, 1)
  assert.equal(calls.filter(x => x === 'settings/update').length, 2)
  assert.deepEqual(writes, [])
})

test('Mac patch installs only on explicit request with no caller arguments and verifies through the signed core', async () => {
  const { core, f, writes, calls } = patchFixture()
  f.running = true
  await assert.rejects(core.call('privilege/install'), /busy/)
  assert.equal(writes.length, 0)
  f.running = false
  f.busy = true
  await assert.rejects(core.call('privilege/install'), /busy/)
  f.busy = false
  const installing = core.call('privilege/install', { path: '/untrusted' })
  await assert.rejects(core.call('privilege/install'), /busy/)
  await assert.rejects(core.call('core/start'), /busy/)
  assert.equal((await installing).tunReady, true)
  assert.equal(calls.at(-1), 'privilege/status')
  assert.equal(calls.includes('privilege/install'), false)
  assert.equal(writes.length, 2)
  for (const w of writes) assert.deepEqual(w, ['/Applications/Barium.app/Contents/Resources/bin/boreal-network-setup', 'install', false])
  await core.call('privilege/install')
  assert.equal(writes.length, 2)
  const other = patchFixture(lab)
  await other.core.call('privilege/install')
  assert.deepEqual(other.writes, [])
  assert.deepEqual(other.calls, ['privilege/install'])
})

test('Mac startup and local-port telemetry do not probe or relaunch an authorized idle helper', async () => {
  const { core, f, writes, calls } = patchFixture()
  f.current = true
  for (const running of [false, true]) {
    f.running = running
    const snap = await core.call('state/get')
    assert.equal(snap.privilege.tunReady, true)
    assert.equal(snap.privilege.serviceRunning, false)
    assert.ok(!snap.status.proxyRecoveryPending)
    core.observeMacLease()
    await flush()
  }
  assert.deepEqual(calls, ['state/get', 'state/get'])
  assert.deepEqual(writes, [])
})

test('Mac pulse demotes the UI on handoff without touching a live lease', async () => {
  const { core, f, writes, calls } = patchFixture()
  f.current = f.running = f.active = true
  const initial = await core.call('state/get')
  assert.equal(initial.status.systemProxyActive, true)
  const events = []
  core.on('event', ev => events.push(ev))
  f.pending = true
  core.observeMacLease()
  core.observeMacLease()
  await flush()
  assert.equal(events.length, 1)
  assert.equal(events[0].params.status.proxyRecoveryPending, true)
  assert.equal(events[0].params.status.systemProxyActive, false)
  assert.deepEqual(writes, [])
  assert.deepEqual(calls, ['state/get', 'privilege/status', 'state/get'])
})

test('Mac stop from tray, dashboard and sidebar coalesces and can retry after failure', async () => {
  const { core, f, calls } = patchFixture()
  f.current = f.running = f.active = true
  f.stopError = true
  const stop = () => Promise.allSettled(Array.from({ length: 3 }, () => core.call('core/stop')))
  assert.ok((await stop()).every(x => x.status === 'rejected'))
  assert.deepEqual(calls, ['core/stop'])
  f.stopError = false
  assert.ok((await stop()).every(x => x.status === 'fulfilled'))
  assert.deepEqual(calls, ['core/stop', 'core/stop'])
})

test('lost Stop replies only succeed after checking the same idle core and detached network', async () => {
  for (const outcome of ['idle', 'proxy', 'tun', 'pending', 'cleanup', 'legacy cleanup', 'replacement', 'wrong edition', 'offline']) {
    const { core, calls, RpcTimeoutError } = patchFixture()
    core.sendRawCall = async method => {
      calls.push(method)
      if (method === 'core/stop') throw new RpcTimeoutError('reply lost')
      if (outcome === 'offline') throw new Error('offline')
      if (outcome === 'replacement') core.child = {}
      return { status: {
        state: 'STOPPED', macNetwork: { edition: outcome === 'wrong edition' ? 'lab' : 'release' },
        coreCleanupPending: outcome === 'cleanup', lastError: outcome === 'legacy cleanup' ? 'core_restart_required' : '',
        systemProxyActive: outcome === 'proxy', tunActive: outcome === 'tun', proxyRecoveryPending: outcome === 'pending'
      } }
    }
    const result = core.call('core/stop')
    if (outcome === 'idle') assert.equal((await result).status.state, 'STOPPED')
    else await assert.rejects(result, /reply lost/)
    assert.deepEqual(calls, ['core/stop', 'state/get'])
  }
})
