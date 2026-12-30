// Offline checks. Render the actual React pages without an Electron window,
// then drive the local panel with controlled timers, replies and clipboard.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const { setImmediate: flush } = require('node:timers/promises')
const vm = require('node:vm')
const ts = require('typescript')
const React = require('react')
const { renderToStaticMarkup } = require('react-dom/server')

const compiled = new Map()
function renderer(state, window, extra = {}, globals = {}) {
  const modules = {
    react: React, 'react/jsx-runtime': require('react/jsx-runtime'), 'react-dom': require('react-dom'),
    '@/store/useAppStore': { useAppStore: select => select(state), resolveActiveGroupId: () => 0 },
    '@/components/TitleBar': { TitleBar: () => null },
    '@/components/CountryFlagSvg': { CountryFlagSvg: () => null },
    '@/components/CountryLandmarkArt': { CountryLandmarkArt: () => null, inferCountryCodeFromNodeName: () => '' },
    '@/components/TrafficChart': { TrafficChart: () => null },
    './ExternalController': { ExternalControllerRows: () => null },
    '@shared/mac-lab.json': window.hacbox.macEdition === 'release'
      ? require('../src/shared/mac-release.json')
      : require('../src/shared/mac-lab.json'),
    ...extra
  }
  function load(id) {
    if (id in modules) return modules[id]
    if (!compiled.has(id)) {
      assert.match(id, /^@(?:shared)?\//)
      const base = path.join(__dirname, '../src', id.replace(/^@shared\//, 'shared/').replace(/^@\//, 'renderer/src/'))
      const file = base + (fs.existsSync(base + '.ts') ? '.ts' : '.tsx')
      const code = ts.transpile(fs.readFileSync(file, 'utf8'), {
        module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true
      }, file)
      compiled.set(id, new vm.Script(code, { filename: file }))
    }
    const exports = {}
    modules[id] = exports
    compiled.get(id).runInNewContext({ exports, require: load, window, navigator: { language: 'en-US' }, ...globals })
    return exports
  }
  return load
}

for (const macEdition of ['release', 'lab']) {
  test('Mac ' + macEdition + ' starts in Classic and preserves explicit dashboard choices', () => {
    const saved = new Map()
    const localStorage = { getItem: key => saved.get(key), setItem: (key, value) => saved.set(key, value) }
    const load = renderer({}, { hacbox: { macEdition, isMacLab: macEdition === 'lab' }, localStorage })
    const { loadDesktopDashboardStyle, saveDesktopDashboardStyle } = load('@/components/DashboardStylesDesktop')
    assert.equal(loadDesktopDashboardStyle(), 'CLASSIC')
    assert.equal(saved.size, 0)
    for (const style of ['LANDMARK', 'FOCUS', 'COMPACT', 'CLASSIC']) {
      saveDesktopDashboardStyle(style)
      assert.equal(loadDesktopDashboardStyle(), style)
    }
    localStorage.getItem = () => 'unknown'
    assert.equal(loadDesktopDashboardStyle(), 'CLASSIC')
    localStorage.getItem = () => { throw new Error('storage unavailable') }
    assert.equal(loadDesktopDashboardStyle(), 'CLASSIC')
  })
}

for (const mac of [true, false]) {
  test((mac ? 'Mac' : 'Windows') + ' renders the correct controls in four dashboard layouts and Settings', () => {
    let style
    const state = {
      settings: { mixedPort: 18456, language: 'EN', themeMode: 'LIGHT', outboundMode: 'RULE' },
      stats: { downlinkTotal: 0, uplinkTotal: 0, memoryBytes: 0, downlinkRate: 0, uplinkRate: 0, activeConnections: 0 },
      status: { state: 'STOPPED' }, privilege: { platform: mac ? 'darwin' : 'win32' },
      egressIp: null, lastDirectCountryCode: '', profiles: [], groups: [], trafficHistory: [], policyGroups: [], runtimeGroups: [], testingProfileIds: {}
    }
    const load = renderer(state, { hacbox: { isMacLab: mac }, innerWidth: 1100, localStorage: { getItem: () => style } })
    const { DashboardPage } = load('@/pages/DashboardPage')
    const { SettingsPage } = load('@/pages/SettingsPage')
    const strings = load('@/i18n/strings').resolveStrings('EN')
    const layouts = new Set()
    for (style of ['CLASSIC', 'LANDMARK', 'FOCUS', 'COMPACT']) {
      const html = renderToStaticMarkup(React.createElement(DashboardPage))
      layouts.add(html)
      assert.equal(html.includes(strings.systemProxy), !mac, style)
      assert.equal(html.includes('Loopback only'), mac, style)
      assert.equal(html.includes('127.0.0.1:18456'), mac, style)
      if (mac) assert.equal(html.includes('TUN'), false, style)
    }
    assert.equal(layouts.size, 4)
    const settings = renderToStaticMarkup(React.createElement(SettingsPage))
    assert(settings.includes(strings.mixedPortLabel))
    assert.equal(settings.includes('Low overhead mode'), mac)
    assert.equal(settings.includes('119.29.29.29'), mac)
    if (mac) {
      assert.match(settings, /Red button requests disconnect and quit/)
      state.settings.closeToTray = true
      assert.match(renderToStaticMarkup(React.createElement(SettingsPage)), /Red button hides the window/)
    } else {
      assert.match(settings, /Minimize to Tray/)
      assert.doesNotMatch(settings, /Red button/)
    }
    for (const label of [strings.allowLanLabel, strings.tunStackLabel, strings.strictRouteLabel]) {
      assert.equal(settings.includes(label), !mac, label)
    }
  })
}

test('Mac launch errors show a persistent manual retry screen before settings unlock, hiding stale page contents', () => {
  const stubs = Object.fromEntries([
    'AppProxy', 'CloudSync', 'Connections', 'Dashboard', 'Logs', 'Profiles', 'Proxies', 'Routing', 'Settings',
    'SingBoxDashboard', 'Tailscale', 'Tools', 'TrafficStats', 'Update', 'WinBridge'
  ].map(page => ['@/pages/' + page + 'Page', {}]))
  for (const name of ['ModeGuideDialog', 'OnboardingDialog', 'Sidebar', 'StartupUpdateDialog']) {
    stubs['@/components/' + name] = {}
  }
  for (const [language, title, retry] of [[undefined, 'Cannot open local data', 'Retry'],
    ['ZH_CN', '无法打开本机数据', '重试'], ['ZH_TW', '無法開啟本機資料', '重試']]) {
    const state = {
      settings: language && { language, webdavPassword: 'must-stay-hidden' }, coreDisconnected: true,
      profiles: [{ name: 'must-stay-hidden' }], retryCore: () => assert.fail('unexpected retry')
    }
    const load = renderer(state, { hacbox: { macEdition: 'release', isMacLab: false } }, stubs)
    state.macStateIssue = load('@/utils/macAccess').macStateError('mac_keychain_unavailable', language)
    const html = renderToStaticMarkup(React.createElement(load('@/App').default))
    for (const label of [title, retry, state.macStateIssue]) assert.ok(html.includes(label), label)
    assert.match(html, /role="alert"/)
    assert.doesNotMatch(html, /must-stay-hidden|mac_keychain_/)
  }
})

test('stale preloads cannot change a packaged Mac edition or enable takeover rights', () => {
  for (const [build, macEdition, isMacLab, allowed] of [
    ['lab', 'release', false, false], ['lab', 'release', true, false],
    ['release', 'lab', true, false], ['release', 'release', true, false],
    ['release', undefined, false, false], ['release', 'release', false, true]
  ]) {
    const config = require('../src/shared/mac-' + build + '.json')
    const load = renderer({}, { hacbox: { isMacLab, macEdition } }, { '@shared/mac-lab.json': config })
    const identity = load('@/utils/identity')
    assert.equal(identity.appName, config.productName)
    assert.equal(identity.defaultMixedPort, config.defaultMixedPort)
    assert.equal(identity.defaultSyncFile, config.syncFileName)
    assert.equal(identity.syncFolder, config.syncFolder)
    const caps = load('@shared/types').desktopNetwork(identity.macEdition, { edition: 'release', systemProxy: true, tun: true })
    assert.equal(caps.systemProxy, allowed)
    assert.equal(caps.tun, allowed)
    assert.equal(caps.winBridge, false)
  }
})

test('only compatible release editions expose supported controls in all layouts', () => {
  for (const [edition, core, proxy, tun] of [
    ['lab', 'release', true, true], ['lab', 'lab', true, true],
    ['release', 'lab', true, true], ['unknown', 'release', true, true],
    ['release', 'release', true, false], ['release', 'release', false, true],
    ['release', 'release', true, true], ['release', undefined, false, false]
  ]) {
    let style
    const allowed = edition === 'release' && core === 'release'
    const state = {
      settings: { mixedPort: 18456, language: 'EN', themeMode: 'LIGHT', outboundMode: 'RULE' },
      status: { state: 'STOPPED', macNetwork: core && { edition: core, systemProxy: proxy, tun } },
      stats: { downlinkTotal: 0, uplinkTotal: 0, memoryBytes: 0, downlinkRate: 0, uplinkRate: 0, activeConnections: 0 },
      privilege: { platform: 'darwin', serviceInstalled: false, serviceRunning: false, tunReady: false },
      egressIp: null, lastDirectCountryCode: '', profiles: [], groups: [],
      trafficHistory: [], policyGroups: [], runtimeGroups: [], testingProfileIds: {}
    }
    const load = renderer(state, { hacbox: { isMacLab: edition === 'lab', macEdition: edition }, innerWidth: 1100, localStorage: { getItem: () => style } })
    const { DashboardPage } = load('@/pages/DashboardPage')
    const strings = load('@/i18n/strings').resolveStrings('EN')
    for (style of ['CLASSIC', 'LANDMARK', 'FOCUS', 'COMPACT']) {
      const html = renderToStaticMarkup(React.createElement(DashboardPage))
      assert.equal(html.includes(strings.systemProxy), allowed && proxy, style + ' ' + edition)
      assert.equal(html.includes(strings.tunMode), allowed && tun, style + ' ' + edition)
      assert.equal(html.includes('Not authorized'), allowed && (proxy || tun), style + ' ' + edition)
      assert.equal(html.includes(strings.winBridgeShort), false)
    }
    const { SettingsPage } = load('@/pages/SettingsPage')
    const settings = renderToStaticMarkup(React.createElement(SettingsPage))
    assert.equal(settings.includes('Grant access'), allowed && (proxy || tun))
  }
})

function fixture(component = 'MacLocalPortPanel') {
  const controls = [], slots = [], timers = new Map(), events = {}, clipboard = [], calls = [], saves = []
  const state = {
    settings: { language: 'EN', mixedPort: 17890, externalController: { native: { enabled: true, port: 18700 } } },
    status: { state: 'RUNNING', connectedSinceMs: 1 }, connectionEpoch: 1,
    toast() {}, updateSettings: async (patch, reload) => { saves.push([patch.mixedPort, reload]); return { ok: true } }
  }
  const target = {
    addEventListener(name, fn) { events[name] = fn },
    removeEventListener(name, fn) { if (events[name] === fn) delete events[name] }
  }
  const document = { ...target, hidden: false }
  const api = {
    onCoreEvent(callback) { events.core = callback; return () => { delete events.core } },
    isMacLab: true, writeClipboard: async text => clipboard.push(text),
    reply: async (_, port) => ({ port, state: 'ready' }),
    rpc: (method, args) => { calls.push([method, args?.port]); return api.reply(method, args?.port) }
  }
  let index, closed = 0, id = 0
  const jsx = (type, props) => { controls.push({ type, ...props }); return null }
  const load = renderer(state, { ...target, hacbox: api }, {
    react: {
      useState(init) {
        const i = index++
        if (!(i in slots)) slots[i] = init
        return [slots[i], value => { slots[i] = typeof value === 'function' ? value(slots[i]) : value }]
      },
      useRef(value) { return slots[index++] ??= { current: value } },
      useEffect(fn, deps) {
        const i = index++
        if (slots[i]?.deps.every((d, j) => deps[j] === d)) return
        slots[i]?.cleanup?.()
        slots[i] = { deps, cleanup: fn() }
      }
    },
    'react/jsx-runtime': { jsx, jsxs: jsx },
    '@/prism/PrismKit': new Proxy({}, { get: (_, key) => key })
  }, {
    document, setTimeout(fn) { timers.set(++id, fn); return id }, clearTimeout(id) { timers.delete(id) }
  })
  const Component = load('@/components/MacLocalPort')[component]
  function render() {
    controls.length = index = 0
    Component({ onClose: () => closed++ })
  }
  async function tick() {
    const scheduled = [...timers.values()]
    timers.clear()
    for (const fn of scheduled) fn()
    await flush()
    render()
  }
  render()
  return {
    document, events, api, calls, state, clipboard, saves, tick, render, controls,
    button: label => controls.find(c => c.children === label),
    field: () => controls.find(c => c.type === 'PrismTextField'),
    submit: () => controls.find(c => c.type === 'form').onSubmit({ preventDefault() {} }),
    status: () => controls.find(c => c.type === 'TinyTagPill').text,
    closed: () => closed,
    unmount() { slots.forEach(s => s?.cleanup?.()) }
  }
}

test('only a retained proxy record shows a read-only recovery notice', () => {
  const f = fixture()
  const alert = () => f.controls.find(c => c.role === 'alert')
  assert.equal(alert(), undefined)
  f.state.status.proxyRecoveryPending = true
  f.render()
  assert.match(alert().children, /system settings were left unchanged/)
  assert.equal(f.calls.length, 0)
})

test('panel copies validated loopback addresses and a temporary shell command only after handshake', async () => {
  const f = fixture()
  assert.equal(f.button('HTTP').disabled, true)
  await f.tick()
  assert.equal(f.status(), 'Handshake OK')
  for (const name of ['HTTP', 'SOCKS5', 'Shell']) f.button(name).onClick()
  await f.tick()
  assert.deepEqual(f.clipboard, [
    'http://127.0.0.1:17890', 'socks5://127.0.0.1:17890',
    "export http_proxy='http://127.0.0.1:17890' https_proxy='http://127.0.0.1:17890' all_proxy='socks5h://127.0.0.1:17890'"
  ])
  assert.deepEqual(f.calls, [['localPort/check', 17890]])
  f.state.coreDisconnected = true
  f.render()
  assert.equal(f.status(), 'Core offline')
  assert.equal(f.button('HTTP').disabled, true)
  f.unmount()
  assert.deepEqual(f.events, {})
})

test('offline retry is available even during a stale transition and cannot toggle or edit', async () => {
  const f = fixture()
  let finish
  f.state.retryCore = () => new Promise(resolve => { finish = resolve })
  f.state.status.state = 'STOPPING'
  f.state.coreDisconnected = true
  f.render()
  assert.equal(f.button('Retry core').disabled, false)
  const task = f.button('Retry core').onClick()
  f.render()
  assert.equal(f.button('Retry core').disabled, true)
  assert.equal(f.button('Edit').disabled, true)
  assert.equal(f.button('HTTP').disabled, true)
  finish()
  await task
  f.render()
  assert.equal(f.button('Retry core').disabled, false)
  assert.deepEqual(f.calls, [])
  f.state.coreDisconnected = false
  f.state.status.state = 'STOPPED'
  f.render()
  assert.equal(f.button('Retry core'), undefined)
  f.unmount()
})

test('a wake on the same port invalidates the old handshake and checks again only when visible', async () => {
  const f = fixture()
  await f.tick()
  assert.equal(f.status(), 'Handshake OK')
  f.api.reply = async (_, port) => ({ port, state: 'unreachable' })
  f.events.core({ method: 'event/networkResumed' })
  f.render()
  assert.equal(f.button('HTTP').disabled, true)
  await f.tick()
  assert.equal(f.status(), 'Check failed')
  f.document.hidden = true
  f.events.core({ method: 'event/networkResumed' })
  await f.tick()
  assert.equal(f.calls.length, 2)
  f.unmount()
  assert.deepEqual(f.events, {})
})

test('hidden windows pause checks, stale replies cannot restore a previous port, and retries are bounded', async () => {
  const f = fixture()
  let finish
  f.api.reply = () => new Promise(resolve => { finish = resolve })
  await f.tick()
  f.document.hidden = true
  f.events.visibilitychange()
  f.state.settings.mixedPort = 19800
  f.render()
  await f.tick()
  assert.equal(f.calls.length, 1)
  f.document.hidden = false
  f.events.visibilitychange()
  f.events.focus()
  f.api.reply = async (_, port) => ({ port, state: 'busy' })
  await f.tick()
  finish({ port: 17890, state: 'ready' })
  await f.tick()
  assert.equal(f.status(), 'In use')
  assert.equal(f.button('Shell').disabled, true)
  assert.equal(f.calls.length, 2)
  f.api.reply = async (_, port) => ({ port, state: 'changing' })
  f.button('Check').onClick()
  f.render()
  for (let i = 0; i < 4; i++) await f.tick()
  assert.equal(f.calls.length, 4)
  assert.equal(f.status(), 'Updating')
})

test('stopped, custom and mismatched listeners never provide a copyable endpoint', async () => {
  const f = fixture()
  for (const [core, status, port] of [
    ['STOPPED', 'available', 17890], ['STOPPED', 'ready', 17890], ['RUNNING', 'custom', 17890],
    ['RUNNING', 'ready', 19800], ['RUNNING', 'unreachable', 17890], ['RUNNING', 'reserved', 17890]
  ]) {
    f.state.status.state = core
    f.state.connectionEpoch++
    f.api.reply = async () => ({ port, state: status })
    f.render()
    await f.tick()
    assert.equal(f.button('SOCKS5').disabled, true)
  }
})

test('editor rejects invalid input and API conflicts, and never saves an occupied port', async () => {
  const f = fixture('MacPortDialog')
  for (const input of ['0', '-1', '1023', '17890', '18700', '65536', '1e4', '1234.5', '9999; echo test']) {
    f.field().onChange(input)
    f.render()
    f.submit()
    assert.equal(f.button('Save').disabled, true)
  }
  assert.equal(f.calls.length, 0)
  f.field().onChange('23000')
  f.api.reply = async (_, port) => ({ port, state: 'busy' })
  f.render()
  f.submit()
  await f.tick()
  assert.equal(f.calls.length, 1)
  assert.equal(f.saves.length, 0)
  assert.equal(f.closed(), 0)
})

test('suggestion changes only the draft, explicit save rechecks and sends one reload', async () => {
  const f = fixture('MacPortDialog')
  f.api.reply = async () => ({ port: 32456, state: 'available' })
  f.button('Suggest free port').onClick()
  await f.tick()
  assert.equal(f.field().value, '32456')
  assert.equal(f.saves.length, 0)
  f.submit()
  f.submit()
  await f.tick()
  assert.deepEqual(f.calls, [['localPort/suggest', undefined], ['localPort/check', 32456]])
  assert.deepEqual(f.saves, [[32456, true]])
  assert.equal(f.closed(), 1)
})

test('leaving the editor during a pending check prevents a late save', async () => {
  const f = fixture('MacPortDialog')
  f.field().onChange('23456')
  f.render()
  f.api.reply = async () => ({ port: 23456, state: 'available' })
  f.submit()
  f.unmount()
  await f.tick()
  assert.equal(f.saves.length, 0)
})

// Exercise real release handlers using in-memory state. No Electron or host network required.
function releaseDashboard(language = 'EN') {
  const slots = [], controls = [], writes = [], prompts = [], messages = [], commands = []
  let index = 0
  const state = {
    settings: { language, mixedPort: 17891, themeMode: 'LIGHT', outboundMode: 'RULE', systemProxyEnabled: false, tunEnabled: false },
    status: { state: 'RUNNING', connectedSinceMs: 123, serverInstanceId: 'one', mixedPort: 17891,
      macNetwork: { edition: 'release', systemProxy: true, tun: true } },
    privilege: { platform: 'darwin', serviceInstalled: true, serviceRunning: true, tunReady: true },
    connectionEpoch: 1, coreDisconnected: false,
    stats: { downlinkTotal: 0, uplinkTotal: 0, memoryBytes: 0, downlinkRate: 0, uplinkRate: 0, activeConnections: 0 },
    egressIp: null, lastDirectCountryCode: '', profiles: [], groups: [], trafficHistory: [],
    policyGroups: [], runtimeGroups: [], testingProfileIds: {},
    updateSettings: async (patch, reload) => { writes.push([{ ...patch }, reload]); return { ok: true } },
    toggleCore: async rendered => { commands.push(rendered) },
    toast: message => messages.push(message), openTunPrompt: target => prompts.push(target),
    dismissMacRecovery: key => { state.dismissedMacRecovery = key }
  }
  const useAppStore = Object.assign(select => select(state), { getState: () => state })
  const jsx = (type, props) => { controls.push({ type, ...props }); return props }
  const symbols = new Proxy({}, { get: (_, key) => key })
  const load = renderer(state, { hacbox: { isMacLab: false, macEdition: 'release' }, innerWidth: 1100 }, {
    react: {
      useState(init) {
        const i = index++
        if (!(i in slots)) slots[i] = typeof init === 'function' ? init() : init
        return [slots[i], value => { slots[i] = value }]
      },
      useRef(init) { return slots[index++] ??= { current: init } },
      useMemo(fn) { return fn() }, useEffect() {}
    },
    'react/jsx-runtime': { jsx, jsxs: jsx },
    '@/store/useAppStore': { useAppStore, resolveActiveGroupId: () => 0 },
    '@/components/DashboardStylesDesktop': { loadDesktopDashboardStyle: () => 'CLASSIC' },
    '@/prism/PrismKit': symbols, '@/prism/PrismLayout': {
      usePrismViewport: () => ({ railCollapsed: false }),
      PrismPageShell: 'PrismPageShell', PrismMasonryColumns: 'PrismMasonryColumns', PrismFluidGrid: 'PrismFluidGrid'
    },
    '@/prism/HacIcon': symbols
  })
  const Dashboard = load('@/pages/DashboardPage').DashboardPage
  function render() {
    index = controls.length = 0
    Dashboard()
    return controls.map(c => c.children).filter(v => typeof v === 'string').join(' ')
  }
  render()
  return {
    state, writes, prompts, messages, commands, render, controls, load,
    tile: id => controls.find(c => c.id === id && c.type.name === 'IntakeSwitchTile'),
    dialog: () => controls.find(c => c.type === 'PrismDialog' && c.open),
    dismiss: () => controls.find(c => c.type === 'button' && c['aria-label'] === 'Dismiss proxy recovery warning')
  }
}

test('Mac release adds or removes TUN in one reload and keeps System Proxy active', async () => {
  for (const [id, proxy, tun, enable] of [
    ['sys_proxy', false, true, true], ['tun', true, false, true], ['tun', true, true, false]
  ]) {
    const f = releaseDashboard()
    Object.assign(f.state.settings, { systemProxyEnabled: proxy, tunEnabled: tun })
    Object.assign(f.state.status, { systemProxyActive: proxy, tunActive: tun })
    f.render()
    const tile = f.tile(id)
    assert.equal(tile.onLabelClick, undefined)
    tile.onChange(enable)
    tile.onChange(enable)
    f.render()
    assert.equal(f.tile(id).disabled, true)
    assert.equal(f.dialog(), undefined)
    await flush()
    assert.deepEqual(f.prompts, [])
    assert.deepEqual(f.commands, [])
    assert.deepEqual(f.writes, [[{ systemProxyEnabled: true, tunEnabled: enable }, true]])
  }
})

test('Mac release switches issue one guarded start when stopped, and proxy off stops either session', async () => {
  for (const [id, mode] of [['sys_proxy', 'systemProxy'], ['tun', 'tun']]) {
    const f = releaseDashboard()
    f.state.status.state = 'STOPPED'
    Object.assign(f.state.settings, { systemProxyEnabled: true, tunEnabled: true })
    f.state.privilege.serviceRunning = false
    f.render()
    assert.equal(f.tile(id).switchChecked, false)
    f.tile(id).onChange(false)
    assert.deepEqual(f.commands, [])
    f.tile(id).onChange(true)
    f.tile(id).onChange(true)
    f.render()
    assert.equal(f.tile(id).disabled, true)
    assert.equal(f.dialog(), undefined)
    await flush()
    assert.deepEqual(f.commands.map(c => c.macMode), [mode])
    assert.equal(f.commands[0].status, f.state.status)
    assert.deepEqual(f.writes, [])
    Object.assign(f.state.status, { state: 'RUNNING', systemProxyActive: true, tunActive: mode === 'tun' })
    f.render()
    assert.equal(f.tile('sys_proxy').switchChecked, true)
    assert.equal(f.tile('tun').switchChecked, mode === 'tun')
    f.tile('sys_proxy').onChange(false)
    f.tile('sys_proxy').onChange(false)
    await flush()
    assert.deepEqual(f.commands.map(c => c.macMode), [mode, undefined])
    assert.equal(f.commands[1].status, f.state.status)
    assert.deepEqual(f.writes, [])
  }
})

test('Mac release rejects events from stale switches, including changes in actual network state', async () => {
  for (const change of [
    s => { s.connectionEpoch++ }, s => { s.coreDisconnected = true },
    s => { s.status.state = 'STOPPED' }, s => { s.status.connectedSinceMs++ },
    s => { s.status.serverInstanceId = 'two' }, s => { s.settings.mixedPort++ },
    s => { s.settings.selectedProfileId = 2 }, s => { s.settings.tunStack = 'mixed' }, s => { s.settings.tunMtu = 1400 },
    s => { s.settings.systemProxyEnabled = true }, s => { s.privilege.tunReady = false },
    s => { s.status.systemProxyActive = true }, s => { s.status.tunActive = true },
    s => { s.status.systemProxyWaiting = true }, s => { s.status.macNetwork.systemProxy = false },
    s => { s.status.proxyRecoveryPending = true }, s => { s.status.macNetwork.edition = 'lab' }
  ]) {
    const s = releaseDashboard()
    const late = s.tile('tun')
    change(s.state)
    late.onChange(true)
    await flush()
    assert.match(s.messages.at(-1), /connection changed/)
    assert.deepEqual(s.prompts, [])
    assert.deepEqual(s.commands, [])
    assert.equal(s.writes.length, 0)
  }
})

test('pending startup, mode change and cleanup reject both switches without duplicate starts or grants', () => {
  for (const [state, macNetworkAction, coreCleanupPending] of [
    ['STOPPED', 'start', false], ['STARTING', null, false], ['RUNNING', 'mode', false],
    ['RUNNING', 'stop', false], ['STOPPING', null, false], ['STOPPED', null, true]
  ]) {
    const f = releaseDashboard()
    Object.assign(f.state.status, { state, coreCleanupPending })
    f.state.macNetworkAction = macNetworkAction
    f.render()
    for (const id of ['sys_proxy', 'tun']) {
      assert.equal(f.tile(id).disabled, true)
      f.tile(id).onChange(true)
      f.tile(id).onChange(false)
    }
    assert.deepEqual(f.commands, [])
    assert.deepEqual(f.writes, [])
    assert.deepEqual(f.prompts, [])
  }
})

test('missing Mac grant opens authorization from either switch or label without changing the connection', () => {
  for (const [id, mode] of [['sys_proxy', 'systemProxy'], ['tun', 'tun']]) {
    const f = releaseDashboard()
    f.state.privilege.serviceInstalled = false
    f.state.privilege.serviceRunning = false
    f.render()
    assert.equal(f.tile(id).badge, 'Not authorized')
    f.tile(id).onChange(true)
    f.tile(id).onLabelClick()
    assert.deepEqual(f.prompts, [mode, mode])
    assert.deepEqual(f.commands, [])
    assert.equal(f.writes.length, 0)
  }
})

test('Mac release pending recovery blocks both modes and retries stop instead of editing settings', async () => {
  const f = releaseDashboard()
  f.state.status.proxyRecoveryPending = true
  assert.match(f.render(), /recovery record was kept/)
  for (const id of ['sys_proxy', 'tun']) {
    assert.equal(f.tile(id).disabled, true)
    f.tile(id).onChange(true)
    f.render()
    assert.equal(f.dialog(), undefined)
  }
  f.state.settings.systemProxyEnabled = true
  f.state.status.systemProxyActive = true
  f.state.status.lastError = 'mac_proxy_restore_failed: mock'
  const html = f.render()
  assert.equal((html.match(/System proxy settings have not been restored/g) || []).length, 1)
  assert.match(html, /Local core still running · 127\.0\.0\.1:17891/)
  assert.doesNotMatch(html, /restart the app|mock|connection was kept open|Connected/)
  assert.equal(f.tile('sys_proxy').active, false)
  assert.equal(f.tile('sys_proxy').badge, 'Recovery pending')
  assert.equal(f.tile('sys_proxy').disabled, true)
  assert.equal(f.tile('sys_proxy').action.disabled, false)
  assert.equal(f.tile('sys_proxy').switchChecked, false)
  f.dismiss().onClick()
  assert.doesNotMatch(f.render(), /System proxy settings have not been restored/)
  assert.equal(f.dismiss(), undefined)
  assert.equal(f.state.status.proxyRecoveryPending, true)
  assert.equal(f.tile('sys_proxy').badge, 'Recovery pending')
  assert.equal(f.tile('tun').disabled, true)
  assert.deepEqual(f.writes, [])
  f.state.status.statusRevision = 2
  assert.match(f.render(), /System proxy settings have not been restored/)
  f.tile('sys_proxy').action.onClick()
  f.tile('sys_proxy').action.onClick()
  await flush()
  assert.deepEqual(f.writes, [])
  assert.equal(f.commands.length, 1)
  assert.equal(f.commands[0].status, f.state.status)
  assert.equal(f.commands[0].macMode, undefined)
  f.state.status.proxyRecoveryPending = false
  f.state.settings.systemProxyEnabled = false
  assert.doesNotMatch(f.render(), /System proxy settings have not been restored|Recovery pending/)
  assert.equal(f.tile('sys_proxy').badge, undefined)
})

test('a deferred full disconnect retries Stop on the proxy card and never edits the next mode', async () => {
  const f = releaseDashboard()
  const retries = []
  f.state.toggleCore = rendered => retries.push(rendered)
  f.state.settings.systemProxyEnabled = true
  Object.assign(f.state.status, { proxyRecoveryPending: true, macStopDeferred: true })
  f.render()
  const action = f.tile('sys_proxy').action
  assert.equal(action.children, 'Retry stop')
  assert.equal(f.tile('tun').disabled, true)
  action.onClick()
  await flush()
  assert.equal(retries.length, 1)
  assert.equal(retries[0].status, f.state.status)
  assert.deepEqual(f.writes, [])
  assert.equal(f.state.settings.systemProxyEnabled, true)
})

test('stopped Mac shows two off switches and the proxy default regardless of saved modes in every layout', () => {
  const { state } = releaseDashboard()
  state.status.state = 'STOPPED'
  let style
  const load = renderer(state, { hacbox: { macEdition: 'release', isMacLab: false },
    innerWidth: 1120, localStorage: { getItem: () => style } })
  const Dashboard = load('@/pages/DashboardPage').DashboardPage
  for (style of ['CLASSIC', 'LANDMARK', 'FOCUS', 'COMPACT']) {
    for (const outboundMode of ['DIRECT', 'GLOBAL', 'RULE']) {
      for (const [systemProxyEnabled, tunEnabled] of [[true, false], [false, true], [true, true], [false, false]]) {
        Object.assign(state.settings, { outboundMode, systemProxyEnabled, tunEnabled })
        Object.assign(state.status, { systemProxyActive: true, tunActive: true })
        const html = renderToStaticMarkup(React.createElement(Dashboard))
        assert.match(html, /Connect starts System Proxy/, style + ' ' + outboundMode)
        assert.match(html, /aria-label="System Proxy" aria-checked="false"/)
        assert.match(html, /aria-label="TUN Mode" aria-checked="false"/)
        assert.doesNotMatch(html, /Next connection|On next connection|System Proxy active|TUN active|Detection failed/)
      }
    }
  }
})

test('offline Mac release shows diagnostics and a safe retry instead of a local-only connection', () => {
  const f = releaseDashboard()
  const { state } = f
  state.coreDisconnected = true
  state.status.systemProxyActive = true
  state.settings.systemProxyEnabled = true
  const commands = []
  state.retryCore = () => commands.push('retry')
  state.openSubPage = page => commands.push(page)
  f.render()
  f.controls.find(c => c.children === 'Retry core').onClick()
  f.controls.find(c => c.children === f.load('@/i18n/strings').resolveStrings('EN').navLogs).onClick()
  assert.deepEqual(commands, ['retry', 'logs'])
  assert.equal(f.writes.length, 0)
  let style
  const load = renderer(state, { hacbox: { macEdition: 'release', isMacLab: false },
    innerWidth: 1120, localStorage: { getItem: () => style } })
  const Dashboard = load('@/pages/DashboardPage').DashboardPage
  for (style of ['CLASSIC', 'LANDMARK', 'FOCUS', 'COMPACT']) {
    const html = renderToStaticMarkup(React.createElement(Dashboard))
    assert.match(html, /Core offline/)
    assert.match(html, /Retry core/)
    assert.doesNotMatch(html, /Loopback only|Local port only|Local :|17891|System Proxy active|TUN active|Detection failed/)
  }
  const { macNetworkError } = load('@/utils/macAccess')
  assert.match(macNetworkError('Core disconnected: mac_core_exit (code 2)', 'ZH_CN'), /退出码 2.*内核日志/)
  assert.match(macNetworkError('mac_core_exit (SIGKILL)', 'EN'), /SIGKILL.*core logs/)
})

test('Mac release never infers TUN activity from the requested mode and can disable it without permission', async () => {
  const f = releaseDashboard()
  f.state.privilege = null
  f.render()
  f.tile('tun').onChange(true)
  assert.deepEqual(f.prompts, ['tun'])
  f.state.privilege = { platform: 'darwin', serviceInstalled: true, serviceRunning: true, tunReady: false }
  f.state.settings.tunEnabled = true
  f.render()
  assert.equal(f.tile('tun').active, false)
  assert.equal(f.tile('tun').switchChecked, false)
  assert.equal(f.tile('tun').badge, 'Check permissions')
  f.tile('tun').onChange(false)
  await flush()
  assert.deepEqual(f.writes, [])
  assert.deepEqual(f.commands, [])
  f.state.status.tunActive = true
  f.render()
  assert.equal(f.tile('tun').switchChecked, true)
  f.tile('tun').onChange(false)
  await flush()
  assert.deepEqual(f.writes, [])
  assert.equal(f.commands.length, 1)
  assert.equal(f.commands[0].macMode, undefined)
  f.state.status.tunActive = false
  f.state.privilege.tunReady = true
  f.render()
  assert.equal(f.tile('tun').badge, 'Inactive')
  f.state.status.tunActive = true
  f.render()
  assert.equal(f.tile('tun').active, true)
  f.state.coreDisconnected = true
  f.render()
  assert.equal(f.tile('tun'), undefined)
  assert.equal(f.tile('sys_proxy'), undefined)
})

test('all four Mac dashboard layouts support cancellation and distinguish saved from live system proxy', () => {
  const { state } = releaseDashboard()
  let style
  const load = renderer(state, {
    hacbox: { macEdition: 'release', isMacLab: false }, innerWidth: 1000,
    localStorage: { getItem: () => style }
  })
  const Dashboard = load('@/pages/DashboardPage').DashboardPage
  const render = () => renderToStaticMarkup(React.createElement(Dashboard))
  for (style of ['LANDMARK', 'CLASSIC', 'FOCUS', 'COMPACT']) {
    state.settings.systemProxyEnabled = true
    state.status.state = 'STOPPED'
    state.status.systemProxyActive = false
    state.macNetworkAction = null
    assert.match(render(), /Connect starts System Proxy/, style)
    state.macNetworkAction = 'start'
    assert.match(render(), /Cancel connection/, style)
    state.status.state = 'STARTING'
    const html = render()
    const button = html.match(/<button\b[^>]*>[\s\S]*?<\/button>/g).find(b => b.includes('Cancel connection'))
    assert.ok(button, style)
    assert.doesNotMatch(button, /disabled=/, style)
    state.macNetworkAction = 'stop'
    assert.doesNotMatch(render(), /Cancel connection/, style)
    state.macNetworkAction = null
    state.status.state = 'RUNNING'
    state.status.systemProxyActive = true
    assert.match(render(), /System Proxy active/, style)
    state.status.tunActive = true
    const dual = render()
    assert.match(dual, /System Proxy \+ TUN/, style)
    assert.match(dual, /aria-label="System Proxy" aria-checked="true"/)
    assert.match(dual, /aria-label="TUN Mode" aria-checked="true"/)
    state.status.tunActive = false
  }
})

test('all four layouts distinguish local operation from proxy recovery and keep a safe stop action', () => {
  const { state } = releaseDashboard()
  state.settings.systemProxyEnabled = true
  Object.assign(state.status, {
    proxyRecoveryPending: true, systemProxyActive: true, mixedPort: 19002,
    lastError: 'mac_proxy_restore_failed: sensitive detail'
  })
  let style
  const load = renderer(state, {
    hacbox: { macEdition: 'release', isMacLab: false }, innerWidth: 1000,
    localStorage: { getItem: () => style }
  })
  const Dashboard = load('@/pages/DashboardPage').DashboardPage
  const render = () => renderToStaticMarkup(React.createElement(Dashboard))
  for (style of ['LANDMARK', 'CLASSIC', 'FOCUS', 'COMPACT']) {
    state.status.state = 'RUNNING'
    const html = render()
    assert.match(html, /Local core still running · 127\.0\.0\.1:19002/)
    assert.doesNotMatch(html, /Retry turning off/)
    assert.ok((html.match(/Retry stop/g) || []).length >= 2, style)
    assert.doesNotMatch(html, /Connected|:17891|sensitive detail|aria-label="System Proxy" aria-checked="true"/)
    state.status.state = 'STOPPED'
    const stopped = render()
    assert.match(stopped, /Local core stopped/)
    assert.match(stopped, /Retry restore/)
    assert.doesNotMatch(stopped, /Retry stop|127\.0\.0\.1:19002|>Connect</)
  }
  state.status.state = 'RUNNING'
  state.status.proxyRecoveryPending = false
  state.status.lastError = undefined
  assert.match(render(), /aria-label="System Proxy" aria-checked="true"/)
})

test('a rejected live change reports the conflict or failed activation even after preferences roll back', () => {
  for (const [language, conflict, failed] of [
    ['ZH_CN', '其他程序已启用系统代理', '未能确认系统代理生效'],
    ['ZH_TW', '其他程式已啟用系統代理', '無法確認系統代理生效'],
    ['EN', 'Another app has enabled a system proxy', 'Could not confirm that System Proxy took effect']
  ]) {
    const f = releaseDashboard(language)
    for (const [code, message] of [['mac_proxy_conflict', conflict], ['mac_proxy_apply_failed', failed]]) {
      f.state.status.lastError = code + ': sensitive diagnostic'
      f.state.status.systemProxyActive = false
      const text = f.render()
      assert.ok(text.includes(message))
      assert.match(text, /127\.0\.0\.1:17891/)
      assert.doesNotMatch(text, /已连接|已連線|Connected|sensitive|mac_proxy_/)
      assert.equal(f.tile('sys_proxy').switchChecked, false)
      assert.equal(f.tile('sys_proxy').disabled, false)
    }
    f.state.status.lastError = 'mac_proxy_restore_failed: mac_proxy_apply_failed'
    f.state.status.proxyRecoveryPending = true
    assert.ok(f.render().includes(failed))
    f.state.status.proxyRecoveryPending = false
    f.state.status.lastError = ''
    assert.doesNotMatch(f.render(), /已连接|已連線|Connected/)
  }
})

test('Mac release includes safe settings and localized errors, without Windows service or unsupported routing', () => {
  for (const language of ['EN', 'ZH_CN', 'ZH_TW']) {
    const f = releaseDashboard(language)
    const { macNetworkError } = f.load('@/utils/macAccess')
    for (const code of ['mac_start_cancelled', 'mac_tun_authorization_required', 'mac_network_mode_conflict', 'mac_proxy_recovery_pending', 'mac_proxy_restore_failed', 'mac_proxy_listener_required', 'mac_proxy_conflict',
      'mac_network_service_required', 'mac_network_update_required', 'mac_network_install_failed', 'mac_network_install_location', 'mac_network_busy',
      'mac_tun_start_failed', 'mac_network_disconnected', 'mac_network_recovery_pending', 'mac_proxy_apply_failed',
      'existing proxy, automatic configuration or authentication', 'cannot lock macOS network preferences', 'mac_tun_disabled', 'mac_tun_config']) {
      const message = macNetworkError('Error: ' + code + ': fixture', language)
      assert.doesNotMatch(message, /fixture|mac_/)
      if (language !== 'EN') assert.match(message, /[\u4e00-\u9fff]/)
    }
    const load = renderer(f.state, { hacbox: { isMacLab: false, macEdition: 'release' }, innerWidth: 1000 })
    const html = renderToStaticMarkup(React.createElement(load('@/pages/SettingsPage').SettingsPage))
    assert.match(html, /Red button requests disconnect and quit|红色按钮会请求断开并退出|紅色按鈕會要求中斷連線並結束/)
    f.state.settings.closeToTray = true
    assert.match(renderToStaticMarkup(React.createElement(load('@/pages/SettingsPage').SettingsPage)), /Red button hides|红色按钮仅隐藏|紅色按鈕只隱藏/)
    const strings = load('@/i18n/strings').resolveStrings(language)
    assert.ok(html.includes(strings.tunStackLabel))
    assert.ok(html.includes(strings.tunMtuLabel))
    assert.match(html, /Network permissions|系统网络权限|系統網路權限/)
    assert.match(html, /Revoke access|撤销权限|撤銷權限/)
    assert.doesNotMatch(html, /Check again|重新检查|重新檢查|Grant access|授予权限|授予權限/)
    f.state.privilege.serviceInstalled = false
    f.state.privilege.serviceRunning = false
    const missing = renderToStaticMarkup(React.createElement(load('@/pages/SettingsPage').SettingsPage))
    assert.match(missing, /Grant access|授予权限|授予權限/)
    for (const label of [strings.strictRouteLabel, strings.privInstallWin, strings.privUninstallWin, strings.autoCheckUpdateLabel]) {
      assert.equal(html.includes(label), false, label)
    }
  }
})

test('local network options label DNS exposure and app attribution, default off and request scoped reloads', () => {
  for (const [language, low, dns, warning] of [
    ['EN', 'Low overhead mode', 'Campus network compatibility', /unencrypted UDP/],
    ['ZH_CN', '低开销模式', '校园网兼容模式', /明文 UDP/],
    ['ZH_TW', '低負擔模式', '校園網路相容模式', /明文 UDP/]
  ]) {
    const { state, writes, controls, load } = releaseDashboard(language)
    const { SettingsPage } = load('@/pages/SettingsPage')
    function render() {
      controls.length = 0
      SettingsPage({})
      const hints = controls.filter(c => c.type === 'p').map(c => c.children).join(' ')
      assert.match(hints, /119\.29\.29\.29/)
      assert.match(hints, warning)
      assert.match(hints, /TUN/)
      assert.match(hints, /IPv6.*TCP.*443/)
      return [low, dns].map(title => controls.find(c => c.title === title))
    }
    for (const row of render()) {
      assert.equal(row.checked, false)
      assert.equal(row.disabled, false)
      row.onChange(true)
    }
    assert.deepEqual(writes, [[{ lowOverheadMode: true }, true], [{ campusBootstrapEnabled: true }, true]])
    state.settings.lowOverheadMode = state.settings.campusBootstrapEnabled = true
    state.macNetworkAction = 'stop'
    for (const row of render()) {
      assert.equal(row.checked, true)
      assert.equal(row.disabled, true)
    }
  }
})

test('Mac settings reopen the same localized notice without asking for consent again', () => {
  for (const build of ['lab', 'release', 'Radium']) {
    const radium = build === 'Radium'
    const edition = radium ? 'release' : build
    for (const language of ['EN', 'ZH_CN', 'ZH_TW', 'SYSTEM']) {
      const lab = edition === 'lab'
      const { state } = releaseDashboard(language)
      state.status.macNetwork = { edition, tun: !lab, systemProxy: !lab }
      if (radium) state.updateState = { macAutomatic: false }
      const slots = [], nodes = []
      let index
      const jsx = (type, props) => { nodes.push(props); return { type, props } }
      const load = renderer(state, { hacbox: { isMacLab: lab, macEdition: edition, macHandoff: radium ? () => {} : undefined } }, {
        ...(radium ? { '@shared/mac-lab.json': { ...require('../src/shared/mac-release.json'), productName: 'Radium' } } : {}),
        react: {
          ...React,
          useEffect() {},
          useState(initial) {
            const id = index++
            if (!(id in slots)) slots[id] = typeof initial === 'function' ? initial() : initial
            return [slots[id], value => { slots[id] = value }]
          }
        },
        'react/jsx-runtime': { ...require('react/jsx-runtime'), jsx, jsxs: jsx }
      })
      const { macNotice, MAC_COPYRIGHT } = load('@shared/mac-disclaimer')
      const notice = macNotice(language === 'SYSTEM' ? 'en-US' : language, lab, radium, radium)
      const { SettingsPage } = load('@/pages/SettingsPage')
      function render() {
        index = nodes.length = 0
        SettingsPage({})
        return nodes.filter(props => props?.title === notice.title)
      }
      const [row, dialog] = render()
      assert.equal(dialog.open, false)
      row.onClick()
      const open = render()[1]
      assert.equal(open.open, true)
      assert.equal(open.closeLabel, notice.close)
      const [paragraphs, attribution] = open.children.props.children
      assert.deepEqual(Array.from(paragraphs, p => p.props.children), Array.from(notice.paragraphs))
      // Compare the visible text, including upstream attribution in both products.
      assert.equal(React.Children.toArray(attribution.props.children).join(''),
        (radium ? 'Radium © 2026 Radium contributors\n' : '') + MAC_COPYRIGHT)
      open.onClose()
      assert.equal(render()[1].open, false)
    }
  }
})

test('Radium drawer keeps six localized cells, an intact IPv6 and a copy control without an organization', () => {
  const load = renderer({}, { hacbox: { macEdition: 'release' }, innerWidth: 1100 })
  const { EgressExpandedDrawer } = load('@/components/DashboardStylesDesktop')
  const ip = '2001:db8:8a2e::1234:7f90:1:1234'
  for (const language of ['ZH_CN', 'ZH_TW', 'EN']) {
    const strings = load('@/i18n/strings').resolveStrings(language)
    const p = { strings, egressIp: { ip, source: 'iplocate.io' }, typeLabel: '—' }
    const html = renderToStaticMarkup(React.createElement(EgressExpandedDrawer, {p}))
    assert.equal(html.match(/<dt>/g).length, 6)
    assert.ok(html.replace(/<wbr\s*\/?>/g, '').includes(ip))
    assert.ok(html.includes('iplocate.io'))
    assert.ok(html.includes(strings.copyIp))
    const fields = [strings.orgLabel, 'ASN', strings.egressLocationLabel, strings.egressTypeLabel, strings.egressFullIpLabel, strings.egressSourceLabel]
    const labels = [...html.matchAll(/<dt>([^<]+)/g)].map(match => match[1])
    assert.deepEqual(labels, fields)
    if (language === 'ZH_CN') assert.deepEqual(labels, ['组织', 'ASN', '地区', '类型', '完整 IP', '探测员'])
  }
})
