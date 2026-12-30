// Offline bridge checks. The store and native event loop are in-memory fakes.
const assert = require('node:assert/strict')
const { test } = require('node:test')
const { readFileSync } = require('node:fs')
const { join } = require('node:path')
const vm = require('node:vm')
const ts = require('../../desktop/node_modules/typescript')

function compile(path) {
  const filename = join(__dirname, path)
  return new vm.Script(ts.transpile(readFileSync(filename, 'utf8'), {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX
  }, filename), { filename })
}
const shared = { exports: {} }
compile('../../desktop/src/shared/tray-state.ts').runInNewContext(shared)
const types = { exports: {} }
compile('../../desktop/src/shared/types.ts').runInNewContext(types)
const operations = { exports: {}, setTimeout, crypto: require('node:crypto').webcrypto }
compile('../../desktop/src/shared/operations.ts').runInNewContext(operations)
const localeFixture = require('../../desktop/scripts/test-support/locale.cjs')
const errors = require('../../desktop/scripts/test-support/rpc-errors.cjs')
const contracts = { exports: {}, require: id => {
  assert.equal(id, '../../../core-daemon/internal/rpc/write_contract.json')
  return { default: require('../../core-daemon/internal/rpc/write_contract.json') }
} }
compile('../../desktop/src/shared/write-contract.ts').runInNewContext(contracts)
const bridge = compile('bridge.ts')
const tick = () => new Promise(resolve => setImmediate(resolve))

async function fixture(smoke = false, login, network = false, hostNetwork = network, updater) {
  const events = {}, menus = [], actions = [], pages = [], streams = [], toasts = [], frames = []
  let pending = 'routing'
  const listeners = new Set()
  let state = {
    ready: true, privilege: {}, connectionEpoch: 1,
    status: { state: 'RUNNING', serverInstanceId: 'a', mixedPort: 17891,
      tunActive: false, systemProxyActive: true,
      macNetwork: { edition: network ? 'release' : 'lab', tun: network, systemProxy: network } },
    toast: message => toasts.push(message),
    settings: { themeMode: 'SYSTEM', selectedProfileId: 2, outboundMode: 'RULE', policyGroupsEnabled: true,
      mixedPort: 17891, systemProxyEnabled: true, tunEnabled: false,
      webdavPassword: 'secret' },
    profiles: [1, 2, 3].map(id => ({ id, name: 'Node ' + id, latencyMs: 5, password: 'secret' })),
    runtimeGroups: [{ tag: 'primary', type: 'selector', selectable: true, all: ['node_2', 'node_3'], resolved: 'node_3' }],
    setTab: tab => pages.push(tab),
    openSubPage: page => pages.push(page),
    selectProfile: async id => actions.push(id),
    toggleCore: async () => actions.push('toggle'),
    updateSettings: async (patch, reload) => {
      actions.push([patch.outboundMode || patch.themeMode, reload])
      update({ settings: { ...state.settings, ...patch } })
    }
  }
  function update(patch) {
    const old = state
    state = { ...old, ...patch }
    listeners.forEach(fn => fn(state, old))
  }
  const access = {}
  compile('../../desktop/src/renderer/src/utils/macAccess.ts').runInNewContext({
    exports: access, require: id => id === '@/i18n/locale' ? localeFixture() : id === '@shared/types' ? types.exports :
      { isMacDesktop: true, macEdition: network ? 'release' : 'lab', isRadium: network }
  })
  const mocks = {
    '@/utils/macAccess': access,
    '@shared/operations': operations.exports,
    '@shared/write-contract': contracts.exports,
    '@shared/rpc-errors': errors,
    '@shared/tray-state': shared.exports,
    '@shared/types': types.exports,
    '../../desktop/src/renderer/src/main': {},
    '@/store/useAppStore': { useAppStore: { getState: () => state, subscribe: fn => {
      listeners.add(fn)
      return () => listeners.delete(fn)
    } } },
    './smoke': { smoke: async () => {} }
  }
  const window = { setTimeout, clearTimeout, __TAURI__: {
    core: { invoke: async (cmd, args) => {
      if (cmd === 'idle_ready') {
        actions.push(structuredClone(args))
        return state.idle?.()
      }
      if (cmd === 'desktop_rpc' && args.method === 'localPort/check') return state.check?.() ?? { state: 'ready', port: args.params.port }
      if (cmd === 'desktop_rpc' && args.method === 'state/get') return state.refetch?.() ?? state
      if (cmd === 'native_action' && login) return login(args.action, args.value)
      if (cmd === 'desktop_rpc' && args.method === 'logs/setStream') {
        streams.push(args.params.enabled)
        if (streams.length === 1 && !state.connected) throw Error('lost connection')
        return {}
      }
      if (cmd === 'environment') return { trial: updater?.trial, test: smoke, network: hostNetwork, updates: !!updater, appVersion: '1.0.5' }
      if (cmd === 'update' || cmd === 'update_ready') {
        assert.deepEqual(Object.keys(args ?? {}), cmd === 'update' ? ['action'] : ['appVersion'])
        return updater(cmd === 'update' ? args.action : 'ready')
      }
      if (cmd === 'finish_test') return actions.push('failed')
      if (cmd === 'menu_ready') {
        const page = pending
        pending = null
        return page
      }
      if (cmd === 'menu_state') return menus.push(structuredClone(args.state))
      throw Error('unexpected native command ' + cmd)
    } },
    event: { listen: async (key, fn) => { events[key] = fn } }
  } }
  const document = { body: {}, querySelector: () => null }
  bridge.runInNewContext({ exports: {}, require: key => mocks[key], window, document, __BARIUM_RUST_NETWORK__: network,
    setTimeout, requestAnimationFrame: cb => frames.push(cb) })
  await tick()
  const last = () => menus.at(-1)
  async function click(action, version = last().version) {
    events['lab-menu']({ payload: version + '/' + action })
    await tick()
  }
  return { actions, pages, click, last, update, menus, events, api: window.hacbox, streams, toasts, document, snapshot: () => state,
    paint: () => frames.splice(0).forEach(cb => cb()), pushUpdate: payload => events['lab-update']?.({ payload }),
    reconnect: () => events['lab-core']({ payload: { method: 'event/coreReconnected', params: {} } }) }
}

test('only a Network Lab with an enabled source can use the updater or attest a rendered startup', async () => {
  const calls = []
  const initial = { currentVersion: '1.0.5', macAutomatic: false, macRevision: 1, phase: 'IDLE' }
  const updater = async action => { calls.push(action); return { ...initial, macResult: 'installed' } }
  for (const f of [await fixture(false, null, false, false, updater),
    await fixture(true, null, true, true, updater), await fixture(false, null, true)]) {
    assert.equal(await f.api.updateGetState(), null)
    for (const fn of [f.api.updateCheck, f.api.updateDownload, f.api.updatePause, f.api.updateCancel,
      f.api.updateInstallAndRestart, f.api.updateSetAutomatic, f.api.updateOpenRelease]) await assert.rejects(fn())
    f.update({ updateState: initial, meta: { appVersion: '1.0.5' } })
    f.paint(); f.paint()
  }
  const f = await fixture(false, null, true, true, updater)
  f.pushUpdate(initial)
  const seen = []
  f.api.onUpdateStateChange(s => seen.push(s.macResult))
  f.update({ updateState: initial })
  f.paint(); f.paint()
  f.update({ meta: { appVersion: '1.0.5' } })
  f.paint(); f.paint() // No rendered page.
  const mounted = {textContent: '仪表盘', isConnected: true, getClientRects: () => [{}]}
  f.document.querySelector = () => mounted
  f.api.macRendererReady('1.0.4', 1)
  f.paint(); f.paint()
  assert.deepEqual(calls, [])
  f.api.macRendererReady('1.0.5', 1)
  f.update({ ready: true })
  f.paint()
  f.update({ coreDisconnected: true })
  f.paint()
  f.update({ coreDisconnected: false, meta: { appVersion: '1.0.4' } })
  f.paint(); f.paint()
  assert.deepEqual(calls, [])
  f.update({ meta: { appVersion: '1.0.5' } })
  f.paint(); f.paint()
  await tick()
  f.pushUpdate(initial) // Same revision as the post-confirmation read, missing its result.
  f.update({ ready: true })
  f.paint(); f.paint()
  assert.deepEqual(calls, ['ready', 'get'])
  assert.deepEqual(seen, ['installed'])
})

test('late native progress and download replies cannot replace a paused or cancelled download', async () => {
  const pending = Promise.withResolvers()
  const calls = []
  const f = await fixture(false, null, true, true, async action => {
    calls.push(action)
    if (action === 'download') return pending.promise
    return { macRevision: action === 'pause' ? 3 : 4, phase: action === 'pause' ? 'PAUSED' : 'IDLE' }
  })
  const seen = []
  const off = f.api.onUpdateStateChange(s => seen.push(s.phase))
  const reply = f.api.updateDownload()
  f.pushUpdate({ macRevision: 1, phase: 'DOWNLOADING' })
  await f.api.updatePause()
  f.pushUpdate({ macRevision: 2, phase: 'DOWNLOADING' })
  await f.api.updateCancel()
  pending.resolve({ macRevision: 3, phase: 'PAUSED' })
  assert.equal((await reply).phase, 'IDLE')
  off()
  f.pushUpdate({ macRevision: 5, phase: 'CHECKING' })
  assert.deepEqual(seen, ['DOWNLOADING', 'PAUSED', 'IDLE'])
  assert.deepEqual(calls, ['download', 'pause', 'cancel'])
  f.update({ updateState: { phase: 'INSTALLING' } })
  assert.equal(f.last().busy, true)
  await f.click('toggle')
  assert.deepEqual(f.actions, [])
})

test('the actual Update page and store use Network Lab commands and enforce verified, idle installation', async () => {
  const framework = require('node:module').createRequire(join(__dirname, '../../desktop/package.json'))
  const React = framework('react')
  const { renderToStaticMarkup } = framework('react-dom/server')
  const buttons = new Map(), calls = []
  const appName = 'Radium'
  const release = { latestTag: 'v1.1.0', latestVersion: '1.1.0', releaseNotes: '', installerAsset: { size: 4096 } }
  let native = { currentVersion: '1.0.5', macAutomatic: false, macRevision: 0, phase: 'IDLE' }
  const change = patch => (native = { ...native, ...patch, macRevision: native.macRevision + 1 })
  const f = await fixture(false, null, true, true, async action => {
    calls.push(action)
    if (action === 'get' || action === 'open') return native
    if (action === 'check') return change({ hasUpdate: true, release })
    if (action === 'enable' || action === 'disable') return change({ macAutomatic: action === 'enable' })
    if (action === 'download') return change({ phase: 'DOWNLOADING', downloadedBytes: 2048, speedBytesPerSec: 1024 })
    if (action === 'pause') return change({ phase: 'PAUSED' })
    if (action === 'cancel') return change({ phase: 'IDLE' })
    if (action === 'install') return change({ phase: 'INSTALLING' })
    throw Error('unexpected command')
  })
  const ignored = new Proxy({}, { get: () => () => null })
  let prompt
  const { version } = require('../tauri.network.conf.json')
  const mocks = {
    './radiumRelease': { currentVersion: version, currentRelease: readFileSync(join(__dirname, '../../docs/releases/v' + version + '.md'), 'utf8') },
    ['../../../../../docs/releases/v' + version + '.md?raw']: {
      default: readFileSync(join(__dirname, '../../docs/releases/v' + version + '.md'), 'utf8')
    },
    '@shared/types': types.exports, react: React, 'react/jsx-runtime': framework('react/jsx-runtime'),
    zustand: framework('zustand'),
    '@/utils/identity': { appName, isMacDesktop: true, isRadium: true, macEdition: 'release', macFallbackVersion: version },
    '@/prism/PrismLayout': { PrismPageShell: ({ children, backdrop, title }) =>
      React.createElement('main', { title }, backdrop, children),
      PrismViewportProvider: ({ children }) => children, usePrismViewport: () => ({}) },
    '@/components/StartupUpdateDialog': { StartupUpdateDialog: props => { prompt = props; return null } },
    '@/prism/PrismKit': { PrismSegmentedControl: () => null,
      PrismToastHost: () => null,
      PrismPillButton(props) { buttons.set(props.children, props); return props.children } }
  }
  function load(file) {
    const exports = {}
    compile('../../desktop/src/renderer/src/' + file).runInNewContext({
      exports, require: key => key === '@shared/rpc-errors' ? errors : ['./probes', './session', './logFeed', './navigation', './egressCache', './egress', './appInventory', './updates'].includes(key) ? load('store/' + key.slice(2) + '.ts') : mocks[key] || ignored, window: { hacbox: f.api }, setTimeout: () => 0
    })
    return exports
  }
  for (const name of ['i18n/locale', 'utils/macAccess', 'utils/format', 'i18n/strings', 'theme/palettes']) {
    mocks['@/' + name] = load(name + '.ts')
  }
  const { getState: get, setState: set } = load('store/useAppStore.ts').useAppStore
  mocks['@/store/useAppStore'] = { useAppStore: selector => selector(get()) }
  mocks['@/utils/radiumNotes'] = load('utils/radiumNotes.ts')
  mocks['@/assets/Radium_512x512.png'] = { default: 'Radium_512x512.png' }
  mocks['@/components/RadiumAnimatedIcon'] = load('components/RadiumAnimatedIcon.tsx')
  mocks['@/components/ReleaseNotesMarkdown'] = load('components/ReleaseNotesMarkdown.tsx')
  const { UpdatePage } = load('pages/UpdatePage.tsx')
  const App = load('App.tsx').default
  const status = { state: 'STOPPED', serverInstanceId: 'core', macNetwork: { edition: 'release' } }
  set({ ready: true, settings: { language: 'ZH_CN' }, status, updateState: await f.api.updateGetState() })
  f.api.onUpdateStateChange(updateState => set({ updateState }))
  const page = patch => {
    if (patch) f.pushUpdate(change(patch))
    buttons.clear()
    return renderToStaticMarkup(React.createElement(UpdatePage))
  }
  const click = async label => {
    assert(buttons.has(label), label)
    buttons.get(label).onClick()
    await tick()
  }
  const initial = page()
  assert.match(initial, /自动检查已关闭/)
  assert.match(initial, /软件与内核更新/)
  assert.match(initial, /data-radium-glass="0"/)
  assert.match(initial, /radium-icon-wrapper.*aria-label="Radium".*>v1\.0\.5<.*尚未检查更新.*v1\.0\.5.*检查更新/)
  assert.doesNotMatch(initial, /已是最新版本/)
  assert.match(initial, /radium-icon-wrapper".*radium-halo.*radium-logo.*radium-artwork.*Radium_512x512.png.*radium-ink.*radium-wave/)
  assert.doesNotMatch(initial, /radium-(status-dot|orbit|rim)/)
  set({ status: { ...status, state: 'RUNNING' } })
  const running = page()
  assert.match(running, /radium-halo.*radium-ink.*radium-wave/)
  assert.doesNotMatch(running, /radium-status-dot/)
  set({ coreDisconnected: true })
  const disconnected = page()
  assert.match(disconnected, /radium-halo.*radium-artwork.*radium-wave/)
  assert.doesNotMatch(disconnected, /radium-status-dot/)
  set({ status, coreDisconnected: false })
  page()
  assert.equal(buttons.get('检查更新').glyph, 'Sync')
  const previous = { ...release, latestVersion: '1.0.4', latestTag: 'v1.0.4',
    releaseNotes: '## 简体中文\n\n- Old changelog' }
  const offline = page({ currentVersion: version, release: null, hasUpdate: false })
  assert.ok(offline.includes('>v' + version + '</span>'), 'show the installed patch version in the wordmark')
  const ahead = page({ release: previous })
  assert.ok(ahead.includes('class="radium-notes-version">v' + version + '<'))
  assert.doesNotMatch(ahead, /Old changelog/)
  const changelog = html => html.slice(html.indexOf('class="radium-notes-version"'))
  assert.match(ahead, /已是最新版本/)
  assert.match(changelog(ahead), /<li>/)
  assert.equal(changelog(ahead), changelog(offline), 'keep the entire bundled changelog when the feed is older')
  const current = page({ release: { ...previous, latestVersion: version, latestTag: 'v' + version,
    releaseNotes: '## 简体中文\n\n- Current changelog' } })
  assert.doesNotMatch(current, /Current changelog/)
  assert.equal(changelog(current), changelog(offline), 'same public version keeps the notes from the installed revision')
  for (const language of ['ZH_CN', 'ZH_TW', 'EN']) {
    set({ settings: { language } })
    const local = page({ release: null, hasUpdate: false })
    const matching = page({ release: { ...previous, latestVersion: version, latestTag: 'v' + version,
      releaseNotes: '## 简体中文\nOld CN\n## 繁體中文\nOld TW\n## English\nOld EN' } })
    assert.match(changelog(matching), /<li>/)
    assert.equal(changelog(matching), changelog(local))
    assert.doesNotMatch(matching, /Old (CN|TW|EN)/)
  }
  set({ settings: { language: 'ZH_CN' } })
  const newer = page({ hasUpdate: true, release: { ...release, releaseNotes: '## 简体中文\n\n- Future changelog' } })
  assert.match(newer, /radium-notes-version">v1\.1\.0<.*Future changelog/)
  const same = page({ currentVersion: '1.0.5', release: { ...release, latestVersion: '1.0.5', latestTag: 'v1.0.5' },
    checkedAtMs: new Date(2026, 11, 23, 8, 7).getTime(), hasUpdate: false })
  assert.match(same, /已是最新版本.*v1\.0\.5.*2026-12-23 08:07/)
  set({ updateTab: 'core' })
  const core = page()
  assert.match(core, /data-radium-glass="1"/)
  assert.match(core, /sing-box 内核/)
  assert.doesNotMatch(core, /radium-icon-wrapper/)
  set({ updateTab: 'app' })
  page({ release: null, checkedAtMs: 0 })
  await get().setMacAutomatic(true)
  assert.match(page(), /自动检查已开启/)
  await get().setMacAutomatic(false)
  await click('检查更新')
  assert.match(page(), /发现新版本/)
  await f.api.updateOpenRelease()
  await click('下载更新')
  assert.match(page(), /50%.*KB\/s/)
  await click('暂停下载')
  assert.match(page(), /下载已暂停.*50%.*继续下载.*取消下载/)
  assert.match(page({ error: 'mac_update_interrupted' }), /下载中断，已保留进度.*重启后检查更新即可找回匹配的进度.*继续下载.*取消下载/)
  assert(!buttons.has('更新并重启'))
  page({ error: null })
  await get().pauseDesktopUpdate()
  await click('继续下载')
  page()
  await click('暂停下载')
  page()
  await click('取消下载')
  assert.deepEqual(calls, ['get', 'enable', 'disable', 'check', 'open', 'download', 'pause', 'download', 'pause', 'cancel'])
  assert.match(page({ macResult: 'rolled-back' }), /已自动恢复到原版本/)
  set({ meta: { appVersion: '1.0.5' } })
  page({ macAutomatic: true })
  assert.match(renderToStaticMarkup(React.createElement(App)), /data-core-ready="true"/)
  assert.equal(prompt.open, false, 'avoid prompting to retry immediately after rollback')
  assert.match(page({ macResult: 'installed' }), /新版本启动成功/)
  renderToStaticMarkup(React.createElement(App))
  assert.equal(prompt.open, true, 'normal automatic update announcements still work')
  const noPackage = page({ release: { ...release, installerAsset: null } })
  renderToStaticMarkup(React.createElement(App))
  assert.equal(prompt.open, false, 'an Electron-only release must not prompt Network Lab users at startup')
  assert.match(noPackage, /尚无适用于这台 Mac.*检查更新/)
  assert.doesNotMatch(noPackage, /下载更新|更新并重启/)
  assert.doesNotMatch(page({ release, phase: 'FAILED', error: 'private diagnostic' }), /private/)
  assert.match(page({ error: 'mac_update_location' }), /Applications\/Radium\.app/)
  assert.doesNotMatch(page({ phase: 'READY', error: null, targetVersion: release.latestVersion, sha256Verified: false }), /更新并重启/)
  await get().installAndRestartDesktopUpdate()
  page({ sha256Verified: true })
  for (const patch of [{ state: 'STARTING' }, { state: 'STOPPING' }, { macStopDeferred: true }, { systemProxyActive: true },
    { coreCleanupPending: true }, { systemProxyWaiting: true }, { tunActive: true }, { proxyRecoveryPending: true },
    { serverInstanceId: '' }, { macNetwork: { edition: 'lab' } }, { runningAsService: true }]) {
    set({ status: { ...status, ...patch } })
    assert.match(page(), /网络操作尚未完成/)
    assert.equal(buttons.get('更新并重启').disabled, true)
    await get().installAndRestartDesktopUpdate()
  }
  assert(!calls.includes('install'))
  set({ status })
  assert.doesNotMatch(page(), /自动断开所有代理连接/)
  assert.equal(buttons.get('更新并重启').disabled, false)
  for (const mode of [{}, { tunActive: true }, { systemProxyActive: true }, { systemProxyActive: true, tunActive: true }]) {
    set({ status: { ...status, state: 'RUNNING', ...mode } })
    assert.match(page(), /自动断开所有代理连接/)
    assert.equal(buttons.get('更新并重启').disabled, false)
  }
  assert.match(page({ error: 'mac_update_restore_failed' }), /已暂停安装/)
  assert.equal(buttons.get('更新并重启').disabled, false)
  page({ error: null })
  await Promise.all([get().installAndRestartDesktopUpdate(), get().installAndRestartDesktopUpdate()])
  assert.equal(calls.filter(x => x === 'install').length, 1)
  assert.equal(calls.at(-1), 'install')
  assert.match(page(), /正在准备更新 Radium/)
  assert.doesNotMatch(page(), /正在安装并重启/)
  assert.equal(buttons.size, 0)
  for (const [macInstallStep, title] of [
    ['checkingApp', /正在检查新版应用/], ['restoringNetwork', /正在恢复网络设置/], ['preparingRestart', /正在准备重启 Radium/]
  ]) {
    assert.match(page({ macInstallStep }), title)
    assert.equal(buttons.size, 0)
  }
  page({ macInstallStep: null })
  set({ settings: { language: 'ZH_TW' } })
  assert.match(page(), /正在準備更新 Radium/)
  set({ settings: { language: 'EN' } })
  assert.match(page(), /Preparing to update Radium/)
})

test('stale renderer assets cannot start a different edition and local-only builds never offer handoff', async () => {
  const lab = await fixture()
  assert.equal(lab.api.isMacLab, true)
  assert.equal(lab.api.macHandoff, undefined)
  assert.equal(lab.last().handoff, undefined)
  await lab.click('handoff')
  assert.deepEqual(lab.actions, [])
  for (const network of [true, false]) {
    const f = await fixture(false, undefined, network, !network)
    assert.deepEqual(f.actions, ['failed'])
    assert.equal(f.menus.length, 0)
    assert.equal(f.pages.length, 0)
  }
})

test('the network renderer matches the release protocol but identifies its own app, authorization and notice', async () => {
  const build = {}
  compile('network-build.ts').runInNewContext({ exports: build, require: id => {
    if (id === '../tauri.network.conf.json') return { default: require(id) }
    assert.equal(id, '@shared/mac-release.json')
    return require('../../desktop/src/shared/mac-release.json')
  } })
  const identity = {}
  const { api } = await fixture(false, undefined, true)
  compile('../../desktop/src/renderer/src/utils/identity.ts').runInNewContext({
    exports: identity, window: { hacbox: api }, require: id => {
      assert.equal(id, '@shared/mac-lab.json')
      return build
    }
  })
  assert.equal(identity.isRadium, true)
  assert.equal(identity.appName, 'Radium')
  assert.equal(identity.macEdition, 'release')
  assert.equal(identity.defaultMixedPort, 17891)
  assert.equal(types.exports.desktopNetwork(identity.macEdition, { edition: 'lab', tun: true }).tun, false)
  const access = {}, notices = {}
  compile('../../desktop/src/renderer/src/utils/macAccess.ts').runInNewContext({
    exports: access, require: id => id === '@/i18n/locale' ? localeFixture() : id === '@shared/types' ? types.exports : identity
  })
  compile('../../desktop/src/shared/mac-disclaimer.ts').runInNewContext({ exports: notices })
  assert.equal(notices.MAC_NOTICE_REVISION, 1)
  assert.equal(notices.MAC_NETWORK_NOTICE_REVISION, 3)
  for (const language of ['zh-CN', 'zh-TW', 'en']) {
    assert.match(notices.macNotice(language, false, true, true).paragraphs.join(' '), /IPQuery/)
  }
  for (const locale of ['ZH_CN', 'ZH_TW', 'EN']) {
    const notice = notices.macNotice(locale, false, true).paragraphs.join(' ')
    assert.match(notice, /Radium/)
    assert.match(notice, /TUN/)
    assert.doesNotMatch(notice, /GitHub/)
    const current = notices.macNotice(locale, false, true, true).paragraphs.join(' ')
    assert.match(current, /Radium/)
    assert.match(current, /GitHub/)
    assert.match(current, /默认开启|預設開啟|on by default/)
    assert.match(current, /默认关闭|預設關閉|off by default/)
    assert.match(access.macInstallError('mac_network_install_location', locale), /\/Applications\/Radium\.app/)
    for (const message of [current, notice, access.macInstallError('mac_network_busy', locale),
      access.macNetworkError('mac_proxy_conflict', locale), access.macRevokeError('mac_network_busy', locale),
      access.macRevokeError('mac_network_revoked_preferences_failed', locale)]) {
      assert.match(message, /Radium/)
      assert.doesNotMatch(message, /Barium|this Lab|Network Lab|实验版|實驗版|undefined/)
    }
  }
})

test('Network Lab tray and Settings allow only an explicit, current, settled handoff', async () => {
  const requests = []
  const call = async (action, value) => requests.push([action, value])
  const f = await fixture(false, call, true)
  assert.equal(f.api.macEdition, 'release')
  assert.equal(f.api.isMacLab, false)
  assert.equal(f.last().handoff, true)
  const { status, settings } = f.snapshot()
  const original = f.last().version
  for (const patch of [
    { state: 'STOPPED' }, { state: 'STOPPING' }, { state: 'STARTING' }, { proxyRecoveryPending: true },
    { coreCleanupPending: true }, { systemProxyWaiting: true }, { systemProxyActive: false }, { mixedPort: 1111 }, { tunActive: true },
    { serverInstanceId: '' }, { macStopDeferred: true }, { macNetwork: { edition: 'lab' } },
    { macNetwork: { edition: 'release', tun: true, systemProxy: false } }
  ]) {
    f.update({ status: { ...status, ...patch } })
    assert.equal(f.last().handoff, false, JSON.stringify(patch))
    await f.click('handoff')
    await f.api.macHandoff()
  }
  f.update({ status })
  for (const patch of [{ macNetworkAction: 'mode' }, { macServiceAction: 'install' }, { coreDisconnected: true }]) {
    f.update(patch)
    assert.equal(f.last().handoff, false)
    await f.api.macHandoff()
    f.update({ macServiceAction: null, macNetworkAction: null, coreDisconnected: false })
  }
  f.document.querySelector = () => ({})
  await f.click('handoff')
  assert.match(f.toasts.pop(), /编辑/)
  f.document.querySelector = () => null
  await f.click('handoff', original)
  const smoke = await fixture(true, call, true)
  await smoke.api.macHandoff()
  await smoke.click('handoff')
  assert.deepEqual(requests, [])
  await f.click('handoff')
  f.update({ settings: { ...settings, tunEnabled: true }, status: { ...status, tunActive: true } })
  assert.equal(f.last().handoff, true)
  f.update({ settings: { ...settings, systemProxyEnabled: false, tunEnabled: true },
    status: { ...status, systemProxyActive: false, tunActive: true } })
  assert.equal(f.last().handoff, true)
  await f.api.macHandoff()
  assert.deepEqual(requests, [['handoff', null], ['handoff', null]])
})

test('a failed background request keeps the connection usable and never exposes native details', async () => {
  let count = 0, reject
  const f = await fixture(false, () => new Promise((resolve, fail) => { count++; reject = fail }), true)
  const pending = f.api.macHandoff()
  assert.equal(f.last().handoff, false)
  await f.api.macHandoff()
  await f.click('handoff')
  assert.equal(count, 1)
  reject('private native failure')
  await pending
  assert.match(f.toasts[0], /后台/)
  assert.doesNotMatch(f.toasts[0], /private/)
  assert.equal(f.last().handoff, true)
  await f.click('toggle')
  assert.deepEqual(f.actions, ['toggle'])
})

test('cold route, primary selector scope and credential-free native payload', async () => {
  const f = await fixture()
  assert.deepEqual(f.pages, ['tools', 'routing'])
  assert.deepEqual(f.last().profiles.map(p => p.id), [2, 3])
  assert.equal(f.last().active.id, 3)
  assert.doesNotMatch(JSON.stringify(f.menus), /secret/)
  assert.doesNotMatch(JSON.stringify(await f.api.trayGetState()), /secret/)
  f.update({ stats: { download: 1 } })
  assert.equal(f.menus.length, 1)
  await f.click('node/1')
  await f.click('node/2')
  await f.click('DARK')
  await f.click('DIRECT')
  await f.click('node/2')
  assert.deepEqual(f.actions, [2, ['DARK', false], ['DIRECT', true]])
  assert.equal(f.last().mode, 'DIRECT')
})

test('stale, disconnected, in-flight and smoke-test clicks cannot mutate the core', async () => {
  const f = await fixture()
  const stale = f.last().version
  f.update({ connectionEpoch: 2 })
  await f.click('toggle', stale)
  f.update({ macNetworkAction: 'start' })
  await f.click('toggle')
  f.update({ macNetworkAction: null, coreDisconnected: true })
  assert.equal(f.last().status, 'OFFLINE')
  await f.click('GLOBAL')
  f.update({ coreDisconnected: false })
  assert.deepEqual(f.actions, [])
  await f.click('toggle')
  assert.deepEqual(f.actions, ['toggle'])
  const smoke = await fixture(true)
  await smoke.click('toggle')
  await smoke.click('node/2')
  assert.deepEqual(smoke.actions, [])
})

test('log subscription follows the current page across a core restart', async () => {
  const f = await fixture()
  assert.equal(f.api.isolatedToolHome, true)
  const events = []
  f.api.onCoreEvent(e => events.push(e.method))
  f.reconnect()
  await tick()
  assert.deepEqual(f.streams, [])
  await assert.rejects(f.api.rpc('logs/setStream', { enabled: true }), /operation_failed/)
  f.reconnect()
  await tick()
  assert.deepEqual(f.streams, [true, true])
  const leaving = f.api.rpc('logs/setStream', { enabled: false })
  f.reconnect()
  await leaving
  await tick()
  assert.deepEqual(f.streams, [true, true, false])
  assert.deepEqual(events, Array(3).fill('event/coreReconnected'))
})

test('login item reads follow writes, including page re-entry after native rejection', async () => {
  const calls = []
  const change = Promise.withResolvers()
  const { api } = await fixture(false, (action, value) => {
    calls.push([action, value])
    if (action === 'login') return change.promise
    return 'disabled'
  })
  const write = api.macLoginItem(true)
  const read = api.macLoginItem()
  await tick()
  assert.deepEqual(calls, [['login', true]])
  change.reject('denied')
  await assert.rejects(write, /denied/)
  assert.equal(await read, 'disabled')
  assert.deepEqual(calls, [['login', true], ['login_read', null]])
  // The generic Go-backed setting path cannot register an item independently.
  await assert.rejects(api.setLaunchAtLogin(true))
  assert.equal(calls.length, 2)
})

// Render the actual row with hook slots and native responses held in memory.
// These tests never touch ServiceManagement or the user's login settings.
const loginComponent = compile('../../desktop/src/renderer/src/components/MacLoginItem.tsx')
function loginView(service) {
  const slots = [], events = {}, exports = {}
  let index, cleanup
  const hooks = {
    useState(initial) {
      const slot = index++
      if (!(slot in slots)) slots[slot] = initial
      return [slots[slot], value => { slots[slot] = value }]
    },
    useRef(initial) { return slots[index++] ??= { current: initial } },
    useEffect(fn) { cleanup ??= fn() }
  }
  const window = {
    addEventListener(name, fn) { events[name] = fn },
    removeEventListener(name, fn) { if (events[name] === fn) delete events[name] }
  }
  const document = { ...window, hidden: false }
  const mocks = {
    react: hooks,
    'react/jsx-runtime': { jsx: (type, props) => ({ type, ...props }) },
    '@/utils/macAccess': { macText: () => (_cn, _tw, en) => en },
    '@/prism/PrismKit': {
      PrismSwitchRow: 'switch', PrismSettingRow: 'notice', PrismPillButton: 'button'
    }
  }
  loginComponent.runInNewContext({ window, document, exports, require: key => mocks[key] })
  function render() {
    index = 0
    return exports.MacLoginItem({ title: 'Login', language: 'EN', service })
  }
  render()
  return { render, events, document, unmount: () => cleanup() }
}

test('only confirmed login changes are shown, rapid clicks cannot duplicate registration', async () => {
  const calls = [], change = Promise.withResolvers()
  const f = loginView(async value => {
    calls.push(value)
    if (value === true) return change.promise
    if (value === false) return 'enabled' // failed to unregister
    return 'disabled'
  })
  assert.equal(f.render().disabled, true)
  await tick()
  const row = f.render()
  assert.equal(row.checked, false)
  row.onChange(true)
  row.onChange(true)
  assert.deepEqual(calls, [undefined, true])
  assert.equal(f.render().disabled, true)
  assert.equal(f.render().checked, false)
  change.resolve('enabled')
  await tick()
  assert.equal(f.render().checked, true)
  f.render().onChange(false)
  await tick()
  assert.equal(f.render().checked, true)
  assert.match(f.render().subtitle, /Could not change/)
  f.unmount()
  assert.deepEqual(f.events, {})
})

test('revocation in System Settings is reflected on focus and can be withdrawn', async () => {
  const calls = []
  let status = 'enabled'
  const f = loginView(async value => {
    calls.push(value)
    if (value === false) status = 'disabled'
    return status
  })
  await tick()
  assert.equal(f.render().checked, true)
  status = 'approval'
  f.events.focus()
  await tick()
  const pending = f.render()
  assert.equal(pending.type, 'notice')
  assert.match(pending.subtitle, /Allow in System Settings/)
  assert.equal(pending.trailing.children, 'Remove')
  pending.trailing.onClick()
  await tick()
  assert.equal(f.render().checked, false)
  assert.deepEqual(calls, [undefined, undefined, false])
  f.unmount()
})

test('stale login reads do not mask unavailability and retry never enables the item', async () => {
  const stale = Promise.withResolvers()
  const calls = [], answers = [stale.promise, 'unavailable', 'disabled', 'disabled']
  const f = loginView(async value => {
    calls.push(value)
    return answers.shift()
  })
  f.events.visibilitychange()
  await tick()
  stale.resolve('enabled')
  await tick()
  assert.equal(f.render().trailing.children, 'Retry')
  f.render().trailing.onClick()
  await tick()
  assert.equal(f.render().checked, false)
  f.render().onChange(true)
  await tick()
  assert.match(f.render().subtitle, /Could not change/)
  assert.equal(f.render().checked, false)
  assert.deepEqual(calls, [undefined, undefined, undefined, true])
  f.unmount()
})

test('a missing service allows explicit registration only, without assuming success', async () => {
  for (const answer of ['enabled', 'approval', 'missing', 'signature']) {
    const calls = []
    const f = loginView(async enabled => {
      calls.push(enabled)
      return enabled === true ? answer : 'missing'
    })
    await tick()
    f.events.focus()
    await tick()
    const row = f.render()
    assert.equal(row.subtitle, 'Login item not found')
    assert.equal(row.trailing.children, 'Enable')
    assert.deepEqual(calls, [undefined, undefined])
    row.trailing.onClick()
    await tick()
    assert.deepEqual(calls, [undefined, undefined, true])
    const result = f.render()
    if (answer === 'enabled') assert.equal(result.checked, true)
    if (answer === 'approval') assert.equal(result.trailing.children, 'Remove')
    if (answer === 'missing') assert.match(result.subtitle, /Could not change/)
    if (answer === 'signature') {
      assert.equal(result.subtitle, 'App signature rejected')
      result.trailing.onClick()
      await tick()
      assert.equal(calls.at(-1), undefined)
    }
    f.unmount()
  }
})

test('a failed login IPC is distinguishable from a missing service and exposes no raw error', async () => {
  const f = loginView(async () => { throw Error('private path') })
  await tick()
  assert.equal(f.render().subtitle, 'Could not read login item')
  assert.equal(f.render().trailing.children, 'Retry')
  f.unmount()
})

test('network tray uses actual intake, preserves proxy turning TUN off, stops on expired grants', async () => {
  const f = await fixture(false, null, true)
  const privilege = { platform: 'darwin', serviceInstalled: true, tunReady: true }
  const status = f.snapshot().status
  f.update({ privilege, toggleCore: async x => f.actions.push(x.macMode ?? 'stop'),
    updateSettings: async (x, reload) => f.actions.push([x.systemProxyEnabled, x.tunEnabled, reload]) })
  assert.equal(f.last().proxy_active, true)
  await f.click('tun')
  f.update({ status: { ...status, tunActive: true } })
  assert.equal(f.last().tun_active, true)
  await f.click('tun')
  await f.click('systemProxy')
  f.update({ privilege: {} })
  await f.click('tun')
  f.update({ status: { ...status, state: 'STOPPED' } })
  assert.equal(f.last().proxy_active, false)
  assert.equal(f.last().tun_enabled, false)
  await f.click('tun')
  f.update({ privilege })
  await f.click('tun')
  await f.click('systemProxy')
  assert.deepEqual(f.actions, [[true,true,true], [true,false,true], 'stop', 'stop', 'tun', 'systemProxy'])
})

test('network tray discards stale actions and only allows recovery during a failed stop', async () => {
  const f = await fixture(false, null, true)
  const status = f.snapshot().status
  f.update({ privilege: { platform: 'darwin', serviceInstalled: true, tunReady: true } })
  const v = f.last().version
  f.update({ settings: { ...f.snapshot().settings, tunMtu: 1400 } })
  await f.click('tun', v)
  f.update({ refetch: () => ({ ...f.snapshot(), status: { ...status, serverInstanceId: 'replacement' } }) })
  await f.click('tun')
  f.update({ refetch: null, status: { ...status, coreCleanupPending: true } })
  await f.click('systemProxy')
  f.update({ status: { ...status, state: 'STOPPED', proxyRecoveryPending: true } })
  assert.equal(f.last().tun_enabled, false)
  await f.click('tun')
  assert.deepEqual(f.actions, [])
  await f.click('systemProxy')
  assert.deepEqual(f.actions, ['toggle'])
})

test('menu distinguishes local, unconfirmed and recovery, and cancels a pending start without a state roundtrip', async () => {
  const f = await fixture(false, null, true)
  const status = { ...f.snapshot().status, systemProxyActive: false }
  f.update({ status })
  assert.equal(f.last().unconfirmed, true)
  f.update({ settings: { ...f.snapshot().settings, systemProxyEnabled: false } })
  assert.equal(f.last().unconfirmed, false)
  f.update({ status: { ...status, proxyRecoveryPending: true, systemProxyActive: true } })
  assert.equal(f.last().proxy_active, false)
  assert.equal(f.last().recovery, true)
  f.update({ status, refetch: () => ({ ...f.snapshot(), status: { ...status, mixedPort: 20001 } }) })
  await f.click('toggle')
  assert.deepEqual(f.actions, [])
  f.update({ status: { ...status, state: 'STARTING' }, refetch: () => assert.fail(), macNetworkAction: 'start' })
  assert.equal(f.last().cancelling, true)
  await f.click('toggle')
  f.update({ macNetworkAction: 'stop' })
  assert.equal(f.last().cancelling, false)
  await f.click('toggle')
  assert.deepEqual(f.actions, ['toggle'])
})

test('Mac backup uses the native picker and renderer methods have Rust routes', () => {
  const read = file => readFileSync(join(__dirname, file), 'utf8')
  const { entries } = require('../../scripts/rpc-fixture.cjs')
  const allowed = new Set(entries.filter(m => m.gate !== 'Private').map(m => m.name))
  for (const name of ['core/freezeWrites', 'core/thawWrites', 'auth', 'core/exitBackground']) {
    assert.ok(entries.some(m => m.name === name && m.gate === 'Private'), name)
    assert.equal(allowed.has(name), false)
  }
  for (const method of ['core/start','core/stop','core/reload','urltest/batch','urltest/cancel',
    'privilege/install','privilege/uninstall','policy/testGroup','settings/update','connections/list',
    'connections/close','connections/closeAll','apps/running','traffic/stats','ruleset/save','egress/inspect']) {
    assert.ok(allowed.has(method), method)
  }
  const settings = read('../../desktop/src/renderer/src/pages/SettingsPage.tsx')
  assert.match(settings, /isMacDesktop \? <MacBackupRows/)
  for (const action of ['backup/export','backup/import']) {
    assert.equal(allowed.has(action), false)
    assert.ok(read('../src/backup.rs').includes('"' + action + '"'))
  }
})

test('network menu copies only the verified loopback endpoint and discards delayed same-port replies', async () => {
  const output = []
  const f = await fixture(false, (key, value) => output.push([key, value]), true)
  assert.equal(f.last().listener_ready, true)
  await f.click('copy-http')
  await f.click('copy-socks5')
  assert.deepEqual(output, [['copy', 'http://127.0.0.1:17891'], ['copy', 'socks5://127.0.0.1:17891']])
  let reply
  f.update({ check: () => new Promise(resolve => { reply = resolve }) })
  const pending = f.click('copy-http')
  const old = reply
  f.update({ status: { ...f.snapshot().status, serverInstanceId: 'other' }, check: () => ({ port: 17891, state: 'unreachable' }) })
  old({ port: 17891, state: 'ready' })
  await pending
  assert.equal(f.last().listener_ready, false)
  assert.equal(output.length, 2)
  f.update({ check: () => ({ port: 17891, state: 'ready' }) })
  f.events['lab-reprobe']({})
  await tick()
  assert.equal(f.last().listener_ready, true)
  f.update({ refetch: () => ({ ...f.snapshot(), status: { ...f.snapshot().status, mixedPort: 17892 } }) })
  await f.click('copy-socks5')
  assert.equal(output.length, 2)
  f.update({ status: { ...f.snapshot().status, state: 'STOPPED' } })
  await f.click('copy-http')
  assert.equal(f.last().listener_ready, false)
  assert.equal(output.length, 2)
})

test('menu language tracks settings and idle check never passes an editor, busy operation or invalid handoff', async () => {
  const f = await fixture(false, null, true)
  for (const [language, locale] of [['EN','en'], ['ZH_TW','tw'], ['ZH_CN','zh']]) {
    f.update({ settings: { ...f.snapshot().settings, language, autoLightweight: true, lightweightMode: 'CORE', lightweightDelaySec: 8 } })
    assert.equal(f.last().locale, locale)
  }
  assert.equal(f.last().delay, 8)
  assert.equal(f.last().automatic, true)
  assert.equal(f.last().core_only, true)
  const confirm = () => f.events['lab-idle']({ payload: 42 })
  f.document.querySelector = () => ({})
  confirm()
  f.document.querySelector = () => null
  f.update({ updateState: { phase: 'DOWNLOADING' } }); confirm()
  f.update({ updateState: null, macNetworkAction: 'mode' }); confirm()
  f.update({ macNetworkAction: null, status: { ...f.snapshot().status, proxyRecoveryPending: true } }); confirm()
  assert.equal(f.actions.length, 0)
  f.update({ status: { ...f.snapshot().status, proxyRecoveryPending: false } }); confirm()
  assert.deepEqual(f.actions, [{ generation:42, core:true, version:f.last().version }])
  f.update({ status: { ...f.snapshot().status, state:'STOPPED' } }); confirm()
  await tick()
  assert.equal(f.actions[1].core, false)
  assert.doesNotMatch(JSON.stringify(f.menus), /secret/)
})

test('share bridge separates QR preview, private files and explicit copy in the Radium build', async () => {
  const calls = []
  const f = await fixture(false, (action, value) => { calls.push([action, value]); return action === 'share-qr' ? 'png' : true }, true)
  const sample = 'socks5://node.invalid:1080#demo'
  const links = sample + '\nsocks5://other.invalid:1081#demo'
  assert.equal(await f.api.macShare.qr(sample), 'png')
  assert.equal(await f.api.macShare.save('png', sample), true)
  assert.equal(await f.api.macShare.save('txt', links), true)
  assert.deepEqual(calls, [['share-qr',sample], ['share-png',sample], ['share-txt',links]])
  await f.api.writeClipboard(links)
  assert.deepEqual(calls.at(-1), ['copy',links])
  await f.api.writeClipboard(links, true)
  assert.deepEqual(calls.at(-1), ['copy-sensitive',links])
  assert.equal((await fixture()).api.macShare, undefined)
})

test('Radium ships matching app metadata, offline version, release notes and download links', () => {
  const config = require('../tauri.network.conf.json')
  const { version } = config
  assert.match(version, /^\d+\.\d+\.\d+$/)
  const text = file => readFileSync(join(__dirname, '../..', file), 'utf8')
  for (const file of ['rust-desktop/Cargo.toml', 'rust-desktop/Cargo.lock']) {
    const entry = text(file).match(/^name = "barium-rust-desktop"\r?\nversion = "([^"]+)"$/m)
    assert.equal(entry?.[1], version, file)
  }
  const identity = {}
  compile('../../desktop/src/renderer/src/utils/identity.ts').runInNewContext({
    exports: identity, window: { hacbox: { macEdition: 'release', isMacLab: false, macHandoff() {} } },
    require: id => {
      assert.equal(id, '@shared/mac-lab.json')
      return { edition: 'release', productName: config.productName, version }
    }
  })
  assert.equal(identity.macFallbackVersion, version)
  const notes = text('docs/releases/v' + version + '.md')
  assert.equal(notes.split(/\r?\n/, 1)[0], '# V' + version)
  assert.deepEqual([...notes.matchAll(/^## (.+)$/gm)].map(m => m[1]), ['简体中文', '繁體中文', 'English'])
  assert.doesNotMatch(notes, /\bbuild\b|构建号|組建編號/i)
  const path = 'https://github.com/AliceWang-human/Radium/releases/download/v' + version + '/'
  const dmg = 'Radium-v' + version + '-macos-arm64.dmg'
  for (const file of ['README.md', 'README.en.md', 'RADIUM.md', 'docs/index.html', 'docs/index.md', 'docs/en.md']) {
    const doc = text(file)
    assert.ok(doc.includes(path + dmg), file)
    const links = [...doc.matchAll(/https:\/\/github\.com\/AliceWang-human\/Radium\/releases\/download\/[^"')\s<]+/g)]
    assert.ok(links.every(([url]) => url === path + dmg), file)
    assert.doesNotMatch(doc, /SHA256SUMS|\bshasum\b/i, file)
  }
  assert.doesNotMatch(notes, /SHA256SUMS|\bshasum\b/i)
  const publishing = text('rust-desktop/UPDATES.md')
  assert.ok(publishing.includes(dmg) && publishing.includes('SHA256SUMS'))
})

test('Radium renders exactly the selected translation, including system and offline modes', () => {
  const { version } = require('../tauri.network.conf.json')
  const notes = readFileSync(join(__dirname, '../../docs/releases/v' + version + '.md'), 'utf8')
  const access = {}
  compile('../../desktop/src/renderer/src/utils/macAccess.ts').runInNewContext({
    exports: access, require: id => id === '@/i18n/locale' ? localeFixture({ language: 'zh-Hant-HK' }) : {}
  })
  const api = {}
  compile('../../desktop/src/renderer/src/utils/radiumNotes.ts').runInNewContext({
    exports: api, require: key => key === './radiumRelease' ? { currentRelease: notes, currentVersion: version } : access
  })
  const select = api.radiumNotes
  const headings = { EN: 'English', ZH_CN: '简体中文', ZH_TW: '繁體中文', SYSTEM: '繁體中文' }
  const bulletCount = select('EN', notes).match(/^- /gm)?.length
  assert.ok(bulletCount > 0)
  const body = 'intro\r\n## English\r\nHello\r\n## 简体中文\r\n简体\r\n## 繁體中文\r\n繁體'
  for (const [locale, word] of [['EN', 'Hello'], ['ZH_CN', '简体'], ['ZH_TW', '繁體'], ['SYSTEM', '繁體']]) {
    assert.equal(select(locale, body), word)
    const bundled = select(locale, undefined, version)
    assert.equal(bundled, select(locale, notes))
    assert.equal(bundled.match(/^- /gm)?.length, bulletCount)
    assert.ok(notes.includes('## ' + headings[locale] + '\n\n' + bundled))
    assert.doesNotMatch(bundled, /##|GPL|Apache/)
  }
  assert.equal(select('EN', '## 简体中文\n内容'), '')
  assert.equal(select('EN', body + '\n## English\nduplicate'), '')
  assert.equal(select('EN', '双语正文 without headings'), '')
  for (const other of ['1.0.1', '1.0.2', '1.0.3', '1.0.4', '1.0.5', '1.0.6', '1.0.8']) {
    if (other !== version) assert.equal(select('EN', undefined, other), '')
  }
})

test('the native Radium window reaches the existing compact bottom navigation', () => {
  const [win] = require('../tauri.network.conf.json').app.windows
  const layout = readFileSync(join(__dirname, '../../desktop/src/renderer/src/prism/PrismLayout.tsx'), 'utf8')
  const limit = Number(layout.match(/COMPACT_WINDOW_WIDTH = (\d+)/)[1])
  assert.equal(limit, 780)
  assert.equal(win.resizable, true)
  assert.equal(win.minWidth, 540)
  assert(win.minWidth < limit && limit < win.width)
  assert.equal(win.minHeight, 560)
})

test('a late committed trial page retries a temporary veto, but a stale or permanent rejection is final', async () => {
  for (const busy of [true, false]) {
    const calls = []
    const initial = {currentVersion:'1.0.5',macAutomatic:false,macRevision:1,phase:'IDLE'}
    const update = async action => {
      calls.push(action)
      if (action === 'ready' && calls.length === 1) throw (busy ? 'mac_update_busy' : 'mac_update_mismatch')
      return initial
    }
    update.trial = true
    const f = await fixture(false,null,true,true,update)
    const events = []
    f.api.onCoreEvent(e=>events.push(e.method))
    f.update({meta:{appVersion:'1.0.5'},updateState:initial})
    f.api.macRendererReady('1.0.5',1)
    for(let i=0;i<160;i++) f.paint()
    assert.deepEqual(calls,[])
    const visible = {textContent:'Dashboard',isConnected:true,getClientRects:()=>[{}]}
    f.document.querySelector=()=>visible
    f.update({connectionEpoch:2})
    f.paint(); f.paint()
    assert.deepEqual(calls,[])
    f.api.macRendererReady('1.0.5',2)
    f.paint(); f.paint()
    await tick()
    assert.deepEqual(calls,['ready'])
    await new Promise(resolve => setTimeout(resolve,240))
    f.paint(); f.paint()
    await tick()
    f.api.macRendererReady('1.0.5',2)
    f.paint(); f.paint()
    await tick()
    assert.deepEqual(calls,busy?['ready','ready','get']:['ready'])
    assert.equal(f.api.macTrialPending(), !busy)
    assert.equal(events.filter(e=>e==='event/updateVerified').length,Number(busy))
  }
})

test('native idle refusal resumes the current log subscriber exactly once, never a retired one', async () => {
  for (const leave of [false,true]) {
    const f = await fixture(false,null,true)
    const gate = Promise.withResolvers()
    const events=[]
    f.api.onCoreEvent(e=>events.push(e.method))
    f.update({ connected:true, idle:()=>gate.promise,
      settings:{...f.snapshot().settings,autoLightweight:true,lightweightMode:'UI',lightweightDelaySec:8} })
    await f.api.rpc('logs/setStream',{enabled:true})
    const idle=()=>f.events['lab-idle']({payload:91})
    for (const key of ['coreWritePending','refreshProgress','ruleSetUpdating','profileBatch']) {
      f.update({[key]:true})
      idle()
      await tick()
      assert.equal(f.actions.length,0)
      f.update({[key]:null})
    }
    idle()
    await tick()
    assert.equal(f.actions.length,1)
    const stopped = leave ? f.api.rpc('logs/setStream',{enabled:false}) : undefined
    gate.reject('busy')
    await stopped
    await tick()
    assert.deepEqual(f.streams, [true,!leave])
    assert.deepEqual(events,leave?[]:['event/logResumed'])
  }
})

test('core generations coalesce duplicate connection events and reject late replies', async () => {
  const f = await fixture(false, null, true)
  const gate = Promise.withResolvers()
  const received=[]
  f.api.onCoreEvent(e => received.push([e.method,e.sessionGeneration,e.params.mode]))
  const emit = (method,sessionGeneration,mode) =>
    f.events['lab-core']({payload:{method:'event/'+method,sessionGeneration,params:{mode}}})
  f.update({refetch:()=>gate.promise})
  const pending = f.api.rpc('state/get')
  emit('coreReconnected',3,'background')
  emit('coreReconnected',3,'background')
  emit('coreDisconnected',2,'stdio')
  emit('coreState',2,'stdio')
  gate.resolve({old:true})
  await assert.rejects(pending,/core_disconnected/)
  emit('coreReconnected',4,'stdio')
  assert.deepEqual(received,[['event/coreReconnected',3,'background'],['event/coreReconnected',4,'stdio']])
})

test('probe bursts coalesce while a status change publishes immediately', async () => {
  const f = await fixture(false, null, true)
  const count = f.menus.length
  for (let i = 1; i <= 10; i++) {
    const profiles = f.snapshot().profiles.map(p => ({...p, latencyMs: i}))
    f.update({profiles, probeChanges: new Set([1, 2, 3])})
  }
  await tick()
  assert.equal(f.menus.length, count)
  f.update({status: {...f.snapshot().status, state: 'STOPPED'}})
  await tick()
  assert.equal(f.menus.length, count + 1)
  await new Promise(resolve => setTimeout(resolve, 300))
  assert.equal(f.menus.length, count + 1)
})

test('node menu failure names the action without exposing exception details', async () => {
  const f = await fixture()
  f.update({selectProfile: async () => { throw new Error('private') }})
  await f.click('node/2')
  assert.match(f.toasts.at(-1), /节点|節點|node/i)
  assert.doesNotMatch(f.toasts.at(-1), /private/)
})
