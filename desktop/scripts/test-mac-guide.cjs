// Run with node --test scripts/test-mac-guide.cjs. VM fixtures only, no GUI or live settings.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const vm = require('node:vm')
const ts = require('typescript')

const compiled = new Map()
function load(file, globals) {
  if (!compiled.has(file)) {
    const source = fs.readFileSync(path.join(__dirname, '../src/renderer/src', file), 'utf8')
    const code = ts.transpile(source, {
      module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true
    }, file)
    compiled.set(file, new vm.Script(code, { filename: file }))
  }
  const context = { exports: {}, ...globals }
  compiled.get(file).runInNewContext(context)
  return context.exports
}

// Use the real component event handlers, with a minimal hook store for repeated renders.
function screen(file, name, { mac = true, release = false, isRadium = false, language = 'EN', locale = 'en-US' } = {}) {
  const nodes = []
  const hooks = []
  const portals = []
  const writes = []
  const navigator = { language: locale }
  const localeModule = require("./test-support/locale.cjs")(navigator)
  const state = {
    settings: { language, mixedPort: 19001, bypassLan: true, tailscale: { acceptRoutes: true } },
    status: { state: 'RUNNING', mixedPort: 18000, activeProfileName: 'Fixture profile' },
    profiles: [], tailscaleStatus: {}, guideOpen: true, tunPromptOpen: true, subPage: 'win_bridge',
    stats: {}, updateSettings: async patch => { writes.push(patch); return { ok: true } }
  }
  if (release) {
    state.status.macNetwork = { edition: 'release', tun: true, systemProxy: true }
    state.privilege = { platform: 'darwin', serviceInstalled: false, serviceRunning: false, tunReady: false }
    state.tunPromptTarget = 'tun'
  }
  const useAppStore = Object.assign(select => select(state), { getState: () => state })
  const jsx = (type, props) => {
    if (typeof type === 'function') return type(props)
    nodes.push({ tag: type, ...props })
    return props
  }
  let index
  const react = {
    useState(initial) {
      const i = index++
      if (!(i in hooks)) hooks[i] = typeof initial === 'function' ? initial() : initial
      return [hooks[i], value => { hooks[i] = value }]
    },
    useEffect() {}, useMemo: fn => fn(), useRef: current => ({ current })
  }
  const mocks = {
    react, 'react/jsx-runtime': { jsx, jsxs: jsx },
    'react-dom': { createPortal: props => { portals.push(props) } },
    '@/i18n/locale': localeModule,
    '@/i18n/strings': load('i18n/strings.ts', { navigator, require: () => localeModule }),
    '@/store/useAppStore': { useAppStore },
    '@/utils/identity': { isMacDesktop: mac, isMacLab: mac && !release, isRadium,
      macEdition: release ? 'release' : mac ? 'lab' : undefined,
      appName: isRadium ? 'Radium' : release ? 'Barium' : mac ? 'Barium Lab' : 'HacBox' },
    '@/utils/format': { formatSpeed: () => 'speed' },
    '@/prism/PrismLayout': { usePrismViewport: () => ({ railCollapsed: false }) },
    '@shared/types': load('../../shared/types.ts', {})
  }
  mocks['@/utils/macAccess'] = load('utils/macAccess.ts', { navigator, require: id => mocks[id] })
  const symbols = new Proxy({}, { get: (_, key) => key })
  mocks['@/components/MacNetworkService'] = load('components/MacNetworkService.tsx', {
    require: key => mocks[key] ?? symbols
  })
  if (file === 'App.tsx') {
    mocks['@/pages/ToolsPage'] = load('pages/ToolsPage.tsx', {require: key => mocks[key] ?? symbols})
  }
  const view = load(file, {
    navigator, URL, document: { body: {} }, window: { matchMedia: () => ({ matches: false }) },
    require: key => mocks[key] ?? symbols
  })[name]
  function render() {
    index = nodes.length = portals.length = 0
    view({ settings: state.settings })
    return nodes.flatMap(n => [n.children, n.title, n.text, n.content]).filter(v => typeof v === 'string').join(' ')
  }
  return { state, render, nodes, portals, writes, find: tag => nodes.find(n => n.tag === tag) }
}

test('Mac guide explains per-app addresses and session-only commands before metadata arrives', () => {
  for (const [language, locale, title] of [
    ['ZH_CN', 'en', '为单个应用设置代理'], ['ZH_TW', 'en', '為單一應用程式設定代理'],
    ['EN', 'zh-CN', 'Set up one app'], ['SYSTEM', 'zh-Hant-TW', '為單一應用程式設定代理']
  ]) {
    const text = screen('components/ModeGuideDialog.tsx', 'ModeGuideDialog', { language, locale }).render()
    for (const term of [title, 'HTTP', 'SOCKS5', '127.0.0.1', 'export']) assert.ok(text.includes(term), term)
    assert.doesNotMatch(text, /TUN|system proxy|App Bridge|系[统統]代理|授[权權]/i)
  }
  const win = screen('components/ModeGuideDialog.tsx', 'ModeGuideDialog', { mac: false })
  assert.match(win.render(), /System Proxy.*App Bridge.*TUN Mode/)
})

test('Mac redirects stale bridge routes and suppresses stale privilege prompts', () => {
  for (const mac of [true, false]) {
    const app = screen('App.tsx', 'default', { mac })
    app.render()
    assert.equal(Boolean(app.find('AppProxyPage')), mac)
    assert.equal(Boolean(app.find('WinBridgePage')), !mac)
    assert.equal(Boolean(app.find('PrismDialog')), !mac)
  }
})

test('Mac sidebar only reports a valid running endpoint, in expanded and folded states', () => {
  const sidebar = screen('components/Sidebar.tsx', 'Sidebar')
  for (const mode of ['expanded', 'collapsed']) {
    sidebar.state.sidebarMode = mode
    for (const [state, mixedPort] of [['RUNNING', 18000], ['RUNNING', 0], ['STOPPED', 18000], ['STARTING', 18000], ['STOPPING', 18000]]) {
      sidebar.state.status = { ...sidebar.state.status, state, mixedPort }
      const text = sidebar.render()
      assert.equal(text.includes('127.0.0.1:18000'), state === 'RUNNING' && mixedPort === 18000)
      assert.doesNotMatch(text, /19001|Fixture profile|System Proxy|TUN|speed/)
    }
  }
  sidebar.state.status = { state: 'RUNNING', mixedPort: 65535 }
  sidebar.state.coreDisconnected = true
  sidebar.state.sidebarMode = 'expanded'
  const offline = sidebar.render()
  assert.match(offline, /Core offline/)
  assert.doesNotMatch(offline, /65535/)
  assert.match(screen('components/Sidebar.tsx', 'Sidebar', { mac: false }).render(), /Fixture profile.*System Proxy/)
})

function openController(mac = true) {
  const api = screen('pages/ExternalController.tsx', 'ExternalControllerRows', { mac })
  api.state.settings.externalController = { enabled: true, host: '127.0.0.1', port: 19003, secret: 'fixture-only' }
  api.render()
  api.find('PrismSettingRow').onClick()
  api.render()
  return api
}

test('Mac checks controller bind hosts against canonical IPv4 and IPv6 loopback', () => {
  const api = openController()
  assert.doesNotMatch(api.render(), /0\.0\.0\.0/)
  for (const host of ['0.0.0.0', '::', '[::]', '192.168.1.1', '::ffff:192.168.1.1', '127.0.0.999', '[127.0.0.1]', '127.1', '::1%lo0', 'example.invalid']) {
    api.find('PrismTextField').onChange(host)
    assert.match(api.render(), /loopback/, host)
    api.find('form').onSubmit({ preventDefault() {} })
    assert.equal(api.writes.length, 0)
  }
  for (const [input, normalized] of [['localhost', '127.0.0.1'], ['127.1.2.3', '127.1.2.3'], ['[::1]', '::1'], ['::ffff:127.0.0.2', '127.0.0.2']]) {
    const api = openController()
    api.find('PrismTextField').onChange(input)
    assert.doesNotMatch(api.render(), /loopback/)
    api.nodes.filter(n => n.tag === 'PrismTextField')[1].onChange('19004')
    api.render()
    api.find('form').onSubmit({ preventDefault() {} })
    assert.equal(api.writes.pop().externalController.host, normalized)
  }
  assert.match(openController(false).render(), /0\.0\.0\.0/)
})

test('Mac never reenables a wildcard left in a disabled controller', () => {
  const api = screen('pages/ExternalController.tsx', 'ExternalControllerRows')
  api.state.settings.externalController = { enabled: false, host: '0.0.0.0', port: 19003, secret: 'fixture-only' }
  api.render()
  api.find('PrismSwitchRow').onChange(true)
  assert.equal(api.writes[0].externalController.host, '127.0.0.1')
})

test('Mac Tailscale guidance and draft marker stay local, with no secret in the marker', () => {
  const page = screen('pages/TailscalePage.tsx', 'TailscalePage')
  page.render()
  page.find('PrismSegmentedControl').onChange('settings')
  assert.match(page.render(), /local proxy/)
  assert.doesNotMatch(page.render(), /\bTUN\b/)
  assert.equal(page.portals.length, 0)
  page.nodes.find(n => n.type === 'password').onChange('test-only-draft')
  page.render()
  assert.equal(page.portals.length, 1)
  assert.deepEqual({ ...page.portals[0] }, { hidden: true, 'data-lightweight-draft': '' })
  page.nodes.find(n => n.type === 'password').onChange('')
  page.render()
  assert.equal(page.portals.length, 0)
})

test('Mac release onboarding and guide do not inherit Windows instructions or the Lab identity', () => {
  for (const language of ['ZH_CN', 'ZH_TW', 'EN']) {
    for (const [file, name] of [['OnboardingDialog', 'OnboardingDialog'], ['ModeGuideDialog', 'ModeGuideDialog']]) {
      const f = screen('components/' + file + '.tsx', name, { release: true, language })
      const text = f.render()
      assert.match(text, /TUN/)
      assert.match(text, /系[统統]代理|System Proxy/)
      assert.doesNotMatch(text, /只能选一种|只能選一種|Choose either|both switches off|只保存选择|keeps the local port open/)
      if (file === 'ModeGuideDialog') assert.match(text, /关闭 TUN 会保留系统代理|關閉 TUN 會保留系統代理|Turning off TUN leaves System Proxy on/)
      assert.doesNotMatch(text, /Windows|Barium Lab|UAC|App Bridge|透明代理|HacBox/)
      f.state.status.macNetwork.edition = 'lab'
      assert.doesNotMatch(f.render(), /TUN|系[统統]代理|System Proxy/)
    }
  }
})

test('Radium guide and network access use the current product name in every locale', () => {
  for (const language of ['ZH_CN', 'ZH_TW', 'EN']) {
    const options = { release: true, isRadium: true, language }
    const text = screen('components/ModeGuideDialog.tsx', 'ModeGuideDialog', options).render()
    assert.match(text, /Radium/)
    assert.doesNotMatch(text, /Barium|Network Lab/)
    const f = screen('components/MacNetworkService.tsx', 'MacNetworkService', options)
    f.render()
    assert.match(f.find('PrismSettingRow').subtitle, /Radium/)
  }
})

test('Mac release mode prompts separate explicit installation from a status check and never switch modes', () => {
  for (const mode of ['tun', 'systemProxy']) {
    const f = screen('App.tsx', 'default', { release: true })
    const calls = []
    f.state.status.macNetwork = { edition: 'release', [mode]: true }
    f.state.tunPromptTarget = mode
    f.state.installPrivilege = () => assert.fail('unexpected Windows installation')
    f.state.manageMacService = action => calls.push(action)
    const text = f.render()
    assert.match(text, /Network permissions/)
    assert.match(text, /macOS administrator prompt/)
    assert.match(text, /starts on demand and exits after restoring network settings/)
    assert.match(text, /After approval, press Connect or use the switch again/)
    assert.match(text, mode === 'tun' ? /TUN/ : /System Proxy/)
    f.state.status.macNetwork = { edition: 'release', tun: true, systemProxy: true }
    assert.match(f.render(), mode === 'tun' ? /System Proxy \+ TUN/ : /use System Proxy\./)
    assert.ok(f.find('AppProxyPage'))
    assert.equal(f.find('PrismDialog').closeLabel, 'Close')
    assert.equal(f.nodes.some(n => n.type === 'password'), false)
    assert.deepEqual(calls, [])
    f.nodes.find(node => node.children === 'Check again').onClick()
    assert.deepEqual(calls, ['check'])
    f.nodes.find(node => node.children === 'Grant access').onClick()
    assert.deepEqual(calls, ['check', 'install'])
    f.state.macServiceAction = 'install'
    f.render()
    assert.equal(f.nodes.find(node => node.children === 'Authorizing…').disabled, true)
    assert.equal(f.nodes.find(node => node.children === 'Check again').disabled, true)
    assert.equal(f.writes.length, 0)
    f.state.coreDisconnected = true
    f.render()
    assert.equal(f.find('PrismDialog'), undefined)
  }
})

test('old and unverified helpers require explicit reauthorization without claiming to run', () => {
  const f = screen('components/MacNetworkService.tsx', 'MacNetworkService', { release: true })
  const actions = []
  f.state.manageMacService = action => actions.push(action)
  Object.assign(f.state.privilege, { serviceInstalled: true, message: 'mac_network_update_required' })
  const row = f.render()
  assert.match(row, /Update required/)
  assert.match(row, /Reauthorize/)
  assert.doesNotMatch(row, /Not running|Revoke access|mac_network_/)
  assert.equal(f.find('PrismSettingRow').subtitle, undefined)
  assert.deepEqual(actions, [])
  f.nodes.find(n => n.children === 'Reauthorize').onClick()
  assert.deepEqual(actions, ['install'])
})

test('Mac release sidebar shows the actual mode, including the local fallback', () => {
  const f = screen('components/Sidebar.tsx', 'Sidebar', { release: true })
  f.state.settings.tunEnabled = true
  assert.match(f.render(), /127\.0\.0\.1:18000/)
  f.state.status.tunActive = true
  assert.match(f.render(), /TUN/)
  f.state.status.tunActive = false
  f.state.status.systemProxyActive = true
  assert.match(f.render(), /System Proxy/)
  f.state.status.state = 'STOPPED'
  assert.doesNotMatch(f.render(), /TUN|System Proxy/)
})

test('a running helper with pending recovery offers only a status check', () => {
  const f = screen('App.tsx', 'default', { release: true })
  f.state.privilege = {
    platform: 'darwin', serviceInstalled: true, serviceRunning: true,
    tunReady: false, message: 'mac_network_recovery_pending'
  }
  const text = f.render()
  assert.match(text, /Recovery pending/)
  assert.match(text, /Check again/)
  assert.doesNotMatch(text, /install|mac_network_/i)
})

test('Mac sidebar offers stop and restore without claiming an active system proxy during recovery', () => {
  const f = screen('components/Sidebar.tsx', 'Sidebar', { release: true })
  f.state.settings.systemProxyEnabled = true
  Object.assign(f.state.status, { systemProxyActive: true, proxyRecoveryPending: true })
  for (const sidebarMode of ['expanded', 'collapsed']) {
    f.state.sidebarMode = sidebarMode
    for (const [state, retry] of [['RUNNING', 'Retry stop'], ['STOPPED', 'Retry restore']]) {
      f.state.status.state = state
      f.state.macNetworkAction = null
      assert.match(f.render(), /Proxy recovery pending/)
      const button = () => f.nodes.find(n => n['aria-label'] === retry)
      assert.equal(button().disabled, false)
      f.state.macNetworkAction = 'stop'
      f.render()
      assert.equal(button().disabled, true)
    }
  }
})

test('Mac sidebar exposes Cancel during startup and disables further clicks while stopping', () => {
  for (const release of [true, false]) {
    const f = screen('components/Sidebar.tsx', 'Sidebar', { release })
    const calls = []
    f.state.toggleCore = rendered => calls.push(rendered)
    for (const sidebarMode of ['expanded', 'collapsed']) {
      f.state.sidebarMode = sidebarMode
      f.state.macCommandId = 7
      f.state.status.state = 'STARTING'
      f.state.macNetworkAction = 'start'
      f.render()
      const cancel = f.nodes.find(n => n['aria-label'] === 'Cancel connection')
      assert.equal(cancel.disabled, false)
      cancel.onClick()
      assert.equal(calls.at(-1).macCommandId, 7)
      f.state.macNetworkAction = 'stop'
      f.render()
      assert.equal(f.nodes.some(n => n['aria-label'] === 'Cancel connection'), false)
      assert.ok(f.nodes.some(n => n.tag === 'button' && n.disabled === true))
    }
  }
})

test('Mac release permission row requires explicit confirmation and cannot revoke during use', () => {
  const f = screen('components/MacNetworkService.tsx', 'MacNetworkService', { release: true, language: 'ZH_CN' })
  const actions = []
  f.state.manageMacService = action => actions.push(action)
  Object.assign(f.state.privilege, { serviceInstalled: true, serviceRunning: true, tunReady: true })
  const revoke = () => f.nodes.find(n => n.children === '撤销权限')
  f.render()
  assert.equal(revoke().disabled, true)
  f.state.status.state = 'STOPPED'
  f.state.status.serverInstanceId = 'A'
  f.render()
  assert.equal(revoke().disabled, true)
  assert.equal(f.find('PrismSettingRow').subtitle, '网络辅助程序运行中')
  f.state.privilege.serviceRunning = false
  assert.match(f.render(), /已授权/)
  assert.equal(f.find('PrismSettingRow').title, '系统网络权限')
  assert.equal(f.find('PrismSettingRow').subtitle, '辅助程序按需启动')
  assert.ok(f.find('PrismSettingRow').trailing)
  assert.equal(revoke().disabled, false)
  revoke().onClick()
  f.render()
  f.find('PrismConfirmDialog').onClose()
  f.render()
  assert.deepEqual(actions, [])
  assert.equal(f.find('PrismConfirmDialog'), undefined)
  revoke().onClick()
  f.state.status.serverInstanceId = 'B'
  f.render()
  assert.equal(f.find('PrismConfirmDialog'), undefined)
  revoke().onClick()
  f.render()
  f.find('PrismConfirmDialog').onConfirm()
  assert.deepEqual(actions, ['revoke'])
  f.state.status.proxyRecoveryPending = true
  f.render()
  assert.equal(revoke(), undefined)
  assert.ok(f.nodes.some(n => n.children === '重新检查'))
})
