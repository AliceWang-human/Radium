// Offline. Exercise the real renderer, keyboard handler and Zustand actions without Electron.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const vm = require('node:vm')
const ts = require('typescript')

const scripts = new Map()
function desktop(edition = 'release', width = 1120, isRadium = false) {
  const nodes = []
  const keys = []
  const window = { innerWidth: width, addEventListener: (name, fn) => { if (name === 'keydown') keys.push(fn) } }
  const jsx = (tag, props) => {
    const node = { tag, ...props }
    nodes.push(node)
    return node
  }
  const modules = {
    react: {
      useState: value => [value, () => {}], useRef: current => ({ current }),
      useEffect: fn => { if (fn.toString().includes("'keydown'")) fn() }
    },
    'react/jsx-runtime': { jsx, jsxs: jsx },
    zustand: require('zustand'),
    '@/assets/barium.png': 'barium.png',
    '@/assets/barium-lab.png': 'barium-lab.png',
    '@/assets/radium.png': 'radium.png',
    '@/utils/identity': {
      isMacDesktop: edition !== 'win', isMacLab: edition === 'lab', isRadium,
      macEdition: edition === 'win' ? undefined : edition,
      appName: isRadium ? 'Radium' : edition === 'lab' ? 'Barium Lab' : edition === 'win' ? 'HacBox' : 'Barium'
    },
    '@/prism/PrismLayout': { COMPACT_WINDOW_WIDTH: 780, usePrismViewport: () => ({ railCollapsed: window.innerWidth < 780 }) }
  }
  const symbols = new Proxy({}, { get: (_, name) => name })
  function load(file) {
    if (!scripts.has(file)) {
      const source = fs.readFileSync(path.join(__dirname, '../src/renderer/src', file), 'utf8')
      const code = ts.transpile(source, {
        module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true
      }, file)
      scripts.set(file, new vm.Script(code, { filename: file }))
    }
    const exports = {}
    scripts.get(file).runInNewContext({
      exports, window, navigator: { language: 'zh-CN' }, require: id => id === '@shared/rpc-errors' ? require('./test-support/rpc-errors.cjs') : ['./probes', './session', './logFeed', './navigation', './egressCache', './egress', './appInventory', './updates'].includes(id) ? load('store/' + id.slice(2) + '.ts') : modules[id] ?? symbols
    })
    return exports
  }
  modules['@shared/types'] = load('../../shared/types.ts')
  modules['@/i18n/locale'] = load('i18n/locale.ts')
  modules['@/utils/format'] = load('utils/format.ts')
  modules['@/utils/macAccess'] = load('utils/macAccess.ts')
  modules['@/i18n/strings'] = load('i18n/strings.ts')
  const store = load('store/useAppStore.ts').useAppStore
  store.setState({ settings: { language: 'ZH_CN' } })
  modules['@/store/useAppStore'] = { useAppStore: fn => fn(store.getState()) }
  const { Sidebar, BottomNavigation } = load('components/Sidebar.tsx')
  modules['@/components/Sidebar'] = { Sidebar, BottomNavigation }
  const { TitleBar } = load('components/TitleBar.tsx')
  const { default: App, AppWindow } = load('App.tsx')
  App()
  function render() {
    nodes.length = 0
    AppWindow({ stageRef: {}, children: 'page' })
    if (nodes.some(n => n.tag === Sidebar)) Sidebar()
    if (nodes.some(n => n.tag === BottomNavigation)) BottomNavigation()
    TitleBar({ title: '仪表盘', compactWindow: window.innerWidth < 780 })
    const aside = nodes.find(n => n.tag === 'aside')
    const toggle = nodes.find(n => n['aria-controls'] === 'app-sidebar')
    const header = nodes.find(n => n.tag === 'header')
    const nav = nodes.find(n => n.tag === 'nav')
    const arrow = toggle?.children.children.at(-1).d
    return { aside, width: aside?.style.width, toggle, header, arrow, nav }
  }
  function shortcut(repeat = false) {
    assert.ok(keys.length)
    for (const key of keys) key({ key: 'b', metaKey: true, repeat, preventDefault() {} })
    return render()
  }
  return { store, window, nodes, render, shortcut, App, access: modules['@/utils/macAccess'] }
}

test('Radium waits for a snapshot without inventing a failed probe or hiding offline recovery', () => {
  const { store, App } = desktop('release', 1160, true)
  const boot = App()
  assert.equal(boot.role, 'status')
  assert.equal(boot.children, '正在启动 Radium…')
  store.setState({ coreDisconnected: true })
  assert.notEqual(App().role, 'status')
  store.setState({ macStateIssue: 'cannot open data' })
  assert.equal(App().tag, 'main')
  assert.notEqual(App().role, 'status')
  store.setState({ macStateIssue: null, coreDisconnected: false, ready: true })
  assert.notEqual(App().role, 'status')
})

test('Radium distinguishes a pending IP lookup from rate limits, timeouts and real errors', () => {
  const { access } = desktop('release', 1160, true)
  const label = (error, offline = false, changing = false) =>
    access.macEgressLabel(access.macText('ZH_CN'), offline, changing, error, 'retry')
  assert.equal(label(null), '点击检测出口 IP')
  assert.equal(label(null, false, true), '正在读取网络状态…')
  assert.equal(label('mac_egress_timeout', true), '暂无出口 IP')
  assert.match(label('mac_egress_timeout'), /超时/)
  assert.match(label('mac_egress_limited'), /稍后重试/)
  assert.match(label('mac_egress_unavailable'), /暂时无法/)
  assert.equal(label('private provider detail'), 'retry')
})

test('release sidebar follows the active paths and never infers a start mode from saved switches', () => {
  const f = desktop()
  const calls = []
  const status = { state: 'STOPPED', mixedPort: 17891, serverInstanceId: 'A',
    macNetwork: { edition: 'release', systemProxy: true, tun: true }, tunActive: true, systemProxyActive: true }
  f.store.setState({ settings: { language: 'ZH_CN', systemProxyEnabled: true, tunEnabled: true }, status,
    toggleCore: rendered => calls.push(rendered) })
  const button = label => f.nodes.find(n => n.tag === 'button' && n['aria-label'] === label)
  f.render()
  assert.ok(f.nodes.some(n => n.children === '未连接'))
  assert.ok(!f.nodes.some(n => n.children === '系统代理 + TUN'))
  button('点击连接').onClick()
  assert.equal(calls[0].status, status)
  assert.equal(calls[0].macMode, undefined)
  f.store.setState({ macNetworkAction: 'start' })
  f.render()
  assert.equal(button('取消连接').disabled, false)
  button('取消连接').onClick()
  f.store.setState({ macNetworkAction: null, settings: { language: 'ZH_CN' } })
  for (const [systemProxyActive, tunActive, label] of [
    [true, false, '系统代理'], [true, true, '系统代理 + TUN'], [false, true, 'TUN'], [false, false, '127.0.0.1:17891']
  ]) {
    const running = { ...status, state: 'RUNNING', systemProxyActive, tunActive }
    f.store.setState({ status: running })
    f.render()
    assert.ok(f.nodes.some(n => n.children === label), label)
    button('点击断开').onClick()
    assert.equal(calls.at(-1).status, running)
  }
  assert.equal(calls.length, 6)
})

test('Radium native buttons, toggle and header share the 26-point title row in both states', () => {
  const cfg = require('../../rust-desktop/tauri.network.conf.json').app
  const w = cfg.windows[0]
  assert.equal(w.titleBarStyle, 'Overlay')
  assert.equal(w.hiddenTitle, true)
  assert.equal(w.trafficLightPosition.x, 18)
  // Calibrated against the actual macOS 14.6.1 overlay (native button centre at 26 pt).
  assert.equal(w.trafficLightPosition.y, 24)
  const permissions = cfg.security.capabilities[0].permissions
  for (const action of ['start-dragging', 'internal-toggle-maximize']) {
    assert.ok(permissions.includes('core:window:allow-' + action))
  }
  const f = desktop('release', 1120, true)
  for (const width of [206, 0, 206]) {
    const { header, toggle, aside } = f.render()
    const bar = f.nodes.find(n => n.style?.paddingLeft === 'var(--hb-mac-toggle-left)')
    assert.equal(aside.style.width, width)
    assert.match(bar.className, /h-\[52px\]/)
    assert.match(header.className, /h-\[58px\].*pb-\[6px\]/)
    assert.equal(header['data-tauri-drag-region'], 'deep')
    assert.equal(bar['data-tauri-drag-region'], 'deep')
    assert.equal(toggle['data-tauri-drag-region'], 'false')
    assert.equal(header.style.marginLeft, width ? 0 : bar.style.width)
    toggle.onClick()
  }
})

test('Radium uses its own sidebar artwork and complete display name', () => {
  const f = desktop('release', 1120, true)
  f.render()
  assert.equal(f.nodes.find(n => n.tag === 'img').src, 'radium.png')
  assert.equal(f.nodes.find(n => n.tag === 'img').className, 'radium-artwork')
  assert.equal(f.nodes.find(n => n.title === 'Radium').children, 'Radium')
})

for (const edition of ['release', 'lab']) {
  test(edition + ' sidebar has two states, one fixed toggle and no duplicate title bar action', () => {
    const f = desktop(edition)
    const open = f.render()
    assert.equal(open.width, 206)
    assert.equal(f.nodes.find(n => n.tag === 'img').src, edition === 'lab' ? 'barium-lab.png' : 'barium.png')
    const title = edition === 'lab' ? 'Barium Lab' : 'Barium'
    assert.equal(f.nodes.find(n => n.title === title).children, title)
    assert.equal(open.toggle['aria-label'], '收起侧边栏')
    assert.equal(open.toggle['aria-expanded'], true)
    assert.match(open.toggle.className, /hb-no-drag/)
    assert.match(open.header.className, /h-\[58px\].*pb-\[6px\]/)
    open.toggle.onClick()
    const closed = f.render()
    assert.equal(closed.width, 0)
    assert.equal(closed.aside.inert, true)
    assert.equal(closed.toggle['aria-expanded'], false)
    assert.equal(closed.toggle['aria-label'], '展开侧边栏')
    assert.notEqual(open.arrow, closed.arrow)
    const controls = f.nodes.find(n => n.style?.paddingLeft === 'var(--hb-mac-toggle-left)')
    assert.equal(controls.style.width, 'var(--hb-mac-toggle-end)')
    assert.equal(closed.header.style.marginLeft, controls.style.width)
    assert.equal(f.nodes.filter(n => n.glyph === 'Sidebar').length, 0)
    assert.equal(f.nodes.filter(n => n['aria-controls'] === 'app-sidebar').length, 1)
    closed.toggle.onClick()
    assert.equal(f.render().width, 206)
    assert.equal(f.shortcut().width, 0)
    assert.equal(f.shortcut(true).width, 0)
    assert.equal(f.shortcut().width, 206)
    f.store.setState({ sidebarMode: 'collapsed' })
    assert.equal(f.render().width, 0)
    assert.equal(f.shortcut().width, 206)
  })

  test(edition + ' narrow sidebar gives way to four persistent destinations, including on sub-pages', () => {
    const f = desktop(edition, 540)
    const narrow = f.render()
    assert.equal(narrow.aside, undefined)
    assert.equal(narrow.toggle, undefined)
    assert.equal(narrow.header.style.marginLeft, 84)
    assert.match(narrow.nav.className, /hb-bottom-nav/)
    const tabs = narrow.nav.children
    assert.deepEqual(Array.from(tabs, t => t['aria-label']), ['仪表盘','代理节点','订阅配置','工具'])
    assert.equal(tabs[0]['aria-current'], 'page')
    assert.equal(f.shortcut().aside, undefined)
    assert.equal(f.store.getState().sidebarMode, 'auto')
    f.store.getState().openSubPage('settings')
    const child = f.render()
    assert.equal(child.nav.children[3]['aria-current'], 'page')
    assert.equal(child.nav.children[0]['aria-current'], undefined)
    child.nav.children[3].onClick()
    assert.equal(f.store.getState().activeTab, 'tools')
    assert.equal(f.store.getState().subPage, null)
    for (const [index, tab] of ['dashboard', 'proxies', 'profiles', 'tools'].entries()) {
      f.render().nav.children[index].onClick()
      assert.equal(f.store.getState().activeTab, tab)
      assert.equal(f.render().nav.children[index]['aria-current'], 'page')
    }
    f.window.innerWidth = 780
    assert.equal(f.render().width, 206)
    assert.equal(f.shortcut().width, 0)
    f.window.innerWidth = 779
    assert.match(f.shortcut().nav.className, /hb-bottom-nav/)
    f.window.innerWidth = 900
    assert.equal(f.render().width, 0)
    assert.equal(f.shortcut().width, 206)
  })

  test(edition + ' bottom navigation supports directional focus without activating a new page', () => {
    const f = desktop(edition, 540)
    const { nav } = f.render()
    let focused = 0
    const buttons = Array.from(nav.children, (_, i) => ({ focus() { focused = i } }))
    const key = key => nav.onKeyDown({ key, target: buttons[focused],
      currentTarget: { querySelectorAll: () => buttons }, preventDefault() {} })
    key('ArrowLeft')
    assert.equal(focused, 3)
    key('ArrowRight')
    assert.equal(focused, 0)
    key('End')
    assert.equal(focused, 3)
    key('Home')
    assert.equal(focused, 0)
    assert.equal(f.store.getState().activeTab, 'dashboard')
  })
}

test('Windows sidebar keeps its intermediate icon rail and title bar reveal button', () => {
  const f = desktop('win')
  assert.equal(f.render().width, 206)
  assert.equal(f.shortcut().width, 68)
  assert.equal(f.shortcut().width, 0)
  f.nodes.find(n => n.tag === 'PrismTopIconButton' && n.glyph === 'Sidebar').onClick()
  assert.equal(f.render().width, 206)
  f.window.innerWidth = 540
  assert.equal(f.render().width, 68)
})

test('WebKit connected indicators settle after startup and respect reduced motion', () => {
  const html = fs.readFileSync(path.resolve(__dirname, '../../rust-desktop/ui/index.html'), 'utf8')
  assert.match(html, /<html [^>]*data-rust-webview/)
  const rules = html.split('animation-iteration-count: 1;')[0]
  assert.ok(rules.length < html.length)
  for (const name of ['hb-pulse-ring', 'hb-power-comet', 'hb-power-comet-breathe']) {
    assert.ok(rules.includes(':root[data-rust-webview] .' + name))
  }
  assert.match(html, /@media \(prefers-reduced-motion:reduce\)[^}]+animation: none/)
})

test('Radium sidebar keeps live rates and clears stale samples on stop, transition and transport loss', () => {
  const f = desktop('release', 1160, true)
  const status = { state: 'RUNNING', mixedPort: 17891, serverInstanceId: 'A', systemProxyActive: true,
    tunActive: false, macNetwork: { edition: 'release', systemProxy: true, tun: true, perApp: true } }
  const stats = { uplinkRate: 2048, downlinkRate: 3145728 }
  f.store.setState({ status, stats, coreDisconnected: false })
  const read = () => {
    f.render()
    const child = f.nodes.find(n => n.tag?.name === 'SidebarRates')
    if (!child) return []
    const block = child.tag(child)
    return Array.from(block.children, n => {
      const [direction, arrow, visibleValue] = n.children
      assert.equal(n.title, direction.children[0])
      assert.equal(arrow['aria-hidden'], 'true')
      return n.title + ' ' + visibleValue
    })
  }
  assert.deepEqual(read(), ['下载 3.00 MB/s', '上传 2.00 KB/s'])
  f.store.setState({ stats: { ...stats, uplinkRate: 300 } })
  assert.deepEqual(read(), ['下载 3.00 MB/s', '上传 300 B/s'])
  for (const changes of [{ coreDisconnected: true }, { macNetworkAction: 'stop' }, { status: { ...status, state: 'STOPPED' } }]) {
    f.store.setState({ status, coreDisconnected: false, macNetworkAction: null, ...changes })
    assert.deepEqual(read(), ['下载 0 B/s', '上传 0 B/s'])
  }
  f.store.setState({ status, settings: { language: 'EN' }, stats: { uplinkRate: -5, downlinkRate: NaN } })
  assert.deepEqual(read(), ['Download 0 B/s', 'Upload 0 B/s'])
  f.store.setState({ sidebarMode: 'hidden' })
  assert.deepEqual(read(), [])
})

test('Radium keeps the live action in a dismissible tooltip instead of a cached native title', () => {
  const f = desktop('release', 1160, true)
  const status = { state: 'RUNNING', mixedPort: 17891, serverInstanceId: 'A', systemProxyActive: true,
    tunActive: false, macNetwork: { edition: 'release', systemProxy: true, tun: true, perApp: true } }
  for (const [state, action] of [['RUNNING', '点击断开'], ['STOPPED', '点击连接'], ['RUNNING', '点击断开']]) {
    f.store.setState({ status: { ...status, state }, coreDisconnected: false, macNetworkAction: null })
    f.render()
    const button = f.nodes.find(n => n.tag === 'button' && n['aria-label'] === action)
    assert.ok(button)
    assert.equal(button.title, undefined)
    assert.ok(f.nodes.some(n => n.tag === 'PrismTooltip' && n.children === button && n.content === action))
  }
})
