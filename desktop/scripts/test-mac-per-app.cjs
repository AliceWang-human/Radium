// Renderer-only fixtures. No system processes, user files or network settings are inspected.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const { setImmediate: flush } = require('node:timers/promises')
const vm = require('node:vm')
const ts = require('typescript')

const compiled = new Map()
const release = { edition: 'release', systemProxy: true, tun: true, perApp: true }
const bundle = '/Applications/Test Editor.app'
const app = { id: bundle, execPath: bundle + '/Contents/MacOS/Editor', name: 'Editor', installDir: bundle, platform: 'darwin' }
const proc = { pid: 42, dir: bundle, execPath: bundle + '/Contents/Helper.app/Contents/MacOS/Helper', name: 'Helper' }

function screen(edition = 'release', network = release) {
  let cursor, slots, nodes
  const calls = []
  const writes = []
  const state = {
    status: { state: 'RUNNING', macNetwork: network, tunActive: false },
    privilege: { platform: 'darwin', tunReady: false },
    settings: { mixedPort: 17891, language: 'ZH_CN', perAppEnabled: false, perAppBypassMode: true,
      perAppEntries: [], tunAppBundles: [], systemProxyEnabled: true, tunEnabled: false },
    rules: [], groups: [], policyGroups: [], profiles: [], stats: {}, toolsDetail: 'app_proxy',
    testingProfileIds: {}, testingGroupTags: {}, routingProfiles: [],
    installedApps: [app], runningProcesses: [proc], syncingBundleIds: {},
    appBundles: [{ category: 'dev_tools', name: 'Editor', id: 'editor', supportsSync: true }],
    connections: [{ id: 1, process: proc.execPath, processName: proc.name, outbound: 'proxy' }],
    async loadInstalledApps() { calls.push('apps') }, async loadAppBundles() { calls.push('bundles') },
    async loadRunningProcesses() { calls.push('processes') },
    async updateSettings(patch, reload) {
      writes.push([structuredClone(patch), reload])
      state.settings = { ...state.settings, ...patch }
      return { ok: true }
    },
    setToolsDetail: key => { state.toolsDetail = key }, openSubPage: page => { state.page = page },
    toast: (_, kind) => calls.push(kind)
  }
  const useAppStore = Object.assign(fn => fn(state), { getState: () => state })
  const jsx = (tag, props) => { nodes.push({ tag, ...props }); return props }
  const mocks = {
    '@/store/useAppStore': { useAppStore, resolveActiveGroupId: () => 1 }, '@/utils/visibility': { pollWhileVisible() {} },
    '@/utils/identity': { macEdition: edition, isMacDesktop: true },
    '@/components/LocalDeveloperTools': { developerToolsTitle: () => '开发工具', LocalDeveloperTools: 'Developer' },
    '@/utils/format': { formatBytes: String, protocolShortTag: String },
    'react/jsx-runtime': { jsx, jsxs: jsx },
    react: {
      useMemo: fn => fn(),
      useCallback: fn => fn,
      useRef(init) { const i = cursor++; return slots[i] ||= { current: init } },
      useEffect(fn) { const i = cursor++; if (!slots[i]) { slots[i] = true; fn() } },
      useState(init) {
        const i = cursor++
        if (!(i in slots)) slots[i] = typeof init === 'function' ? init() : init
        return [slots[i], value => { slots[i] = typeof value === 'function' ? value(slots[i]) : value }]
      }
    }
  }
  const symbols = new Proxy({}, { get: (_, key) => key })
  const viewport = { stageTier: 'large', railCollapsed: false }
  mocks['@/prism/PrismLayout'] = { ...symbols, PrismPageShell: 'PrismPageShell', PrismSplitWorkspace: 'PrismSplitWorkspace',
    usePrismDetailDraft: active => { viewport.draftHeld = active }, PrismToolbar: 'PrismToolbar', PrismFluidGrid: 'PrismFluidGrid', usePrismViewport: () => viewport }
  mocks.react.useLayoutEffect = fn => fn()
  const globals = { window: { hacbox: {} }, navigator: { language: 'en' }, require: k => k==='@shared/rpc-errors' ? require('./test-support/rpc-errors.cjs') : ['./probes', './session', './logFeed', './navigation', './egressCache', './egress', './appInventory', './updates'].includes(k) ? load('renderer/src/store/' + k.slice(2) + '.ts') : mocks[k] || symbols }
  function load(file) {
    if (!compiled.has(file)) {
      const code = fs.readFileSync(path.join(__dirname, '../src', file), 'utf8')
      compiled.set(file, new vm.Script(ts.transpile(code, {
        module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true
      }, file), { filename: file }))
    }
    const exports = {}
    compiled.get(file).runInNewContext({ ...globals, exports })
    return exports
  }
  mocks['@shared/operations'] = load('shared/operations.ts')
  mocks['@shared/types'] = load('shared/types.ts')
  mocks['@/i18n/locale'] = load('renderer/src/i18n/locale.ts')
  mocks['@/utils/macAccess'] = load('renderer/src/utils/macAccess.ts')
  mocks['@/utils/probeTiming'] = load('renderer/src/utils/probeTiming.ts')
  mocks['@/i18n/strings'] = load('renderer/src/i18n/strings.ts')
  let current
  function render(name = current, props = { scope: 'tun', embedded: true }) {
    if (name !== current) { current = name; slots = [] }
    cursor = 0
    nodes = []
    if (name === 'ProxiesPage') {
      mocks['@/components/PolicyGroupsPanel'] ||= {
        ...load('renderer/src/components/PolicyGroupsPanel.tsx'),
        PolicyGroupsPanel: 'PolicyGroupsPanel', PolicyGroupEditorDialog: 'PolicyGroupEditorDialog'
      }
    }
    const folder = ['PerAppScopeView', 'ChainEditorDialog'].includes(name) ? 'components' : 'pages'
    load('renderer/src/' + folder + '/' + name + '.tsx')[name](props)
    return nodes
  }
  const find = tag => nodes.find(n => n.tag === tag)
  const byTab = value => nodes.find(n => n.tag === 'PrismSegmentedControl' && n.options.some(o => o.value === value))
  const rows = split => {
    render('ToolsPage')
    find('PrismSplitWorkspace').master(split)
    return nodes.filter(n => n.tag === 'PrismSettingRow')
  }
  return { render, rows, state, viewport, globals, load, mocks, find, byTab, calls, writes }
}

test('Tools exposes per-app and Developer Tools separately in both layouts only with a capable release core', () => {
  for (const [edition, network, offline, supported] of [
    ['release', release, false, true], ['release', { ...release, perApp: undefined }, false, false],
    ['release', { ...release, tun: false }, false, false], ['release', release, true, false],
    ['release', { ...release, edition: 'lab' }, false, false], ['lab', release, false, false],
    ['unavailable', release, false, false]
  ]) {
    const f = screen(edition, network)
    f.state.coreDisconnected = offline
    for (const split of [true, false]) {
      const rows = f.rows(split)
      const developer = rows.find(r => r.title === '开发工具')
      assert.equal(developer.valueText, undefined)
      if (!offline) assert.match(developer.subtitle, /127\.0\.0\.1:17891/)
      developer.onClick()
      assert.equal(f.state.toolsDetail, 'developer_tools')
      if (!split) assert.equal(f.state.page, 'developer_tools')
      const perApp = rows.find(r => r.title === 'TUN 分应用')
      assert.equal(Boolean(perApp), supported)
      if (supported) {
        perApp.onClick()
        assert.equal(f.state.toolsDetail, 'app_proxy')
        if (!split) assert.equal(f.state.page, 'app_proxy')
      }
    }
    const route = f.render('AppProxyPage')
    assert.ok(!route.some(row => row.tag === 'Developer'))
    if (supported) assert.equal(route.find(r => r.tag === 'PerAppScopeView').scope, 'tun')
    else assert.ok(route.some(r => r.role === 'status'))
    assert.deepEqual(f.calls, [])
  }
})

test('Editing TUN lists neither grants permission nor enables a network mode or writes developer settings', async () => {
  const f = screen()
  const controls = f.render('PerAppScopeView')
  await flush()
  assert.deepEqual(f.calls, ['apps', 'bundles'])
  assert.doesNotMatch(JSON.stringify(controls), /同步配置|授权服务|安装服务/)
  f.byTab('installed').onChange('installed')
  f.render().find(n => n.tag === 'div' && n.onClick).onClick()
  const entry = f.writes[0][0].perAppEntries[0]
  assert.deepEqual(f.writes[0], [{ perAppEntries: [entry] }, false])
  assert.equal(entry.matchMode, 'bundle_prefix')
  assert.equal(entry.pattern, bundle)
  assert.equal(entry.enabled, true)
  f.byTab('running').onChange('running')
  assert.equal(f.calls.at(-1), 'processes')
  const running = f.render()
  assert.equal(f.find('PrismCheckbox').checked, true)
  running.find(n => n.tag === 'div' && n.onClick).onClick()
  assert.deepEqual(f.writes.at(-1), [{ perAppEntries: [] }, false])
  f.find('PrismSwitch').onChange(true)
  assert.deepEqual(f.writes.at(-1), [{ perAppEnabled: true }, false])
  f.byTab('allowlist').onChange('allowlist')
  assert.deepEqual(f.writes.at(-1), [{ perAppBypassMode: false }, false])
  assert.equal(f.state.settings.tunEnabled, false)
  assert.equal(f.state.settings.systemProxyEnabled, true)
  assert.match(JSON.stringify(f.render()), /编辑名单不会开启 TUN/)
  f.state.macNetworkAction = 'stop'
  f.render()
  assert.equal(f.find('PrismSwitch').disabled, true)
})

test('Only TUN with per-app enabled reloads a running tunnel on list edits', () => {
  const f = screen()
  Object.assign(f.state.settings, { tunEnabled: true, systemProxyEnabled: false, perAppEnabled: true })
  f.state.status.tunActive = true
  f.render('PerAppScopeView')
  f.byTab('running').onChange('running')
  f.render().find(n => n.tag === 'div' && n.onClick).onClick()
  const entry = f.writes[0][0].perAppEntries[0]
  assert.equal(entry.pattern, bundle)
  assert.equal(f.writes[0][1], true)
  f.byTab('selected').onChange('selected')
  const toggle = f.render().find(n => n.tag === 'PrismSwitch' && n.label === proc.name)
  toggle.onChange(false)
  assert.equal(f.writes.at(-1)[0].perAppEntries[0].enabled, false)
})

test('Mac connection shortcut adds the outer application once without turning on TUN or restarting a local session', async () => {
  for (const edition of ['release', 'lab']) {
    const f = screen(edition)
    const shortcut = () => f.render('ConnectionsPage').find(n => n.tag === 'button' && JSON.stringify(n.children).includes('加入 TUN 分应用'))
    const button = shortcut()
    assert.equal(Boolean(button), edition === 'release')
    if (!button) continue
    button.onClick()
    await flush()
    const entry = f.writes[0][0].perAppEntries[0]
    assert.equal(entry.pattern, bundle)
    assert.deepEqual(f.writes[0], [{ perAppEntries: [entry] }, false])
    shortcut().onClick()
    assert.equal(f.writes.length, 1)
    assert.equal(f.calls.at(-1), 'info')
  }
})

test('Store rejects unsupported, disconnected and overlapping list writes, and never enables TUN or per-app implicitly', async () => {
  for (const [edition, network, allowed] of [['release', release, true], ['lab', release, false], ['release', { ...release, perApp: false }, false]]) {
    const f = screen(edition, network)
    const sent = []
    const snapshot = { settings: f.state.settings, status: f.state.status, snapshotRevision: 1 }
    let complete
    f.globals.setTimeout = () => 0
    f.globals.window.hacbox = {
      getMeta: async () => ({}), updateGetState: async () => null, onCoreEvent() {}, onUpdateStateChange() {},
      async rpc(method, params) {
        if (method === 'state/get') return snapshot
        assert.equal(method, 'settings/update')
        sent.push(structuredClone(params))
        return new Promise(resolve => { complete = resolve })
      }
    }
    f.mocks.zustand = require('zustand')
    const { useAppStore: store } = f.load('renderer/src/store/useAppStore.ts')
    const get = store.getState
    store.setState({ inspectEgressIp: async () => {} })
    await get().bootstrap()
    const pending = get().toggleAppBundle('tun', 'editor')
    if (!allowed) { await pending; assert.equal(sent.length, 0); continue }
    assert.deepEqual(sent[0].fields, ['tunAppBundles'])
    assert.deepEqual(sent[0].settings.tunAppBundles, ['editor'])
    assert.equal(sent[0].reloadIfRunning, false)
    assert.equal(get().macNetworkAction, 'mode')
    assert.equal((await get().updateSettings({ perAppEnabled: true })).ok, false)
    assert.equal(sent.length, 1)
    complete({ ...snapshot, snapshotRevision: 2, settings: sent[0].settings })
    await pending
    assert.equal(get().macNetworkAction, null)
    assert.equal(get().settings.tunEnabled, false)
    assert.equal(get().settings.perAppEnabled, false)
  }
})

test('the Mac app picker moves its actions out of the title bar in narrow windows', () => {
  const f = screen()
  for (const stageTier of ['narrow', 'medium', 'large', 'xlarge']) {
    f.viewport.stageTier = stageTier
    f.render('PerAppScopeView')
    const shell = f.find('PrismPageShell')
    assert.equal(!!shell.actions, ['large', 'xlarge'].includes(stageTier))
    assert.notEqual(!!shell.toolbar, !!shell.actions)
    assert.equal((shell.actions || shell.toolbar).children.length, 3)
  }
})

const editorRule = {
  id: 'bundle_prefix:' + bundle.toLowerCase(), pattern: bundle, matchMode: 'bundle_prefix',
  name: app.name, execPath: app.execPath, enabled: true
}

test('Mac changes derive each matcher from the original executable, including nested helpers', () => {
  for (const execPath of [app.execPath, proc.execPath, bundle]) {
    const f = screen()
    f.state.settings.perAppEntries = [{ ...editorRule, execPath }]
    f.render('PerAppScopeView')
    f.byTab('selected').onChange('selected')
    const file = execPath === bundle ? app.execPath : execPath
    for (const [mode, pattern] of [
      ['process_name', path.basename(file)], ['bundle_prefix', bundle],
      ['dir_prefix', path.dirname(file)], ['exact_path', file]
    ]) {
      f.render().find(n => n.tag === 'PrismSelect' && n.align === 'right').onChange(mode)
      const [rule] = f.state.settings.perAppEntries
      assert.equal(rule.pattern, pattern)
      assert.equal(rule.matchMode, mode)
      assert.equal(rule.id, mode + ':' + pattern.toLowerCase())
      assert.equal(rule.execPath, file)
    }
  }
})

test('Mac mode changes cannot duplicate rules or turn a bare process name into an application path', () => {
  const f = screen()
  const name = { ...editorRule, matchMode: 'process_name', id: 'process_name:editor', execPath: 'Editor', pattern: 'Editor' }
  f.state.settings.perAppEntries = [editorRule, name]
  f.render('PerAppScopeView')
  f.byTab('selected').onChange('selected')
  const controls = f.render().filter(n => n.tag === 'PrismSelect' && n.align === 'right')
  controls[0].onChange('process_name')
  controls[1].onChange('bundle_prefix')
  assert.equal(f.writes.length, 0)
})

test('disabled entries stay out of Mac selected filters and can be re-enabled from the picker or active connections', async () => {
  for (const target of ['shortcut', 'picker']) {
    const f = screen()
    f.state.settings.perAppEntries = [{ ...editorRule, enabled: false }]
    f.render('PerAppScopeView')
    f.byTab('installed').onChange('installed')
    f.render().find(n => n.tag === 'button' && n.className?.includes('h-[36px]')).onClick()
    for (const tab of ['installed', 'running']) {
      f.byTab(tab).onChange(tab)
      assert.ok(!f.render().some(n => n.tag === 'PrismCheckbox'))
    }
    if (target === 'shortcut') {
      f.render('ConnectionsPage').find(n => n.tag === 'button' && JSON.stringify(n.children).includes('加入 TUN 分应用')).onClick()
    } else {
      f.globals.window.hacbox.pickPath = async () => bundle
      f.render().find(n => n.tag === 'PrismPillButton' && n.glyph === 'Code').onClick()
    }
    await flush()
    assert.deepEqual(f.writes, [[{ perAppEntries: [editorRule] }, false]])
  }
})

async function storeFixture(edition = 'release') {
  const f = screen(edition, { ...release, edition })
  const snapshot = { settings: f.state.settings, status: f.state.status, snapshotRevision: 1 }
  const api = {
    getMeta: async () => ({}), updateGetState: async () => null,
    onCoreEvent(fn) { api.emit = (method, params) => fn({ method: 'event/' + method, params }) },
    onUpdateStateChange() {},
    async rpc(method, params) {
      if (method === 'state/get') return snapshot
      if (method === 'egress/inspect') return { ip: '192.0.2.1', isDirect: false }
      return api.reply(method, params)
    }
  }
  f.globals.setTimeout = f.globals.window.setTimeout = () => 1
  f.globals.window.clearTimeout = () => {}
  f.globals.window.hacbox = api
  f.mocks.zustand = require('zustand')
  const { useAppStore: store } = f.load('renderer/src/store/useAppStore.ts')
  const get = store.getState
  await get().bootstrap()
  await flush()
  return { f, store, get, api, snapshot }
}

test('invalid Mac rule stays editable after a Go validation failure with a localized error', async () => {
  const { f, get, api } = await storeFixture()
  api.reply = () => { throw Error('mac_per_app_invalid_match: private details') }
  f.state.updateSettings = get().updateSettings
  f.render('PerAppScopeView').find(n => n.tag === 'PrismPillButton' && n.glyph === 'Add').onClick()
  f.render()
  f.find('PrismSelect').onChange('regex')
  f.render().find(n => n.tag === 'PrismTextField' && n.mono).onChange('(?=bad)')
  f.render()
  await f.find('form').onSubmit({ preventDefault() {} })
  await flush()
  f.render()
  assert.equal(f.find('PrismDialog').open, true)
  assert.equal(f.render().find(n => n.tag === 'PrismTextField' && n.mono).value, '(?=bad)')
  assert.equal(get().settings.perAppEntries.length, 0)
  assert.match(get().toasts.at(-1).message, /分应用/)
  assert.match(f.render().find(n => n.role === 'alert').children, /分应用/)
  assert.doesNotMatch(get().toasts.at(-1).message, /private/)
})

test('failed node save keeps the editor open, prevents duplicate submissions and permits retry', async () => {
  const { f, get, api, snapshot } = await storeFixture()
  let complete, requests = 0
  api.reply = () => { requests++; return new Promise((resolve, reject) => { complete = { resolve, reject } }) }
  f.state.saveProfile = get().saveProfile
  f.render('ProxiesPage').find(n => n.glyph === 'Add').onClick()
  const editor = () => f.render().find(n => n.tag?.name === 'NodeEditorForm')
  const edit = editor()
  const first = edit.onSave(edit.profile)
  const second = edit.onSave(edit.profile)
  complete.reject(Error('mac_state_write_failed'))
  await flush()
  assert.equal(requests, 1)
  await Promise.all([first, second])
  assert.ok(editor())
  assert.match(f.render().find(n => n.role === 'alert').children, /保存节点失败/)
  const retry = editor().onSave(edit.profile)
  complete.resolve({ state: snapshot })
  await retry
  assert.equal(editor(), undefined)
})

test('chain save keeps the entered hops on failure and rejects repeated save and close clicks while pending', async () => {
  const f = screen()
  let saves = 0, closed = 0, complete
  const props = {
    open: true, initial: { name: 'Example', config: { chainHops: ['entry', 'exit'] } },
    allProfiles: [], policyGroups: [], subscriptionGroups: [], groupId: 1, isEnglish: true,
    onClose: () => { closed++ },
    onSave(payload) {
      assert.deepEqual(Array.from(payload.config.chainHops), ['entry', 'exit'])
      saves++
      return new Promise(resolve => { complete = resolve })
    }
  }
  const submit = () => f.render('ChainEditorDialog', props).find(n => n.children === 'Save').onClick()
  submit()
  submit()
  f.find('PrismDialog').onClose()
  assert.equal(saves, 1)
  assert.equal(closed, 0)
  complete(false)
  await flush()
  assert.equal(closed, 0)
  submit()
  complete(true)
  await flush()
  assert.equal(closed, 1)
})

test('a Mac stop never schedules a direct exit check, even after a forced refresh on wake', async () => {
  for (const edition of ['release', 'lab']) {
    const { api, get, snapshot } = await storeFixture(edition)
    const calls = []
    api.rpc = async method => {
      calls.push(method)
      if (method === 'core/stop') return { ...snapshot, status: { state: 'STOPPED' }, snapshotRevision: 2 }
      return { ip: '192.0.2.3', isDirect: true }
    }
    await get().toggleCore()
    await get().inspectEgressIp({ force: true })
    await get().inspectEgressIp()
    assert.deepEqual(calls, ['core/stop'])
    assert.equal(get().egressIp, null)
    await get().inspectEgressIp({ force: true, manual: true })
    assert.deepEqual(calls, ['core/stop', 'egress/inspect'])
    assert.equal(get().egressIp.ip, '192.0.2.3')
  }
})

test('losing transport invalidates live totals, delayed egress and connection replies in both Mac editions', async () => {
  for (const edition of ['release', 'lab']) {
    const { get, api, store, snapshot } = await storeFixture(edition)
    let list, ip
    api.rpc = method => new Promise(resolve => {
      if (method === 'connections/list') list = resolve
      if (method === 'egress/inspect') ip = resolve
    })
    store.setState({ connections: [{ id: 'old' }], stats: { activeConnections: 3 } })
    const requests = [get().refreshConnections(), get().inspectEgressIp({ force: true })]
    api.emit('coreDisconnected')
    api.emit('stateSync', snapshot)
    api.emit('stats', { activeConnections: 5 })
    list([{ id: 'stale' }])
    ip({ ip: '192.0.2.2', isDirect: false })
    await Promise.all(requests)
    assert.equal(get().stats.activeConnections, 0)
    assert.equal(get().connections.length, 0)
    assert.equal(get().egressIp, null)
    assert.equal(get().egressLoading, false)
    assert.equal(get().coreDisconnected, true)
    api.rpc = async method => method === 'state/get' ? snapshot : { ip: '192.0.2.3', isDirect: false }
    api.emit('coreReconnected')
    await flush()
    assert.equal(get().coreDisconnected, false)
    assert.equal(get().egressIp?.ip, '192.0.2.3')
  }
})

test('a stopped snapshot invalidates pending list replies without a separate status event', async () => {
  const { store, get, api, snapshot } = await storeFixture()
  let list
  api.reply = () => new Promise(resolve => { list = resolve })
  store.setState({ stats: { activeConnections: 2 } })
  const request = get().refreshConnections()
  get().applySnapshot({ ...snapshot, snapshotRevision: 2, status: { ...snapshot.status, state: 'STOPPED' } })
  list([{ id: 'stale' }])
  await request
  assert.equal(get().connections.length, 0)
  assert.equal(get().stats.activeConnections, 0)
})

test('connection close failures are visible, refresh the list and do not discard live entries', async () => {
  const { get, api } = await storeFixture()
  const rows = [{ id: 'existing' }]
  api.reply = method => {
    if (method === 'connections/list') return rows
    if (method === 'connections/close') return { closed: false }
    throw Error('private diagnostics')
  }
  await get().refreshConnections()
  await get().closeConnection(rows[0].id)
  await get().closeAllConnections()
  await flush()
  assert.equal(get().toasts.length, 2)
  assert.equal(get().connections.length, 1)
  assert.doesNotMatch(JSON.stringify(get().toasts), /private/)
})

test('routing editor keeps final-only subscriptions scoped and preserves imported process conditions on save', async () => {
  const f = screen()
  f.globals.structuredClone = structuredClone
  Object.assign(f.state.settings, { policyGroupsEnabled: true, selectedGroupId: 8 })
  f.state.groups = [{ id: 8, importMode: 'FULL_CONFIG', defaultOutbound: 'block' }]
  f.state.rules = [{ id: 1, name: 'Global', enabled: true, outbound: 'direct', domains: 'global.example' }]
  f.state.ruleSetEntries = []
  f.state.loadRuleSets = () => {}
  const saved = []
  const originals = []
  f.state.saveRule = async (rule, base) => {
    saved.push(structuredClone(rule))
    originals.push(base)
    return true
  }
  const page = f.render('RoutingPage')
  assert.equal(page.some(n => n.glyph === 'Reset' || n.children === 'Global'), false)
  page.find(n => n.glyph === 'Add').onClick()
  f.render()
  await f.find('form').onSubmit({ preventDefault() {} })
  assert.equal(saved[0].originGroupId, 8)

  const scoped = {
    ...saved[0], id: 2, name: 'Editor', domains: 'docs.example', network: 'tcp,udp',
    processPaths: app.execPath, invert: true, outbound: 'block', rejectMethod: 'drop', allowDrop: true
  }
  f.state.rules.push(scoped)
  f.render().find(n => n.tag === 'button' && n['aria-label'] === '编辑').onClick()
  const editor = f.render()
  assert.ok(editor.some(n => n.tag === 'PrismTextField' && n.value === app.execPath))
  assert.ok(editor.some(n => n.role === 'note' && n.children.includes('取反')))
  assert.equal(f.byTab('tcp,udp').value, 'tcp,udp')
  await f.find('form').onSubmit({ preventDefault() {} })
  assert.deepEqual(saved[1], scoped)
  assert.equal(originals[1], scoped)
  f.render()
  assert.equal(f.viewport.draftHeld, false)
  f.render().find(n => n.tag === 'button' && n['aria-label'] === '编辑').onClick()
  f.render().find(n => n.tag === 'PrismTextField' && n.value === 'Editor').onChange('Draft')
  f.state.rules = f.state.rules.map(r => r.id === scoped.id ? { ...r, name: 'Changed', enabled: false } : r)
  const conflict = f.render()
  assert.equal(f.viewport.draftHeld, true)
  assert.ok(conflict.some(n => n.role === 'alert'))
  await f.find('form').onSubmit({ preventDefault() {} })
  assert.equal(saved.length, 2)
  conflict.find(n => n.tag === 'PrismPillButton' && n.children === '保留草稿').onClick()
  f.render()
  await f.find('form').onSubmit({ preventDefault() {} })
  assert.equal(saved[2].name, 'Draft')
  assert.equal(saved[2].enabled, false)
  assert.equal(originals[2].name, 'Changed')
})

test('routing editor keeps a copyable draft across core restart without writing to a reused ID', async () => {
  const f = screen()
  f.globals.structuredClone = structuredClone
  f.state.status.serverInstanceId = 'before'
  f.state.ruleSetEntries = []
  f.state.loadRuleSets = () => {}
  f.state.rules = [{ id: 2, name: 'Editor', enabled: true, outbound: 'direct', domains: 'docs.example', network: '', ports: '' }]
  let saved = 0, copy
  f.state.saveRule = async () => { saved++; return true }
  f.globals.window.hacbox.writeClipboard = async (text, sensitive) => { copy = [JSON.parse(text), sensitive] }
  f.render('RoutingPage').find(n => n.tag === 'button' && n['aria-label'] === '编辑').onClick()
  f.render().find(n => n.tag === 'PrismTextField' && n.value === 'Editor').onChange('Unsent')
  f.state.status.serverInstanceId = 'after'
  f.state.rules = [{ ...f.state.rules[0], domains: 'other.example' }]
  const next = f.render()
  assert.equal(f.viewport.draftHeld, true)
  assert.ok(next.some(n => n.tag === 'PrismTextField' && n.value === 'Unsent'))
  await f.find('form').onSubmit({ preventDefault() {} })
  assert.equal(saved, 0)
  next.find(n => n.tag === 'PrismPillButton' && n.children === '复制草稿').onClick()
  await flush()
  assert.deepEqual(copy, [{ ...f.state.rules[0], domains: 'docs.example', name: 'Unsent' }, true])
})

test('Proxies toolbar cancels only its batch, keeping streamed results and overlapping single and policy tests', async () => {
  for (const edition of ['release', 'lab']) {
    const { f, get, store, api } = await storeFixture(edition)
    const calls = [], cancels = []
    const profiles = [1, 2, 3].map(id => ({
      id, groupId: 1, name: 'node' + id, config: { protocol: 'SOCKS5' }, latencyMs: 80
    }))
    store.setState({ profiles, runtimeGroups: [{ tag: 'g', all: ['node_3'] }] })
    api.reply = (method, params) => {
      if (method === 'urltest/cancel') {
        cancels.push(params.probeId)
        return { cancelled: true }
      }
      return new Promise(resolve => calls.push({ method, ...params, resolve }))
    }
    const renderButton = glyph => {
      Object.assign(f.state, get())
      return f.render('ProxiesPage').find(n => n.tag === 'PrismPillButton' && n.glyph === glyph)
    }
    const start = renderButton('Bolt')
    assert.equal(start.disabled, false)
    start.onClick()
    start.onClick()
    assert.equal(calls.length, 1)
    const [batch] = calls
    assert.deepEqual(Array.from(batch.profileIds), [1, 2, 3])
    const single = get().testProfiles([2])
    const second = get().testProfiles([2])
    const policy = get().testPolicyGroup('g')
    assert.equal(calls[3].method, 'policy/testGroup')
    api.emit('urlTestResult', { profileId: 1, latencyMs: 31, probeId: batch.probeId })
    assert.equal(get().profiles[0].latencyMs, 31)
    assert.equal(get().testingProfileIds[1], undefined)
    const stop = renderButton('Stop')
    assert.match(stop.children, /取消批量测速/)
    stop.onClick()
    stop.onClick()
    assert.equal(renderButton('Stop').disabled, true)
    assert.deepEqual(cancels, [batch.probeId])
    batch.resolve({ cancelled: true })
    await flush()
    assert.equal(get().profileBatch, null)
    assert.equal(renderButton('Stop'), undefined)
    assert.deepEqual(Object.keys(get().testingProfileIds), ['2', '3'])
    assert.equal(get().profiles[1].latencyMs, 80)
    assert.equal(get().profiles[0].latencyMs, 31)
    calls[2].resolve({})
    await second
    assert.ok(get().testingProfileIds[2])
    api.emit('urlTestResult', { profileId: 2, latencyMs: 42, probeId: calls[1].probeId })
    assert.equal(get().testingProfileIds[2], undefined)
    calls[1].resolve({})
    calls[3].resolve({})
    await Promise.all([single, policy])
    assert.equal(get().profiles[1].latencyMs, 42)
    assert.deepEqual(Object.keys(get().testingProfileIds), [])
    assert.equal(renderButton('Bolt').disabled, false)
    assert.equal(get().toasts.length, 0)
  }
})

test('cancel overtaking batch submission retries only its ID, stale actions and transport loss leave no busy state', async () => {
  const { f, get, api } = await storeFixture()
  const batches = [], cancels = []
  f.globals.window.setTimeout = (resolve,ms) => {
    // Advance cancellation backoff without expiring a freshly displayed toast.
    if (ms < 3000) queueMicrotask(resolve)
    return 1
  }
  api.reply = (method, params) => {
    if (method === 'urltest/batch') return new Promise(resolve => batches.push({ ...params, resolve }))
    assert.equal(method, 'urltest/cancel')
    cancels.push(params.probeId)
    if (cancels.length === 3) throw Error('private error details')
    return { cancelled: cancels.length > 1 }
  }
  const first = get().testProfiles([1, 2])
  const old = batches[0].probeId
  await get().cancelProfileTests(old)
  assert.deepEqual(cancels, [old, old])
  batches[0].resolve({ cancelled: true })
  await first
  const next = get().testProfiles([1, 2])
  const current = batches[1].probeId
  assert.notEqual(old, current)
  await get().cancelProfileTests(old)
  assert.equal(cancels.length, 2)
  await get().cancelProfileTests(current)
  assert.equal(get().profileBatch.cancelling, false)
  assert.doesNotMatch(get().toasts.at(-1).message, /private/)
  await get().cancelProfileTests(current)
  assert.deepEqual(cancels, [old, old, current, current])
  api.emit('coreDisconnected', {})
  assert.equal(get().profileBatch, null)
  assert.deepEqual(Object.keys(get().testingProfileIds), [])
  batches[1].resolve({})
  await next
})

test('Radium tools group all 14 actions, preserve direct navigation and update tabs at both widths', () => {
  for (const split of [true, false]) {
    const f = screen()
    f.mocks['@/utils/identity'].isRadium = true
    f.state.updateState = { macAutomatic: false, currentVersion: require('../../rust-desktop/tauri.network.conf.json').version }
    f.state.mcpEndpoint = ''
    f.state.openUpdateCenter = (tab, wide) => f.calls.push([tab, wide])
    f.globals.window.hacbox.openDataDir = () => f.calls.push('data')
    const rows = f.rows(split)
    const sections = [
      ['流量统计', '活跃连接', '日志'], ['路由', '规则集', '分应用代理'],
      ['Tailscale', 'MCP 服务', '开发工具'], ['设置', '云同步', '打开数据目录'],
      ['软件更新', '内置核心']
    ]
    assert.deepEqual(rows.map(row => row.title), sections.flat())
    assert.equal(f.find('section')['aria-label'], '运行监控')
    const pages = ['traffic_stats', 'connections', 'logs', 'routing', 'rule_sets', 'app_proxy',
      'tailscale', 'mcp', 'developer_tools', 'settings', 'cloud_sync']
    for (const [i, page] of pages.entries()) {
      rows[i].onClick()
      assert.equal(f.state.toolsDetail, page)
      assert.equal(f.state.page, split ? undefined : page)
      assert.equal(f.rows(split)[i].selected, split)
    }
    rows.slice(-3).forEach(row => row.onClick())
    assert.deepEqual(f.calls.slice(-3), ['data', ['app', split], ['core', split]])
    f.state.mcpEndpoint = 'http://127.0.0.1:32123/mcp'
    assert.equal(f.rows(split)[7].valueText, '运行中')
    f.state.coreDisconnected = true
    const offline = f.rows(split)
    const perApp = offline.find(n => n.title === '分应用代理')
    assert.equal(perApp.valueText, '内核离线')
    perApp.onClick()
    assert.equal(f.state.toolsDetail, 'app_proxy')
    assert.equal(f.rows(split).find(n => n.title === '分应用代理').selected, split)
    assert.match(f.render('AppProxyPage').find(n => n.role === 'status').children, /重新连接/)
    f.state.coreDisconnected = false
    assert.ok(f.render('AppProxyPage').some(n => n.tag === 'PerAppScopeView'))
    assert.equal(f.state.toolsDetail, 'app_proxy')
    assert.deepEqual(f.writes, [])
    assert.equal(offline.find(n => n.title === 'MCP 服务').valueText, '—')
  }
})

async function radiumFixture(preference) {
  const f = screen()
  f.mocks['@/utils/identity'].isRadium = true
  f.mocks.zustand = require('zustand')
  const polls = []
  const timers = new Map()
  let id = 0
  const persist = new Map()
  if (preference) persist.set('radium:refreshIdleIp', preference)
  f.globals.window.localStorage = { getItem: k => persist.get(k) ?? null, setItem: (k, v) => persist.set(k, v) }
  f.globals.setTimeout = f.globals.window.setTimeout = (fn, ms) => { timers.set(++id, { fn, ms }); return id }
  f.globals.window.clearTimeout = i => timers.delete(i)
  const tick = async ms => {
    for (const [key, timer] of [...timers]) if (timer.ms === ms && timers.delete(key)) timer.fn()
    await flush()
  }
  let revision = 0
  const snapshot = (state, extra = {}) => ({
    serverInstanceId: 'test', snapshotRevision: ++revision, settings: f.state.settings, profiles: [],
    status: { state, macNetwork: release, serverInstanceId: 'test', statusRevision: revision,
      systemProxyActive: state === 'RUNNING', tunActive: false, mixedPort: 17891, ...extra }
  })
  const idle = { ip: '192.0.2.31', org: 'Test Organization', isDirect: true }
  const api = f.globals.window.hacbox = {
    getMeta: async () => ({}), updateGetState: async () => null,
    onCoreEvent(fn) { api.emit = (method, params) => fn({ method: 'event/' + method, params }) },
    onUpdateStateChange() {},
    async rpc(method, params) {
      if (method === 'state/get') return snapshot('STOPPED')
      if (method === 'core/stop') {
        api.emit('coreState', snapshot('STOPPED').status)
        return snapshot('STOPPED')
      }
      if (method === 'egress/inspect') {
        polls.push(structuredClone(params))
        if (api.inspect) return api.inspect(params)
        return params?.idleOnce ? idle : { ip: '192.0.2.47', isDirect: false }
      }
      throw new Error('unexpected call ' + method)
    }
  }
  const store = f.load('renderer/src/store/useAppStore.ts').useAppStore
  const get = store.getState
  await get().bootstrap()
  return { f, get, api, store, snapshot, tick, polls, persist, idle }
}

test('Radium checks the IP and organization once on launch and once after a confirmed disconnect', async () => {
  const { get, api, snapshot, tick, polls, idle } = await radiumFixture()
  assert.equal(get().refreshIdleIp, true)
  await tick(120)
  assert.deepEqual(polls, [{ idleOnce: true }])
  assert.deepEqual(get().egressIp, idle)
  get().setAppForeground(false)
  get().setAppForeground(true)
  get().setDashboardVisible(false)
  get().setDashboardVisible(true)
  get().applySnapshot(snapshot('STOPPED'))
  await get().inspectEgressIp({ force: true })
  await tick(120)
  assert.equal(polls.length, 1)
  api.emit('coreState', snapshot('RUNNING').status)
  await tick(80)
  assert.equal(get().egressIp.isDirect, false)
  await get().toggleCore()
  await tick(120)
  assert.ok(polls[1].previewId > 0)
  assert.deepEqual(polls, [{ idleOnce: true }, { previewId: polls[1].previewId }, { idleOnce: true }])
  assert.equal(get().egressIp.org, idle.org)
  api.emit('coreState', snapshot('STOPPED').status)
  await tick(120)
  assert.equal(polls.length, 3)
})

test('Radium waits for cleanup and foreground, respects opt-out and skips automatic probes while installing', async () => {
  const { get, store, snapshot, tick, polls, persist } = await radiumFixture('off')
  await tick(120)
  assert.equal(polls.length, 0)
  get().setRefreshIdleIp(true)
  assert.equal(persist.get('radium:refreshIdleIp'), 'on')
  get().applySnapshot(snapshot('RUNNING'))
  get().applySnapshot(snapshot('STOPPING'))
  for (const prop of ['coreCleanupPending', 'proxyRecoveryPending', 'macStopDeferred', 'systemProxyActive', 'tunActive', 'systemProxyWaiting']) {
    get().applySnapshot(snapshot('STOPPED', { [prop]: true }))
    await tick(120)
    assert.equal(polls.length, 0)
  }
  get().setAppForeground(false)
  get().applySnapshot(snapshot('STOPPED'))
  await tick(120)
  assert.equal(polls.length, 0)
  get().setAppForeground(true)
  await tick(120)
  assert.deepEqual(polls, [{ idleOnce: true }])
  get().applySnapshot(snapshot('RUNNING'))
  store.setState({ installPending: true })
  get().applySnapshot(snapshot('STOPPED'))
  store.setState({ installPending: false })
  await tick(120)
  assert.equal(polls.length, 1)
  get().applySnapshot(snapshot('RUNNING'))
  get().applySnapshot(snapshot('STOPPED'))
  get().setRefreshIdleIp(false)
  await tick(120)
  assert.equal(polls.length, 1)
  assert.equal(persist.get('radium:refreshIdleIp'), 'off')
})

test('Radium ignores late direct results and does not repeat a failed automatic check', async () => {
  const { get, api, snapshot, tick, polls, idle } = await radiumFixture()
  let finish
  api.inspect = () => new Promise(resolve => { finish = resolve })
  await tick(120)
  get().applySnapshot(snapshot('RUNNING'))
  api.inspect = undefined
  await tick(80)
  finish(idle)
  await flush()
  assert.equal(get().egressIp.ip, '192.0.2.47')
  api.inspect = () => { throw new Error('offline') }
  get().applySnapshot(snapshot('STOPPED'))
  await tick(120)
  assert.equal(get().egressIp, null)
  assert.ok(get().egressError)
  for (const delay of [1200, 15000, 45000]) await tick(delay)
  assert.equal(polls.length, 3)
})

test('Radium MCP actions ignore repeats and stale replies after transport loss', async () => {
  const { get, api } = await radiumFixture('off')
  const actions = []
  let finish
  api.macMcp = op => new Promise(resolve => { actions.push(op); finish = resolve })
  const opening = get().mcpAction('enable')
  await get().mcpAction('enable')
  assert.deepEqual(actions, ['enable'])
  assert.ok(get().mcpBusy)
  api.emit('coreDisconnected', {})
  finish('http://127.0.0.1:31245/mcp')
  await opening
  assert.equal(get().mcpEndpoint, null)
  assert.equal(get().mcpBusy, false)
})

test('Radium previews only the current exit and ignores stale, invalid and cross-route replies', async () => {
  const { get, api, snapshot, tick, polls } = await radiumFixture('off')
  const finish = []
  api.inspect = () => new Promise(resolve => finish.push(resolve))
  get().applySnapshot(snapshot('RUNNING'))
  await tick(80)
  assert.equal(polls.length, 1)
  const previewId = polls[0].previewId
  const info = { ip: '192.0.2.31', source: 'ipapi.is', isDirect: false }
  for (const p of [{ previewId: previewId - 1, info }, { previewId, info: { ...info, isDirect: true } },
    { previewId, info: { ...info, ip: 'not-an-address' } }]) {
    api.emit('egressPreview', p)
    assert.equal(get().egressPreview, null)
  }
  api.emit('egressPreview', { previewId, info })
  assert.equal(get().egressPreview.ip, info.ip)
  assert.equal(get().egressIp, null)
  assert.equal(get().egressLoading, true)
  finish[0]({ ...info, source: 'ipquery.io', org: 'Example' })
  await flush()
  api.emit('egressPreview', { previewId, info })
  assert.equal(get().egressPreview, null)
  assert.equal(get().egressIp.org, 'Example')
  assert.equal(get().egressIp.source, 'ipquery.io')
  assert.equal(polls.length, 1)
  const second = get().inspectEgressIp({ force: true, manual: true })
  api.emit('egressPreview', { previewId: polls[1].previewId, info })
  assert.ok(get().egressPreview)
  get().applySnapshot(snapshot('STOPPED'))
  api.emit('egressPreview', { previewId: polls[1].previewId, info })
  finish[1](info)
  await second
  assert.equal(get().egressPreview, null)
  assert.equal(get().egressIp, null)
})

test('Radium reuses a result only for the same live route, then replaces it with a fresh reply', async () => {
  const { get, snapshot, tick, polls, api } = await radiumFixture('off')
  const apply = (id, host = 'one.invalid') => {
    const snap = snapshot('RUNNING')
    snap.settings = { ...snap.settings, outboundMode: 'RULE', selectedProfileId: id }
    snap.profiles = [1, 2].map(id => ({id, protocol: 'HTTP', config: { server: id === 1 ? host : 'two.invalid' }}))
    get().applySnapshot(snap)
  }
  const info = n => ({ ip: '192.0.2.' + n, isDirect: false, org: 'Exit ' + n })
  api.inspect = () => info(polls.length)
  apply(1)
  await tick(80)
  assert.equal(get().egressIp.org, 'Exit 1')
  apply(2)
  assert.equal(get().egressIp, null)
  await tick(120)
  assert.equal(get().egressIp.org, 'Exit 2')
  apply(1)
  assert.equal(get().egressLoading, true)
  assert.equal(get().egressIp.org, 'Exit 1')
  await tick(120)
  assert.equal(get().egressIp.org, 'Exit 3')
  apply(1, 'replacement.invalid')
  assert.equal(get().egressIp, null)
  await tick(120)
  assert.equal(get().egressIp.org, 'Exit 4')
  get().onHostNetworkChanged(true)
  apply(2)
  assert.equal(get().egressIp, null)
  assert.equal(polls.length, 4)
})

test('Radium does not immediately repeat a timed-out or rate-limited provider race', async () => {
  for (const code of ['mac_egress_timeout', 'mac_egress_limited']) {
    const { get, api, snapshot, tick, polls } = await radiumFixture('off')
    api.inspect = () => { throw new Error(code) }
    get().applySnapshot(snapshot('RUNNING'))
    await tick(80)
    await tick(1200)
    assert.equal(polls.length, 1)
    assert.equal(get().egressLoading, false)
    assert.equal(get().egressError, code)
    await tick(15000)
    if (code === 'mac_egress_limited') {
      await tick(45000)
      assert.equal(polls.length, 1, 'no scheduled probe against a rate-limited provider')
      await get().inspectEgressIp({ force: true, manual: true, delayMs: 0 })
    }
    assert.equal(polls.length, 2)
  }
})
