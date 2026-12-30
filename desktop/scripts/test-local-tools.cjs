// Exercise the renderer with a fake store, virtual controls, and in-memory RPC only.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const { setImmediate: flush } = require('node:timers/promises')
const vm = require('node:vm')
const ts = require('typescript')

const scripts = new Map()
function load(file, mocks, window) {
  if (!scripts.has(file)) {
    const name = file.endsWith('.ts') ? file : file + '.tsx'
    const code = fs.readFileSync(path.join(__dirname, '../src/renderer/src', name), 'utf8')
    scripts.set(file, new vm.Script(ts.transpile(code, {
      module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true
    }, name)))
  }
  const context = {
    exports: {}, window, navigator: { language: 'zh-Hant-TW' },
    require(id) {
      if (id === "@/i18n/locale") return require("./test-support/locale.cjs")(context.navigator)
      if (id in mocks) return mocks[id]
      if (id.startsWith('@/pages/')) return {}
      throw new Error('Unmocked module ' + id)
    }
  }
  scripts.get(file).runInNewContext(context)
  return context.exports
}

function fixture(mac = true, language = 'EN') {
  let cursor = 0
  const slots = []
  const controls = []
  const calls = []
  const writes = []
  const forgotten = []
  const toasts = []
  const rows = [
    { id: 'git', state: 'off' },
    { id: 'npm_pnpm', state: 'managed', target: 'http://127.0.0.1:18888' },
    { id: 'python_uv', state: 'paused' },
    { id: 'cargo_go', state: 'off' }
  ]
  const state = {
    settings: { language, mixedPort: 17890 },
    status: { state: 'RUNNING', mixedPort: 18001 },
    stats: { activeConnections: 0 }, rules: [], profiles: [], groups: [], policyGroups: [],
    connections: [{ id: 1, domain: 'example.invalid', processName: 'test', process: '/fake/CLI', outbound: 'proxy' }],
    toast: (...args) => toasts.push(args), toolsDetail: 'app_proxy'
  }
  const client = {
    read: async () => structuredClone(rows),
    forget: async ({ id }) => {
      const row = rows.find(r => r.id === id)
      assert.equal(row.state, 'changed')
      row.state = 'off'
      delete row.target
    },
    write: async ({ id, enable }) => {
      const row = rows.find(r => r.id === id)
      row.state = enable ? 'managed' : 'off'
      row.target = enable ? 'http://127.0.0.1:18001' : undefined
      return [{ id, syncActive: enable }] // legacy response
    },
    async rpc(method, params) {
      calls.push([method, params?.id, params?.enable])
      if (method === 'localPort/tools') return client.read()
      if (method === 'localPort/forgetTool') {
        forgotten.push(structuredClone(params))
        return client.forget(params)
      }
      if (method === 'apps/syncLocalTool') {
        writes.push(structuredClone(params))
        return client.write(params)
      }
      assert.fail('Unexpected request ' + method)
    }
  }
  const jsx = (type, props) => {
    controls.push({ type, props })
    return props
  }
  const components = new Proxy({}, { get: (_, key) => key })
  const mocks = {
    react: {
      Fragment: 'Fragment',
      useState(value) {
        const i = cursor++
        if (!(i in slots)) slots[i] = value
        return [slots[i], next => { slots[i] = typeof next === 'function' ? next(slots[i]) : next }]
      },
      useRef(value) { return slots[cursor++] ??= { current: value } },
      useMemo(fn) { return fn() },
      useEffect(fn, deps) {
        const i = cursor++
        if (slots[i]?.deps.every((d, index) => d === deps[index])) return
        slots[i]?.dispose?.()
        slots[i] = { deps, dispose: fn() }
      }
    },
    'react/jsx-runtime': { jsx, jsxs: jsx },
    '@/utils/identity': { isMacDesktop: mac, isMacLab: mac, appName: mac ? 'Barium Lab' : 'HacBox' },
    '@/utils/visibility': { pollWhileVisible: () => assert.fail('unexpected polling in navigation test') },
    '@/store/useAppStore': { useAppStore: Object.assign(select => select(state), { getState: () => state }) },
    '@/i18n/strings': { resolveStrings: () => new Proxy({ connectionsActive: String }, { get: (obj, key) => obj[key] || key }) },
    '@/utils/format': { formatBytes: String }, '@shared/types': { ...load('../../shared/types.ts', {}), resolveWinBridgeRuntimeState: () => 'OFF' },
    '@/prism/PrismKit': components, '@/prism/PrismLayout': components, '@/prism/HacIcon': components,
    '@/components/PerAppScopeView': { PerAppScopeView: 'PerAppScopeView' },
    '@/components/RuleSetsDialog': { RuleSetsPage: 'RuleSetsPage' }
  }
  const window = { hacbox: client }
  const tools = load('components/LocalDeveloperTools', mocks, window)
  mocks['@/components/LocalDeveloperTools'] = tools
  mocks['@/utils/macAccess'] = load('utils/macAccess.ts', mocks, window)
  const app = load('pages/AppProxyPage', mocks, window)
  mocks['@/pages/AppProxyPage'] = app
  const render = (component = tools.LocalDeveloperTools) => {
    cursor = 0
    controls.length = 0
    component({ embedded: true })
  }
  const all = type => controls.filter(c => c.type === type).map(c => c.props)
  const get = type => all(type)[0]
  const ready = async () => { render(); await flush(); render() }
  return { calls, writes, forgotten, rows, client, state, render, ready, all, get, controls, toasts, tools, app, mocks, window }
}

test('Mac tools use only the lightweight status RPC, show exact paths and block paused writes', async () => {
  const f = fixture()
  await f.ready()
  assert.deepEqual(f.calls, [['localPort/tools', undefined, undefined]])
  assert.equal(f.get('PrismPageShell').title, 'Developer Tools')
  assert.match(f.get('PrismPageShell').subtitle, /127.0.0.1:18001/)
  assert.deepEqual(f.all('code').map(c => c.children).slice(1), ['~/.gitconfig', '~/.npmrc', '~/.config/pip/pip.conf', '~/.cargo/config.toml'])
  assert.deepEqual(f.all('TinyTagPill').map(c => c.text), ['Not linked', 'Linked', 'Paused', 'Not linked'])
  assert.equal(f.all('PrismPillButton').length, 3)
  assert.match(JSON.stringify(f.controls), /http:\/\/127.0.0.1:18888/)
  assert.equal(f.get('PrismConfirmDialog'), undefined)
})

test('Private tool homes identify Lab paths before and after confirming a write', async () => {
  for (const [lang, notice] of [['EN', 'private Lab directory'], ['ZH_CN', 'Lab 私有目录'], ['ZH_TW', 'Lab 私有目錄']]) {
    const f = fixture(true, lang)
    f.client.isolatedToolHome = true
    await f.ready()
    assert.ok(f.all('p').some(p => p.children.includes(notice)))
    assert.equal(f.all('code')[1].children, 'Lab/Private/.gitconfig')
    assert.match(f.all('TinyTagPill')[1].text, /Lab/)
    for (const enable of [true, false]) {
      f.get('PrismPillButton').onClick()
      f.render()
      const dialog = f.get('PrismConfirmDialog')
      assert.ok(JSON.stringify(dialog).includes(notice))
      assert.doesNotMatch(JSON.stringify(f.controls), /user-wide|全局配置|全域設定|~\//)
      dialog.onConfirm()
      await flush()
      await f.ready()
      assert.equal(f.writes.at(-1).enable, enable)
      assert.match(f.toasts.at(-1)[0], /Lab/)
    }
  }
})

test('Developer tool guidance covers all proxy clients in the page and confirmation', async () => {
  for (const [lang, text] of [['EN', 'another proxy client'], ['ZH_CN', '其他代理客户端'], ['ZH_TW', '其他代理用戶端']]) {
    const f = fixture(true, lang)
    await f.ready()
    assert.ok(f.all('p').some(p => p.children.includes(text)))
    f.get('PrismPillButton').onClick()
    f.render()
    assert.ok(f.get('PrismConfirmDialog').hint.includes(text))
    assert.doesNotMatch(JSON.stringify(f.controls), /HacBox/)
  }
})

test('Mac rule names are localized while catalog search and changes preserve original identifiers', async () => {
  for (const [lang, title, query] of [
    ['EN', 'Chat services · Outside China', 'chat service'],
    ['ZH_CN', '对话服务 · 境外', '对话服务'],
    ['ZH_TW', '對話服務 · 境外', '對話服務']
  ]) {
    const f = fixture(true, lang)
    const catalog = [
      { tag: 'geosite-openai', name: 'OpenAI', category: 'Services' },
      { tag: 'geosite-anthropic', name: 'Anthropic / Claude', category: 'Services' }
    ]
    const installed = { ...catalog[0], sourceType: 'CATALOG' }
    const bundled = { tag: 'geosite-category-ai-!cn', name: '', sourceType: 'BUNDLED' }
    Object.assign(f.state, {
      ruleSetCatalog: catalog, ruleSetEntries: [bundled],
      loadRuleSets: async () => {},
      saveCustomRuleSet: async rule => f.writes.push([rule.tag, rule.name]),
      updateSingleRuleSet: async tag => f.writes.push(tag),
      deleteCustomRuleSet: async tag => f.writes.push(tag)
    })
    f.mocks['@/utils/macAccess'] = load('utils/macAccess.ts', f.mocks, f.window)
    f.mocks['@/i18n/strings'] = load('i18n/strings.ts', f.mocks, f.window)
    const { RuleSetsDialog } = load('components/RuleSetsDialog', f.mocks, f.window)
    const render = () => f.render(() => RuleSetsDialog({ open: true }))
    const text = () => JSON.stringify(f.controls)
    render()
    assert.ok(text().includes(title))
    assert.match(text(), /ChatGPT/)
    assert.match(text(), /Claude/)
    assert.doesNotMatch(text(), /geosite-|OpenAI|Anthropic/)
    for (const term of [query, 'ChatGPT', 'OpenAI', 'geosite-openai']) {
      f.get('PrismSearchBar').onChange(term)
      render()
      assert.equal(f.all('button').length, term === query ? 3 : 2)
    }
    f.all('button')[1].onClick()
    await flush()
    assert.deepEqual(f.writes[0], [installed.tag, installed.name])
    f.state.ruleSetEntries = [installed]
    f.get('PrismSearchBar').onChange('')
    render()
    f.all('button')[0].onClick()
    await flush()
    f.all('button')[1].onClick()
    render()
    assert.doesNotMatch(text(), /geosite-|OpenAI|Anthropic/)
    assert.match(JSON.stringify(f.get('PrismConfirmDialog').children), /ChatGPT/)
    f.get('PrismConfirmDialog').onConfirm()
    await flush()
    assert.deepEqual(f.writes.slice(1), [installed.tag, installed.tag])
    assert.equal(f.toasts.length, 3)
    for (const [message, type] of f.toasts) {
      assert.equal(type, 'success')
      assert.match(message, /ChatGPT/)
    }
    f.state.ruleSetEntries = [{ ...installed, name: 'My private rule', sourceType: 'REMOTE_URL' }]
    render()
    assert.match(text(), /My private rule/)
  }
})

test('Cancel, link and unlink require explicit consent and re-read status after each write', async () => {
  const f = fixture()
  await f.ready()
  f.get('PrismPillButton').onClick()
  f.render()
  assert.equal(f.get('PrismConfirmDialog').title, 'Link Git')
  assert.match(f.get('PrismConfirmDialog').hint, /temporary proxy/)
  assert.match(JSON.stringify(f.get('PrismConfirmDialog')), /user-wide/)
  f.get('PrismConfirmDialog').onClose()
  f.render()
  assert.equal(f.calls.length, 1)
  for (const enable of [true, false]) {
    f.get('PrismPillButton').onClick()
    f.render()
    const dialog = f.get('PrismConfirmDialog')
    assert.equal(dialog.title, (enable ? 'Link' : 'Unlink') + ' Git')
    dialog.onConfirm()
    dialog.onConfirm()
    await flush()
    await f.ready()
    assert.deepEqual(f.calls.slice(-2), [['apps/syncLocalTool', 'git', enable], ['localPort/tools', undefined, undefined]])
    assert.equal(f.get('TinyTagPill').text, enable ? 'Linked' : 'Not linked')
  }
  assert.equal(f.calls.length, 5)
  assert.deepEqual(f.writes, [{ id: 'git', enable: true, expectedPort: 18001 }, { id: 'git', enable: false }])
  assert.deepEqual(f.toasts.map(t => t[1]), ['success', 'success'])
})

test('A stopped proxy allows confirmed unlink only, and offline tools stay read-only until reconnection', async () => {
  const f = fixture()
  for (const state of ['STARTING', 'STOPPING', 'STOPPED']) {
    f.state.status.state = state
    await f.ready()
    assert.match(JSON.stringify(f.controls), /Start the local proxy.*still unlink/)
    assert.deepEqual(f.all('PrismPillButton').map(b => b.disabled), [true, false, true])
    f.get('PrismPillButton').onClick()
    f.render()
    assert.equal(f.get('PrismConfirmDialog'), undefined)
  }
  f.all('PrismPillButton')[1].onClick()
  f.render()
  const dialog = f.get('PrismConfirmDialog')
  assert.match(dialog.title, /Unlink npm/)
  f.state.coreDisconnected = true
  dialog.onConfirm()
  await f.ready()
  assert.match(JSON.stringify(f.controls), /Core offline.*reconnection/)
  assert.equal(f.get('PrismConfirmDialog'), undefined)
  assert.ok(f.all('PrismPillButton').every(b => b.disabled))
  assert.deepEqual(f.writes, [])
  assert.equal(f.calls.length, 1)
  f.state.coreDisconnected = false
  await f.ready()
  f.all('PrismPillButton')[1].onClick()
  f.render()
  f.get('PrismConfirmDialog').onConfirm()
  await flush()
  await f.ready()
  assert.deepEqual(f.writes, [{ id: 'npm_pnpm', enable: false }])
  assert.ok(f.all('PrismPillButton').every(b => b.disabled))
})

test('No stale consent is used after stopping, losing the core or changing the approved port', async () => {
  for (const change of [
    s => { s.status.state = 'STOPPED' },
    s => { s.coreDisconnected = true },
    s => { s.status.mixedPort++ }
  ]) {
    const f = fixture()
    f.state.settings.mixedPort = f.state.status.mixedPort
    await f.ready()
    f.get('PrismPillButton').onClick()
    f.render()
    const old = f.get('PrismConfirmDialog')
    change(f.state)
    old.onConfirm()
    await f.ready()
    assert.equal(f.get('PrismConfirmDialog'), undefined)
    assert.deepEqual(f.writes, [])
    assert.ok(f.calls.every(([name]) => name === 'localPort/tools'))
  }
})

test('Link needs a valid live port, and backend handshake failure explains the next step without further probes', async () => {
  for (const [language, hint] of [['EN', /Start the local proxy and check the port/], ['ZH_CN', /启动本地代理并核对端口/], ['ZH_TW', /啟動本機代理並核對連接埠/]]) {
    const f = fixture(true, language)
    for (const port of [0, undefined, 1023, 65536]) {
      f.state.status.mixedPort = port
      await f.ready()
      assert.equal(f.get('PrismPillButton').disabled, true)
      assert.match(JSON.stringify(f.controls), hint)
    }
    f.state.status.mixedPort = 19100
    await f.ready()
    f.client.write = async () => { throw new Error('apps/syncLocalTool: local_port_not_ready') }
    f.get('PrismPillButton').onClick()
    f.render()
    const dialog = f.get('PrismConfirmDialog')
    assert.match(JSON.stringify(dialog), /127\.0\.0\.1:19100/)
    dialog.onConfirm()
    await flush()
    await f.ready()
    assert.deepEqual(f.writes, [{ id: 'git', enable: true, expectedPort: 19100 }])
    assert.match(f.toasts[0][0], hint)
    assert.equal(f.toasts[0][1], 'error')
    assert.ok(f.calls.every(([name]) => ['localPort/tools', 'apps/syncLocalTool'].includes(name)))
    assert.equal(f.calls.at(-1)[0], 'localPort/tools')
  }
})

test('Failed writes preserve external settings and a read error disables every write', async () => {
  const f = fixture()
  f.client.write = async () => { throw new Error('existing proxy settings found') }
  await f.ready()
  f.get('PrismPillButton').onClick()
  f.render()
  f.get('PrismConfirmDialog').onConfirm()
  await flush()
  await f.ready()
  assert.match(f.toasts[0][0], /preserved/)
  assert.equal(f.toasts[0][1], 'error')
  assert.equal(f.calls.at(-1)[0], 'localPort/tools')
  f.client.read = async () => { throw new Error('disconnected') }
  f.get('PrismTopIconButton').onClick()
  await f.ready()
  assert.ok(f.all('PrismPillButton').every(b => b.disabled))
  assert.ok(f.all('p').some(p => p.role === 'alert'))
})

test('Port changes cancel a pending confirmation, and retiring an old read cannot overwrite fresh state', async () => {
  const f = fixture()
  await f.ready()
  f.get('PrismPillButton').onClick()
  f.render()
  assert.ok(f.get('PrismConfirmDialog'))
  const read = f.client.read
  let resolve
  f.client.read = () => new Promise(done => { resolve = done })
  f.state.status.mixedPort = 18002
  f.render()
  f.client.read = read
  f.state.status.mixedPort = 18003
  await f.ready()
  resolve([])
  await flush()
  f.render()
  assert.equal(f.get('PrismConfirmDialog'), undefined)
  assert.match(f.get('PrismPageShell').subtitle, /18003/)
  assert.equal(f.get('TinyTagPill').text, 'Not linked')
  assert.ok(f.calls.every(c => c[0] === 'localPort/tools'))
})

test('Stale tools show both addresses before resync, require fresh consent and use the running port once', async () => {
  const f = fixture()
  f.rows[1].state = 'stale'
  await f.ready()
  assert.equal(f.all('TinyTagPill')[1].text, 'Sync needed')
  assert.match(JSON.stringify(f.controls), /Previous address.*127\.0\.0\.1:18888/)
  assert.deepEqual(f.all('PrismPillButton').map(b => b.children), ['Link', 'Resync', 'Unlink', 'Link'])
  for (const cancel of [true, false]) {
    f.all('PrismPillButton')[1].onClick()
    f.render()
    const dialog = f.get('PrismConfirmDialog')
    assert.equal(dialog.title, 'Resync npm / pnpm')
    assert.match(JSON.stringify(dialog), /user-wide.*~\/.npmrc.*127\.0\.0\.1:18888.*127\.0\.0\.1:18001/)
    assert.equal(f.calls.length, 1)
    if (cancel) dialog.onClose()
    dialog.onConfirm()
    dialog.onConfirm()
    await flush()
    await f.ready()
    assert.equal(f.get('PrismConfirmDialog'), undefined)
    if (cancel) assert.equal(f.calls.length, 1)
  }
  assert.deepEqual(f.writes, [{ id: 'npm_pnpm', enable: true, expectedPort: 18001, retry: true }])
  assert.deepEqual(f.forgotten, [])
  assert.deepEqual(f.calls.map(c => c[0]), ['localPort/tools', 'apps/syncLocalTool', 'localPort/tools'])
  assert.equal(f.all('TinyTagPill')[1].text, 'Linked')
  assert.equal(f.toasts[0][1], 'success')
})

test('Stale tools may be unlinked while stopped, never resynced to an invalid or unchanged port', async () => {
  const f = fixture()
  f.rows[1].state = 'stale'
  for (const port of [0, undefined, 1023, 65536, 18888]) {
    f.state.status.mixedPort = port
    await f.ready()
    const retry = f.all('PrismPillButton')[1]
    assert.ok(retry.disabled)
    retry.onClick()
    f.render()
    assert.equal(f.get('PrismConfirmDialog'), undefined)
  }
  f.state.status.state = 'STOPPED'
  await f.ready()
  assert.deepEqual(f.all('PrismPillButton').map(b => b.disabled), [true, true, false, true])
  f.all('PrismPillButton')[2].onClick()
  f.render()
  const dialog = f.get('PrismConfirmDialog')
  assert.match(dialog.title, /Unlink npm/)
  assert.match(JSON.stringify(dialog), /127\.0\.0\.1:18888/)
  assert.deepEqual(f.writes, [])
  dialog.onConfirm()
  await flush()
  await f.ready()
  assert.deepEqual(f.writes, [{ id: 'npm_pnpm', enable: false }])
  assert.equal(f.all('TinyTagPill')[1].text, 'Not linked')
})

test('Stale resync checks live state again and cannot fall back to a new link after a failed handshake', async () => {
  for (const change of [
    s => { s.status.state = 'STOPPED' },
    s => { s.coreDisconnected = true },
    s => { s.status.mixedPort++ }
  ]) {
    const f = fixture()
    f.rows[1].state = 'stale'
    await f.ready()
    f.all('PrismPillButton')[1].onClick()
    f.render()
    const dialog = f.get('PrismConfirmDialog')
    change(f.state)
    dialog.onConfirm()
    await f.ready()
    assert.ok(f.calls.every(([method]) => method === 'localPort/tools'))
  }
  const f = fixture()
  f.rows[1].state = 'stale'
  f.client.write = async () => { throw new Error('local_port_not_ready') }
  await f.ready()
  f.all('PrismPillButton')[1].onClick()
  f.render()
  f.get('PrismConfirmDialog').onConfirm()
  await flush()
  await f.ready()
  assert.deepEqual(f.writes, [{ id: 'npm_pnpm', enable: true, expectedPort: 18001, retry: true }])
  assert.match(f.toasts[0][0], /check the port/)
  assert.equal(f.all('TinyTagPill')[1].text, 'Sync needed')
})

test('Changed tools offer record-only removal with confirmation and manual checks in every language, paused tools offer no action', async () => {
  for (const [lang, stale, changed, retry, forget, warning, manual] of [
    ['EN', 'Sync needed', 'Changed externally', 'Resync', 'Forget link', /Only the Barium Lab link record.*not be edited/, /Manually check/],
    ['ZH_CN', '待同步', '外部变更', '重新同步', '忘记关联', /只删除 Barium Lab 的关联记录.*不会修改/, /手动检查/],
    ['ZH_TW', '待同步', '外部變更', '重新同步', '忘記連結', /只刪除 Barium Lab 的連結記錄.*不會修改/, /手動檢查/],
    ['SYSTEM', '待同步', '外部變更', '重新同步', '忘記連結', /只刪除 Barium Lab 的連結記錄.*不會修改/, /手動檢查/]
  ]) {
    const f = fixture(true, lang)
    f.rows[0].state = 'changed'
    f.rows[1].state = 'stale'
    f.rows[3].state = 'paused'
    f.state.status.state = 'STOPPED'
    await f.ready()
    assert.deepEqual(f.all('TinyTagPill').slice(0, 2).map(tag => tag.text), [changed, stale])
    assert.equal(f.all('PrismPillButton').length, 3)
    assert.deepEqual(f.all('PrismPillButton').slice(0, 2).map(b => b.children), [forget, retry])
    for (const cancel of [true, false]) {
      f.get('PrismPillButton').onClick()
      f.render()
      const dialog = f.get('PrismConfirmDialog')
      assert.equal(dialog.confirmText, forget)
      assert.match(JSON.stringify(dialog), warning)
      assert.match(dialog.hint, manual)
      assert.match(JSON.stringify(dialog), /~\/.gitconfig/)
      assert.equal(f.calls.length, 1)
      if (cancel) dialog.onClose()
      dialog.onConfirm()
      dialog.onConfirm()
      await flush()
      await f.ready()
    }
    assert.deepEqual(f.forgotten, [{ id: 'git', confirm: true }])
    assert.deepEqual(f.writes, [])
    assert.deepEqual(f.calls.map(c => c[0]), ['localPort/tools', 'localPort/forgetTool', 'localPort/tools'])
    assert.equal(f.toasts[0][1], 'success')
    assert.match(f.toasts[0][0], manual)
    assert.ok(f.get('PrismPillButton').disabled)
  }
})

test('Record removal stops on disconnect and fails closed when the core can no longer verify a change', async () => {
  const f = fixture()
  f.rows[0].state = 'changed'
  await f.ready()
  f.get('PrismPillButton').onClick()
  f.render()
  f.state.coreDisconnected = true
  f.get('PrismConfirmDialog').onConfirm()
  await f.ready()
  assert.equal(f.calls.length, 1)
  f.state.coreDisconnected = false
  f.client.forget = async () => {
    f.rows[0].state = 'paused'
    throw new Error('unverified')
  }
  await f.ready()
  f.get('PrismPillButton').onClick()
  f.render()
  f.get('PrismConfirmDialog').onConfirm()
  await flush()
  await f.ready()
  assert.equal(f.toasts[0][1], 'error')
  assert.equal(f.get('TinyTagPill').text, 'Paused')
  assert.deepEqual(f.all('PrismPillButton').map(b => b.children), ['Unlink', 'Link'])
  assert.deepEqual(f.forgotten, [{ id: 'git', confirm: true }])
  assert.deepEqual(f.writes, [])
})

test('Unknown or ambiguous records never provide an action, and refreshing revokes a previous confirmation', async () => {
  for (const corrupt of [
    rows => { rows[0].state = 'unrecognized' },
    rows => { rows[0].state = '__proto__' },
    rows => { rows.push({ id: 'git', state: 'paused' }) },
    rows => { rows.pop() }
  ]) {
    const f = fixture()
    f.rows[0].state = 'changed'
    await f.ready()
    f.get('PrismPillButton').onClick()
    f.render()
    const dialog = f.get('PrismConfirmDialog')
    corrupt(f.rows)
    f.get('PrismTopIconButton').onClick()
    await f.ready()
    assert.equal(f.get('PrismConfirmDialog'), undefined)
    assert.equal(f.all('PrismPillButton').length, 0)
    assert.ok(f.all('p').some(p => p.role === 'alert'))
    dialog.onConfirm()
    await flush()
    assert.ok(f.calls.every(c => c[0] === 'localPort/tools'))
  }
})

test('Mac navigation bypasses the process scanner, keeps domain routing and localizes the title', () => {
  for (const mac of [true, false]) {
    const f = fixture(mac)
    f.render(f.app.AppProxyPage)
    if (mac) {
      assert.equal(f.controls[0].props.role, 'status')
      assert.equal(f.controls.some(row => row.type === f.tools.LocalDeveloperTools),false)
    } else {
      assert.equal(f.controls[0].type, 'PerAppScopeView')
      assert.equal(f.controls[0].props.scope, 'tun')
    }
    f.mocks['@/utils/macAccess'] = load('utils/macAccess.ts', f.mocks, f.window)
    f.render(load('pages/ToolsPage', f.mocks, f.window).ToolsPage)
    f.get('PrismSplitWorkspace').master(true)
    const menu = f.all('PrismSettingRow')
    assert.ok(menu.some(row => row.title === (mac ? 'Developer Tools' : 'tunAppProxyTitle')))
    assert.equal(menu.some(row => row.title === 'navWinBridge'), !mac)
    // A different page has its own React hook slots.
    const connections = fixture(mac)
    connections.mocks['@/utils/macAccess'] = load('utils/macAccess.ts', connections.mocks, connections.window)
    connections.mocks.react.useEffect = () => {} // no connection polling
    connections.render(load('pages/ConnectionsPage', connections.mocks, connections.window).ConnectionsPage)
    const html = JSON.stringify(connections.controls)
    assert.deepEqual(connections.calls, [])
    assert.equal(html.includes('quickAddToTunPerApp'), !mac)
    assert.ok(html.includes('connRouteViaBtn'))
    assert.equal(f.tools.developerToolsTitle('ZH_CN'), '开发工具')
    assert.equal(f.tools.developerToolsTitle('ZH_TW'), '開發工具')
    assert.equal(f.tools.developerToolsTitle('SYSTEM'), '開發工具')
    assert.deepEqual(f.calls, [])
  }
})
