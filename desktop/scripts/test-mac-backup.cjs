// Offline tests with synthetic files, fake Electron dialogs and fake core RPCs.
const assert = require('node:assert/strict')
const { EventEmitter } = require('node:events')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { test } = require('node:test')
const { setImmediate: flush } = require('node:timers/promises')
const { pathToFileURL } = require('node:url')
const vm = require('node:vm')
const ts = require('typescript')

const compiled = new Map()
function load(file, modules = {}, globals = {}) {
  const full = path.join(__dirname, '../src', file)
  if (!compiled.has(file)) compiled.set(file, new vm.Script(ts.transpile(fs.readFileSync(full, 'utf8'), {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX
  }, file), { filename: full }))
  const exports = {}
  compiled.get(file).runInNewContext({
    Buffer, URL, TextEncoder, TextDecoder, __dirname: path.dirname(full), exports,
    require(name) {
      if (name === "@/i18n/locale") return require("./test-support/locale.cjs")(globals.navigator)
      if (name === "@shared/operations") return load("shared/operations.ts")
      if (name === "@shared/rpc-errors") return require('./test-support/rpc-errors.cjs')
      if (['./probes', './session', './logFeed', './navigation', './egressCache', './egress', './appInventory', './updates'].includes(name)) return load('renderer/src/store/' + name.slice(2) + '.ts',modules, globals)
      if (name in modules) return modules[name]
      if (name.startsWith('node:')) return require(name)
      throw new Error('Missing test dependency ' + name)
    }, ...globals
  })
  return exports
}

const shared = load('shared/mac-backup.ts')
const password = '🗻'.repeat(12)
const raw = JSON.stringify({ version: 1, settings: { outboundMode: 'DIRECT', note: 'private' }, groups: [{ id: 1 }], profiles: [], rules: [] })
const envelope = {
  format: 'boreal-backup', version: 1, salt: Buffer.alloc(16, 1).toString('base64'),
  data: Buffer.alloc(80, 2).toString('base64')
}
const counts = { profiles: 5, groups: 2, rules: 7, policyGroups: 3 }
const plain = value => JSON.parse(JSON.stringify(value))
const ok = value => ({ ok: true, value })

function electron(t, platform = 'darwin') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'backup-fixture-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const file = path.join(dir, 'choice.json')
  const frame = { url: pathToFileURL(path.join(__dirname, '../src/renderer/index.html')).href }
  const sender = Object.assign(new EventEmitter(), { mainFrame: frame })
  const event = { senderFrame: frame, sender }
  const window = Object.assign(new EventEmitter(), {
    webContents: sender, isVisible: () => true, isDestroyed: () => false
  })
  const calls = [], timers = new Set(), handlers = {}, dialogs = []
  const dialog = {
    async showSaveDialog(win, opts) { dialogs.push(opts); return { filePath: file } },
    async showOpenDialog(win, opts) { dialogs.push(opts); return { filePaths: [file] } }
  }
  const core = {
    async call(method, params) {
      calls.push([method, params])
      if (method === 'backup/export') return { json: JSON.stringify(envelope) }
      if (method === 'backup/preview') return {
        ...counts, encrypted: params.json !== raw, token: 'core-only-token', extra: 'private'
      }
      if (method === 'backup/import') return { settings: { note: 'private' } }
      throw new Error('Unexpected RPC')
    }
  }
  const api = {}
  const modules = {
    electron: {
      dialog, app: { isPackaged: true },
      ipcMain: { handle(name, fn) { handlers[name] = fn } },
      ipcRenderer: { on() {}, invoke: (channel, ...args) => handlers[channel](event, ...args) },
      contextBridge: { exposeInMainWorld(name, value) { api[name] = value } }
    },
    '../shared/mac-backup': shared, '../shared/mac-lab.json': { edition: 'lab' },
    '../shared/schemas': { rpcCallSchema: { parse: x => x } }, './app-version': {}
  }
  const globals = {
    process: { platform, env: {} },
    setTimeout(fn, ms) { assert.equal(ms, 300000); timers.add(fn); return fn },
    clearTimeout(fn) { timers.delete(fn) }
  }
  modules['./mac-window'] = load('main/mac-window.ts', modules, globals)
  modules['./mac-backup'] = load('main/mac-backup.ts', modules, globals)
  load('main/ipc.ts', modules, globals).registerIpcHandlers(core, () => window, {}, undefined)
  load('preload/index.ts', modules, globals)
  return { api: api.hacbox, backup: api.hacbox.macBackup, dir, file, calls, core, handlers, event, window, dialog, dialogs, timers }
}

test('backup password counts code points and UTF-8 bytes, rejects blanks and malformed strings', () => {
  for (const bad of ['', 'x'.repeat(11), '🗻'.repeat(11), ' '.repeat(13), '\u0085'.repeat(12), '🗻'.repeat(257),
    'x'.repeat(1025), '\uD800'.repeat(12), null, {}, 1]) assert.equal(shared.validBackupPassword(bad), false)
  for (const good of [password, '🗻'.repeat(256), '中'.repeat(12), 'a'.repeat(1024)]) {
    assert.equal(shared.validBackupPassword(good), true)
  }
})

test('Mac backup IPC is main-frame only, with no raw RPC fallback. Windows retains its RPC', async t => {
  const f = electron(t)
  for (const method of ['backup/import', 'backup/export', 'backup/preview']) {
    await assert.rejects(f.api.rpc(method, { json: raw }), /file dialog/)
  }
  const frame = f.event.senderFrame
  f.event.senderFrame = { ...frame }
  assert.equal((await f.backup.choose()).ok, false)
  f.event.senderFrame = frame
  frame.url = 'https://untrusted.invalid/'
  assert.equal((await f.backup.save(password)).ok, false)
  assert.deepEqual(f.calls, [])
  assert.deepEqual(f.dialogs, [])
  const win = electron(t, 'win32')
  assert.equal(win.backup, undefined)
  assert.equal(win.handlers['hacbox:backup:save'], undefined)
  await win.api.rpc('backup/export')
  assert.equal(win.calls[0][0], 'backup/export')
})

test('save uses only the native destination, checks the envelope and leaves no temporary files', async t => {
  const f = electron(t)
  fs.writeFileSync(f.file, 'old')
  assert.equal((await f.backup.save('short')).error, 'backup_password')
  assert.equal(f.calls.length, 0)
  const original = f.core.call
  for (const invalid of [raw, '{private', JSON.stringify({ ...envelope, extra: true }),
    JSON.stringify({ ...envelope, salt: 'bad' }), JSON.stringify({ ...envelope, data: 'bad' }),
    JSON.stringify({ ...envelope, version: 2 }), JSON.stringify({ ...envelope, data: envelope.data + '!' })]) {
    f.core.call = async () => ({ json: invalid })
    assert.equal((await f.backup.save(password)).ok, false)
  }
  assert.equal(f.dialogs.length, 0)
  assert.equal(fs.readFileSync(f.file, 'utf8'), 'old')
  f.core.call = original
  const other = path.join(f.dir, 'unsolicited.json')
  assert.deepEqual(plain(await f.backup.save(password, other)), ok(true))
  assert.equal(fs.readFileSync(f.file, 'utf8'), JSON.stringify(envelope))
  assert.equal(fs.statSync(f.file).mode & 0o777, 0o600)
  assert.deepEqual(fs.readdirSync(f.dir), ['choice.json'])
  assert.equal(f.dialogs[0].properties.includes('dontAddToRecent'), true)
  f.dialog.showSaveDialog = async () => ({ canceled: true })
  assert.deepEqual(plain(await f.backup.save(password)), ok(false))
})

test('open rejects oversized files, symlinks, non-regular files and malformed JSON without disclosing text', async t => {
  const f = electron(t)
  fs.writeFileSync(f.file, '{private')
  assert.equal((await f.backup.choose()).error, 'backup_invalid')
  fs.truncateSync(f.file, 32 * 1024 * 1024 + 1)
  assert.equal((await f.backup.choose()).error, 'backup_too_large')
  fs.unlinkSync(f.file)
  const other = path.join(f.dir, 'other.json')
  fs.writeFileSync(other, raw)
  fs.symlinkSync(other, f.file)
  assert.equal((await f.backup.choose()).ok, false)
  assert.equal((await f.backup.save(password)).ok, false)
  assert.equal(fs.readFileSync(other, 'utf8'), raw)
  fs.unlinkSync(f.file)
  fs.mkdirSync(f.file)
  assert.equal((await f.backup.choose()).ok, false)
  f.dialog.showOpenDialog = async () => ({ canceled: true, filePaths: [] })
  assert.deepEqual(plain(await f.backup.choose()), ok(null))
  assert.deepEqual(f.calls.map(c => c[0]), ['backup/export'])
})

for (const encrypted of [false, true]) {
  test((encrypted ? 'Encrypted' : 'Legacy') + ' preview reveals only counts. Confirmation binds to the selected bytes and consumes the ticket once', async t => {
    const f = electron(t)
    const json = encrypted ? JSON.stringify(envelope) : raw
    const key = encrypted ? password : ''
    fs.writeFileSync(f.file, json)
    const result = await f.backup.choose()
    const { id } = result.value
    assert.deepEqual(plain(result), ok({ id, encrypted }))
    assert.equal((await f.backup.confirm(id)).error, 'backup_stale')
    assert.equal((await f.backup.preview(id, 'bad')).error, 'backup_password')
    assert.deepEqual(f.calls, [])
    assert.deepEqual(plain(await f.backup.preview(id, key)), ok(counts))
    fs.writeFileSync(f.file, 'changed')
    assert.equal((await f.backup.confirm('other')).error, 'backup_stale')
    assert.deepEqual(plain(await f.backup.confirm(id)), ok(true))
    assert.equal((await f.backup.confirm(id)).error, 'backup_stale')
    assert.deepEqual(plain(f.calls), [
      ['backup/preview', { json, password: key }],
      ['backup/import', { json, password: key, token: 'core-only-token', confirm: true }]
    ])
    assert.equal(f.timers.size, 0)
  })
}

test('discard, timeout, hiding, navigation and process loss invalidate a preview', async t => {
  const f = electron(t)
  fs.writeFileSync(f.file, raw)
  for (const invalidate of [id => f.backup.discard(id), () => [...f.timers][0](), () => f.window.emit('hide'),
    () => f.event.sender.emit('did-start-navigation'), () => f.event.sender.emit('render-process-gone')]) {
    const { id } = (await f.backup.choose()).value
    await f.backup.preview(id, '')
    await invalidate(id)
    assert.equal((await f.backup.confirm(id)).error, 'backup_stale')
    assert.equal(f.timers.size, 0)
  }
  assert.ok(f.calls.every(c => c[0] === 'backup/preview'))
})

test('core errors are reduced to fixed codes and an interrupted preview cannot be confirmed', async t => {
  const f = electron(t)
  fs.writeFileSync(f.file, raw)
  const { id } = (await f.backup.choose()).value
  f.core.call = async () => { throw new Error('private detail: ' + password) }
  assert.deepEqual(plain(await f.backup.preview(id, '')), { ok: false, error: 'backup_failed' })
  let finish
  f.core.call = () => new Promise(resolve => { finish = resolve })
  const pending = f.backup.preview(id, '')
  await f.backup.discard(id)
  finish({ ...counts, token: 'private', encrypted: false })
  assert.equal((await pending).error, 'backup_stale')
  assert.equal((await f.backup.confirm(id)).error, 'backup_stale')
})

function renderer(page = 'MacBackupRows', mac = true, lang = 'EN', props = {}) {
  const slots = [], nodes = [], calls = [], notices = [], changes = []
  const state = {
    settings: { language: lang, syncProvider: 'WEBDAV', webdavUrl: 'https://test.invalid/path/', webdavUsername: 'test',
      syncEncryptionPassword: 'must-not-prefill', webdavPassword: 'must-not-prefill' },
    status: { state: 'STOPPED' }, syncEncryptionPasswordSet: true, webdavPasswordSet: true,
    toast: message => notices.push(message),
    updateSettings: async patch => { changes.push(plain(patch)); return { ok: true } }
  }
  const bridge = {
    async choose() { calls.push(['choose']); return ok({ id: 'id', encrypted: true }) },
    async save(key) { calls.push(['save', key]); return ok(true) },
    async preview(id, key) { calls.push(['preview', id, key]); return ok(counts) },
    async confirm(id) { calls.push(['confirm', id]); return ok(true) },
    async discard(id) { calls.push(['discard', id]) }
  }
  const hacbox = {
    macBackup: bridge,
    async rpc(method, params) {
      calls.push([method, params])
      return { exists: true, token: 'inspection', profileCount: 5, groupCount: 2, ruleCount: 7 }
    }
  }
  const jsx = (tag, props) => { const node = { tag, ...props }; nodes.push(node); return node }
  let index = 0
  const prism = new Proxy({}, { get: (_, key) => key })
  const identity = { isMacDesktop: mac, isMacLab: mac, defaultSyncFile: 'boreal-lab-sync-v1.json' }
  const modules = {
    react: {
      useState(init) {
        const i = index++
        if (!(i in slots)) slots[i] = typeof init === 'function' ? init() : init
        return [slots[i], next => { slots[i] = typeof next === 'function' ? next(slots[i]) : next }]
      },
      useRef(value) { return slots[index++] ??= { current: value } },
      useEffect(fn) {
        const i = index++
        if (!(i in slots)) slots[i] = { cleanup: fn() }
      }
    },
    'react/jsx-runtime': { jsx, jsxs: jsx },
    '@shared/mac-backup': shared, '@/utils/identity': identity, '@/utils/format': {},
    '@/utils/macAccess': load('renderer/src/utils/macAccess.ts', { '@shared/types': {}, '@/utils/identity': identity }),
    '@/store/useAppStore': { useAppStore: Object.assign(fn => fn(state), { getState: () => state }) },
    '@/i18n/strings': load('renderer/src/i18n/strings.ts'),
    '@/prism/PrismKit': prism, '@/prism/HacIcon': prism, '@/prism/PrismLayout': prism, '@/prism/PrismGridRows': prism
  }
  const file = page === 'CloudSyncPage' ? 'pages/CloudSyncPage' :
    page === 'PolicyGroupEditorDialog' ? 'components/PolicyGroupsPanel' : 'components/MacBackup'
  const Component = load('renderer/src/' + file + '.tsx', modules, { window: { hacbox }, structuredClone })[page]
  function render() {
    index = nodes.length = 0
    Component(props)
    return nodes.flatMap(n => [n.title, n.children]).filter(v => typeof v === 'string').join(' ')
  }
  render()
  return {
    state, calls, notices, changes, nodes, bridge, hacbox, render,
    row: label => nodes.find(n => n.tag === 'PrismSettingRow' && n.title === label),
    buttons: text => nodes.filter(n => n.tag === 'PrismPillButton' && n.children === text),
    fields: () => nodes.filter(n => n.tag === 'PrismTextField'),
    submit: () => nodes.find(n => n.tag === 'form').onSubmit({ preventDefault() {} }),
    dialog: () => nodes.find(n => n.tag === 'PrismDialog' && n.open),
    unmount() { slots.forEach(s => s?.cleanup?.()) },
    async tick() { await flush(); return render() }
  }
}

test('export requests two matching passwords with a recovery warning and submits once', async () => {
  const f = renderer()
  f.row('Export encrypted backup').onClick()
  assert.match(f.render(), /cannot recover/)
  const [first, second] = f.fields()
  assert.equal(first.type, 'password')
  assert.equal(second.type, 'password')
  first.onChange(password)
  second.onChange(password + '!')
  f.render()
  f.submit()
  assert.deepEqual(f.calls, [])
  second.onChange(password)
  f.render()
  f.submit()
  f.submit()
  await f.tick()
  assert.deepEqual(f.calls, [['save', password]])
  assert.equal(f.dialog(), undefined)
  assert.equal(f.fields().length, 0)
})

test('restore cannot auto-stop a running proxy. A stale confirm button cannot write', async () => {
  const f = renderer()
  f.state.status.state = 'RUNNING'
  f.row('Restore from file').onClick()
  await f.tick()
  assert.deepEqual(f.calls, [])
  f.state.status.state = 'STOPPED'
  f.render()
  f.row('Restore from file').onClick()
  await f.tick()
  f.fields()[0].onChange(password)
  f.render()
  f.submit()
  const text = await f.tick()
  assert.match(text, /Policy groups/)
  assert.match(text, /keeps its ports/)
  assert.doesNotMatch(text, /private|core-only-token/)
  assert.equal(f.fields().length, 0)
  assert.deepEqual(f.calls, [['choose'], ['preview', 'id', password]])
  const button = f.buttons('Replace and restore')[0]
  f.state.status.state = 'RUNNING'
  button.onClick()
  await f.tick()
  assert.equal(f.calls.length, 2)
  f.state.status.state = 'STOPPED'
  f.render()
  f.buttons('Replace and restore')[0].onClick()
  f.buttons('Replace and restore')[0].onClick()
  await f.tick()
  assert.equal(f.calls.filter(c => c[0] === 'confirm').length, 1)
})

test('legacy restore shows a plaintext warning, cancel and unmount discard the selection', async () => {
  for (const cancel of [f => f.dialog().onClose(), f => f.unmount()]) {
    const f = renderer()
    f.bridge.choose = async () => ok({ id: 'legacy', encrypted: false })
    f.row('Restore from file').onClick()
    assert.match(await f.tick(), /Unencrypted v1/)
    cancel(f)
    await f.tick()
    assert.deepEqual(f.calls, [['preview', 'legacy', ''], ['discard', 'legacy']])
  }
})

test('Mac labels support both Chinese scripts', () => {
  for (const [lang, title, message] of [
    ['ZH_CN', '导出加密备份', '无法恢复备份'], ['ZH_TW', '匯出加密備份', '無法還原備份']
  ]) {
    const f = renderer('MacBackupRows', true, lang)
    f.row(title).onClick()
    assert.ok(f.render().includes(message))
  }
})

test('WebDAV edits avoid prefill, reject insecure URLs and retain passwords unless explicitly changed', async () => {
  const f = renderer('CloudSyncPage')
  f.buttons('Edit')[0].onClick()
  assert.match(f.render(), /Only migration of old data needs the login keychain/)
  assert.doesNotMatch(f.render(), /core session|must-not-prefill/)
  assert.ok(f.fields().every(field => field.value !== 'must-not-prefill'))
  const url = f.fields().find(field => field.label === 'Server URL')
  for (const value of ['http://test.invalid', 'test.invalid', 'https://a:b@test.invalid/',
    'https://test.invalid/file.json', 'https://test.invalid/a?q', 'https://other.invalid/']) {
    url.onChange(value)
    f.render()
    await f.buttons('Save').at(-1).onClick()
    assert.deepEqual(f.changes, [])
  }
  url.onChange(f.state.settings.webdavUrl)
  f.render()
  await f.buttons('Save').at(-1).onClick()
  assert.equal('webdavPassword' in f.changes[0], false)
  f.render()
  f.buttons('Edit')[0].onClick()
  f.render()
  f.nodes.filter(n => n.type === 'checkbox').at(-1).onChange({ target: { checked: true } })
  f.render()
  await f.buttons('Save').at(-1).onClick()
  assert.equal(f.changes[1].webdavPassword, '')
  f.render()
  f.row('Sync Encryption').onClick()
  f.render()
  assert.equal(f.buttons('Save')[0].disabled, true)
  await f.buttons('Save')[0].onClick()
  assert.equal(f.changes.length, 2)
  f.fields()[0].onChange('legacy')
  f.fields()[1].onChange('legacy')
  f.render()
  await f.buttons('Save')[0].onClick()
  assert.deepEqual(f.changes[2], { syncEncryptionPassword: 'legacy' })
  f.render()
  assert.ok(f.fields().filter(field => field.type === 'password').every(field => field.value === ''))
})

test('WebDAV filename changes invalidate only successful saves and keep failed drafts editable', async () => {
  const f = renderer('CloudSyncPage')
  const backup = 'boreal-lab-other.json'
  f.nodes.find(n => n.title === 'Check Cloud Snapshot').onClick()
  await f.tick()
  assert.equal(f.row('Cloud Snapshot').valueText, '2 groups, 5 nodes')
  f.row('Backup File').onClick()
  f.render()
  const input = () => f.fields().find(n => n.placeholder === 'boreal-lab-sync-v1.json')
  input().onChange(backup)
  f.state.updateSettings = async () => ({ ok: false })
  f.render()
  await f.buttons('Save')[1].onClick()
  f.render()
  assert.equal(f.dialog().title, 'Backup File')
  assert.equal(input().value, backup)
  assert.equal(f.row('Cloud Snapshot').valueText, '2 groups, 5 nodes')
  let resolve
  f.state.updateSettings = patch => new Promise(done => {
    f.changes.push(plain(patch))
    resolve = () => { Object.assign(f.state.settings, patch); done({ ok: true }) }
  })
  f.render()
  const save = f.buttons('Save')[1].onClick
  const saving = save()
  await save()
  f.render()
  assert.equal(input().disabled, true)
  assert.equal(f.buttons('Save')[1].disabled, true)
  assert.equal(f.buttons('Push')[0].disabled, true)
  f.dialog().onClose()
  f.render()
  assert.equal(f.dialog().title, 'Backup File')
  resolve()
  await saving
  f.render()
  assert.deepEqual(f.changes, [{ syncFileName: backup }])
  assert.equal(f.dialog(), undefined)
  assert.equal(f.row('Backup File').valueText, backup)
  assert.equal(f.row('Cloud Snapshot'), undefined)
})

test('pending WebDAV reads block concurrent edits and ignore replies from an old file or core', async () => {
  for (const changed of ['file', 'core']) {
    const f = renderer('CloudSyncPage')
    let resolve
    f.hacbox.rpc = method => new Promise(done => { f.calls.push(method); resolve = done })
    f.render()
    const restore = f.buttons('Restore')[0]
    restore.onClick()
    restore.onClick()
    f.buttons('Edit')[0].onClick()
    f.row('Sync Encryption').onClick()
    f.row('Backup File').onClick()
    await f.tick()
    assert.deepEqual(f.calls, ['sync/inspect'])
    assert.equal(f.dialog(), undefined)
    assert.equal(f.buttons('Edit')[0].disabled, true)
    assert.equal(f.buttons('Test connection')[0].disabled, true)
    assert.equal(f.row('Sync Encryption').onClick, undefined)
    assert.equal(f.row('Backup File').onClick, undefined)
    if (changed === 'file') f.state.settings = { ...f.state.settings, syncFileName: 'boreal-lab-changed.json' }
    else f.state.connectionEpoch = 3
    resolve({ exists: true, token: 'old', profileCount: 5, groupCount: 2 })
    await f.tick()
    assert.equal(f.dialog(), undefined)
    assert.equal(f.row('Cloud Snapshot'), undefined)
    assert.equal(f.buttons('Edit')[0].disabled, false)
  }
})

test('WebDAV connection test uses the saved account once and only displays localized results', async () => {
  for (const [lang, label, success] of [['EN', 'Test connection', 'WebDAV connection succeeded'],
    ['ZH_CN', '测试连接', 'WebDAV 连接成功'], ['ZH_TW', '測試連線', 'WebDAV 連線成功']]) {
    const f = renderer('CloudSyncPage', true, lang)
    f.state.syncEncryptionPasswordSet = false
    f.hacbox.rpc = async (...args) => {
      f.calls.push(args)
      return { ok: true, detail: 'sensitive server response' }
    }
    f.render()
    const test = f.buttons(label)[0]
    test.onClick()
    test.onClick()
    await f.tick()
    assert.deepEqual(f.calls, [['sync/test']])
    assert.deepEqual(f.notices, [success])
    f.hacbox.rpc = async () => { throw new Error('sensitive server failure') }
    f.buttons(label)[0].onClick()
    await f.tick()
    assert.equal(f.notices.length, 2)
    assert.notEqual(f.notices.at(-1), success)
    assert.doesNotMatch(f.notices.join(' '), /sensitive|must-not-prefill/)
    f.state.coreDisconnected = true
    f.render()
    assert.equal(f.buttons(label)[0].disabled, true)
    f.state.settings.webdavUrl = ''
    f.render()
    assert.equal(f.buttons(label).length, 0)
  }
})

test('local storage guidance and password failures do not expose or retain a failed password draft', async () => {
  for (const [language, label] of [['EN', 'A local key encrypts'], ['ZH_CN', '使用本地密钥加密'], ['ZH_TW', '使用本機金鑰加密']]) {
    const f = renderer('CloudSyncPage', true, language)
    assert.ok(f.render().includes(label))
    assert.doesNotMatch(f.render(), /core session|本次核心|must-not-prefill/)
  }
  const f = renderer('CloudSyncPage')
  f.state.updateSettings = async () => ({ ok: false })
  f.render()
  f.row('Sync Encryption').onClick()
  f.render()
  f.fields()[0].onChange(password)
  f.fields()[1].onChange(password)
  f.render()
  await f.buttons('Save')[0].onClick()
  f.render()
  assert.ok(f.fields().filter(field => field.type === 'password').every(field => field.value === ''))
  f.dialog().onClose()
  f.render()
  f.buttons('Edit')[0].onClick()
  f.render()
  f.fields().at(-1).onChange(password)
  f.render()
  await f.buttons('Save').at(-1).onClick()
  f.render()
  assert.equal(f.fields().at(-1).value, '')
  assert.ok(f.fields().filter(field => ['Username', 'Server URL'].includes(field.label)).every(field => field.sensitive))
  f.hacbox.rpc = async () => { throw new Error('mac_state_write_failed') }
  f.buttons('Push')[0].onClick()
  await f.tick()
  assert.match(f.notices.at(-1), /disk space/)
})

test('cloud push needs encryption, restore requires the reviewed ticket plus explicit confirmation while stopped', async () => {
  const f = renderer('CloudSyncPage')
  f.state.syncEncryptionPasswordSet = false
  f.state.status.state = 'RUNNING'
  f.render()
  assert.equal(f.buttons('Push')[0].disabled, true)
  assert.equal(f.buttons('Restore')[0].disabled, true)
  f.buttons('Push')[0].onClick()
  f.buttons('Restore')[0].onClick()
  await f.tick()
  assert.deepEqual(f.calls, [])
  f.state.status.state = 'STOPPED'
  f.render()
  f.buttons('Restore')[0].onClick()
  await f.tick()
  assert.deepEqual(f.calls.map(c => c[0]), ['sync/inspect'])
  assert.equal(f.dialog().open, true)
  const confirm = f.buttons('Restore').at(-1)
  f.state.status.state = 'RUNNING'
  confirm.onClick()
  await f.tick()
  assert.equal(f.calls.length, 1)
  f.state.status.state = 'STOPPED'
  f.render()
  f.buttons('Restore').at(-1).onClick()
  await f.tick()
  assert.deepEqual(plain(f.calls[1]), ['sync/pull', { token: 'inspection', confirm: true }])
  f.hacbox.rpc = async () => { throw new Error('private url and password') }
  f.buttons('Restore')[0].onClick()
  await f.tick()
  assert.doesNotMatch(f.notices.join(' '), /private/)
})

test('Windows preserves cloud push without a password and existing password editing', async () => {
  const f = renderer('CloudSyncPage', false)
  f.state.syncEncryptionPasswordSet = false
  f.state.settings.syncEncryptionPassword = ''
  f.state.status.state = 'RUNNING'
  f.render()
  assert.equal(f.buttons('Push')[0].disabled, false)
  assert.equal(f.buttons('Restore')[0].disabled, false)
  f.buttons('Edit')[0].onClick()
  f.render()
  assert.equal(f.fields().at(-1).value, 'must-not-prefill')
})

function sensitive(mac) {
  let visible = false
  const nodes = []
  const jsx = (tag, props) => { const node = { tag, ...props }; nodes.push(node); return node }
  const mocks = {
    react: { useState: () => [visible, next => { visible = next }] },
    'react/jsx-runtime': { jsx, jsxs: jsx },
    '@/utils/identity': { isMacDesktop: mac }, '@/store/useAppStore': { useAppStore: fn => fn({ settings: { language: 'EN' } }) },
    '@/prism/PrismKit': { PrismPillButton: 'pill', PrismTextField: 'field' }, '@/prism/HacIcon': { HacIcon: 'icon' }
  }
  mocks['@/utils/macAccess'] = load('renderer/src/utils/macAccess.ts', { ...mocks, '@shared/types': {} })
  const components = load('renderer/src/components/SensitiveContent.tsx', mocks)
  return {
    render(name, props) {
      nodes.length = 0
      return components[name](props)
    },
    nodes
  }
}

test('node secret fields toggle without losing edits or saving a placeholder. Private multiline keys stay out of the masked DOM', () => {
  const f = sensitive(true)
  const edits = []
  const props = { label: 'Password', value: 'fixture-secret', onChange: value => edits.push(value) }
  const hidden = f.render('SecretField', props)
  assert.equal(hidden.type, 'password')
  hidden.trailing.onClick()
  const revealed = f.render('SecretField', props)
  assert.equal(revealed.type, 'text')
  assert.equal(revealed.value, props.value)
  revealed.trailing.onClick()
  const key = { ...props, multiline: true, value: 'fixture-private\nmultiline' }
  f.render('SecretField', key)
  assert.doesNotMatch(JSON.stringify(f.nodes), /fixture-private/)
  f.nodes.find(n => n.tag === 'button').onClick()
  f.render('SecretField', key)
  const field = f.nodes.find(n => n.tag === 'field')
  assert.equal(field.value, key.value)
  assert.deepEqual(edits, [])
  field.onChange('new-key')
  assert.deepEqual(edits, ['new-key'])
  const win = sensitive(false).render('SecretField', key)
  assert.equal(win.value, key.value)
  assert.equal(win.multiline, true)
})

test('Mac configuration and copy controls stay behind an explicit reveal on each dialog mount', () => {
  const props = { children: 'fixture-private and copy button' }
  for (let mount = 0; mount < 2; mount++) {
    const f = sensitive(true)
    f.render('ConfigDisclosure', props)
    assert.doesNotMatch(JSON.stringify(f.nodes), /fixture-private/)
    f.nodes.find(n => n.tag === 'pill').onClick()
    assert.equal(f.render('ConfigDisclosure', props).children, props.children)
  }
  assert.equal(sensitive(false).render('ConfigDisclosure', props).children, props.children)
})

test('Mac sync password patches never enter optimistic state or persist in snapshots, including failure', async () => {
  const identity = { isMacDesktop: true, macEdition: 'release' }
  const mocks = {
    '@/utils/identity': identity, '@shared/types': load('shared/types.ts'),
    zustand: require('zustand'), '@/i18n/strings': load('renderer/src/i18n/strings.ts')
  }
  mocks['@/utils/macAccess'] = load('renderer/src/utils/macAccess.ts', mocks)
  const snap = {
    settings: { language: 'EN', syncEncryptionPassword: 'fixture-old', webdavPassword: 'fixture-old' },
    snapshotRevision: 1, status: { state: 'STOPPED' }, syncEncryptionPasswordSet: true, webdavPasswordSet: true
  }
  const writes = []
  let reject
  const hacbox = { rpc: async (method, params) => {
    if (method === 'state/get') return { ...snap, snapshotRevision: 2 }
    writes.push(plain(params))
    return new Promise((_resolve, fail) => { reject = fail })
  } }
  const { useAppStore } = load('renderer/src/store/useAppStore.ts', mocks, {
    window: { hacbox }, setTimeout: () => 0
  })
  useAppStore.setState({ inspectEgressIp: async () => {} })
  const state = useAppStore.getState
  state().applySnapshot(snap)
  assert.equal(state().syncEncryptionPasswordSet, true)
  assert.equal(state().webdavPasswordSet, true)
  assert.equal(state().settings.syncEncryptionPassword, '')
  assert.equal(state().settings.webdavPassword, '')
  const pending = state().updateSettings({ webdavPassword: 'fixture-new' }, false)
  await flush()
  assert.deepEqual(writes[0].fields, ['webdavPassword'])
  assert.equal(writes[0].settings.webdavPassword, 'fixture-new')
  assert.equal(state().settings.webdavPassword, '')
  reject(new Error('fixture-new'))
  assert.equal((await pending).ok, false)
  assert.doesNotMatch(JSON.stringify(state()), /fixture-/)
})

test('a failed unlock clears the password and displays only a localized, retryable error', async () => {
  const f = renderer()
  f.bridge.preview = async () => ({ ok: false, error: 'backup_password' })
  f.row('Restore from file').onClick()
  await f.tick()
  f.fields()[0].onChange(password)
  f.render()
  f.submit()
  assert.match(await f.tick(), /Incorrect password/)
  assert.equal(f.fields()[0].value, '')
  f.fields()[0].onChange('retry')
  assert.doesNotMatch(f.render(), /Incorrect password/)
})

test('legacy missing policy nodes are identified locally without changing the store or exposing backup data', async t => {
  const f = electron(t)
  f.core.call = async () => { throw new Error('backup_missing_node') }
  assert.deepEqual(plain(await f.backup.save(password)), { ok: false, error: 'backup_missing_node' })
  const group = { id: 5, tag: 'Media', selected: 'node_44', memberRefs: ['node:3', 'node:44', 'node:44', 'direct', 'pg:Other'] }
  const original = plain(group)
  assert.deepEqual(plain(shared.missingPolicyNodes(group, new Set([3]))), ['node:44', 'node_44'])
  const view = renderer()
  view.state.policyGroups = [group]
  view.state.profiles = [{ id: 3 }]
  view.bridge.save = async () => ({ ok: false, error: 'backup_missing_node' })
  view.row('Export encrypted backup').onClick()
  view.render()
  view.fields().forEach(field => field.onChange(password))
  view.render()
  view.submit()
  await view.tick()
  assert.match(view.notices[0], /Edit policy group.*Media/)
  assert.deepEqual(group, original)
})

test('blocked deletes show local policy names and keep the current snapshot', async () => {
  const mocks = {
    '@/utils/identity': { isMacDesktop: true, macEdition: 'release' }, '@shared/types': load('shared/types.ts'),
    zustand: require('zustand'), '@/i18n/strings': load('renderer/src/i18n/strings.ts')
  }
  mocks['@/utils/macAccess'] = load('renderer/src/utils/macAccess.ts', mocks)
  const hacbox = { rpc: async () => { throw new Error('rebind or remove dependent references first: node:3 in policy member 5') } }
  const { useAppStore } = load('renderer/src/store/useAppStore.ts', mocks, {
    window: { hacbox }, setTimeout: () => 0
  })
  useAppStore.setState({
    settings: { language: 'ZH_CN' }, groups: [{ id: 2, name: 'Home' }], profiles: [{ id: 3 }],
    policyGroups: [{ id: 5, originGroupId: 2, tag: 'Media' }]
  })
  const state = useAppStore.getState
  await state().deleteProfile(3)
  await state().deleteGroup({ ...state().groups[0], editRevision: 'current' }, 1)
  assert.equal(state().toasts.length, 2)
  for (const toast of state().toasts) assert.match(toast.message, /重新绑定.*策略组 Home \/ Media/)
  assert.equal(state().profiles[0].id, 3)
  assert.equal(state().groups[0].id, 2)
})

test('repairing legacy pins is explicit and preserves valid members until save', async () => {
  const initial = { id: 9, tag: 'Media', type: 'selector', selected: 'node_44', memberRefs: ['node:3', 'node:44', 'direct'] }
  let saved
  const f = renderer('PolicyGroupEditorDialog', true, 'EN', {
    initial, allPolicyGroups: [initial], subscriptionGroups: [], profiles: [{ id: 3 }], isEnglish: true,
    onSave(group) { saved = plain(group); return true }, onClose() {}
  })
  assert.match(f.render(), /Remove these references/)
  f.nodes.find(n => n.children === 'Remove these references').onClick()
  assert.doesNotMatch(f.render(), /Remove these references/)
  assert.equal(saved, undefined)
  await f.submit()
  assert.deepEqual(saved.memberRefs, ['node:3', 'direct'])
  assert.equal(saved.selected, '')
  assert.deepEqual(initial.memberRefs, ['node:3', 'node:44', 'direct'])
})

test('WebDAV access, encryption and file version errors have distinct localized recovery actions', async () => {
  for (const [lang, label, access, password, tag] of [
    ['EN', 'Test connection', 'login password', 'encryption password', 'filename'],
    ['ZH_CN', '测试连接', '登录密码', '加密口令', '另存'],
    ['ZH_TW', '測試連線', '登入密碼', '加密密碼', '另存']
  ]) {
    const f = renderer('CloudSyncPage', true, lang)
    for (const [code, expected] of [['sync_auth_failed', access], ['backup_password', password], ['sync_no_etag', tag]]) {
      f.hacbox.rpc = async () => { throw new Error('sensitive server detail ' + code) }
      f.buttons(label)[0].onClick()
      await f.tick()
      assert.ok(f.notices.at(-1).includes(expected))
      assert.doesNotMatch(f.notices.at(-1), /sensitive|must-not-prefill/)
    }
  }
})

test('policy editor retains draft through snapshot replacement and disables double save', async () => {
  const initial = { id: 9, tag: 'Media', type: 'selector', memberRefs: ['node_3'] }
  const saved = []
  let finish
  const props = {
    initial, allPolicyGroups: [initial], rules: [{id: 5, outbound: 'pg:Media'}],
    subscriptionGroups: [], profiles: [{id: 3}], isEnglish: true,
    onSave(group, ids) { saved.push(plain([group.tag, group.memberRefs, ids])); return new Promise(r => finish = r) }
  }
  const f = renderer('PolicyGroupEditorDialog', true, 'EN', props)
  f.fields()[0].onChange('New name')
  props.rules = [...props.rules]
  props.allPolicyGroups = [...props.allPolicyGroups]
  f.render()
  assert.equal(f.fields()[0].value, 'New name')
  const save = f.submit()
  f.render()
  assert.ok(f.buttons('Saving…')[0].disabled)
  await f.submit()
  assert.deepEqual(saved, [['New name', ['node:3'], [5]]])
  finish(false)
  await save
  f.render()
  assert.equal(f.buttons('Save')[0].disabled, false)
})
