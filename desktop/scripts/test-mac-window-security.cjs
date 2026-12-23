// Offline frame identity tests. No Electron process, OS services or network.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const { pathToFileURL } = require('node:url')
const vm = require('node:vm')
const ts = require('typescript')

const dir = path.join(__dirname, '../src/main')
const entry = pathToFileURL(path.join(dir, '../renderer/index.html')).href
const dev = 'http://localhost:5173/'

function compile(name) {
  const file = path.join(dir, name + '.ts')
  return new vm.Script(ts.transpile(fs.readFileSync(file, 'utf8'), {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022
  }), { filename: file })
}
const guard = compile('mac-window')
const ipc = compile('ipc')
const tray = compile('tray')

function fixture(platform = 'darwin', isPackaged = true) {
  const handlers = new Map()
  const frame = { url: entry + '#/settings' }
  const sender = { mainFrame: frame }
  const event = { senderFrame: frame, sender }
  const window = { isVisible: () => false, isDestroyed: () => false, webContents: sender }
  const calls = []
  const mocks = {
    'node:fs': {},
    'node:path': path,
    'node:url': require('node:url'),
    electron: {
      app: { isPackaged, getLocale: () => 'en' },
      ipcMain: { handle: (channel, handler) => handlers.set(channel, handler) },
      shell: { openExternal: url => calls.push(url) },
      clipboard: { readText: async () => 'mock' },
      nativeImage: {}
    },
    './mac-backup': { registerMacBackupHandlers() {} },
    './app-version': {},
    '../shared/schemas': { rpcCallSchema: { parse: value => value } },
    '../shared/types': {},
    '../shared/tray-state': {},
    '../shared/mac-lab.json': { edition: 'lab', productName: 'Barium Lab' }
  }
  function load(script) {
    const exports = {}
    script.runInNewContext({
      Buffer, URL, __dirname: dir, exports, process: { platform, env: { ELECTRON_RENDERER_URL: dev } },
      require(name) {
        if (!(name in mocks)) throw new Error('Unexpected dependency ' + name)
        return mocks[name]
      }
    })
    return exports
  }
  mocks['./mac-window'] = load(guard)
  const core = { call: async method => calls.push(method) }
  const mac = {
    getState: () => ({ hasUpdate: true, release: { htmlUrl: 'https://example.invalid/release' } }),
    check: opts => calls.push(opts.silent),
    setAutomatic: enabled => calls.push(enabled),
    download: (...args) => calls.push(['download', ...args]),
    cancel: (...args) => calls.push(['cancel', ...args]),
    installAndRestart: async (...args) => calls.push(['installAndRestart', ...args])
  }
  const f = { event, frame, handlers, window, calls, electron: mocks.electron, load }
  load(ipc).registerIpcHandlers(core, () => f.window, {}, undefined, undefined, undefined, undefined, mac)
  return f
}

test('Mac IPC checks the active sender and frame before dispatching any operation', () => {
  const f = fixture()
  const events = [
    { ...f.event, sender: { mainFrame: f.frame } },
    { ...f.event, senderFrame: { url: entry } },
    { ...f.event, senderFrame: null },
    { sender: f.event.sender, get senderFrame() { throw new Error('detached') } }
  ]
  assert.ok(f.handlers.has('hacbox:rpc') && f.handlers.has('hacbox:update:openRelease'))
  for (const [name, fn] of f.handlers) {
    for (const event of events) assert.throws(() => fn(event), /Untrusted desktop frame/, name)
  }
  const read = f.handlers.get('hacbox:clipboard:read')
  f.window.isDestroyed = () => true
  assert.throws(() => read(f.event), /Untrusted desktop frame/)
  f.window = null
  assert.throws(() => read(f.event), /Untrusted desktop frame/)
  assert.deepEqual(f.calls, [])
})

test('Packaged Mac allows hash routing and background activity only from its bundled document', async () => {
  const f = fixture()
  const read = f.handlers.get('hacbox:clipboard:read')
  assert.equal(await read(f.event), 'mock')
  await f.handlers.get('hacbox:rpc')(f.event, { method: 'state/get' })
  assert.equal(f.handlers.get('hacbox:update:getState')(f.event).hasUpdate, true)
  f.handlers.get('hacbox:update:check')(f.event, { silent: true })
  f.handlers.get('hacbox:update:setAutomatic')(f.event, false)
  f.handlers.get('hacbox:update:openRelease')(f.event, 'https://example.invalid/unused')
  assert.deepEqual(f.calls, ['state/get', true, false, 'https://example.invalid/release'])
  for (const action of ['download', 'cancel', 'installAndRestart']) {
    await f.handlers.get('hacbox:update:' + action)(f.event, '/tmp/fake.dmg', 'https://example.invalid/')
    assert.deepEqual(f.calls.at(-1), [action])
  }
  assert.throws(() => f.handlers.get('hacbox:update:pause')(f.event), /disabled/)
  for (const url of [dev, entry + '?other', entry + '.old', 'about:blank', '']) {
    f.frame.url = url
    assert.throws(() => read(f.event), /Untrusted desktop frame/)
  }
})

test('Development Mac accepts only the configured entry, Windows tray behavior stays separate', async () => {
  const f = fixture('darwin', false)
  const read = f.handlers.get('hacbox:clipboard:read')
  f.frame.url = dev + '#/tools'
  assert.equal(await read(f.event), 'mock')
  for (const url of [entry, dev + 'other', 'http://localhost:5174/']) {
    f.frame.url = url
    assert.throws(() => read(f.event), /Untrusted desktop frame/)
  }
  assert.equal(await fixture('win32').handlers.get('hacbox:clipboard:read')({}), 'mock')
})

test('Clipboard IPC awaits async text writes and reports failures to the calling window', async () => {
  const f = fixture()
  const write = value => f.handlers.get('hacbox:clipboard:write')(f.event, value)
  const read = () => f.handlers.get('hacbox:clipboard:read')(f.event)
  const clip = f.electron.clipboard
  let complete
  clip.writeText = text => new Promise(resolve => {
    complete = () => { clip.readText = async () => text; resolve() }
  })
  await write(null)
  assert.equal(complete, undefined)
  const pending = write('local test')
  assert.equal(typeof pending.then, 'function')
  assert.equal(await read(), 'mock')
  complete()
  await pending
  assert.equal(await read(), 'local test')
  clip.writeText = clip.readText = async () => { throw new Error('unavailable') }
  await assert.rejects(write('test'), /unavailable/)
  await assert.rejects(read(), /unavailable/)
})

test('Clipboard image import reads PNG or JPEG blobs and limits Retina screenshots to 1800 pixels', async () => {
  const f = fixture()
  const read = () => f.handlers.get('hacbox:clipboard:readImage')(f.event)
  const requests = []
  const item = (types, bytes) => ({
    types,
    async getType(type) { requests.push(type); return new Blob([bytes], { type }) }
  })
  let items = []
  f.electron.clipboard.read = async () => items
  assert.equal(await read(), null)
  const dimensions = []
  f.electron.nativeImage.createFromBuffer = bytes => {
    assert.ok(Buffer.isBuffer(bytes))
    const value = bytes.toString()
    return {
      isEmpty: () => value === 'invalid',
      getSize: () => value === 'large' ? { width: 2400, height: 3600 } : { width: 300, height: 300 },
      resize(opts) { dimensions.push({ ...opts }); return { toDataURL: () => 'resized' } },
      toDataURL: () => 'original'
    }
  }
  items = [item(['text/plain'], 'text'), item(['image/png'], ''), item(['image/png'], 'invalid')]
  assert.equal(await read(), null)
  assert.deepEqual(requests, ['image/png', 'image/png'])
  items.push(item(['image/jpeg'], 'small'))
  assert.equal(await read(), 'original')
  assert.equal(requests.at(-1), 'image/jpeg')
  items = [item(['image/jpeg', 'image/png'], 'large')]
  assert.equal(await read(), 'resized')
  assert.equal(requests.at(-1), 'image/png')
  assert.deepEqual(dimensions, [{ width: 1200, height: 1800, quality: 'good' }])
  f.electron.clipboard.read = async () => { throw new Error('clipboard unavailable') }
  await assert.rejects(read(), /clipboard unavailable/)
})

test('Lab tray handles clipboard write rejections and ignores a retired listener', async () => {
  const f = fixture()
  const { TrayController } = f.load(tray)
  const listener = { port: 17890, ready: true, checking: false }
  const warnings = []
  const controller = Object.assign(Object.create(TrayController.prototype), {
    labListener: listener, tray: {}, lastSnapshot: null,
    core: { call: async () => ({ port: listener.port, state: 'ready' }) }
  })
  f.electron.dialog = { showMessageBox: async opts => warnings.push(opts.type) }
  f.electron.clipboard.writeText = async () => { throw new Error('unavailable') }
  await controller.checkLabListener(listener, 'http')
  assert.deepEqual(warnings, ['warning'])
  f.electron.clipboard.writeText = async () => {
    controller.labListener = null
    throw new Error('unavailable')
  }
  await controller.checkLabListener(listener, 'socks5')
  assert.deepEqual(warnings, ['warning'])
})
