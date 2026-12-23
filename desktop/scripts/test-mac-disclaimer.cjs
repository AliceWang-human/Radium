const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { test } = require('node:test')
const vm = require('node:vm')
const ts = require('typescript')

// No Electron, personal profile, keychain or network access.
function load(source, mocks = {}) {
  const filename = path.join(__dirname, '../src', source + '.ts')
  const js = ts.transpile(fs.readFileSync(filename, 'utf8'), {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022
  })
  const exports = {}
  vm.runInNewContext(js, { exports, require: name => mocks[name] }, { filename })
  return exports
}
const shared = load('shared/mac-disclaimer')
function fixture(t, responses, locale = 'zh-CN') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'barium-notice-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const dialogs = []
  const native = load('main/mac-disclaimer', {
    'node:fs': fs,
    'node:path': path,
    '../shared/mac-disclaimer': shared,
    electron: {
      app: {
        getName: () => 'Barium',
        getPath(key) { assert.equal(key, 'userData'); return dir },
        getLocale: () => locale
      },
      dialog: { async showMessageBox(options) {
        dialogs.push(options)
        assert(responses.length > 0, 'unexpected prompt')
        return { response: responses.shift() }
      } }
    }
  })
  return { dir, dialogs, confirm: native.confirmMacNotice }
}

test('terms, attribution and scope are localized, with no system proxy or updates in Lab', () => {
  for (const [language, title] of [
    ['zh-CN', '免责声明'], ['ZH_CN', '免责声明'], ['zh-Hant-TW', '免責聲明'],
    ['zh-HK', '免責聲明'], ['ZH_TW', '免責聲明'], ['EN', 'Disclaimer'], ['de-DE', 'Disclaimer']
  ]) {
    const notice = shared.macNotice(language, false)
    assert.equal(notice.title, title)
    const text = notice.paragraphs.join(' ')
    for (const term of ['Barium', 'HacBox', 'sing-box', 'GPL-3.0-or-later', 'GitHub', 'TUN']) assert(text.includes(term))
    const lab = shared.macNotice(language, true).paragraphs.join(' ')
    assert.match(lab, /Barium Lab/)
    assert.doesNotMatch(lab, /TUN|GitHub/)
  }
  assert.match(shared.MAC_COPYRIGHT, /Barium contributors/)
  assert.match(shared.MAC_COPYRIGHT, /HacBox © 2026 hacrubin/)
})

test('decline, Escape and an unknown response do not persist consent', async t => {
  const f = fixture(t, [1, -1, undefined], 'zh-Hant')
  for (let i = 0; i < 3; i++) assert.equal(await f.confirm(false), false)
  assert.deepEqual(fs.readdirSync(f.dir), [])
  const first = f.dialogs[0]
  assert.equal(first.buttons[first.cancelId], '結束')
  assert.equal(first.buttons[first.defaultId], '結束')
  assert.equal(first.detail, shared.macNotice('ZH_TW', false).paragraphs.join('\n\n'))
})

test('explicit consent survives relaunch but does not carry between editions', async t => {
  const f = fixture(t, [0, 1, 0])
  assert.equal(await f.confirm(false), true)
  assert.equal(await f.confirm(false), true)
  assert.equal(f.dialogs.length, 1)
  assert.equal(await f.confirm(true), false)
  assert.equal(await f.confirm(true), true)
  assert.equal(await f.confirm(true), true)
  assert.equal(f.dialogs.length, 3)
  const files = fs.readdirSync(f.dir)
  assert.equal(files.length, 2)
  for (const file of files) {
    const entry = path.join(f.dir, file)
    assert.equal(fs.statSync(entry).mode & 0o777, 0o600)
    assert.equal(fs.readFileSync(entry, 'utf8'), file)
  }
})

test('corruption and redirected records cannot authorize startup or overwrite other files', async t => {
  const f = fixture(t, [0, 1, 1, 0, 0, 1])
  assert.equal(await f.confirm(false), true)
  const [name] = fs.readdirSync(f.dir)
  const marker = path.join(f.dir, name)
  const target = path.join(f.dir, 'outside')
  fs.renameSync(marker, target)
  fs.writeFileSync(marker, 'invalid')
  assert.equal(await f.confirm(false), false)
  fs.unlinkSync(marker)
  fs.symlinkSync(target, marker)
  assert.equal(await f.confirm(false), false)
  assert.equal(await f.confirm(false), true)
  assert.equal(f.dialogs.at(-1).type, 'warning')
  assert.equal(await f.confirm(false), false)
  assert(fs.lstatSync(marker).isSymbolicLink())
  assert.equal(fs.readFileSync(target, 'utf8'), name)
})
