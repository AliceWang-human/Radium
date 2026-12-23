const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const test = require('node:test')
const { pruneMacLocales } = require('./mac-locales.cjs')
const lab = require('../src/shared/mac-lab.json')
const languages = ['en', 'en_GB', 'zh_CN', 'zh_TW']

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'boreal-locales-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const bundle = path.join(root, lab.productName + '.app')
  const resources = path.join(bundle, 'Contents/Frameworks/Electron Framework.framework/Versions/A/Resources')
  const pack = lang => path.join(resources, lang + '.lproj', 'locale.pak')
  for (const lang of [...languages, 'fr', 'es_419']) {
    fs.mkdirSync(path.dirname(pack(lang)), { recursive: true })
    fs.writeFileSync(pack(lang), lang)
  }
  return { root, bundle, resources, pack }
}

test('Mac packaging applies the selected languages only to standalone Chromium packs', async t => {
  const { root, bundle, resources, pack } = fixture(t)
  const bin = path.join(bundle, 'Contents/Resources/bin')
  fs.mkdirSync(bin, { recursive: true })
  fs.writeFileSync(path.join(bin, lab.coreName), 'core')
  fs.writeFileSync(path.join(resources, 'resources.pak'), 'shared')
  fs.writeFileSync(path.join(resources, 'fr.lproj', 'Menu.nib'), 'menu')
  const asar = require('@electron/asar')
  const payload = path.join(root, 'payload')
  fs.mkdirSync(path.join(payload, 'out/main'), { recursive: true })
  fs.writeFileSync(path.join(payload, 'out/main/index.js'), JSON.stringify(lab))
  await asar.createPackage(payload, path.join(bundle, 'Contents/Resources/app.asar'))
  let tags = 'with_gvisor,mac_release'
  t.mock.method(require('node:child_process'), 'execFileSync', (cmd, args) => {
    assert.equal(cmd, 'go')
    assert.deepEqual(args, ['version', '-m', path.join(bin, lab.coreName)])
    return 'build\t-tags=' + tags + '\n'
  })
  const afterPack = require('./after-pack.cjs')
  const packager = {
    appInfo: { productFilename: lab.productName, id: lab.appId },
    platformSpecificBuildOptions: { electronLanguages: languages, identity: 'test' }
  }
  await afterPack({ appOutDir: root, electronPlatformName: 'linux', packager })
  assert(fs.existsSync(pack('es_419')))
  const res = path.dirname(bin)
  const tryPack = () => afterPack({ appOutDir: root, electronPlatformName: 'darwin', packager })
  await assert.rejects(tryPack(), /NOTICE/)
  const copy = (src, dst = src) => {
    fs.mkdirSync(path.dirname(path.join(res, dst)), { recursive: true })
    fs.copyFileSync(path.join(__dirname, '../..', src), path.join(res, dst))
  }
  for (const file of ['LICENSE', 'NOTICE', 'COPYRIGHT.md', 'licenses/sing-box-dashboard.txt']) copy(file)
  copy('THIRD_PARTY_NOTICES.txt', 'licenses/THIRD_PARTY_NOTICES.txt')
  copy('app/src/main/assets/licenses/ss-plugins.txt', 'licenses/ss-plugins.txt')
  fs.appendFileSync(path.join(res, 'NOTICE'), 'changed')
  await assert.rejects(tryPack(), /Invalid distribution notice/)
  copy('NOTICE')
  for (const file of ['LICENSES.chromium.html', 'LICENSE.electron.txt', 'sb-dashboard/index.html', 'sb-dashboard/licenses/NotoColorEmoji-OFL.txt']) {
    fs.mkdirSync(path.dirname(path.join(res, file)), { recursive: true })
    fs.writeFileSync(path.join(res, file), 'fixture')
  }
  await assert.rejects(tryPack(), /same edition/)
  assert(fs.existsSync(pack('es_419')))
  tags = 'with_gvisor'
  await afterPack({ appOutDir: root, electronPlatformName: 'darwin', packager })
  assert(!fs.existsSync(path.dirname(pack('es_419'))))
  for (const lang of [...languages, 'fr']) assert.equal(fs.readFileSync(pack(lang), 'utf8'), lang)
  assert.equal(fs.readFileSync(path.join(resources, 'resources.pak'), 'utf8'), 'shared')
  assert.equal(pruneMacLocales(bundle, languages), 0)
})

test('Mac packaging fails before any removal on invalid lists or missing and empty packs', t => {
  const { bundle, pack } = fixture(t)
  for (const invalid of [undefined, [], ['zh_CN'], ['en', '../en'], ['en', 'de']]) {
    assert.throws(() => pruneMacLocales(bundle, invalid), /Invalid|Missing/)
  }
  fs.truncateSync(pack('zh_TW'))
  assert.throws(() => pruneMacLocales(bundle, languages), /zh_TW/)
  assert(fs.existsSync(pack('fr')) && fs.existsSync(pack('es_419')))
})

test('Mac locale cleanup never follows directory or file aliases', { skip: process.platform === 'win32' }, t => {
  const { root, bundle, resources, pack } = fixture(t)
  const outside = path.join(root, 'other')
  fs.mkdirSync(outside)
  fs.writeFileSync(path.join(outside, 'locale.pak'), 'untouched')
  fs.symlinkSync(outside, path.dirname(pack('de')))
  fs.mkdirSync(path.dirname(pack('ja')))
  fs.symlinkSync(path.join(outside, 'locale.pak'), pack('ja'))
  assert.equal(pruneMacLocales(bundle, languages), 2)
  assert(fs.lstatSync(pack('ja')).isSymbolicLink())
  assert.equal(fs.readFileSync(pack('de'), 'utf8'), 'untouched')
  fs.renameSync(resources, resources + '.original')
  fs.symlinkSync(resources + '.original', resources)
  assert.throws(() => pruneMacLocales(bundle, languages), /layout/)
})
