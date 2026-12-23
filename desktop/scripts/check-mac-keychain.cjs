// Fresh and migrated v2 stores work with no access to the login Keychain.
// --fixture-cores points at separate, test-only builds with an injected item store.
const fs = require('node:fs')
const path = require('node:path')
const assert = require('node:assert/strict')
const { randomUUID } = require('node:crypto')
const { spawnSync, execFileSync } = require('node:child_process')

assert.equal(process.platform, 'darwin')
assert(process.getuid() > 0 && process.getuid() === process.geteuid())
const fixture = process.argv[2] === '--fixture-cores'
const base = fs.realpathSync(process.argv[fixture ? 3 : 2])
assert(!base.startsWith('/Applications/') && !base.startsWith('/Volumes/'))
if (fixture) assert(base.startsWith('/private/tmp/'))
const policy = [
  '(version 1)(allow default)(deny network*)',
  '(deny file-read* (subpath "/Users") (subpath "/Applications") (subpath "/Volumes"))',
  '(allow file-read* (subpath (param "APP")))',
  '(deny file-write* (require-not (subpath (param "HOME"))))',
  '(deny process-exec (require-not (literal (param "CORE"))))'
].join('\n')

for (const edition of ['lab', 'release']) {
  const meta = require('../src/shared/mac-' + edition + '.json')
  const app = fixture ? base : path.join(base, meta.productName + '.app')
  const core = fixture ? path.join(base, edition) : path.join(app, 'Contents/Resources/bin', meta.coreName)
  assert.equal(fs.realpathSync(core), core)
  assert.equal(fs.statSync(core).mode & 0o6000, 0)
  if (!fixture) {
    execFileSync('/usr/bin/codesign', ['--verify', '--strict', '--deep', app])
    // The overlay used by --fixture-cores must never be present in a product.
    assert(!fs.readFileSync(core).includes('requires isolated fixture'))
  }
  const home = fs.mkdtempSync('/private/tmp/boreal-vault-test-')
  const dir = path.join(home, 'Library/Application Support', meta.dataName)
  const file = path.join(dir, 'hacbox-state.json')
  const secrets = Array.from({ length: 4 }, () => randomUUID())
  const old = JSON.stringify({
    version: 1,
    settings: { webdavPassword: secrets[0], syncEncryptionPassword: secrets[1], mixedPort: meta.defaultMixedPort },
    groups: [{ id: 1, type: 'MANUAL', name: 'fixture', subscriptionUrl: 'https://offline.invalid/' + secrets[2] }],
    profiles: [{ id: 1, groupId: 1, name: 'fixture', protocol: 'HTTP', config: {
      protocol: 'HTTP', server: 'offline.invalid', serverPort: 443, password: secrets[3]
    } }],
    rules: []
  })
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  fs.writeFileSync(file, old, { mode: 0o600 })
  function request(method = 'state/get', params = {}, expectedError, bundle = app) {
    const binary = bundle === app ? core : path.join(bundle, 'Contents/Resources/bin', meta.coreName)
    const r = spawnSync('/usr/bin/sandbox-exec', [
      '-D', 'HOME=' + home, '-D', 'APP=' + bundle, '-D', 'CORE=' + binary, '-p', policy,
      binary, '--stdio', '--data-dir', dir
    ], { cwd: home, timeout: 15000, stdio: 'pipe', encoding: 'utf8',
      env: { HOME: home, CFFIXED_USER_HOME: home, TMPDIR: home, PATH: '/usr/bin:/bin' },
      input: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) + '\n' })
    assert(!r.error)
    assert(!secrets.some(s => r.stderr.includes(s)))
    assert(!r.stdout.includes(secrets[0]) && !r.stdout.includes(secrets[1]))
    assert(r.stderr.includes('mac_state_unlocking'))
    if (expectedError) {
      assert.equal(r.status, 78)
      assert(r.stderr.includes(expectedError))
      assert(!r.stderr.includes('mac_state_unlocked'))
      return
    }
    assert.equal(r.status, 0)
    assert(r.stderr.includes('mac_state_unlocked'))
    const msg = r.stdout.trim().split('\n').map(JSON.parse).find(x => x.id === 1)
    assert(msg && msg.result && !msg.error)
    const snap = msg.result
    assert.equal(snap.status.state, 'STOPPED')
    assert.equal(snap.status.macNetwork.edition, edition)
    assert(!snap.settings.tunEnabled && !snap.settings.systemProxyEnabled)
    assert(snap.profiles[0].config.password === secrets[3])
    assert(snap.groups[0].subscriptionUrl.endsWith(secrets[2]))
    const disk = fs.readFileSync(file, 'utf8')
    assert.equal(JSON.parse(disk).format, 'boreal-local-state-v2')
    assert(!secrets.some(s => disk.includes(s)))
    assert.equal(fs.statSync(file).mode & 0o777, 0o600)
    return snap
  }
  try {
    const keyDir = path.join(dir, '.boreal-local-v2')
    const key = path.join(keyDir, 'device.key')
    // Optionally seed the encrypted state using a verified previous release.
    // Only disposable copies are accepted. Never start a listener or read a real profile.
    let previousKey
    if (!fixture && process.argv[3] === '--from-boreal') {
      const previous = path.join(fs.realpathSync(process.argv[4]), meta.dataName + '.app')
      assert(previous.startsWith('/private/tmp/') && fs.realpathSync(previous) === previous)
      const binary = path.join(previous, 'Contents/Resources/bin', meta.coreName)
      assert.equal(fs.realpathSync(binary), binary)
      assert.equal(fs.statSync(binary).mode & 0o6000, 0)
      execFileSync('/usr/bin/codesign', ['--verify', '--strict', '--deep', previous])
      const snap = request('settings/update', { fields: ['mixedPort'], settings: { mixedPort: 25147 } }, undefined, previous)
      assert.equal(snap.settings.mixedPort, 25147)
      previousKey = fs.readFileSync(key)
    }
    for (let restart = 0; restart < 3; restart++) {
      const snap = request()
      if (previousKey) {
        assert.equal(snap.settings.mixedPort, 25147)
        assert(previousKey.equals(fs.readFileSync(key)))
        assert(!fs.existsSync(path.join(home, 'Library/Application Support', meta.productName)))
      }
      assert(snap.webdavPasswordSet && snap.syncEncryptionPasswordSet)
      assert.equal(fs.statSync(keyDir).mode & 0o777, 0o700)
      assert.equal(fs.statSync(key).mode & 0o777, 0o600)
      assert.equal(fs.statSync(key).size, 32)
      assert(!fs.readdirSync(home).some(name => name.startsWith('simulated-')))
    }
    if (previousKey) console.log(edition, 'Boreal → Barium retained node, subscription, settings and key across 3 restarts')
    const fields = ['webdavPassword', 'syncEncryptionPassword']
    request('settings/update', { fields, settings: { webdavPassword: '', syncEncryptionPassword: '' } })
    const cleared = request()
    assert(!cleared.webdavPasswordSet && !cleared.syncEncryptionPasswordSet)
    const untouched = fs.readFileSync(file)
    fs.renameSync(key, key + '.offline')
    request('state/get', {}, 'mac_state_invalid')
    assert(fs.readFileSync(file).equals(untouched) && !fs.existsSync(key))
    fs.renameSync(key + '.offline', key)
    request()
    console.log(edition, 'no Keychain, migration, three restarts, clear and missing-key preservation passed')
  } finally {
    fs.rmSync(home, { recursive: true, force: true })
  }
}
