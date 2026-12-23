// Exercise the two packaged cores over local stdio. No native UI or network access.
const assert = require('node:assert/strict')
const { spawn, execFileSync } = require('node:child_process')
const { once } = require('node:events')
const fs = require('node:fs')
const path = require('node:path')
const { createInterface } = require('node:readline')
const { randomUUID } = require('node:crypto')
const release = require('../src/shared/mac-release.json')
const lab = require('../src/shared/mac-lab.json')

assert.equal(process.platform, 'darwin')
assert(process.getuid() !== 0 && process.getuid() === process.geteuid())
const dist = fs.realpathSync(process.argv[2])
assert(!dist.startsWith('/Applications/') && !dist.startsWith('/Volumes/'))
const password = '隔离备份-' + randomUUID()
const credential = randomUUID()
const nodeSecret = randomUUID()

async function withCore(info, test) {
  const app = path.join(dist, info.productName + '.app')
  const core = path.join(app, 'Contents/Resources/bin', info.coreName)
  assert.equal(fs.realpathSync(core), core)
  assert.equal(fs.statSync(core).mode & 0o6000, 0)
  execFileSync('/usr/bin/codesign', ['--verify', '--strict', '--deep', app])
  const home = fs.mkdtempSync('/private/tmp/boreal-backup-')
  const dir = path.join(home, 'Library/Application Support', info.dataName)
  const state = path.join(dir, 'hacbox-state.json')
  const policy = [
    '(version 1)(allow default)(deny network*)',
    '(deny file-read* (subpath "/Users") (subpath "/Applications") (subpath "/Volumes"))',
    '(allow file-read* (subpath (param "APP")))',
    '(deny file-write* (require-not (subpath (param "HOME"))))',
    '(deny process-exec (require-not (literal (param "CORE"))))'
  ].join('\n')
  const child = spawn('/usr/bin/sandbox-exec', [
    '-D', 'HOME=' + home, '-D', 'APP=' + app, '-D', 'CORE=' + core, '-p', policy,
    core, '--stdio', '--data-dir', dir
  ], {
    cwd: home, stdio: ['pipe', 'pipe', 'ignore'], timeout: 30000,
    env: { HOME: home, CFFIXED_USER_HOME: home, TMPDIR: home, PATH: '/usr/bin:/bin' }
  })
  const closed = once(child, 'close')
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]()
  let seq = 0
  async function rpc(method, params = {}, expected) {
    const id = ++seq
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n')
    for (;;) {
      const { value, done } = await lines.next()
      assert(!done, 'unexpected stdio EOF')
      assert(!value.includes(credential) && !value.includes(password), 'session secret in RPC')
      const msg = JSON.parse(value)
      if (msg.id !== id) continue
      assert.equal(msg.error?.message, expected, method + ' did not return the expected result')
      return msg.result
    }
  }
  try {
    // A disposable release cannot authorize a system service. Verify refusal
    // separately and give each device a distinct, non-default local setting.
    if (info === release) {
      const fresh = await rpc('state/get')
      assert.equal(fresh.status.state, 'STOPPED')
      assert(!fresh.status.systemProxyActive && !fresh.status.tunActive && !fresh.status.proxyRecoveryPending)
      assert.equal(fresh.settings.systemProxyEnabled, true)
      const disabled = await rpc('settings/update', {
        fields: ['systemProxyEnabled'], settings: { systemProxyEnabled: false }
      })
      assert.equal(disabled.settings.systemProxyEnabled, false)
      assert.equal(disabled.status.state, 'STOPPED')
      assert(!disabled.status.systemProxyActive && !disabled.status.tunActive)
      await rpc('settings/update', { fields: ['systemProxyEnabled'], settings: { systemProxyEnabled: true } },
        'mac_network_service_required')
    }
    const mixedPort = info.defaultMixedPort + 600
    const patch = { webdavPassword: credential, syncEncryptionPassword: credential, mixedPort }
    const initial = await rpc('settings/update', { fields: Object.keys(patch), settings: patch })
    assert(initial.webdavPasswordSet && initial.syncEncryptionPasswordSet)
    assert.equal(initial.status.state, 'STOPPED')
    const result = await test(rpc)
    const final = await rpc('state/get')
    assert.equal(final.status.state, 'STOPPED')
    assert(!final.status.systemProxyActive && !final.status.tunActive)
    assert.equal(final.status.macNetwork.edition, info.edition)
    assert.equal(final.settings.systemProxyEnabled, false)
    assert.equal(final.settings.tunEnabled, false)
    assert.equal(final.settings.mixedPort, mixedPort)
    assert.equal(final.settings.syncFileName, info.syncFileName)
    assert(final.webdavPasswordSet && final.syncEncryptionPasswordSet)
    assert.equal(final.profiles.length, 1)
    assert(final.profiles[0].config.password === nodeSecret, 'node credential not restored')
    assert(!fs.readFileSync(state, 'utf8').includes(credential))
    assert.equal(fs.statSync(state).mode & 0o777, 0o600)
    return result
  } finally {
    child.stdin.end()
    const [code] = await closed
    fs.rmSync(home, { recursive: true, force: true })
    assert.equal(code, 0)
  }
}

async function restore(rpc, json) {
  await rpc('backup/preview', { json, password: password + 'x' }, 'backup_password')
  const preview = await rpc('backup/preview', { json, password })
  assert.equal(preview.encrypted, true)
  assert.equal(preview.profiles, 1)
  assert(!JSON.stringify(preview).includes(nodeSecret))
  const confirmation = { json, password, token: preview.token, confirm: true }
  await rpc('backup/import', confirmation)
  await rpc('backup/import', confirmation, 'backup_stale')
  await rpc('backup/preview', { json: '{}' }, 'backup_invalid')
}

async function verify() {
  const first = await withCore(release, async rpc => {
    await rpc('profile/save', {
      groupId: 1, name: 'test-node', protocol: 'HTTP',
      config: { protocol: 'HTTP', server: 'offline.invalid', serverPort: 8443, password: nodeSecret }
    })
    const { json } = await rpc('backup/export', { password })
    assert(!json.includes(nodeSecret) && !json.includes('offline.invalid'))
    assert.equal(JSON.parse(json).format, 'boreal-backup')
    return json
  })
  const second = await withCore(lab, async rpc => {
    await restore(rpc, first)
    return (await rpc('backup/export', { password })).json
  })
  await withCore(release, rpc => restore(rpc, second))
  console.log('Encrypted round trip release → Lab → release, stopped cores, device and password isolation verified')
}
verify().catch(error => { console.error(error.message); process.exitCode = 1 })
