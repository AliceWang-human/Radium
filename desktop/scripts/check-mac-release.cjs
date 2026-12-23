// Verify a release artifact without starting the engine or reading system preferences.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { execFileSync } = require('node:child_process')
const release = require('../src/shared/mac-release.json')
const app = fs.realpathSync(process.argv[2])
const core = path.join(app, 'Contents/Resources/bin', release.coreName)
assert.equal(process.platform, 'darwin')
assert(process.getuid() && process.getuid() === process.geteuid())
assert.equal(path.basename(app), 'Barium.app')
assert(!app.includes('/Applications/'))
assert.equal(fs.realpathSync(core), core)
assert.equal(fs.statSync(core).mode & 0o6000, 0)
execFileSync('/usr/bin/codesign', ['--verify', '--strict', '--deep', app])
assert.equal(execFileSync('/usr/bin/plutil', ['-extract', 'CFBundleIdentifier', 'raw',
  '-o', '-', path.join(app, 'Contents/Info.plist')], { encoding: 'utf8' }).trim(), release.appId)

const home = fs.mkdtempSync('/private/tmp/boreal-release-')
const support = path.join(home, 'Library/Application Support')
const profile = path.join(support, release.dataName)
const policy = [
  '(version 1)(allow default)(deny network*)',
  '(deny file-read* (subpath "/Users") (subpath "/Applications") (subpath "/Volumes"))',
  '(allow file-read* (subpath (param "APP")))',
  '(deny file-write* (require-not (subpath (param "HOME"))))',
  '(deny process-exec (require-not (literal (param "CORE"))))'
].join('\n')
const run = (dir, args, input = '') => execFileSync('/usr/bin/sandbox-exec', [
  '-D', 'HOME=' + home, '-D', 'APP=' + app, '-D', 'CORE=' + core, '-p', policy,
  core, '--data-dir', dir, ...args
], { cwd: home, timeout: 12000, encoding: 'utf8', stdio: 'pipe', input,
  env: { HOME: home, CFFIXED_USER_HOME: home, TMPDIR: home, PATH: '/usr/bin:/bin' } })
let seq = 0
function request(changes, error, verify) {
  const id = ++seq
  const method = changes ? 'settings/update' : 'state/get'
  const params = changes ? { fields: Object.keys(changes), settings: changes } : {}
  const input = JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n'
  const row = run(profile, ['--stdio'], input).trim().split('\n').map(JSON.parse).find(r => r.id === id)
  if (error) {
    assert.match(row.error?.message || '', error)
    return
  }
  assert(!row.error, row.error?.message)
  const { settings, status, privilege } = row.result
  assert.equal(status.state, 'STOPPED')
  assert.deepEqual(status.macNetwork, { edition: 'release', tun: true, systemProxy: true, perApp: true })
  assert(!status.systemProxyActive && !status.tunActive && !status.proxyRecoveryPending && !privilege.tunReady)
  assert(!settings.allowLan && !settings.tunEnabled && !settings.autoConnect)
  assert.equal(settings.mixedPort, release.defaultMixedPort)
  assert.equal(settings.syncFileName, release.syncFileName)
  if (verify) verify(settings)
  return settings.systemProxyEnabled
}
try {
  for (const name of ['HacBox', 'Boreal Lab']) {
    const dir = path.join(support, name)
    fs.mkdirSync(dir, { recursive: true })
    fs.writeFileSync(path.join(dir, 'hacbox-state.json'), name)
    assert.throws(() => run(dir, ['--stdio']), e => /own application support directory/.test(String(e.stderr)))
  }
  // The release preselects system proxy on first launch. request() also
  // verifies that this preference has not activated either network mode.
  assert.equal(request(), true)
  assert.equal(request({ systemProxyEnabled: false }), false)
  assert.equal(request(), false)
  for (const flag of ['--set-sysproxy', '--sync-sysproxy']) {
    assert.throws(() => run(profile, [flag, '127.0.0.1:17891']), e => /running application/.test(String(e.stderr)))
  }
  // No installed service is reachable from a temporary app. An unsuccessful
  // request must not arm a future launch, even if the mode is saved to disk.
  request({ systemProxyEnabled: true }, /mac_network_service_required/)
  assert.equal(request(), false)
  request({ systemProxyEnabled: true, tunEnabled: true }, /mac_network_service_required/)
  request({ systemProxyEnabled: false, tunEnabled: true }, /mac_tun_authorization_required/)
  request({ allowLan: true }, /LAN/)
  assert.equal(request(), false)
  // Reopen the encrypted profile for each edit. An idle service is not
  // needed to maintain either list and neither list may arm TUN.
  const app = { id: 'example', name: 'Example', matchMode: 'bundle_prefix', pattern: '/Applications/Example.app', enabled: true }
  const checkList = (bypass, selected) => settings => {
    assert.equal(settings.perAppBypassMode, bypass)
    assert.equal(settings.perAppEnabled, true)
    assert.equal(settings.systemProxyEnabled, false)
    assert.deepEqual((settings.perAppEntries || []).map(e => e.pattern), selected ? [app.pattern] : [])
  }
  request({ perAppEnabled: true, perAppBypassMode: true, perAppEntries: [app] }, null, checkList(true, true))
  request(null, null, checkList(true, true))
  request({ perAppBypassMode: false }, null, checkList(false, false))
  request({ perAppBypassMode: true }, null, checkList(true, true))
  request({ winBridgeEnabled: true }, /mac_unsupported_mode/)
  request(null, null, checkList(true, true))
  console.log('PASS persisted per-app lists, independent directions, no takeover, Windows bridge rejected')
  // A previous installation may already have this preference saved. Check
  // both persistence and the ability to turn it off without authorization.
  const db = path.join(profile, 'hacbox-state.json')
  fs.renameSync(db, db + '.fixture-backup')
  fs.writeFileSync(db, JSON.stringify({
    version: 1, profiles: [], groups: [], rules: [],
    settings: { mixedPort: release.defaultMixedPort, syncFileName: release.syncFileName, systemProxyEnabled: true }
  }), { mode: 0o600, flag: 'wx' })
  assert.equal(request(), true)
  assert.equal(request(), true)
  assert.equal(request({ systemProxyEnabled: false }), false)
  assert.equal(request(), false)
  assert(!fs.existsSync(path.join(profile, 'boreal-mac-proxy-v1.json')))
  for (const name of ['HacBox', 'Boreal Lab']) {
    assert.equal(fs.readFileSync(path.join(support, name, 'hacbox-state.json'), 'utf8'), name)
    assert.deepEqual(fs.readdirSync(path.join(support, name)), ['hacbox-state.json'])
  }
  console.log('PASS release identity, independent directories, stopped mode persistence, combined mode and authorization checks')
} finally {
  fs.rmSync(home, { recursive: true, force: true })
}
