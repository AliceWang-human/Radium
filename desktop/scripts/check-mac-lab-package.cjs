// Verify a locally built package without opening Electron or starting the proxy engine.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { execFileSync, spawnSync } = require('node:child_process')
const lab = require('../src/shared/mac-lab.json')
const pkg = require('../package.json')

assert.equal(process.platform, 'darwin')
const app = path.resolve(process.argv[2] || path.join(__dirname, '../dist/mac-arm64/Barium Lab.app'))
assert.equal(path.basename(app), 'Barium Lab.app')
const contents = path.join(app, 'Contents')
const resources = path.join(contents, 'Resources')
const plist = path.join(contents, 'Info.plist')
const value = key => execFileSync('/usr/bin/plutil', ['-extract', key, 'raw', '-o', '-', plist], { encoding: 'utf8' }).trim()
assert.equal(value('CFBundleName'), lab.productName)
assert.equal(value('CFBundleIdentifier'), lab.appId)
assert.equal(value('CFBundleVersion'), pkg.displayVersion || pkg.version)
assert.equal(value('CFBundleExecutable'), lab.productName)
execFileSync('/usr/bin/codesign', ['--verify', '--deep', '--strict', app])
assert.deepEqual(fs.readdirSync(path.join(resources, 'bin')), [lab.coreName])
const core = path.join(resources, 'bin', lab.coreName)
assert(fs.lstatSync(core).isFile() && !(fs.statSync(core).mode & 0o6000))
const rules = fs.readdirSync(path.join(resources, 'rulesets')).filter(name => name.endsWith('.srs'))
assert(rules.length > 0)
for (const file of ['app.asar', 'icons/barium-lab.png', 'sb-dashboard/index.html', 'NOTICE', 'LICENSE']) {
  assert(fs.statSync(path.join(resources, file)).size > 0, file)
}
console.log(lab.productName, value('CFBundleVersion'), lab.appId, rules.length, 'offline rulesets, strict signature verified')

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'boreal-suite-'))
try {
  const support = path.join(home, 'Library', 'Application Support')
  const original = path.join(support, 'HacBox')
  const profile = path.join(support, lab.dataName)
  const fixtures = new Map([
    [path.join(original, 'hacbox-state.json'), '{"settings":{"mixedPort":2080}}'],
    [path.join(original, 'background-endpoint.json'), '{"binaryPath":"hacbox-core"}'],
    [path.join(home, '.gitconfig'), '[http]\n proxy = http://127.0.0.1:2080\n'],
    [path.join(home, '.npmrc'), 'proxy=http://127.0.0.1:2080\n'],
    [path.join(home, '.config/pip/pip.conf'), '[global]\nproxy = http://127.0.0.1:2080\n'],
    [path.join(home, '.cargo/config.toml'), '[http]\nproxy = "http://127.0.0.1:2080"\n']
  ])
  for (const [file, data] of fixtures) {
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.writeFileSync(file, data, { mode: 0o600 })
  }
  const baseline = [...fixtures.keys()].map(file => fs.statSync(file).ino)
  const run = (args, input = '') => spawnSync(core, args, {
    cwd: home, input, timeout: 8000, encoding: 'utf8',
    env: { HOME: home, TMPDIR: home, PATH: '/usr/bin:/bin' }
  })
  const refused = run(['--stdio', '--data-dir', original])
  assert.equal(refused.status, 1)
  assert.match(refused.stderr, /requires its own application support directory/)
  function rpc(method, params = {}) {
    // One stopped-core call per process, testing both cold start and persistence.
    const result = run(['--stdio', '--data-dir', profile], JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) + '\n')
    assert.equal(result.status, 0, result.stderr || String(result.error))
    const reply = result.stdout.trim().split('\n').map(line => JSON.parse(line)).find(row => row.id === 1)
    assert(reply && !reply.error, reply?.error?.message || 'missing RPC response')
    assert.equal(reply.result.status.state, 'STOPPED')
    assert.equal(reply.result.status.systemProxyActive, false)
    return reply.result.settings
  }
  const initial = rpc('state/get')
  assert.equal(initial.mixedPort, lab.defaultMixedPort)
  assert.equal(initial.syncFileName, lab.syncFileName)
  for (const key of ['allowLan', 'systemProxyEnabled', 'tunEnabled', 'launchAtLogin', 'autoCheckUpdate', 'autoConnect']) {
    assert.equal(initial[key], false, key)
  }
  assert.equal(rpc('settings/update', { fields: ['mixedPort'], settings: { mixedPort: 17891 } }).mixedPort, 17891)
  assert.equal(rpc('state/get').mixedPort, 17891)
  assert.equal(fs.existsSync(path.join(profile, 'mac-system-proxy-v1.json')), false)
  assert.deepEqual(fs.readdirSync(original).sort(), ['background-endpoint.json', 'hacbox-state.json'])
  for (const [file, data] of fixtures) assert.equal(fs.readFileSync(file, 'utf8'), data)
  assert.deepEqual([...fixtures.keys()].map(file => fs.statSync(file).ino), baseline)
  console.log('Isolated stdio, defaults, port change and restart passed. All six fixtures unchanged.')
} finally {
  fs.rmSync(home, { recursive: true, force: true })
}
