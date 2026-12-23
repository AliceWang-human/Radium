// Run with node desktop/scripts/check-mac-lab-tools.cjs [path to the packaged boreal-lab-core].
// Each request uses a new, stopped stdio core. Seed existing links only in
// this temporary HOME. Positive live links run in check-mac-lab-traffic.cjs.
// Requires macOS sandbox-exec, Git, npm alongside Node, Python 3 with pip and a TOML reader.
const assert = require('node:assert/strict')
const { createHash } = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const { execFileSync } = require('node:child_process')
const lab = require('../src/shared/mac-lab.json')

assert.equal(process.platform, 'darwin')
assert.notEqual(process.getuid(), 0)
assert.equal(process.getuid(), process.geteuid())
const suffix = path.join('Barium Lab.app', 'Contents/Resources/bin/boreal-lab-core')
const core = fs.realpathSync(process.argv[2] || path.join(__dirname, '../dist/mac-arm64', suffix))
assert(core.endsWith('/' + suffix) && !core.startsWith('/Applications/'), 'use a local Barium Lab package')
const app = path.resolve(core, '../../../..')
const file = fs.lstatSync(core)
assert(file.isFile() && !(file.mode & 0o6000), 'refusing a privileged or non-file core')
const npm = fs.realpathSync(path.join(path.dirname(process.execPath), 'npm'))
const home = fs.mkdtempSync('/private/tmp/boreal-tools-')
const support = path.join(home, 'Library/Application Support')
const profile = path.join(support, lab.dataName)
const sentinel = path.join(support, 'HacBox/hacbox-state.json')
const url = port => 'http://127.0.0.1:' + port
const tools = {
  git: {
    name: '.gitconfig',
    clean: '[user]\nname = Test User\n[http]\nversion = HTTP/2',
    foreign: '[http]\nproxy = ' + url(2080) + '\n'
  },
  npm_pnpm: {
    name: '.npmrc',
    clean: 'registry=https://example.invalid/\r\n//example.invalid/:_authToken=fixture-only\r\n',
    foreign: 'proxy=' + url(17891) + '\n'
  },
  python_uv: {
    name: '.config/pip/pip.conf',
    clean: '[global]\r\n  timeout = 17\r\n[install]\r\nno-deps = true',
    foreign: '[global]\nproxy = ' + url(2080) + '\n'
  },
  cargo_go: {
    name: '.cargo/config.toml',
    clean: '[http] # preserve\ntimeout = 19\n[build]\njobs = 3\n',
    foreign: '[http]\nproxy = "http://example.invalid:3128"\n'
  }
}
const ids = Object.keys(tools)
const config = id => path.join(home, tools[id].name)
const owner = id => path.join(profile, 'tool-sync-' + id + '.json')
const phase6 = process.argv[3] === '--phase6'
const journal = path.join(profile, 'mac-system-proxy-v1.json')
let legacyRecord

// Even if a future sync implementation tries to enumerate apps, deny that access.
// Deny those reads as well as network access, helper launches and writes outside HOME.
// Never fall back to an unsandboxed core if this sandbox cannot be applied.
const restrictions = `(version 1)
(allow default)
(deny network*)
(deny file-write* (require-not (subpath (param "TEST_HOME"))))
(deny file-read* (subpath "/Users") (subpath "/Applications") (subpath "/System/Applications"))
(allow file-read* (subpath (param "TEST_BUNDLE")))`
function run(executable, args, options = {}) {
  const isCore = executable === core
  let policy = restrictions
  if (isCore) policy += '\n(deny process-exec (require-not (literal (param "CORE"))))'
  // Git opens /dev/null with O_RDWR even for a read-only config lookup.
  if (executable === '/usr/bin/git') policy += '\n(allow file-write-data (literal "/dev/null"))'
  return execFileSync('/usr/bin/sandbox-exec', [
    '-D', 'TEST_HOME=' + home, '-D', 'TEST_BUNDLE=' + (isCore ? app : home), '-D', 'CORE=' + core,
    '-p', policy, executable, ...args
  ], {
    encoding: 'utf8', cwd: home, timeout: 15000, maxBuffer: 8 * 1024 * 1024,
    input: options.input || '',
    env: { HOME: home, TMPDIR: home, PATH: '/usr/bin:/bin', ...options.env }
  }).trim()
}

function write(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
  fs.writeFileSync(file, data, { mode: 0o600 })
}
function snapshot(file) {
  const stat = fs.lstatSync(file, { bigint: true })
  assert(stat.isFile())
  return { content: fs.readFileSync(file), ino: stat.ino, mode: stat.mode, mtime: stat.mtimeNs }
}
function files() {
  return ids.map(id => snapshot(config(id)))
}

let count = 0
function rpc(method, params, expectedError) {
  assert(['state/get', 'settings/update', 'apps/syncLocalTool', 'localPort/forgetTool', 'localPort/tools'].includes(method))
  const id = ++count
  const input = JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n'
  const output = run(core, ['--stdio', '--data-dir', profile], { input })
  const row = output.split('\n').map(line => JSON.parse(line)).find(reply => reply.id === id)
  assert(row, 'missing reply from ' + method)
  if (legacyRecord) assert.deepEqual(snapshot(journal), legacyRecord)
  else assert.equal(fs.existsSync(journal), false)
  for (const name of ['service-endpoint.json', 'background-endpoint.json']) {
    assert.equal(fs.existsSync(path.join(profile, name)), false)
  }
  if (expectedError) {
    assert.match(row.error?.message || '', expectedError)
    return
  }
  assert(!row.error, row.error?.message)
  if (method === 'state/get' || method === 'settings/update') {
    if (phase6) {
      assert.deepEqual(row.result.status.macNetwork, { edition: 'lab', systemProxy: false, tun: false })
      assert.equal(!!row.result.status.proxyRecoveryPending, !!legacyRecord)
    }
    assert.equal(row.result.status.state, 'STOPPED')
    assert.equal(row.result.status.systemProxyActive, false)
    for (const flag of ['systemProxyEnabled', 'tunEnabled', 'autoConnect', 'allowLan']) {
      assert.equal(row.result.settings[flag], false, flag)
    }
  }
  return row.result
}
function portIs(port) {
  assert.equal(rpc('state/get', {}).settings.mixedPort, port)
}
function changePort(port, warning = false) {
  const result = rpc('settings/update', { fields: ['mixedPort'], settings: { mixedPort: port } })
  assert.equal(result.settings.mixedPort, port)
  assert.equal(!!result.toolSyncWarning, warning)
  portIs(port)
}
function unlink(id, expectedError) {
  const bundles = rpc('apps/syncLocalTool', { id, enable: false }, expectedError)
  if (expectedError) return
  const tool = bundles.find(b => b.id === id)
  assert.equal(tool?.syncActive, false, id + ' reported sync state')
  assert.equal(tool.syncTarget || '', '')
}
function rejectLink(id, expectedPort) {
  rpc('apps/syncLocalTool', { id, enable: true, expectedPort }, /local_port_not_ready/)
}

// Simulate a prior verified binding without making an exception for test
// clients in the packaged core. A claim is checked against the entire file.
function seedLink(id, port, created = false) {
  assert(!fs.existsSync(owner(id)))
  const base = created ? '' : tools[id].clean
  if (created) assert(!fs.existsSync(config(id)))
  else assert.equal(fs.readFileSync(config(id), 'utf8'), base)
  const marker = 'B'.repeat(26)
  const inline = !created && ['python_uv', 'cargo_go'].includes(id)
  const proxy = url(port)
  let offset = base.length
  let block = '\n# ' + lab.dataName + ' managed proxy ' + marker + '\n'
  if (id === 'git') block += '[http]\n\tproxy = ' + proxy + '\n[https]\n\tproxy = ' + proxy + '\n'
  if (id === 'npm_pnpm') block += 'proxy=' + proxy + '\nhttps-proxy=' + proxy + '\n'
  if (id === 'python_uv') {
    if (inline) offset = base.indexOf('[install]')
    else block += '[global]\n'
    block += 'proxy = ' + proxy + '\n'
  }
  if (id === 'cargo_go') {
    if (inline) offset = base.indexOf('\n') + 1
    else block += '[http]\n'
    block += 'proxy = "' + proxy + '"\n'
  }
  assert(offset >= 0)
  const text = base.slice(0, offset) + block + base.slice(offset)
  write(config(id), text)
  write(owner(id), JSON.stringify({
    Current: {
      Port: port, Marker: marker, Created: created, Inline: inline,
      Digest: Array.from(createHash('sha256').update(text).digest())
    },
    Pending: null
  }))
}

function checkReaders(port) {
  const expected = url(port)
  const git = key => run('/usr/bin/git', ['config', '--file', config('git'), '--get-all', key],
    { env: { GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0' } })
  assert.equal(git('http.proxy'), expected)
  assert.equal(git('https.proxy'), expected)
  assert.equal(git('http.version'), 'HTTP/2')
  const result = run(process.execPath, [npm, 'config', 'get', 'proxy', 'https-proxy'], { env: {
    NPM_CONFIG_USERCONFIG: config('npm_pnpm'),
    NPM_CONFIG_GLOBALCONFIG: path.join(home, 'empty-global.npmrc'),
    NPM_CONFIG_OFFLINE: 'true', NPM_CONFIG_IGNORE_SCRIPTS: 'true', NPM_CONFIG_UPDATE_NOTIFIER: 'false'
  } })
  assert.deepEqual(result.split('\n').sort(), ['https-proxy=' + expected, 'proxy=' + expected])
  const pip = key => run('/usr/bin/python3', ['-I', '-B', '-m', 'pip', 'config', '--user', 'get', key], {
    env: { PIP_NO_INDEX: '1', PIP_DISABLE_PIP_VERSION_CHECK: '1' }
  })
  assert.equal(pip('global.proxy'), expected)
  assert.equal(pip('global.timeout'), '17')
  const cargo = run('/usr/bin/python3', ['-I', '-B', '-c', `
import json, sys
try:
    import tomllib as toml
except ImportError:
    from pip._vendor import tomli as toml
with open(sys.argv[1], encoding='utf-8') as f:
    print(json.dumps(toml.loads(f.read())))
`, config('cargo_go')])
  assert.deepEqual(JSON.parse(cargo), { http: { timeout: 19, proxy: expected }, build: { jobs: 3 } })
  console.log('PASS Git, npm, pip and Cargo TOML read the managed proxy on port', port)
}

try {
  const env = { HOME: home, TMPDIR: home, PATH: '/usr/bin:/bin' }
  const identifier = execFileSync('/usr/bin/plutil',
    ['-extract', 'CFBundleIdentifier', 'raw', '-o', '-', path.join(app, 'Contents/Info.plist')], { encoding: 'utf8', env })
  assert.equal(identifier.trim(), lab.appId)
  execFileSync('/usr/bin/codesign', ['--verify', '--strict', core], { env })
  console.log('Checked packaged core', core)
  console.log('SHA-256', createHash('sha256').update(fs.readFileSync(core)).digest('hex'))

  write(sentinel, '{"settings":{"mixedPort":2080}}')
  const previous = snapshot(sentinel)
  portIs(lab.defaultMixedPort)
  for (const id of ids) {
    assert(!fs.existsSync(config(id)))
    rejectLink(id)
    rejectLink(id, lab.defaultMixedPort)
    assert(!fs.existsSync(config(id)) && !fs.existsSync(owner(id)))
    seedLink(id, lab.defaultMixedPort, true)
    assert.equal(fs.statSync(config(id)).mode & 0o777, 0o600)
    unlink(id)
    assert(!fs.existsSync(config(id)) && !fs.existsSync(owner(id)))
  }
  console.log('PASS binding denied when stopped with and without a port, seeded links removed on unlink')

  for (const id of ids) write(config(id), tools[id].foreign)
  const external = files()
  changePort(17891)
  for (const id of ids) {
    rejectLink(id, 17891)
    unlink(id)
    assert(!fs.existsSync(owner(id)))
  }
  assert.deepEqual(files(), external)
  console.log('PASS external proxies including 2080 and identical target unchanged after port update, bind refusal and unbind')

  for (const id of ids) write(config(id), tools[id].clean)
  for (const id of ids) {
    seedLink(id, 17891)
    assert(!fs.readFileSync(owner(id), 'utf8').includes('fixture-only'))
  }
  checkReaders(17891)
  const managed = files()
  const claims = ids.map(id => snapshot(owner(id)))
  changePort(17892, true)
  const pending = rpc('localPort/tools', {})
  assert.equal(pending.length, ids.length)
  for (const id of ids) {
    assert.deepEqual(pending.find(tool => tool.id === id), { id, state: 'stale', target: url(17891) })
    rpc('apps/syncLocalTool', { id, enable: true, retry: true, expectedPort: 17892 }, /local_port_not_ready/)
    rpc('apps/syncLocalTool', { id }, /explicit tool action required/)
  }
  assert.deepEqual(files(), managed)
  assert.deepEqual(ids.map(id => snapshot(owner(id))), claims)
  checkReaders(17891)
  for (const id of ids) {
    unlink(id)
    assert(!fs.existsSync(owner(id)))
    assert.deepEqual(fs.readFileSync(config(id)), Buffer.from(tools[id].clean))
    assert.equal(fs.statSync(config(id)).mode & 0o777, 0o600)
  }
  const restored = files()
  changePort(17893)
  assert.deepEqual(files(), restored)
  console.log('PASS stopped settings and retries preserve stale links, unlink restores permissions and line endings')

  for (const id of ids) seedLink(id, 17893)
  for (const id of ids) {
    const content = fs.readFileSync(config(id), 'utf8')
    const changed = id === 'npm_pnpm' ? content + '# external edit\n' : content.replace(url(17893), url(2080))
    assert.notEqual(changed, content)
    write(config(id), changed)
  }
  const edited = files()
  changePort(17894, true)
  for (const id of ids) unlink(id, /changed outside this profile/)
  assert.deepEqual(files(), edited)
  assert.deepEqual(snapshot(sentinel), previous)
  assert.deepEqual(fs.readdirSync(path.dirname(sentinel)), ['hacbox-state.json'])
  portIs(17894)
  console.log('PASS external edits preserved on all tools, including a non-proxy edit and one of two Git keys')
  if (phase6) {
    for (const id of ids) {
      const claim = snapshot(owner(id))
      rpc('localPort/forgetTool', { id }, /requires confirmation/)
      assert.deepEqual(snapshot(owner(id)), claim)
      assert.equal(rpc('localPort/forgetTool', { id, confirm: true }), true)
      assert(!fs.existsSync(owner(id)))
    }
    assert.deepEqual(files(), edited)
    assert(rpc('localPort/tools', {}).every(tool => tool.state === 'off'))
    console.log('PASS explicit forget removes only the four ownership records')
    for (const key of ['http . timeout', '"http".timeout', 'http . "timeout"']) {
      const cargo = config('cargo_go')
      write(cargo, key + ' = 30\n')
      const before = snapshot(cargo)
      rejectLink('cargo_go', 17894)
      assert.deepEqual(snapshot(cargo), before)
      assert(!fs.existsSync(owner('cargo_go')))
    }
    console.log('PASS stopped link requests left Cargo dotted keys untouched')
    write(journal, '{"Version":')
    legacyRecord = snapshot(journal)
    portIs(17894)
    for (const flag of ['--recover-sysproxy', '--clear-sysproxy']) {
      assert.throws(() => run(core, [flag, '--data-dir', profile]),
        e => e.status > 0 && /Barium Lab leaves legacy/.test(String(e.stderr)))
      assert.deepEqual(snapshot(journal), legacyRecord)
    }
    portIs(17894)
    assert(!fs.existsSync(path.join(profile, 'mac-system-proxy.lock')))
    assert.deepEqual(snapshot(sentinel), previous)
    console.log('PASS recovery warning persisted across starts, journal unchanged, no lease acquired')
  }
  console.log('PASS', count, 'isolated stdio requests, no engine start, no production profile access')
} finally {
  fs.rmSync(home, { recursive: true, force: true })
}
