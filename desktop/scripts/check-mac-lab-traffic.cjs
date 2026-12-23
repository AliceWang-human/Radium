// Real packaged core, synthetic HOME, no shell commands in the core, no user
// profiles. The child has access only to an isolated origin and test listeners.
const assert = require('node:assert/strict')
const { spawn, execFileSync, execFile } = require('node:child_process')
const { once } = require('node:events')
const fs = require('node:fs')
const http = require('node:http')
const net = require('node:net')
const path = require('node:path')
const readline = require('node:readline')
const { promisify } = require('node:util')
const crypto = require('node:crypto')

const perAppBuild = /^--phase1[34]-(release|lab)$/.test(process.argv[3])
const release = /^--phase1[234]-release$/.test(process.argv[3])
const lab = require(release ? '../src/shared/mac-release.json' : '../src/shared/mac-lab.json')
const phase6 = process.argv[3] === '--phase6'
const app = fs.realpathSync(process.argv[2] || path.join(__dirname, '../dist/mac-arm64/Barium Lab.app'))
const core = path.join(app, 'Contents/Resources/bin', lab.coreName)
assert.equal(process.platform, 'darwin')
assert.notEqual(process.geteuid(), 0, 'never run the host test as root')
assert.equal(process.geteuid(), process.getuid())
assert.equal(path.basename(app), lab.productName + '.app')
if (release) assert(app.startsWith('/private/tmp/'), 'only a disposable offline release copy is allowed')
assert(!app.includes('/Applications/'), 'use an unpacked test bundle')
assert.equal(fs.realpathSync(core), core)
assert.equal(fs.statSync(core).mode & 0o6000, 0)
execFileSync('/usr/bin/codesign', ['--verify', '--deep', '--strict', app])
assert.equal(execFileSync('/usr/bin/plutil', ['-extract', 'CFBundleIdentifier', 'raw',
  '-o', '-', path.join(app, 'Contents/Info.plist')], { encoding: 'utf8' }).trim(), lab.appId)
const listen = async (server) => {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return server.address().port
}
async function close(server) {
  if (!server.listening) return
  server.close()
  await once(server, 'close')
}

async function main() {
  const home = fs.mkdtempSync('/private/tmp/boreal-traffic-')
  const env = { HOME: home, TMPDIR: home, PATH: '/usr/bin:/bin', LC_ALL: 'C' }
  const dataDir = path.join(home, 'Library/Application Support', lab.dataName)
  const token = crypto.randomUUID()
  let hits = 0
  const origin = http.createServer((req, res) => {
    if (req.url !== '/' + token || req.socket.remoteAddress !== '127.0.0.1') {
      res.writeHead(404).end()
      return
    }
    hits++
    res.setHeader('Connection', 'close')
    res.end(token)
  })
  const ports = [net.createServer(), net.createServer()]
  const taken = net.createServer(socket => socket.destroy())
  let child, closed, client
  try {
    const npmFile = path.join(home, '.npmrc')
    const gitFile = path.join(home, '.gitconfig')
    const before = 'registry=https://example.invalid/\r\n'
    const protectedGit = '[http]\n\tproxy = http://127.0.0.1:2080\n'
    fs.writeFileSync(npmFile, before, { mode: 0o600 })
    fs.writeFileSync(gitFile, protectedGit, { mode: 0o600 })
    const gitInode = fs.statSync(gitFile).ino
    const npmEntry = () => fs.readFileSync(npmFile, 'utf8')
    const checkGit = () => {
      assert.equal(fs.statSync(gitFile).ino, gitInode)
      assert.equal(fs.readFileSync(gitFile, 'utf8'), protectedGit)
    }
    const end = await listen(origin)
    const occupied = await listen(taken)
    const [first, next] = await Promise.all(ports.map(listen))
    console.log('Loopback only, three ephemeral proxy test ports and a private HTTP origin')
    for (const port of [first, next, occupied, end]) assert(port > 18000 && ![2080, 17890, 17891].includes(port))
    const allowed = [first, next, occupied].map(port => '(local ip "localhost:' + port + '")').join(' ')
    // The core needs its own two loopback addresses for SOCKS handshakes.
    // The busy listener is only checked by bind, never an outbound destination.
    const outbound = [end, first, next].map(port => '(remote tcp "localhost:' + port + '")').join(' ')
    const profile = `(version 1)
      (allow default)
      (deny process-exec (require-not (literal (param "CORE"))))
      (deny file-read* (subpath "/Users") (subpath "/Applications") (subpath "/System/Applications"))
      (allow file-read* (subpath (param "APP")))
      (deny file-write* (require-not (require-any (subpath (param "HOME")) (literal "/dev/null"))))
      (deny network*)
      (allow network-bind network-inbound ${allowed})
      (allow network-outbound ${outbound})`
    child = spawn('/usr/bin/sandbox-exec', [
      '-D', 'CORE=' + core, '-D', 'HOME=' + home, '-D', 'APP=' + app, '-p', profile,
      core, '--stdio', '--data-dir', dataDir
    ], { cwd: home, env, stdio: ['pipe', 'pipe', 'pipe'] })
    closed = once(child, 'close')
    child.stderr.setEncoding('utf8').on('data', data => process.stderr.write(data))
    child.stdin.on('error', () => {})
    client = readline.createInterface({ input: child.stdout })
    let id = 0
    const rpc = (method, params = {}) => new Promise((resolve, reject) => {
      const seq = ++id
      const timer = setTimeout(() => done(new Error('RPC timed out ' + method)), 12000)
      function stop() { done(new Error('core closed during ' + method)) }
      function read(line) {
        try {
          const reply = JSON.parse(line)
          if (reply.id === seq) done(reply.error ? new Error(reply.error.message) : null, reply.result)
        } catch (err) { done(err) }
      }
      function done(err, value) {
        clearTimeout(timer)
        client.off('line', read)
        client.off('close', stop)
        if (err) reject(err)
        else resolve(value)
      }
      client.on('line', read)
      client.on('close', stop)
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: seq, method, params }) + '\n')
    })
    const update = (settings) => rpc('settings/update', { fields: Object.keys(settings), settings, reloadIfRunning: true })
    async function expectState(state, port) {
      const result = await rpc('state/get')
      assert.equal(result.status.state, state)
      assert.equal(result.status.systemProxyActive, false)
      assert.equal(result.status.tunActive, false)
      if (phase6) assert.deepEqual(result.status.macNetwork, { edition: 'lab', systemProxy: false, tun: false })
      if (release) assert.equal(result.status.macNetwork.edition, 'release')
      assert.equal(result.settings.mixedPort, port)
      for (const field of ['systemProxyEnabled', 'allowLan', 'tunEnabled']) assert.equal(result.settings[field], false, field)
      for (const field of ['isElevated', 'macSetuidGranted', 'tunReady']) assert.equal(result.privilege[field], false, field)
      assert.equal(fs.existsSync(path.join(dataDir, 'mac-system-proxy-v1.json')), false)
      checkGit()
      return result.status
    }
    async function expectPort(port, state) {
      // A concurrent status refresh can briefly hold the operation lock.
      let result
      for (let attempt = 0; attempt < 20; attempt++) {
        result = await rpc('localPort/check', { port })
        if (result.state !== 'changing') break
        await new Promise(resolve => setTimeout(resolve, 25))
      }
      assert.deepEqual(result, { port, state })
    }
    async function probe(port, stage, expectedSince) {
      const { connectedSinceMs } = await expectState('RUNNING', port)
      assert(Number.isSafeInteger(connectedSinceMs) && connectedSinceMs > 0)
      if (expectedSince !== undefined) {
        assert.equal(connectedSinceMs, expectedSince, stage + ' restarted the running proxy')
      }
      await expectPort(port, 'ready')
      assert.equal(npmEntry().split('http://127.0.0.1:' + port + '\n').length, 3, 'npm proxy pair must follow live port')
      for (const scheme of ['http', 'socks5']) {
        const result = await promisify(execFile)('/usr/bin/curl', [
          '-q', '--silent', '--show-error', '--fail', '--max-time', '5', '--noproxy', '',
          '--proxy', scheme + '://127.0.0.1:' + port, '--write-out', '|%{remote_port}',
          'http://127.0.0.1:' + end + '/' + token
        ], { cwd: home, env, timeout: 6500 })
        assert.equal(result.stdout, token + '|' + port)
      }
      console.log('PASS localPort/check ready, HTTP and SOCKS5 via the packaged core', stage, { connectedSinceMs })
      return connectedSinceMs
    }
    async function expectReleased(port) {
      const server = net.createServer()
      server.listen(port, '127.0.0.1')
      await once(server, 'listening')
      await close(server)
    }

    if (release) {
      // A fresh Release preselects system proxy. Keep this loopback test
      // independent of any installed helper or machine-wide proxy settings.
      const fresh = await rpc('state/get')
      assert.equal(fresh.status.state, 'STOPPED')
      assert.equal(fresh.settings.systemProxyEnabled, true)
      assert(!fresh.status.systemProxyActive && !fresh.status.tunActive && !fresh.status.proxyRecoveryPending)
      await update({ systemProxyEnabled: false })
    }
    await expectState('STOPPED', lab.defaultMixedPort)
    if (perAppBuild) {
      assert.equal((await rpc('state/get')).status.macNetwork.perApp, release)
      if (release) {
        await update({ perAppEnabled: true, perAppEntries: [{ name: 'Mock', id: 'mock', matchMode: 'process_name', pattern: 'Mock', enabled: true }] })
        assert.equal((await rpc('state/get')).settings.perAppEnabled, true)
        await assert.rejects(rpc('privilege/uninstall'), /mac_network_install_location/)
      } else {
        await assert.rejects(update({ perAppEnabled: true }), /mac_unsupported_mode/)
        await assert.rejects(rpc('privilege/uninstall'), /does not support TUN/)
      }
      await expectState('STOPPED', lab.defaultMixedPort)
    }
    await close(ports[0])
    await update({ outboundMode: 'DIRECT', mixedPort: first })
    await expectPort(first, 'available')
    assert.equal(npmEntry(), before)
    const link = expectedPort => rpc('apps/syncLocalTool', { id: 'npm_pnpm', enable: true, expectedPort })
    await assert.rejects(link(first), /local_port_not_ready/)
    await rpc('core/start')
    if (perAppBuild && release) {
      await assert.rejects(rpc('privilege/uninstall'), /mac_network_busy/)
      await expectState('RUNNING', first)
      console.log('PASS active-session revoke refused without touching the local connection')
    }
    await expectPort(first, 'ready')
    await assert.rejects(link(next), /local_port_not_ready/)
    assert.equal(npmEntry(), before)
    await link(first)
    const tools = await rpc('localPort/tools')
    assert.equal(tools.length, 4)
    assert.deepEqual(tools.find(t => t.id === 'npm_pnpm'), {
      id: 'npm_pnpm', state: 'managed', target: 'http://127.0.0.1:' + first
    })
    console.log('PASS tool consent requires the confirmed live port, stale and stopped targets rejected')
    const managed = npmEntry()
    const managedInode = fs.statSync(npmFile).ino
    const since = await probe(first, 'cold start')
    if (process.argv[3] === '--soak') {
      const seconds = Number(process.argv[4])
      assert(Number.isSafeInteger(seconds) && seconds >= 10 && seconds <= 86400)
      const start = performance.now()
      const every = 5000
      let count = 0
      for (;;) {
        const t = performance.now()
        await probe(first, 'continuous', since)
        const probeMs = Math.round(performance.now() - t)
        const rssKiB = Number(execFileSync('/bin/ps', ['-p', String(child.pid), '-o', 'rss='], { encoding: 'utf8' }).trim())
        assert(Number.isSafeInteger(rssKiB) && rssKiB > 0)
        const elapsedMs = Math.round(performance.now() - start)
        console.log('SAMPLE', JSON.stringify({ at: Date.now(), elapsedMs, count: ++count, rssKiB, probeMs, hits }))
        if (elapsedMs >= seconds * 1000) break
        await new Promise(resolve => setTimeout(resolve, Math.max(0, every - probeMs)))
      }
      assert.equal(hits, 2 + 2 * count)
      console.log('PASS continuous', count, 'pairs, same running session')
      // Keep the original ten-request regression as a separate assertion.
      hits -= 2 * count
    }
    // Invalid requests must leave the running proxy in place.
    if (phase6) {
      await assert.rejects(update({ systemProxyEnabled: true, mixedPort: next }), /does not support system proxy/)
    }
    await assert.rejects(update({ tunEnabled: true, mixedPort: next }), release
      ? /mac_tun_authorization_required/
      : /Barium Lab local-only mode does not support TUN/)
    assert.equal(npmEntry(), managed)
    assert.equal(fs.statSync(npmFile).ino, managedInode)
    await probe(first, 'TUN refusal', since)
    await expectPort(occupied, 'busy')
    await assert.rejects(update({ mixedPort: occupied }), new RegExp('local_port_busy:' + occupied + ':'))
    await expectPort(occupied, 'busy')
    assert.equal(npmEntry(), managed)
    assert.equal(fs.statSync(npmFile).ino, managedInode)
    await probe(first, 'busy port rejected without restart', since)
    await close(ports[1])
    if (phase6) fs.appendFileSync(npmFile, '# edited elsewhere\n')
    const switched = await update({ mixedPort: next })
    if (phase6) {
      const status = async () => (await rpc('localPort/tools')).find(t => t.id === 'npm_pnpm')
      assert.equal(switched.toolSyncWarning, true)
      assert.equal(npmEntry(), managed + '# edited elsewhere\n')
      assert.equal((await status()).state, 'changed')
      // Simulate the user undoing the external edit in the synthetic HOME.
      fs.writeFileSync(npmFile, managed)
      assert.deepEqual(await status(), { id: 'npm_pnpm', state: 'stale', target: 'http://127.0.0.1:' + first })
      const retry = expectedPort => rpc('apps/syncLocalTool', { id: 'npm_pnpm', enable: true, retry: true, expectedPort })
      await assert.rejects(retry(first), /local_port_not_ready/)
      assert.equal(npmEntry(), managed)
      await retry(next)
      assert.deepEqual(await status(), { id: 'npm_pnpm', state: 'managed', target: 'http://127.0.0.1:' + next })
      console.log('PASS external edit preserved, stale port reported, retry requires current running port')
    }
    await expectReleased(first)
    await expectPort(first, 'available')
    await probe(next, 'live port switch')
    await rpc('core/stop')
    await expectState('STOPPED', next)
    await expectReleased(next)
    await expectPort(next, 'available')
    await rpc('core/start')
    await probe(next, 'restart')
    assert.equal(hits, 10)
    await rpc('apps/syncLocalTool', { id: 'npm_pnpm', enable: false })
    assert.equal(npmEntry(), before)
    checkGit()
    console.log('PASS npm follows only committed port changes, unbind restores bytes, Git unchanged')
    child.stdin.end()
    const shutdownTimer = setTimeout(() => child.kill('SIGKILL'), 8000)
    const [exit, signal] = await closed.finally(() => clearTimeout(shutdownTimer))
    assert.equal(signal, null)
    assert.equal(exit, 0)
    await expectReleased(next)
    console.log('PASS 10/10 verified requests, stopped and EOF listeners released, no proxy journal')
  } finally {
    if (child && child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL')
      await closed
    }
    client?.close()
    await Promise.all([origin, ...ports, taken].map(close))
    fs.rmSync(home, { recursive: true, force: true })
  }
}
main().catch(err => { console.error(err); process.exitCode = 1 })
