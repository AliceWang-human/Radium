// Exercise stdio and authenticated background lifecycles using only memory streams.
const assert = require('node:assert/strict')
const { EventEmitter } = require('node:events')
const fs = require('node:fs')
const path = require('node:path')
const { PassThrough } = require('node:stream')
const { test } = require('node:test')
const { setImmediate: flush } = require('node:timers/promises')
const ts = require('typescript')
const vm = require('node:vm')

const source = fs.readFileSync(path.join(__dirname, '../src/main/core-client.ts'), 'utf8')
const compiled = ts.transpile(source, {
  module: ts.ModuleKind.CommonJS,
  target: ts.ScriptTarget.ES2022,
  esModuleInterop: true
})

function fixture(platform = 'darwin', edition = 'lab', files = new Map()) {
  const children = []
  const events = []
  const sockets = []
  const requests = []
  const retries = [] // All virtual timers, including outstanding RPC deadlines.
  const state = { now: 100, endpoint: null, blocked: new Set(), auth: null, connectError: null }
  function write(output, text) {
    const req = JSON.parse(text)
    requests.push(req)
    if (state.blocked.has(req.method)) return
    if (state.fail === req.method) {
      const error = { code: -32000, message: state.failMessage || 'mac_proxy_restore_failed: simulated lock' }
      queueMicrotask(() => output.emit('data', Buffer.from(JSON.stringify({ id: req.id, error }) + '\n')))
      return
    }
    let result = true
    if (req.method === 'auth') {
      assert.equal(req.params.token, state.endpoint.token)
      result = state.auth || { ok: true, background: true, pid: state.endpoint.pid }
    }
    if (req.method === 'state/get' && state.upgrade) {
      result = { status: { state: sockets.includes(output) ? 'RUNNING' : 'STOPPED' } }
    }
    if (req.method === 'state/get' && state.observed) result = { status: state.observed }
    if (req.method === 'core/exitBackground') state.endpoint = null
    queueMicrotask(() => output.emit('data', Buffer.from(JSON.stringify({ id: req.id, result }) + '\n')))
  }
  function clearTimeout(timer) {
    const index = retries.indexOf(timer)
    if (index !== -1) retries.splice(index, 1)
  }
  async function tick(delay) {
    const timer = retries.find(t => t.delay === delay)
    assert.ok(timer, 'expected pending timer of ' + delay + ' ms')
    clearTimeout(timer)
    state.now += delay
    timer.fn()
    await flush()
  }
  const sandbox = {
    exports: {},
    process: { platform, cwd: () => '/fixture' },
    Date: { now: () => state.now },
    AbortSignal,
    clearTimeout,
    setTimeout(fn, delay) {
      const timer = { fn, delay }
      retries.push(timer)
      return timer
    },
    require(id) {
      if (id === 'electron') return { app: { getPath: () => '/fixture', getAppPath: () => '/fixture' } }
      if (id === '../shared/mac-lab.json') return require('../src/shared/mac-' + edition + '.json')
      if (id === '../shared/types') return {}
      if (id === 'node:fs') return {
        constants: fs.constants,
        openSync(file, flags) {
          assert.ok(flags & fs.constants.O_NOFOLLOW)
          if (!files.has(file)) throw new Error('missing')
          return file
        },
        fstatSync(file) { return { isFile: () => true, size: files.get(file).length } },
        closeSync() {},
        writeFileSync(file, text, options) {
          assert.equal(options.mode, 0o600)
          assert.equal(options.flag, 'wx')
          files.set(file, text)
        },
        renameSync(from, to) { files.set(to, files.get(from)); files.delete(from) },
        existsSync: p => !p.endsWith('endpoint.json') || !!state.endpoint,
        readFileSync(p) {
          if (files.has(p)) return files.get(p)
          if (p.endsWith('background-endpoint.json') && state.endpoint) return JSON.stringify(state.endpoint)
          throw Object.assign(new Error('absent'), { code: 'ENOENT' })
        },
        unlinkSync(file) {
          if (file.endsWith('last-core-exit.json')) files.delete(file)
          else state.endpoint = null
        }
      }
      if (id === 'node:net') return {
        createConnection({ host, port }) {
          assert.equal(host + ':' + port, state.endpoint.addr)
          const socket = new PassThrough()
          sockets.push(socket)
          socket.write = (text, done) => { write(socket, text); done(); return true }
          queueMicrotask(() => {
            if (state.connectError) socket.emit('error', Object.assign(new Error('lost'), { code: state.connectError }))
            else socket.emit('connect')
          })
          return socket
        }
      }
      if (id !== 'node:child_process') return require(id)
      return {
        spawn() {
          const child = Object.assign(new EventEmitter(), {
            pid: 100 + children.length,
            stdin: new PassThrough(),
            stdout: new PassThrough(),
            stderr: new PassThrough(),
            crash() { this.stderr.emit('end'); this.emit('exit', 1) },
            kill(signal) { this.killed = signal },
            unref() { this.unreferenced = true }
          })
          child.stdin.on('data', text => write(child.stdout, text))
          children.push(child)
          return child
        }
      }
    }
  }
  vm.runInNewContext(compiled, sandbox)
  const client = new sandbox.exports.CoreClient()
  client.getExpectedBinaryInfo = async () => ({ sha256: 'lab', mtimeMs: null })
  client.on('event', (event) => events.push(event))
  function daemon() {
    state.endpoint = {
      token: 'fake', addr: '127.0.0.1:4242', pid: 42, startedAt: 12,
      binaryPath: client.coreBinaryPath, binarySha256: 'lab'
    }
  }
  const methods = () => requests.map(r => r.method)
  return { children, events, retries, client, tick, state, sockets, daemon, requests, methods }
}

const idleForUpdate = { state: 'STOPPED', macNetwork: { edition: 'release' }, tunActive: false, systemProxyActive: false }

test('update checks never start an offline core, disconnect a busy proxy, or accept an uncertain state', async () => {
  const { client, children, methods, state } = fixture('darwin', 'release')
  await assert.rejects(client.assertMacUpdateIdle(), /mac_update_busy/)
  assert.equal(children.length, 0)
  await client.connect()
  for (const change of [{ state: 'RUNNING' }, { state: 'STARTING' }, { systemProxyActive: true },
    { tunActive: true }, { systemProxyWaiting: true }, { macStopDeferred: true }, { proxyRecoveryPending: true }, { coreCleanupPending: true },
    { lastError: 'core_stop_timeout: core_restart_required' },
    { macNetwork: undefined }, { systemProxyActive: undefined }]) {
    state.observed = { ...idleForUpdate, ...change }
    await assert.rejects(client.commitMacUpdate(() => assert.fail('replaced')), /mac_update_busy/)
  }
  assert.equal(methods().includes('core/stop'), false)
  assert.equal(children[0].killed, undefined)
})

test('update waits for the original child and blocks concurrent starts through the commit', async () => {
  const { client, children, state, methods } = fixture('darwin', 'release')
  state.observed = idleForUpdate
  await client.connect()
  let installed = false
  const done = client.commitMacUpdate(() => { installed = true })
  await assert.rejects(client.call('core/start'), /mac_update_busy/)
  await flush()
  assert.equal(installed, false)
  assert.equal(methods().at(-1), 'core/stop')
  children[0].emit('exit', 0)
  await done
  assert.equal(installed, true)
})

test('an authenticated idle background core can exit for an update, a rejected exit leaves it usable', async () => {
  const { client, state, daemon, sockets } = fixture('darwin', 'release')
  state.observed = idleForUpdate
  daemon()
  await client.connect()
  state.fail = 'core/exitBackground'
  await assert.rejects(client.commitMacUpdate(() => assert.fail('replaced')), /mac_update_busy/)
  assert.equal(sockets[0].destroyed, false)
  state.fail = null
  let replaced = false
  await client.commitMacUpdate(() => { replaced = true })
  assert.equal(replaced, true)
  assert.equal(sockets[0].destroyed, true)
})

test('spawn failure rejects the initial ping without retrying a missing binary', async () => {
  const { children, events, retries, client } = fixture()
  const ping = client.spawnStdioCore()
  children[0].pid = undefined
  children[0].emit('error', new Error('spawn EACCES'))
  await assert.rejects(ping, /EACCES/)
  assert.equal(events[0].method, 'event/coreDisconnected')
  assert.equal(retries.length, 0)
})

test('EPIPE and a late exit reject pending calls only on the old transport', async () => {
  const { children, events, retries, client } = fixture()
  const first = client.spawnStdioCore()
  const old = children[0]
  old.pid = 123
  old.stdin.emit('error', new Error('write EPIPE'))
  await assert.rejects(first, /EPIPE/)
  const second = client.spawnStdioCore()
  old.emit('exit', 1, null)
  old.stdin.emit('error', new Error('write EPIPE'))
  children[1].stdout.write('{"id":2,"result":true}\n')
  await second
  assert.equal(events.length, 1)
  assert.match(events[0].params.message, /EPIPE/)
  assert.equal(retries.length, 1)
  client.disconnectTransport(true)
})

test('exit signal is reported before the stream error', async () => {
  const { children, events, client } = fixture()
  const ping = client.spawnStdioCore()
  children[0].emit('exit', null, 'SIGKILL')
  children[0].stdin.emit('error', new Error('write EPIPE'))
  await assert.rejects(ping, /SIGKILL/)
  assert.equal(events.length, 1)
})

test('first ping timeout retires the failed child and signals one usable recovery', async () => {
  const { client, children, tick, state, events, methods, retries } = fixture()
  state.blocked.add('ping')
  const failed = assert.rejects(client.connect(), /timeout/)
  await flush()
  await tick(5000)
  await failed
  assert.equal(children[0].killed, 'SIGTERM')
  assert.equal(client.child, null)
  assert.equal(client.rl, null)
  assert.equal(client.pending.size, 0)
  await assert.rejects(client.call('state/get'), /disconnected/)
  state.blocked.clear()
  await tick(1000)
  assert.deepEqual(events.map(e => e.method), ['event/coreDisconnected', 'event/coreReconnected'])
  assert.equal(retries.length, 0)
  assert.deepEqual(methods(), ['ping', 'ping'])
  await client.call('core/start')
  assert.equal(methods().at(-1), 'core/start')
})

test('an ordinary ping timeout does not kill a healthy core', async () => {
  const { client, children, state, tick, events } = fixture()
  await client.connect()
  state.blocked.add('ping')
  const failed = assert.rejects(client.call('ping', {}, 123), /timeout/)
  await tick(123)
  await failed
  assert.equal(children[0].killed, undefined)
  assert.equal(events.length, 0)
  assert.equal(await client.call('state/get'), true)
})

test('late output, error, and RPC response from an old child cannot affect its replacement', async () => {
  const { client, children, events, retries, state, requests } = fixture()
  await client.connect()
  const old = children[0]
  const reader = client.rl
  old.stdout.emit('error', new Error('lost output'))
  const obsoleteTimer = retries[0]
  await Promise.all([client.connect(), client.connect()])
  obsoleteTimer.fn()
  state.blocked.add('state/get')
  const current = client.call('state/get')
  const { id } = requests.at(-1)
  reader.emit('line', JSON.stringify({ id, result: false }))
  reader.emit('line', '{"method":"event/coreState"}')
  old.stderr.write('obsolete')
  old.stderr.emit('error', new Error('old stderr'))
  old.stdout.emit('error', new Error('old stdout'))
  old.emit('exit', 1)
  assert.equal(client.pending.size, 1)
  children[1].stdout.write(JSON.stringify({ id, result: true }) + '\n')
  assert.equal(await current, true)
  assert.equal(children.length, 2)
  assert.equal(retries.length, 0)
  assert.deepEqual(events.map(e => e.method), ['event/coreDisconnected', 'event/coreReconnected'])
})

test('post-ping EOF, panic and exit in any order retain one private diagnostic across restarts', async () => {
  for (const order of ['out err exit', 'out exit err', 'err out exit', 'err exit out', 'exit out err', 'exit err out']) {
    const files = new Map()
    const { client, children, retries, state, events, tick } = fixture('darwin', 'release', files)
    await client.connect()
    state.blocked.add('core/start')
    const failed = assert.rejects(client.call('core/start'), /mac_core_exit \(code 2\)/)
    const child = children[0]
    for (const event of order.split(' ')) {
      if (event === 'out') child.stdout.end()
      if (event === 'exit') child.emit('exit', 2, null)
      if (event === 'err') {
        child.stderr.write('panic: interface conversion: missing method ValidateRule')
        child.stderr.end('SetMetadataUpdate private-node\n' + 'private-stack\n'.repeat(201))
      }
      await flush()
    }
    await failed
    assert.equal(child.killed, undefined)
    assert.deepEqual(retries.map(t => t.delay), [1000])
    assert.deepEqual(events.map(e => e.method), ['event/coreDisconnected'])
    const entries = await client.call('logs/recent')
    assert.equal(entries.length, 1)
    assert.equal(entries[0].level, 2)
    assert.match(entries[0].message, /ValidateRuleSetMetadataUpdate.*code 2/)
    assert.equal(children.length, 1)
    assert.equal(files.size, 1)
    assert.doesNotMatch(JSON.stringify([entries, events, [...files]]), /private-node|private-stack/)
    await tick(1000)
    assert.equal((await client.call('logs/recent'))[0].message, entries[0].message)
    const reopened = fixture('darwin', 'release', files)
    assert.equal(reopened.client.snapshotStderrLogs()[0].message, entries[0].message)
    assert.equal(fixture('darwin', 'lab', files).client.snapshotStderrLogs().length, 0)
    await reopened.client.call('logs/clear')
    assert.equal(files.size, 0)
  }
})

test('untrusted saved diagnostics never reach logs, even when the file is valid JSON', () => {
  const files = new Map()
  const client = fixture('darwin', 'release', files).client
  for (const entry of [
    { reason: 'constructor', status: 'code 2' },
    { reason: 'panic', status: 'private-token' },
    { reason: 'panic', status: 'code 2', timestampMs: -1 }
  ]) {
    files.set(client.exitFile, JSON.stringify({ timestampMs: 10, ...entry }))
    assert.equal(fixture('darwin', 'release', files).client.snapshotStderrLogs().length, 0)
  }
})

test('EOF cannot hang on undrained stderr and offline log access never starts a new core', async () => {
  const { client, children, retries, tick } = fixture()
  await client.connect()
  children[0].stdout.end()
  await flush()
  await tick(150)
  assert.equal(children[0].killed, 'SIGTERM')
  assert.match((await client.call('logs/recent'))[0].message, /EOF/)
  await client.call('logs/clear')
  assert.equal((await client.call('logs/recent')).length, 0)
  assert.deepEqual(retries.map(t => t.delay), [1000])
  await tick(1000)
  children[1].emit('exit', null, 'SIGABRT')
  await tick(150)
  assert.match((await client.call('logs/recent'))[0].message, /SIGABRT/)
  assert.equal(children.length, 2)
})

test('rapid post-ping crashes back off, stop after five retries and permit manual recovery', async () => {
  const { client, tick, children, state, methods, retries } = fixture()
  await client.connect()
  await client.call('core/stop')
  for (const delay of [1000, 2000, 4000, 8000, 16000]) {
    const child = children.at(-1)
    child.exitCode = 1
    child.crash()
    child.stdin.emit('error', new Error('EPIPE'))
    assert.equal(child.killed, undefined)
    assert.deepEqual(retries.map(t => t.delay), [delay])
    await tick(delay)
  }
  children.at(-1).crash()
  assert.equal(retries.length, 0)
  assert.equal((await client.call('logs/recent')).length, 6)
  await assert.rejects(client.call('state/get'), /disconnected/)
  assert.equal(children.length, 6)
  await client.reconnect()
  assert.equal(children.length, 7)
  assert.ok(!methods().includes('core/start'))
  state.now += 30_000
  children.at(-1).crash()
  assert.deepEqual(retries.map(t => t.delay), [1000])
  const stale = retries[0]
  await client.shutdown()
  stale.fn()
  await flush()
  assert.equal(retries.length, 0)
  assert.equal(children.length, 7)
})

test('after all retries fail the existing dashboard start action still works', async () => {
  const { client, children, methods, tick, state, retries } = fixture()
  await client.connect()
  children[0].crash()
  state.blocked.add('ping')
  for (const delay of [1000, 2000, 4000, 8000, 16000]) {
    await tick(delay)
    await tick(5000)
  }
  assert.equal(retries.length, 0)
  assert.ok(!methods().includes('core/start'))
  state.blocked.clear()
  await client.call('core/start')
  assert.deepEqual(methods().slice(-2), ['ping', 'core/start'])
  assert.equal(await client.call('state/get'), true)
})

test('quit cancels a retry already waiting for its initial ping', async () => {
  const { client, children, tick, state, retries, events } = fixture()
  await client.connect()
  children[0].crash()
  state.blocked.add('ping')
  await tick(1000)
  const queuedStart = assert.rejects(client.call('core/start'), /shutting down/)
  await client.shutdown()
  await queuedStart
  assert.equal(children[1].killed, 'SIGTERM')
  assert.equal(retries.length, 0)
  assert.deepEqual(events.map(e => e.method), ['event/coreDisconnected'])
})

test('stream replay interrupted by a crash never reports a successful reconnect', async () => {
  const { client, children, tick, state, events, retries } = fixture()
  await client.connect()
  await client.call('logs/setStream', { enabled: true })
  children[0].crash()
  state.blocked.add('logs/setStream')
  await tick(1000)
  children[1].crash()
  await flush()
  assert.deepEqual(events.map(e => e.method), ['event/log', 'event/coreDisconnected', 'event/log', 'event/coreDisconnected'])
  assert.deepEqual(retries.map(t => t.delay), [2000])
  state.blocked.clear()
  await tick(2000)
  assert.equal(events.at(-1).method, 'event/coreReconnected')
})

test('releaseLogStream is idempotent and never starts a disconnected child', async () => {
  const { client, children, methods, requests, tick } = fixture()
  await client.connect()
  await client.call('logs/setStream', { enabled: true })
  await Promise.all([client.releaseLogStream(), client.releaseLogStream()])
  assert.equal(requests.at(-1).params.enabled, false)
  assert.deepEqual(methods(), ['ping', 'logs/setStream', 'logs/setStream'])
  await client.call('logs/setStream', { enabled: true })
  children[0].crash()
  await client.releaseLogStream()
  assert.equal(children.length, 1)
  await tick(1000)
  assert.equal(methods().at(-1), 'ping')
  children[1].crash()
  await client.call('logs/setStream', { enabled: true })
  await client.call('logs/setStream', { enabled: false })
  await tick(2000)
  assert.equal(methods().at(-1), 'ping')
})

test('a window closing during subscription replay invalidates the pending enable', async () => {
  const { client, requests, state, children } = fixture()
  state.blocked.add('logs/setStream')
  const pending = client.call('logs/setStream', { enabled: true })
  await flush()
  await client.releaseLogStream()
  state.blocked.clear()
  children[0].stdout.write(JSON.stringify({ id: requests.at(-1).id, result: true }) + '\n')
  await pending
  assert.deepEqual(requests.filter(r => r.method === 'logs/setStream').map(r => r.params.enabled), [true, false])
})

test('background auth timeout on first launch recovers without starting a proxy or a second process', async () => {
  const { client, daemon, state, children, sockets, methods, events, tick } = fixture()
  daemon()
  state.blocked.add('auth')
  const failed = assert.rejects(client.connect(), /timeout/)
  await flush()
  await tick(2500)
  await failed
  assert.equal(sockets[0].destroyed, true)
  state.blocked.clear()
  await tick(1000)
  assert.equal(client.getMode(), 'service')
  assert.deepEqual(events.map(e => e.method), ['event/coreDisconnected', 'event/coreReconnected'])
  assert.deepEqual(methods(), ['auth', 'auth'])
  assert.equal(children.length, 0)
})

test('lost background socket uses bounded retries and ignores the retired reader', async () => {
  const { client, daemon, state, sockets, children, events, methods, tick, retries } = fixture()
  daemon()
  await client.connect()
  const old = client.rl
  sockets[0].destroy()
  await flush()
  state.connectError = 'ETIMEDOUT'
  await tick(1000)
  await tick(2000)
  state.connectError = null
  await tick(4000)
  old.emit('line', '{"method":"event/coreState"}')
  sockets[0].emit('error', new Error('late'))
  assert.equal(sockets.length, 4)
  assert.equal(children.length, 0)
  assert.equal(retries.length, 0)
  assert.equal(events.filter(e => e.method === 'event/coreReconnected').length, 1)
  assert.equal(events.at(-1).method, 'event/coreReconnected')
  assert.deepEqual(methods(), ['auth', 'auth'])
})

test('background prepare requires a boolean acknowledgement before detaching stdio', async () => {
  const { client, children, methods, requests, state } = fixture('darwin', 'release')
  await client.connect()
  state.blocked.add('core/prepareBackground')
  const preparing = client.prepareBackground()
  await flush()
  assert.equal(methods().at(-1), 'core/prepareBackground')
  children[0].stdout.emit('data', Buffer.from(JSON.stringify({ id: requests.at(-1).id, result: { ok: false } }) + '\n'))
  assert.equal(await preparing, false)
  await flush()
  assert.equal(methods().at(-1), 'core/cancelBackground')
  assert.equal(children[0].stdin.writableEnded, false)
  state.blocked.clear()
  assert.equal(await client.prepareBackground(), true)
  assert.equal(client.detachBackground(), true)
  assert.equal(children[0].stdin.writableEnded, true)
  assert.equal(children[0].unreferenced, true)
})

test('release background exit waits for its own acknowledgement across state events', async () => {
  const { client, daemon, sockets, state, methods, requests, events, retries } = fixture('darwin', 'release')
  daemon()
  await client.connect()
  state.blocked.add('core/exitBackground')
  const reply = (...frames) => sockets[0].emit('data', Buffer.from(
    frames.map(frame => JSON.stringify({ jsonrpc: '2.0', ...frame }) + '\n').join('')
  ))
  const failed = assert.rejects(client.shutdown(), /Core declined background exit/)
  await flush()
  assert.equal(methods().at(-1), 'core/exitBackground')
  reply({ id: requests.at(-1).id, result: { ok: false } })
  await flush()
  state.now += 6001 // Bound the endpoint wait even if a malformed result is accepted.
  await failed
  assert.equal(sockets[0].destroyed, false)
  const quitting = client.shutdown()
  await flush()
  const id = requests.at(-1).id
  reply({ method: 'event/coreState', params: { state: 'STOPPING' } }, { id: id - 1, result: true })
  await flush()
  assert.equal(sockets[0].destroyed, false)
  assert.equal(events.at(-1).params.state, 'STOPPING')
  state.endpoint = null
  reply({ method: 'event/coreState', params: { state: 'STOPPED' } }, { id, result: true })
  await quitting
  assert.equal(events.at(-1).params.state, 'STOPPED')
  assert.equal(sockets[0].destroyed, true)
  assert.deepEqual(methods(), ['auth', 'core/exitBackground', 'core/exitBackground'])
  assert.equal(retries.length, 0)
})

test('quit during a brief background outage authenticates the same daemon before exit', async () => {
  const { client, daemon, sockets, children, methods, retries } = fixture()
  daemon()
  await client.connect()
  sockets[0].destroy()
  await flush()
  const stale = retries[0]
  await client.shutdown()
  stale.fn()
  await flush()
  assert.deepEqual(methods(), ['auth', 'auth', 'core/exitBackground'])
  assert.equal(retries.length, 0)
  assert.equal(children.length, 0)
})

test('a socket drop during the exit RPC permits one verified retry only', async () => {
  const { client, daemon, sockets, state, methods, retries } = fixture()
  daemon()
  await client.connect()
  state.blocked.add('core/exitBackground')
  const quitting = client.shutdown()
  await flush()
  assert.equal(methods().at(-1), 'core/exitBackground')
  state.blocked.clear()
  sockets[0].destroy()
  await quitting
  assert.deepEqual(methods(), ['auth', 'core/exitBackground', 'auth', 'core/exitBackground'])
  assert.equal(retries.length, 0)
})

test('quit while retry authentication is pending never exits a replacement daemon', async () => {
  const { client, daemon, sockets, tick, state, methods, requests, retries } = fixture()
  daemon()
  await client.connect()
  sockets[0].destroy()
  await flush()
  state.blocked.add('auth')
  await tick(1000)
  state.endpoint.token = 'different-owner'
  const quitting = client.shutdown()
  const reply = { id: requests.at(-1).id, result: { ok: true, pid: 42, background: true } }
  sockets[1].emit('data', Buffer.from(JSON.stringify(reply) + '\n'))
  await quitting
  assert.deepEqual(methods(), ['auth', 'auth'])
  assert.equal(retries.length, 0)
})

test('only a clean upgrade can resume, never a crash recovery or a user stop', async () => {
  for (const mode of ['clean', 'crash', 'stop']) {
    const { client, daemon, state, methods, sockets, tick } = fixture()
    daemon()
    state.upgrade = true
    if (mode === 'crash') {
      await client.connect()
      sockets[0].destroy()
      await flush()
    }
    state.endpoint.binarySha256 = 'outdated'
    if (mode === 'crash') await tick(1000)
    else if (mode === 'stop') await client.call('core/stop')
    else await client.connect()
    assert.ok(methods().includes('core/exitBackground'))
    assert.equal(methods().includes('core/start'), mode === 'clean')
    if (mode === 'stop') assert.equal(methods().at(-1), 'core/stop')
  }
})

test('quit never takes over a changed endpoint or exits an unverified listener', async () => {
  for (const mismatch of ['token', 'path', 'pid', 'role', 'legacy', 'refused']) {
    const { client, daemon, sockets, children, state, methods, retries } = fixture()
    daemon()
    await client.connect()
    sockets[0].destroy()
    if (mismatch === 'token') state.endpoint.token = 'new-owner'
    if (mismatch === 'path') state.endpoint.binaryPath = '/other/hacbox-core'
    if (mismatch === 'pid') state.auth = { ok: true, background: true, pid: 99 }
    if (mismatch === 'role') state.auth = { ok: true, background: false, pid: 42 }
    if (mismatch === 'legacy') state.auth = { ok: true }
    if (mismatch === 'refused') state.connectError = 'ECONNREFUSED'
    await client.shutdown()
    assert.deepEqual(methods(), ['pid', 'role', 'legacy'].includes(mismatch) ? ['auth', 'auth'] : ['auth'])
    assert.ok(state.endpoint)
    assert.equal(children.length, 0)
    assert.equal(retries.length, 0)
  }
})

test('intentional background detach does not trigger recovery or retire the daemon', async () => {
  const { client, daemon, methods, retries } = fixture()
  daemon()
  await client.connect()
  assert.equal(client.detachBackground(), true)
  await client.shutdown()
  await flush()
  assert.deepEqual(methods(), ['auth'])
  assert.equal(retries.length, 0)
})

test('Windows retains its original socket retry delay', async () => {
  const { client, daemon, sockets, tick, methods } = fixture('win32')
  daemon()
  await client.connect()
  sockets[0].destroy()
  await flush()
  await tick(800)
  assert.deepEqual(methods(), ['auth', 'auth'])
})

for (const background of [false, true]) {
  test('release quit preserves transport after restore failure, background=' + background, async () => {
    const { client, daemon, children, sockets, state, methods } = fixture('darwin', 'release')
    if (background) daemon()
    await client.connect()
    state.fail = background ? 'core/exitBackground' : 'core/stop'
    await assert.rejects(client.shutdown(), /mac_proxy_restore_failed/)
    assert.equal(client.shuttingDown, false)
    if (background) assert.equal(sockets[0].destroyed, false)
    else assert.equal(children[0].killed, undefined)
    await client.call('state/get')
    assert.equal(methods().at(-1), 'state/get')
    state.fail = null
    await client.shutdown()
    assert.equal(methods().at(-1), background ? 'core/exitBackground' : 'core/stop')
  })
}

test('release quit timeout does not kill or replace its original child', async () => {
  const { client, children, state, tick } = fixture('darwin', 'release')
  await client.connect()
  state.blocked.add('core/stop')
  const failure = assert.rejects(client.shutdown(), /timeout/)
  await flush()
  await tick(19000)
  await failure
  assert.equal(children[0].killed, undefined)
  assert.equal(client.child, children[0])
  state.blocked.clear()
  await client.shutdown()
})

test('Mac quit accepts a lost stop reply only when the same core confirms clean shutdown', async () => {
  for (const patch of [{}, { state: 'RUNNING' }, { systemProxyActive: true }, { tunActive: true }, { proxyRecoveryPending: true },
    { coreCleanupPending: true }, { lastError: 'core_stop_timeout: core_restart_required' }, { macStopDeferred: true }]) {
    const { client, children, state, tick } = fixture('darwin', 'release')
    await client.connect()
    state.blocked.add('core/stop')
    state.observed = { state: 'STOPPED', macNetwork: { edition: 'release' }, ...patch }
    const clean = !Object.keys(patch).length
    const done = clean ? client.shutdown() : assert.rejects(client.shutdown(), /timeout/)
    await flush()
    await tick(19000)
    await done
    assert.equal(client.child === null, clean)
    if (!clean) assert.equal(children[0].killed, undefined)
  }
})

test('Mac stop supersedes a start waiting on connect and coalesces duplicate stops', async () => {
  for (const edition of ['release','lab']) {
    const {client, methods} = fixture('darwin', edition)
    const start = assert.rejects(client.call('core/start'), /mac_start_cancelled/)
    const stop = client.call('core/stop')
    const again = client.call('core/stop')
    const late = assert.rejects(client.call('core/start'), /mac_start_cancelled/)
    await Promise.all([start,stop,again,late])
    assert.equal(methods().filter(m => m === 'core/stop').length, 1)
    assert.equal(methods().filter(m => m === 'core/start').length, 0)
    await client.call('core/start')
    assert.equal(methods().at(-1), 'core/start')
  }
})

test('explicit stop errors cannot be reconciled as lost acknowledgements', async () => {
  for (const message of ['core_stop_timeout: core_restart_required', 'mac_proxy_restore_failed', 'unexpected failure']) {
    const { client, state, methods } = fixture('darwin', 'release')
    await client.connect()
    state.observed = idleForUpdate
    state.fail = 'core/stop'
    state.failMessage = message
    await assert.rejects(client.call('core/stop'), err => err.message === message)
    assert.equal(methods().at(-1), 'core/stop')
    state.fail = null
    state.observed = {...idleForUpdate, coreCleanupPending:true}
    await assert.rejects(client.assertMacUpdateIdle(), /mac_update_busy/)
    state.observed = idleForUpdate
    await client.assertMacUpdateIdle()
  }
})
