const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { join } = require('node:path')
const { test } = require('node:test')
const { setImmediate: flush } = require('node:timers/promises')
const vm = require('node:vm')
const ts = require('typescript')

// Load the real queue, but never spawn a helper or touch the developer's proxy.
const types = {}
const shared = readFileSync(join(__dirname, '../src/shared/types.ts'), 'utf8')
vm.runInNewContext(ts.transpile(shared, { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }), { exports: types })
const source = readFileSync(join(__dirname, '../src/main/sysproxy.ts'), 'utf8')
const script = new vm.Script(ts.transpile(source, { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }))
const target = '127.0.0.1:7890'
const on = { status: { state: 'RUNNING' }, settings: { systemProxyEnabled: true, mixedPort: 7890 } }
const off = { ...on, settings: { ...on.settings, systemProxyEnabled: false } }

function fixture() {
  const calls = []
  const timers = new Set()
  const states = []
  const child = {
    run: (done) => queueMicrotask(done),
    execFile(_file, args, _opts, done) {
      calls.push(Array.from(args))
      child.run(done)
      return { kill() {} }
    },
    execFileSync(_file, args) {
      calls.push(Array.from(args))
    }
  }
  const sandbox = {
    exports: {},
    process: { platform: 'win32' },
    require(id) {
      if (id === '../shared/types') return types
      if (id === 'node:child_process') return child
      if (id === 'node:fs') return { existsSync: () => true }
      throw new Error(id)
    },
    setTimeout(fn, delay) {
      const timer = { fn, delay }
      timers.add(timer)
      return timer
    },
    clearTimeout: (timer) => timers.delete(timer)
  }
  script.runInNewContext(sandbox)
  const proxy = new sandbox.exports.UserSessionSysProxy(() => 'fixture', (state) => states.push(state))
  async function tick(delay) {
    assert.equal(timers.size, 1)
    const [timer] = timers
    assert.equal(timer.delay, delay)
    timers.delete(timer)
    timer.fn()
    await flush()
  }
  return { proxy, calls, child, timers, states, tick }
}

test('an earlier completion cannot consume a second wake for the same endpoint', async () => {
  const { proxy, calls, child, tick, timers } = fixture()
  let release
  child.run = (done) => { release = done }
  proxy.forceResync(on)
  await flush()
  proxy.forceResync(on)
  proxy.syncFromSnapshot(on)
  child.run = (done) => queueMicrotask(done)
  release()
  await flush()
  assert.deepEqual(calls, [['--sync-sysproxy', target], ['--sync-sysproxy', target]])
  await tick(2500)
  proxy.syncFromSnapshot(on)
  await flush()
  assert.equal(calls.length, 3)
  assert.equal(timers.size, 0)
})

test('temporary helper failures recover without another snapshot', async () => {
  const { proxy, child, tick, timers, states } = fixture()
  child.run = (done) => done(new Error('busy'))
  proxy.forceResync(on)
  await flush()
  await tick(1000)
  child.run = (done) => done()
  await tick(3000)
  await tick(2500)
  assert.deepEqual(states, ['CHECKING', 'ACTIVE'])
  assert.equal(timers.size, 0)
})

test('persistent failure is visible and stops retrying', async () => {
  const { proxy, child, tick, calls, timers } = fixture()
  child.run = (done) => done(new Error('busy'))
  proxy.forceResync(on)
  await flush()
  await tick(1000)
  await tick(3000)
  proxy.syncFromSnapshot(on)
  await flush()
  assert.equal(proxy.state, 'FAILED')
  assert.equal(calls.length, 3)
  assert.equal(timers.size, 0)
})

test('turning off cancels verification and clears only the previously owned endpoint', async () => {
  const { proxy, calls, timers } = fixture()
  proxy.syncFromSnapshot(off)
  await flush()
  // Initial attach to RUNNING with system proxy disabled performs one guarded check
  // for the running mixedPort and any dead persisted record, then never repeats on off.
  assert.deepEqual(calls, [
    ['--clear-sysproxy', '--sync-sysproxy', target],
    ['--recover-sysproxy']
  ])
  proxy.syncFromSnapshot(off)
  await flush()
  assert.equal(calls.length, 2)
  proxy.syncFromSnapshot(on)
  await flush()
  proxy.forceResync(on)
  await flush()
  proxy.syncFromSnapshot(off)
  await flush()
  assert.equal(timers.size, 0)
  assert.deepEqual(calls.slice(2), [
    ['--set-sysproxy', target],
    ['--sync-sysproxy', target],
    ['--clear-sysproxy', '--sync-sysproxy', target]
  ])
  assert.equal(await proxy.readyForBackground(off), true)
})

test('an external proxy is never retried and exit only checks the original endpoint', async () => {
  const { proxy, child, calls, timers } = fixture()
  proxy.syncFromSnapshot(off)
  proxy.syncFromSnapshot(on)
  await flush()
  child.run = (done) => done({ code: 3 })
  proxy.forceResync(on)
  await flush()
  assert.equal(proxy.state, 'EXTERNAL')
  assert.equal(await proxy.readyForBackground(on), false)
  assert.equal(calls.length, 2)
  proxy.clearSync()
  assert.deepEqual(calls[2], ['--clear-sysproxy', '--sync-sysproxy', target])
  assert.equal(timers.size, 0)
})

test('starting and pending retries leave WinINet alone until the new listener is ready', async () => {
  const { proxy, calls, timers } = fixture()
  proxy.forceResync(on)
  await flush()
  proxy.syncFromSnapshot({ ...on, status: { state: 'STARTING' } })
  proxy.forceResync({ ...on, status: { state: 'STOPPED', systemProxyWaiting: true } })
  await flush()
  assert.equal(timers.size, 0)
  assert.equal(calls.length, 1)
  assert.equal(proxy.state, 'ACTIVE')
  proxy.syncFromSnapshot(on)
  await flush()
  assert.deepEqual(calls[1], ['--sync-sysproxy', target])
  proxy.syncFromSnapshot({ ...on, status: { state: 'STOPPED' } })
  await flush()
  assert.deepEqual(calls[2], ['--clear-sysproxy', '--sync-sysproxy', target])
})

test('a restart preserves external ownership until an explicit port change', async () => {
  const { proxy, child, calls } = fixture()
  child.run = (done) => done({ code: 3 })
  proxy.forceResync(on)
  await flush()
  proxy.forceResync({ ...on, status: { state: 'STARTING' } })
  await flush()
  assert.equal(proxy.state, 'EXTERNAL')
  proxy.syncFromSnapshot(on)
  await flush()
  assert.deepEqual(calls[1], ['--sync-sysproxy', target])
  child.run = (done) => done()
  proxy.syncFromSnapshot({ ...on, settings: { ...on.settings, mixedPort: 7891 } })
  await flush()
  assert.deepEqual(calls[2], ['--set-sysproxy', '127.0.0.1:7891'])
})

test('a disabled setting still releases the proxy during startup', async () => {
  const { proxy, calls } = fixture()
  proxy.forceResync(on)
  await flush()
  proxy.syncFromSnapshot({ ...off, status: { state: 'STARTING' } })
  await flush()
  assert.deepEqual(calls.at(-1), ['--clear-sysproxy', '--sync-sysproxy', target])
})

test('a disconnected transport drops delayed work but retains the owned endpoint', async () => {
  const { proxy, calls, timers } = fixture()
  proxy.forceResync(on)
  await flush()
  proxy.cancelPending()
  assert.equal(timers.size, 0)
  assert.equal(await proxy.readyForBackground(on), false)
  proxy.forceResync(off)
  await flush()
  assert.deepEqual(calls.at(-1), ['--clear-sysproxy', '--sync-sysproxy', target])
})

test('a timed out write can be cleaned up without waiting for a retry', async () => {
  const { proxy, child, calls, timers } = fixture()
  child.run = (done) => done(new Error('timeout'))
  proxy.forceResync(on)
  await flush()
  proxy.clearSync()
  assert.equal(timers.size, 0)
  assert.deepEqual(calls.at(-1), ['--clear-sysproxy', '--sync-sysproxy', target])
})

test('a bypass-only change uses a guarded update', async () => {
  const { proxy, calls } = fixture()
  proxy.syncFromSnapshot(off)
  proxy.syncFromSnapshot(on)
  await flush()
  proxy.syncFromSnapshot({ ...on, effectiveSysProxyBypass: ['local.example'] })
  await flush()
  assert.deepEqual(calls.at(-1), ['--sync-sysproxy', target, '--sysproxy-bypass', 'local.example'])
})

test('the core-only handoff checks the current port and bypass after the last write', async () => {
  const { proxy, calls, tick } = fixture()
  const snap = { ...on, effectiveSysProxyBypass: ['test.example'] }
  proxy.syncFromSnapshot(snap)
  await flush()
  assert.equal(await proxy.readyForBackground(snap), false)
  await tick(2500)
  assert.equal(await proxy.readyForBackground(on), false)
  assert.equal(await proxy.readyForBackground(snap), true)
  assert.equal(calls.length, 3)
  assert.deepEqual(calls.at(-1), ['--sync-sysproxy', target, '--sysproxy-bypass', 'test.example'])
})

test('a newer off snapshot wins even while the helper is writing', async () => {
  const { proxy, child, calls, timers } = fixture()
  let release
  child.run = (done) => { release = done }
  proxy.forceResync(on)
  await flush()
  proxy.syncFromSnapshot(off)
  child.run = (done) => done()
  release()
  await flush()
  assert.deepEqual(calls.at(-1), ['--clear-sysproxy', '--sync-sysproxy', target])
  assert.equal(proxy.state, 'OFF')
  assert.equal(timers.size, 0)
})

test('a fresh STOPPED process runs stale proxy recovery once regardless of preference', async () => {
  for (const enabled of [true, false]) {
    const { proxy, calls } = fixture()
    proxy.syncFromSnapshot({
      status: { state: 'STOPPED' },
      settings: { systemProxyEnabled: enabled, mixedPort: 7890 }
    })
    await flush()
    assert.deepEqual(calls, [['--recover-sysproxy']])
    // Already verified; regular exit must not duplicate recovery.
    proxy.clearSync()
    assert.deepEqual(calls, [['--recover-sysproxy']])
  }
})

test('cancelled startup stale recovery retries if auto-connect fails back to STOPPED', async () => {
  const { proxy, calls } = fixture()
  const stopped = { status: { state: 'STOPPED' }, settings: { systemProxyEnabled: true, mixedPort: 7890 } }
  const starting = { status: { state: 'STARTING' }, settings: { systemProxyEnabled: true, mixedPort: 7890 } }
  proxy.syncFromSnapshot(stopped)
  proxy.syncFromSnapshot(starting)
  await flush()
  // Queued recovery was cancelled by STARTING before running.
  assert.equal(calls.length, 0)
  // Auto-connect fails back to STOPPED -> recovery runs cleanly now.
  proxy.syncFromSnapshot(stopped)
  await flush()
  assert.deepEqual(calls, [['--recover-sysproxy']])
})

test('clearSync finishes an in-flight stale recovery synchronously', async () => {
  const { proxy, child, calls } = fixture()
  let killed = false
  child.execFile = (_file, args, _opts, _done) => {
    calls.push(Array.from(args))
    return { kill() { killed = true } }
  }
  proxy.syncFromSnapshot({ status: { state: 'STOPPED' }, settings: { systemProxyEnabled: true, mixedPort: 7890 } })
  await flush()
  assert.deepEqual(calls, [['--recover-sysproxy']])
  proxy.clearSync()
  assert.equal(killed, true)
  assert.deepEqual(calls, [['--recover-sysproxy'], ['--recover-sysproxy']])
})

test('auto-connect failure re-checks stale proxy when first recovery overlapped STARTING', async () => {
  const { proxy, child, calls } = fixture()
  const snap = (state) => ({ status: { state }, settings: { systemProxyEnabled: true, autoConnect: true, mixedPort: 7890 } })
  let finishFirst
  child.run = (done) => { finishFirst = done }
  proxy.syncFromSnapshot(snap('STOPPED'))
  await flush()
  assert.deepEqual(calls, [['--recover-sysproxy']])
  proxy.syncFromSnapshot(snap('STARTING'))
  child.run = (done) => queueMicrotask(done)
  finishFirst()
  await flush()
  proxy.syncFromSnapshot(snap('STOPPED'))
  await flush()
  assert.deepEqual(calls, [['--recover-sysproxy'], ['--recover-sysproxy']])
})

test('deferred or transient recovery failure retries via bounded timer and repeated STOPPED', async () => {
  const { proxy, child, calls, tick, timers } = fixture()
  const stopped = { status: { state: 'STOPPED' }, settings: { systemProxyEnabled: true, mixedPort: 7890 } }
  child.run = (done) => done(Object.assign(new Error('deferred'), { code: 6 }))
  proxy.syncFromSnapshot(stopped)
  await flush()
  assert.equal(calls.length, 1)
  assert.equal(timers.size, 1)
  await tick(1000)
  assert.equal(calls.length, 2)
  child.run = (done) => queueMicrotask(done)
  proxy.syncFromSnapshot(stopped)
  await flush()
  assert.equal(calls.length, 3)
  assert.equal(timers.size, 0)
})

test('a first-time EXTERNAL refusal never records ownership or clears on exit', async () => {
  const { proxy, child, calls } = fixture()
  child.run = (done) => done(Object.assign(new Error('external'), { code: 3 }))
  proxy.syncFromSnapshot(on)
  await flush()
  assert.equal(proxy.state, 'EXTERNAL')
  proxy.clearSync()
  assert.equal(calls.length, 1)
})

test('repeated STOPPED failures stay bounded while observeCoreStatus(STARTING) resets for post-failure recovery', async () => {
  const { proxy, child, calls, timers } = fixture()
  const stopped = { status: { state: 'STOPPED' }, settings: { systemProxyEnabled: true, mixedPort: 7890 } }
  child.run = (done) => done(Object.assign(new Error('deferred'), { code: 6 }))
  // Repeated STOPPED snapshots without a new start attempt cap at 3 total checks.
  for (let i = 0; i < 6; i++) {
    proxy.syncFromSnapshot(stopped)
    await flush()
  }
  assert.equal(calls.length, 3)
  assert.equal(timers.size, 0)
  // Once core emits STARTING (even without a full STARTING snapshot), settling back to STOPPED re-checks cleanly.
  proxy.observeCoreStatus({ state: 'STARTING' })
  child.run = (done) => queueMicrotask(done)
  proxy.syncFromSnapshot(stopped)
  await flush()
  assert.equal(calls.length, 4)
  proxy.clearSync()
  assert.equal(calls.length, 4)
})

test('resetStaleRecoveryCycle preserves prior target intent across STARTING callback orders', async () => {
  const runCase = async (finishBeforeStarting) => {
    const { proxy, child, calls } = fixture()
    let release
    child.run = (done) => { release = done }
    const stopped = { status: { state: 'STOPPED' }, settings: { systemProxyEnabled: true, mixedPort: 7891 } }
    const running = { status: { state: 'RUNNING' }, settings: { systemProxyEnabled: true, mixedPort: 7891 } }
    proxy.syncFromSnapshot(stopped)
    await flush()
    if (finishBeforeStarting) {
      release()
      await flush()
    }
    proxy.observeCoreStatus({ state: 'STARTING' })
    if (!finishBeforeStarting) {
      release()
      await flush()
    }
    child.run = (done) => queueMicrotask(done)
    proxy.syncFromSnapshot(running)
    await flush()
    return calls
  }
  const earlyCalls = await runCase(true)
  const lateCalls = await runCase(false)
  assert.deepEqual(earlyCalls, [['--recover-sysproxy'], ['--set-sysproxy', '127.0.0.1:7891']])
  assert.deepEqual(lateCalls, [['--recover-sysproxy'], ['--set-sysproxy', '127.0.0.1:7891']])
})

test('deferred startup recovery finishes when core settles RUNNING with systemProxyEnabled disabled', async () => {
  const { proxy, child, calls } = fixture()
  let release
  child.run = (done) => { release = done }
  const stoppedOff = { status: { state: 'STOPPED' }, settings: { systemProxyEnabled: false, mixedPort: 7891 } }
  const runningOff = { status: { state: 'RUNNING' }, settings: { systemProxyEnabled: false, mixedPort: 7891 } }
  proxy.syncFromSnapshot(stoppedOff)
  await flush()
  proxy.observeCoreStatus({ state: 'STARTING' })
  release(Object.assign(new Error('deferred'), { code: 6 }))
  await flush()
  child.run = (done) => queueMicrotask(done)
  proxy.syncFromSnapshot(runningOff)
  await flush()
  assert.deepEqual(calls, [
    ['--recover-sysproxy'],
    ['--clear-sysproxy', '--sync-sysproxy', '127.0.0.1:7891'],
    ['--recover-sysproxy']
  ])
  proxy.clearSync()
  assert.equal(calls.length, 3)
})

test('port switch with lost reply clears both new and old targets on disconnect and exit', async () => {
  for (const mode of ['disconnect', 'exit']) {
    const { proxy, child, calls } = fixture()
    const portB = { status: { state: 'RUNNING' }, settings: { systemProxyEnabled: true, mixedPort: 7891 } }
    proxy.syncFromSnapshot(on)
    await flush()
    child.run = (done) => done(Object.assign(new Error('timeout'), { killed: true, code: null }))
    proxy.syncFromSnapshot(portB)
    await flush()
    child.run = (done) => queueMicrotask(done)
    if (mode === 'disconnect') {
      proxy.syncFromSnapshot({ ...portB, status: { state: 'STOPPED' } })
      await flush()
    } else {
      proxy.clearSync()
    }
    assert.deepEqual(calls.slice(-2), [
      ['--clear-sysproxy', '--sync-sysproxy', '127.0.0.1:7891'],
      ['--clear-sysproxy', '--sync-sysproxy', target]
    ])
  }
})

test('deferred startup recovery still completes on disconnect or exit after a failed first proxy write', async () => {
  for (const mode of ['disconnect', 'exit']) {
    const { proxy, child, calls } = fixture()
    const stopped = { status: { state: 'STOPPED' }, settings: { systemProxyEnabled: true, mixedPort: 7891 } }
    const running = { status: { state: 'RUNNING' }, settings: { systemProxyEnabled: true, mixedPort: 7891 } }
    child.run = (done) => done(Object.assign(new Error('deferred'), { code: 6 }))
    proxy.syncFromSnapshot(stopped)
    await flush()
    proxy.observeCoreStatus({ state: 'STARTING' })
    child.run = (done) => done(new Error('write failed'))
    proxy.syncFromSnapshot(running)
    await flush()
    child.run = (done) => queueMicrotask(done)
    if (mode === 'disconnect') {
      proxy.syncFromSnapshot(stopped)
      await flush()
    } else {
      proxy.clearSync()
    }
    assert.deepEqual(calls.slice(-2), [
      ['--clear-sysproxy', '--sync-sysproxy', '127.0.0.1:7891'],
      ['--recover-sysproxy']
    ])
  }
})

test('clearSync during in-flight disabled RUNNING recovery clears the running mixedPort before stale recovery', async () => {
  const { proxy, child, calls } = fixture()
  let killed = false
  child.execFile = (_file, args, _opts, _done) => {
    calls.push(Array.from(args))
    return { kill() { killed = true } }
  }
  proxy.syncFromSnapshot(off)
  await flush()
  assert.deepEqual(calls, [['--clear-sysproxy', '--sync-sysproxy', target]])
  proxy.clearSync()
  assert.equal(killed, true)
  assert.deepEqual(calls, [
    ['--clear-sysproxy', '--sync-sysproxy', target],
    ['--clear-sysproxy', '--sync-sysproxy', target],
    ['--recover-sysproxy']
  ])
})

test('provisional recoverStale does not pollute first real RUNNING snapshot semantics', async () => {
  for (const finishEarly of [true, false]) {
    // Disabled system proxy on first real RUNNING still clears running mixedPort + recovers.
    {
      const { proxy, child, calls } = fixture()
      let release
      child.run = (done) => { release = done }
      proxy.recoverStale()
      await flush()
      if (finishEarly) {
        release()
        await flush()
      }
      child.run = (done) => queueMicrotask(done)
      proxy.syncFromSnapshot(off)
      if (!finishEarly) release()
      await flush()
      assert.deepEqual(calls, [
        ['--recover-sysproxy'],
        ['--clear-sysproxy', '--sync-sysproxy', target],
        ['--recover-sysproxy']
      ])
    }
    // Enabled system proxy on first real RUNNING still uses guarded --sync-sysproxy, not --set-sysproxy.
    {
      const { proxy, child, calls } = fixture()
      let release
      child.run = (done) => { release = done }
      proxy.recoverStale()
      await flush()
      if (finishEarly) {
        release()
        await flush()
      }
      child.run = (done) => queueMicrotask(done)
      proxy.syncFromSnapshot(on)
      if (!finishEarly) release()
      await flush()
      assert.deepEqual(calls, [
        ['--recover-sysproxy'],
        ['--sync-sysproxy', target]
      ])
    }
  }
})

test('explicit --set-sysproxy retries preserve --set-sysproxy instead of downgrading to --sync-sysproxy', async () => {
  const { proxy, child, calls, tick, timers, states } = fixture()
  proxy.syncFromSnapshot({ status: { state: 'STOPPED' }, settings: { systemProxyEnabled: true, mixedPort: 7890 } })
  await flush()
  let attempt = 0
  child.run = (done) => {
    attempt++
    if (attempt === 1) done(Object.assign(new Error('transient error'), { code: 1 }))
    else done()
  }
  proxy.syncFromSnapshot(on)
  await flush()
  assert.deepEqual(calls.slice(1), [['--set-sysproxy', target]])
  await tick(1000)
  assert.deepEqual(calls.slice(1), [
    ['--set-sysproxy', target],
    ['--set-sysproxy', target]
  ])
  assert.equal(proxy.state, 'ACTIVE')
  assert.equal(states.includes('EXTERNAL'), false)
  assert.equal(timers.size, 0)
})

test('inverted matchers cannot create or expose a global bypass in the fallback rule path', async () => {
  const { proxy, calls } = fixture()
  proxy.forceResync({
    ...on,
    rules: [
      { enabled: true, outbound: 'direct', domains: 'first.example' },
      { enabled: true, outbound: 'direct', domains: 'except.example', invert: true },
      { enabled: true, outbound: 'block', domains: 'allowed.example', invert: true },
      { enabled: true, outbound: 'direct', domains: 'blocked.example' }
    ]
  })
  await flush()
  assert.deepEqual(calls, [['--sync-sysproxy', target, '--sysproxy-bypass', 'first.example']])
})

test('a final-only subscription cannot inherit global exceptions through the fallback rule path', async () => {
  for (const [defaultOutbound, expected] of [
    ['direct', []], ['block', []], ['pg:Pool', []], ['node:7', []],
    [undefined, ['--sysproxy-bypass', 'global.example']]
  ]) {
    const { proxy, calls } = fixture()
    proxy.forceResync({
      ...on,
      settings: { ...on.settings, policyGroupsEnabled: true, selectedGroupId: 8 },
      groups: [{ id: 8, importMode: 'FULL_CONFIG', defaultOutbound }],
      rules: [{ enabled: true, outbound: 'direct', domains: 'global.example' }]
    })
    await flush()
    assert.deepEqual(calls, [['--sync-sysproxy', target, ...expected]])
  }
})
