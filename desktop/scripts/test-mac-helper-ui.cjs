// Run with node --test scripts/test-mac-helper-ui.cjs. The real store only
// sees a fake preload, an in-memory snapshot and controlled RPC responses.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const vm = require('node:vm')
const ts = require('typescript')

const compiled = new Map()
function load(file, mocks = {}, globals = {}) {
  if (!compiled.has(file)) {
    const source = fs.readFileSync(path.join(__dirname, '../src', file), 'utf8')
    const code = ts.transpile(source, {
      module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true
    }, file)
    compiled.set(file, new vm.Script(code, { filename: file }))
  }
  const exports = {}
  compiled.get(file).runInNewContext({
    exports, ...globals, require(id) { if(id==="@/i18n/locale") return require("./test-support/locale.cjs")(globals.navigator); if(id==="@shared/operations")return load("shared/operations.ts"); if(id==="@shared/rpc-errors")return require('./test-support/rpc-errors.cjs'); if (['./probes', './session', './logFeed', './navigation', './egressCache', './egress', './appInventory', './updates'].includes(id))return load('renderer/src/store/' + id.slice(2) + '.ts',mocks,globals); assert.ok(id in mocks, id); return mocks[id] }
  })
  return exports
}

const missing = { platform: 'darwin', serviceInstalled: false, serviceRunning: false, tunReady: false }
const ready = { platform: 'darwin', serviceInstalled: true, serviceRunning: false, tunReady: true }

async function fixture(edition = 'release', network = { edition: 'release', systemProxy: true, tun: true }, isRadium = false) {
  const calls = [], starts = []
  const snapshot = {
    settings: { language: 'EN', mixedPort: 17891, tunEnabled: false, systemProxyEnabled: false },
    status: { state: 'RUNNING', serverInstanceId: 'A', connectedSinceMs: 101, macNetwork: network },
    privilege: missing, snapshotRevision: 1
  }
  const api = {
    onCoreEvent(fn) { api.event = fn }, onUpdateStateChange() {},
    getMeta: async () => ({}), updateGetState: async () => null,
    reconnectCore() { assert.fail('Mac helper installation must not reconnect the core') },
    reply: () => snapshot,
    async rpc(method, params) {
      calls.push(method)
      if (method === 'core/start' && edition === 'release') starts.push({ ...params })
      else assert.equal(params, undefined)
      return api.reply(method)
    }
  }
  const mocks = {
    '@/utils/identity': { isMacDesktop: true, macEdition: edition, isRadium, appName: isRadium ? 'Radium' : 'Barium' },
    '@shared/types': load('shared/types.ts'), zustand: require('zustand'), '@/i18n/strings': {}
  }
  mocks['@/utils/macAccess'] = load('renderer/src/utils/macAccess.ts', mocks)
  const { useAppStore: store } = load('renderer/src/store/useAppStore.ts', mocks, {
    setTimeout: () => 0, window: { hacbox: api }
  })
  const get = store.getState
  store.setState({ inspectEgressIp: async () => {} })
  await get().bootstrap()
  assert.deepEqual(calls.splice(0), ['state/get'])
  return { calls, starts, api, get, snapshot, store }
}

function renderedMode(get, macMode) {
  const { status, settings, connectionEpoch, macCommandId } = get()
  return { status, settings, connectionEpoch, macCommandId, macMode }
}

test('only explicit installation requests approval, refreshes status once and preserves a running connection', async () => {
  for (const mode of ['systemProxy', 'tun']) {
    const { get, calls, api } = await fixture('release', { edition: 'release', [mode]: true })
    const { settings, status, manageMacService } = get()
    get().openTunPrompt(mode)
    assert.equal(get().tunPromptTarget, mode)
    assert.deepEqual(calls, [])
    let complete
    api.reply = method => method === 'privilege/install' ? new Promise(resolve => { complete = resolve }) : ready
    const pending = manageMacService('install')
    await manageMacService('install')
    await manageMacService('check')
    assert.equal(get().macServiceAction, 'install')
    assert.deepEqual(calls, ['privilege/install'])
    complete(missing)
    await pending
    assert.deepEqual(calls, ['privilege/install', 'privilege/status'])
    assert.equal(get().privilege, ready)
    assert.equal(get().macServiceAction, null)
    assert.equal(get().macServiceIssue, null)
    assert.equal(get().tunPromptOpen, false)
    assert.equal(get().status, status)
    assert.equal(get().settings, settings)
    assert.equal(get().toasts.at(-1).tone, 'success')
    await manageMacService('install')
    assert.equal(calls.length, 2)
  }
})

test('Mac power always requests proxy after a stop, and explicit TUN uses one atomic start', async () => {
  for (const mode of [undefined, 'systemProxy', 'tun']) {
    const { api, get, calls, starts, store, snapshot } = await fixture()
    const settings = { ...snapshot.settings, systemProxyEnabled: mode === 'systemProxy', tunEnabled: mode !== 'systemProxy' }
    const privilege = ready
    const status = { ...snapshot.status, state: 'STOPPED' }
    store.setState({ settings, status, privilege })
    api.reply = method => ({
      settings, privilege: { ...privilege, serviceRunning: method === 'core/start' }, snapshotRevision: calls.length + 1,
      status: { ...status, state: method === 'core/start' ? 'RUNNING' : 'STOPPED' }
    })
    await get().toggleCore(renderedMode(get, mode))
    assert.equal(get().privilege.serviceRunning, true)
    await get().toggleCore()
    assert.equal(get().privilege.serviceRunning, false)
    assert.deepEqual(calls, ['core/start', 'core/stop'])
    assert.equal(get().tunPromptOpen, false)
    assert.equal(get().status.state, 'STOPPED')
    await get().toggleCore()
    assert.deepEqual(calls, ['core/start', 'core/stop', 'core/start'])
    assert.deepEqual(starts, [{ macMode: mode || 'systemProxy' }, { macMode: 'systemProxy' }])
  }
})

test('only Lab keeps its unprivileged local start and both editions can stop old local sessions', async () => {
  for (const edition of ['release', 'lab']) {
    const { api, get, calls, snapshot } = await fixture(edition, { edition, tun: true, systemProxy: true })
    api.reply = method => ({ ...snapshot, snapshotRevision: calls.length + 1,
      status: { ...snapshot.status, state: method === 'core/start' ? 'RUNNING' : 'STOPPED' } })
    await get().toggleCore()
    assert.deepEqual(calls, ['core/stop'])
    await get().toggleCore()
    assert.deepEqual(calls, edition === 'release' ? ['core/stop'] : ['core/stop', 'core/start'])
    assert.equal(get().tunPromptOpen, edition === 'release')
    if (edition === 'release') assert.equal(get().tunPromptTarget, 'systemProxy')
  }
})

test('an old helper cannot authorize either mode and migration does not change the saved connection', async () => {
  for (const mode of ['systemProxy', 'tun']) {
    const { get, calls, store, snapshot, api } = await fixture()
    const settings = { ...get().settings, [mode + 'Enabled']: true }
    const status = { ...snapshot.status, state: 'STOPPED' }
    const old = { ...ready, tunReady: false, message: 'mac_network_update_required' }
    store.setState({ settings, status, privilege: old })
    await get().toggleCore(renderedMode(get, mode))
    await get().manageMacService('revoke')
    assert.equal(get().tunPromptTarget, mode)
    assert.deepEqual(calls, [])
    api.reply = () => ready
    await get().manageMacService('install')
    await get().manageMacService('install')
    assert.deepEqual(calls, ['privilege/install', 'privilege/status'])
    assert.equal(get().privilege, ready)
    assert.equal(get().tunPromptOpen, false)
    assert.equal(get().status, status)
    assert.equal(get().settings, settings)
  }
})

test('grants and revocations cannot race a live helper, recovery or network transition', async () => {
  for (const action of ['install', 'revoke']) {
    const { get, calls, store, snapshot } = await fixture()
    const privilege = action === 'install' ? missing : ready
    const status = { ...snapshot.status, state: 'STOPPED' }
    for (const unsafe of [
      { privilege: { ...privilege, serviceRunning: true } },
      { privilege: { ...privilege, message: 'mac_network_recovery_pending' } },
      { status: { ...status, macStopDeferred: true } }, { status: { ...status, proxyRecoveryPending: true } },
      { status: { ...status, systemProxyActive: true } }, { status: { ...status, tunActive: true } },
      { status: { ...status, state: 'STARTING' } }, { status: { ...status, state: 'STOPPING' } },
      { macNetworkAction: 'start' }, { macNetworkAction: 'mode' }, { macNetworkAction: 'stop' }
    ]) {
      store.setState({ status, privilege, macNetworkAction: null, ...unsafe })
      await get().manageMacService(action)
    }
    assert.deepEqual(calls, [])
  }
})

test('menu authorization is bound to the requested mode on an idle release core only', async () => {
  for (const edition of ['release', 'lab']) {
    const { get, store, api, calls, snapshot } = await fixture(edition)
    const status = { ...snapshot.status, state: 'STOPPED' }
    const request = mode => api.event({ method: 'event/macGrantRequested', params: mode })
    store.setState({ settings: { ...snapshot.settings, tunEnabled: true } })
    request('tun')
    assert.equal(get().tunPromptOpen, false)
    store.setState({ status, privilege: ready })
    request('tun')
    assert.equal(get().tunPromptOpen, false)
    store.setState({ privilege: missing })
    request('invalid')
    assert.equal(get().tunPromptOpen, false)
    for (const mode of ['systemProxy', 'tun']) {
      request(mode)
      assert.equal(get().tunPromptOpen, edition === 'release')
      if (edition === 'release') assert.equal(get().tunPromptTarget, mode)
      get().closeTunPrompt()
      for (const flag of ['macStopDeferred', 'coreCleanupPending', 'proxyRecoveryPending']) {
        store.setState({ status: { ...status, [flag]: true } })
        request(mode)
        assert.equal(get().tunPromptOpen, false)
        store.setState({ status })
      }
    }
    assert.deepEqual(calls, [])
  }
})

test('a missing service offers installation for the chosen mode, but never blocks stop', async () => {
  for (const mode of ['systemProxy', 'tun']) {
    const { get, calls, store, snapshot } = await fixture()
    store.setState({
      settings: { ...get().settings, systemProxyEnabled: mode === 'tun', tunEnabled: mode !== 'tun' },
      status: { ...snapshot.status, state: 'STOPPED' }
    })
    await get().toggleCore(renderedMode(get, mode))
    assert.deepEqual(calls, [])
    assert.equal(get().tunPromptTarget, mode)
    get().closeTunPrompt()
    store.setState({ status: snapshot.status })
    await get().toggleCore()
    assert.deepEqual(calls, ['core/stop'])
    assert.equal(get().tunPromptOpen, false)
  }
})

test('Lab, incompatible and disconnected cores cannot install or check the service', async () => {
  for (const [edition, core, offline] of [
    ['lab', 'release', false], ['release', 'lab', false], ['unavailable', 'release', false], ['release', 'release', true]
  ]) {
    const { api, get, calls } = await fixture(edition, { edition: core, systemProxy: true, tun: true })
    if (offline) api.event({ method: 'event/coreDisconnected' })
    for (const target of ['tun', 'systemProxy', 'winbridge']) get().openTunPrompt(target)
    await get().manageMacService('install')
    await get().manageMacService('check')
    assert.deepEqual(calls, [])
    assert.equal(get().tunPromptOpen, false)
  }
})

test('cancellation and installer failures remain retryable without echoing raw diagnostics', async () => {
  for (const [code, label] of [
    ['mac_network_install_location', /\/Applications\/Barium\.app/], ['mac_network_busy', /in use/],
    ['mac_network_admin_required', /administrator account/], ['mac_network_install_failed', /did not finish/], ['cancelled', /did not finish/]
  ]) {
    const { api, get, calls } = await fixture()
    get().openTunPrompt('tun')
    api.reply = () => { throw new Error(code + ': private diagnostic') }
    await get().manageMacService('install')
    assert.match(get().macServiceIssue, label)
    assert.doesNotMatch(get().macServiceIssue, /private|mac_network_/)
    assert.equal(get().tunPromptOpen, true)
    assert.equal(get().macServiceAction, null)
    assert.equal(get().privilege, missing)
    api.reply = () => ready
    await get().manageMacService('check')
    assert.equal(get().macServiceIssue, null)
    assert.deepEqual(calls, ['privilege/install', 'privilege/status'])
  }
})

test('Network Lab Settings denial requires explicit retry and verified permission without starting or editing the saved mode', async () => {
  for (const mode of ['local', 'systemProxy', 'tun']) {
    const { api, get, calls, store, snapshot } = await fixture('release', undefined, true)
    const settings = Object.freeze({
      ...snapshot.settings, language: 'ZH_CN', autoConnect: false,
      systemProxyEnabled: mode === 'systemProxy', tunEnabled: mode === 'tun'
    })
    const status = Object.freeze({
      ...snapshot.status, state: 'STOPPED', connectedSinceMs: 0, systemProxyActive: false, tunActive: false
    })
    store.setState({ settings, status })
    const unchanged = () => {
      assert.equal(get().status, status)
      assert.equal(get().settings, settings)
      assert.equal(get().macNetworkAction, null)
      assert.equal(get().tunPromptOpen, false)
    }
    // A cancelled administrator dialog is reported by the Mac driver as an
    // install failure. Settings does not initiate a connection prompt.
    api.reply = () => { throw Error('mac_network_install_failed: private diagnostic') }
    await get().manageMacService('install')
    assert.deepEqual(calls, ['privilege/install'])
    assert.equal(get().privilege, missing)
    assert.equal(get().macServiceAction, null)
    assert.match(get().macServiceIssue, /未完成网络授权/)
    assert.doesNotMatch(get().macServiceIssue, /private|mac_network_/)
    assert.equal(get().toasts.length, 0)
    unchanged()

    // Even a successful second install must wait for independent status.
    let confirm
    api.reply = method => method === 'privilege/install' ? ready : new Promise(resolve => { confirm = resolve })
    const retry = get().manageMacService('install')
    await new Promise(resolve => setImmediate(resolve))
    await get().manageMacService('install')
    assert.deepEqual(calls, ['privilege/install', 'privilege/install', 'privilege/status'])
    assert.equal(get().macServiceAction, 'install')
    assert.equal(get().privilege, missing)
    assert.equal(get().toasts.length, 0)
    unchanged()
    confirm(ready)
    await retry
    assert.equal(get().privilege, ready)
    assert.equal(get().macServiceIssue, null)
    assert.equal(get().macServiceAction, null)
    assert.equal(get().toasts.length, 1)
    assert.equal(get().toasts[0].tone, 'success')
    assert.equal(get().toasts[0].message, '已授予网络权限')
    assert.deepEqual(calls, ['privilege/install', 'privilege/install', 'privilege/status'])
    unchanged()
  }
})

test('a successful install RPC alone cannot mark a service ready', async () => {
  for (const stale of [missing, { ...ready, serviceInstalled: false }, { ...ready, tunReady: false },
    { ...ready, message: 'mac_network_update_required' }, { ...ready, platform: 'win32' }]) {
    const { get, api, calls } = await fixture()
    api.reply = method => method === 'privilege/install' ? ready : stale
    get().openTunPrompt('tun')
    await get().manageMacService('install')
    assert.deepEqual(calls, ['privilege/install', 'privilege/status'])
    assert.ok(get().macServiceIssue)
    assert.equal(get().tunPromptOpen, true)
    assert.equal(get().toasts.length, 0)
    assert.equal(get().privilege, stale.platform === 'darwin' ? stale : missing)
  }
})

test('recovery in progress blocks both mode starts and reinstallation', async () => {
  for (const mode of ['systemProxy', 'tun']) {
    const { get, calls, store, snapshot } = await fixture()
    store.setState({
      settings: { ...get().settings, [mode + 'Enabled']: true },
      privilege: { ...ready, tunReady: false, message: 'mac_network_recovery_pending' },
      status: { ...snapshot.status, state: 'STOPPED' }
    })
    await get().toggleCore(renderedMode(get, mode))
    await get().manageMacService('install')
    assert.deepEqual(calls, [])
    assert.equal(get().tunPromptTarget, mode)
  }
})

test('late replies cannot authorize a disconnected core or replace a newer snapshot', async () => {
  for (const kind of ['disconnect', 'newer', 'restart']) {
    const { get, api, snapshot, calls } = await fixture()
    let release
    api.reply = () => new Promise(resolve => { release = resolve })
    get().openTunPrompt('tun')
    const operation = get().manageMacService(kind === 'newer' ? 'check' : 'install')
    if (kind === 'disconnect') api.event({ method: 'event/coreDisconnected' })
    else if (kind === 'restart') {
      const next = { ...snapshot, status: { ...snapshot.status, serverInstanceId: 'B' } }
      // A payload by itself cannot switch sessions. Only the transport can.
      assert.equal(get().applySnapshot(next), false)
      assert.equal(get().status.serverInstanceId, 'A')
      api.reply = method => { assert.equal(method, 'state/get'); return next }
      api.event({ method: 'event/coreReconnected', sessionGeneration: 2 })
      await new Promise(resolve => setImmediate(resolve))
      assert.equal(get().status.serverInstanceId, 'B')
    } else get().applySnapshot({
      ...snapshot, snapshotRevision: 2, privilege: { ...missing },
      status: { ...snapshot.status }
    })
    release(ready)
    await operation
    assert.equal(get().macServiceAction, null)
    assert.equal(get().privilege.serviceInstalled, false)
    assert.deepEqual(calls, kind === 'restart' ? ['privilege/install', 'state/get']
      : [kind === 'newer' ? 'privilege/status' : 'privilege/install'])
    assert.equal(get().toasts.some(t => t.tone === 'success'), false)
  }
})

test('revocation checks the stopped state, ignores double-clicks and refreshes the saved switches', async () => {
  const { api, get, store, calls, snapshot } = await fixture()
  const status = { ...snapshot.status, state: 'STOPPED' }
  for (const unsafe of [
    { state: 'RUNNING' }, { state: 'STARTING' }, { state: 'STOPPING' },
    { proxyRecoveryPending: true }, { systemProxyActive: true }, { tunActive: true }
  ]) {
    store.setState({ status: { ...status, ...unsafe }, privilege: ready })
    await get().manageMacService('revoke')
  }
  store.setState({ status, privilege: ready, macNetworkAction: 'start' })
  await get().manageMacService('revoke')
  assert.deepEqual(calls, [])
  store.setState({ macNetworkAction: null, settings: { ...snapshot.settings, tunEnabled: true } })
  let resolve
  api.reply = method => method === 'privilege/uninstall' ? new Promise(done => { resolve = done })
    : { ...snapshot, privilege: missing, status, snapshotRevision: 2 }
  const pending = get().manageMacService('revoke')
  await get().manageMacService('revoke')
  await get().toggleCore()
  assert.deepEqual(calls, ['privilege/uninstall'])
  resolve(missing)
  await pending
  assert.deepEqual(calls, ['privilege/uninstall', 'state/get'])
  assert.equal(get().settings.tunEnabled, false)
  assert.equal(get().privilege.serviceInstalled, false)
  assert.equal(get().macServiceAction, null)
  assert.equal(get().macServiceIssue, null)
  assert.equal(get().toasts.at(-1).tone, 'success')
})

test('revocation denies Lab and never claims success on a stale service or a cancelled prompt', async () => {
  for (const failure of ['mac_network_revoke_failed', 'mac_network_busy', 'mac_network_recovery_pending', null, 'lab']) {
    const { api, get, store, calls, snapshot } = await fixture(failure === 'lab' ? 'lab' : 'release')
    const status = { ...snapshot.status, state: 'STOPPED' }
    store.setState({ status, privilege: ready })
    api.reply = method => {
      if (method === 'privilege/uninstall' && failure) throw Error(failure + ': private')
      return { ...snapshot, privilege: ready, status, snapshotRevision: 2 }
    }
    await get().manageMacService('revoke')
    assert.deepEqual(calls, failure === 'lab' ? [] : ['privilege/uninstall', 'state/get'])
    if (failure !== 'lab') {
      assert.ok(get().macServiceIssue)
      assert.doesNotMatch(get().macServiceIssue, /private|mac_network/)
    }
    assert.equal(get().privilege.tunReady, true)
    assert.equal(get().privilege.serviceRunning, false)
    assert.equal(get().macServiceAction, null)
  }
})
