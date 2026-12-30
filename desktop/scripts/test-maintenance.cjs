const assert = require('node:assert/strict')
const { test } = require('node:test')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const timers = require('node:timers/promises')
const ts = require('typescript')
const cases = require('../../core-daemon/internal/rpc/testdata/public_errors.json')
const shared = {...require('../src/shared/mac-release.json'), productName:require('../../rust-desktop/tauri.network.conf.json').productName}
const tick = timers.setImmediate
const scripts = new Map()
function runtime(declarations = {}) {
  const window = {
    setTimeout, clearTimeout, localStorage: { getItem: () => 'off' },
    hacbox: { macEdition: 'release', isMacLab: false, ...declarations }
  }
  const modules = { '@shared/rpc-errors': require('./test-support/rpc-errors.cjs'), zustand: require('zustand'), '@shared/mac-lab.json': shared }
  function load(id) {
    if (id in modules) return modules[id]
    assert.match(id, /^@(?:shared)?\//)
    if (!scripts.has(id)) {
      const file = path.join(__dirname, '../src', id.replace(/^@shared\//, 'shared/').replace(/^@\//, 'renderer/src/')) + '.ts'
      const code = ts.transpile(fs.readFileSync(file, 'utf8'), {
        module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022
      }, file)
      scripts.set(id, new vm.Script(code, { filename: file }))
    }
    const exports = modules[id] = {}
    scripts.get(id).runInNewContext({
      require: name => load(name.replace(/^\.\//, id.slice(0, id.lastIndexOf('/') + 1))),
      exports, window, setTimeout, clearTimeout, navigator: { language: 'en' }, crypto: globalThis.crypto
    })
    return exports
  }
  return load
}
const load = runtime()
const { CoreOperations } = load('@shared/operations')
const { Probes } = load('@/store/probes')
const { commandError, readProblem } = load('@shared/rpc-errors')

test('Go, Rust and TS agree on the structured public error fields', () => {
  for (const {data, legacy} of cases) {
    const e = commandError({...data, message:'private detail'})
    const problem = readProblem(e)
    assert.deepEqual({...problem}, data)
    assert.equal(e.message, data.code)
    if (data.port || data.controller) assert.deepEqual({...readProblem(legacy)}, data)
  }
  for (const override of [{port:0},{port:65536},{port:3.5},{controller:'native'},{certainty:'unknown'},{retryable:true}, {certainty:'applied',retryable:true}]) {
    assert.equal(readProblem(commandError({...cases[0].data, ...override})).code, 'operation_failed')
  }
  for (const code of ['unknown_secret', '__proto__', 'constructor']) {
    const rejected = commandError({code, certainty:'unapplied', retryable:false})
    assert.equal(rejected.message, 'operation_failed')
    assert.equal(readProblem(rejected).certainty, 'unknown')
  }
  const { problemText } = load('@/utils/macAccess')
  for (const lang of ['ZH_CN', 'ZH_TW', 'EN']) {
    for (const key of ['import_json_invalid', 'import_wireguard_incomplete', 'operation_outcome_unknown', 'rule_set_stale']) {
      assert.ok(problemText(key, lang))
    }
  }
})

test('capabilities are independent and a mismatched host fails closed', () => {
  const caps = { contract: 1, product: 'Radium', platform: 'darwin', handoff: false, mcp: true }
  const host = { macCapabilities:caps, macHandoff() {}, macMcp() {} }
  const { macCommands, isRadium } = runtime(host)('@/utils/identity')
  assert.ok(isRadium && macCommands.mcp && !macCommands.handoff)
  assert.ok(load('@/utils/identity').isRadium)
  assert.equal(load('@/utils/identity').macCommands.handoff, false)
  const foreign = runtime({...host, macCapabilities:{...caps, product:'Other'}})('@/utils/identity')
  assert.equal(foreign.macEdition, 'unavailable')
  assert.equal(foreign.macCommands.mcp, false)
})

test('a lost reply is reconciled only on the original instance, without replaying the write', async () => {
  for (const replaced of [true, false]) {
    const calls = [], events = []
    let id
    const ops = new CoreOperations(async (name, params) => {
      calls.push(name)
      if (name === 'operation/list') return {instance:'A',items:[]}
      if (name === 'state/get') return {serverInstanceId:replaced?'B':'A'}
      assert.equal(params.operationInstance,'A')
      if (name === 'sync/push') {
        id = params.operationId
        assert.match(id,/^[a-f0-9]{32}$/)
        throw Error('operation_outcome_unknown')
      }
      assert.equal(params.operationId,id)
      if (name === 'operation/get') return {operationId:id, method:'sync/push', finished:true, result:{pushed:true}}
      assert.equal(name,'operation/ack')
    })
    ops.attach('A',1, event => events.push(event))
    const write = ops.run('sync/push')
    await assert.rejects(ops.run('sync/push'), /operation_busy/)
    if (replaced) await assert.rejects(write, /operation_outcome_unknown/)
    else assert.ok((await write).pushed)
    assert.equal(calls.filter(n => n === 'sync/push').length, 1)
    assert.equal(calls.includes('operation/ack'), !replaced)
    assert.ok(events.some(e => e.kind === 'waiting'))
    assert.equal(events.at(-1).active, false)
  }
})

test('a reconstructed window recovers and can stop a running batch, ignoring a retired event source', async () => {
  const replies = []
  const notices = []
  const pending = {method:'subscription/refreshAll',operationId:'a'.repeat(32),total:3,done:1}
  let finish
  const ops = new CoreOperations(async (name, params) => {
    replies.push(name)
    if (name === 'operation/list') return {instance:'same',items:[pending]}
    assert.equal(params.operationId,pending.operationId)
    if (name === 'operation/get') return new Promise(resolve => { finish = resolve })
    assert.ok(['operation/ack','operation/cancel'].includes(name))
  })
  const dispose = ops.attach('same',1, e => notices.push(e))
  await tick()
  const stale = finish
  assert.equal(notices.at(-1).batch.done,1)
  ops.attach('same',2, e => notices.push(e))
  dispose()
  await tick()
  stale({...pending,finished:true})
  ops.cancelRefresh()
  finish({...pending,finished:true,result:{cancelled:true}})
  await tick()
  assert.ok(replies.includes('operation/cancel'))
  assert.equal(replies.filter(n => n === 'operation/ack').length,1)
  assert.equal(notices.filter(e => e.kind === 'recovered').length,1)
  assert.equal(notices.at(-1).active,false)
})

test('a frame batches probes, completes lost events and never stamps edited or superseded nodes', () => {
  const probes = new Probes()
  const frames = []
  let commits = 0
  let state = {
    profiles: Array.from({length:1000},(_,i) => ({id:i+1,config:{n:i},latencyMs:-1})),
    runtimeGroups:[{all:['node_1','node_2'],resolved:'node_2'}]
  }
  const commit = f => { commits++; state = {...state,...f(state)} }
  const probeId = probes.begin(state.profiles.map(p=>p.id),state.profiles)
  const delta = id => ({probeId,profileId:id,latencyMs:id+10,measurement:{at:1,run:'one'}})
  for (let i=3; i<=1000; i++) probes.progress(delta(i),commit,fn=>frames.push(fn))
  assert.equal(frames.length,1)
  state.profiles[2] = {id:3,config:{n:-2},latencyMs:-1}
  const newer = probes.begin([4],state.profiles)
  frames[0]()
  assert.equal(commits,1)
  assert.equal(state.profiles[2].latencyMs,-1)
  assert.equal(state.profiles[3].latencyMs,-1)
  assert.equal(state.profiles[5].latencyMs,16)
  probes.complete(probeId,'one',[delta(1),delta(2),delta(4)])
  probes.finish(probeId,commit)
  assert.equal(state.profiles[3].latencyMs,-1)
  assert.equal(state.runtimeGroups[0].delayMs,12)
  assert.equal(state.runtimeGroups[0].delays.node_1,11)
  assert.deepEqual(Object.keys(probes.testing()),['4'])
  probes.reset()
  probes.complete(newer,'one',[delta(4)])
  assert.equal(probes.finish(newer,commit),false)
  assert.equal(commits,2)
})

const snap = (rev = 2) => ({
  serverInstanceId:'core',statusRevision:rev,status:{state:'STOPPED',statusRevision:rev},
  settings:{language:'EN', outboundMode:'DIRECT', mixedPort:17891}, groups:[], profiles:[]
})
async function mount(t, handlers = {}) {
  const listeners = new Set()
  const attach = fn => { listeners.add(fn); return () => listeners.delete(fn) }
  const calls = []
  let emit
  const host = {
    getMeta: async () => ({}), updateGetState: async () => null,
    onCoreEvent(fn) {emit = (method,params) => fn({method:'event/'+method,params}); return attach(fn)},
    onUpdateStateChange: attach,
    rpc:async (name,params) => {
      calls.push([name,params])
      if (handlers[name]) return handlers[name](params)
      if (name === 'state/get') return snap()
      if (name === 'logs/recent') return []
    }
  }
  const store = load('@/store/useAppStore').createAppSession(host)
  t.after(() => store.dispose())
  await store.getState().bootstrap()
  assert.ok(store.getState().ready)
  return {store,emit,listeners,calls,state:store.getState}
}

test('sessions detach both listeners, reactivate logs once, ignore late events and leave other windows alone', async t => {
  const a = await mount(t)
  const b = await mount(t)
  await a.state().bootstrap()
  assert.equal(a.listeners.size,2)
  const unsubscribe = a.state().subscribeLogs()
  await tick()
  a.emit('logResumed')
  await tick()
  assert.equal(a.calls.filter(c => c[0]==='logs/recent').length,2)
  assert.equal(a.state().applySnapshot(snap(1)),false)
  assert.equal(a.state().applySnapshot(snap(3)),true)
  a.store.dispose()
  a.store.dispose()
  unsubscribe()
  a.emit('stateSync',snap(4))
  assert.equal(a.state().status.statusRevision,3)
  assert.equal(a.listeners.size,0)
  assert.equal(b.listeners.size,2)
  assert.equal(b.state().status.statusRevision,2)
  assert.deepEqual(a.calls.filter(c => c[0]==='logs/setStream').map(c=>c[1].enabled),[true,false])
})

test('network loss invalidates an in-flight address and a newer event wins a partial status read', async t => {
  let resolveIP, resolveVPN
  const {state,emit} = await mount(t,{
    'egress/inspect': () => new Promise(resolve => {resolveIP=resolve}),
    'tailscale/status': () => new Promise(resolve => {resolveVPN=resolve})
  })
  const vpn = state().refreshTailscaleStatus()
  const ip = state().inspectEgressIp({force:true,manual:true})
  await timers.setTimeout(25)
  assert.equal(typeof resolveIP,'function')
  state().onHostNetworkChanged(true)
  emit('tailscaleStatus',{name:'new'})
  resolveVPN({name:'stale'})
  resolveIP({ip:'192.0.2.1',organization:'stale',viaProxy:false})
  await Promise.all([vpn, ip])
  await tick()
  assert.equal(state().tailscaleStatus.name,'new')
  assert.equal(state().egressIp,null)
  assert.equal(state().egressLoading,false)
})

test('reconnect retries a transient failure before releasing the disconnected UI', async t => {
  let tries=0
  const {state,emit} = await mount(t,{'state/get':()=> {
    if (++tries === 2) throw Error('core_queue_full')
    return snap(tries)
  }})
  emit('coreDisconnected')
  emit('coreReconnected')
  assert.ok(state().coreDisconnected)
  for (let i=0;i<40 && state().coreDisconnected;i++) await timers.setTimeout(25)
  assert.ok(!state().coreDisconnected)
  assert.equal(tries,3)
})

test('an unverified selection never becomes active in the menu, and a stale policy reply cannot trigger an IP lookup', async t => {
  const {buildTrayState} = load('@shared/tray-state')
  const {canSelectMacProfile} = load('@shared/types')
  const baseline = snap(4)
  baseline.settings = {...baseline.settings,outboundMode:'GLOBAL',selectedProfileId:3,policyGroupsEnabled:true}
  baseline.profiles = [{id:3,groupId:1,name:'Node 3'}]
  baseline.status = {...baseline.status,state:'RUNNING',selectionRecoveryPending:true}
  baseline.runtimeGroups = [{tag:'selector',selected:'node_3'}]
  assert.equal(buildTrayState(baseline).activeProfile, undefined)
  assert.equal(canSelectMacProfile(baseline.settings,baseline.status,3),false)
  const old = {...baseline,...{status:{...baseline.status,statusRevision:3,selectionRecoveryPending:false}}}
  assert.equal(buildTrayState(old).activeProfile.id,3)
  let lookups = 0
  const f = await mount(t, {'policy/select':()=>old})
  assert.equal(f.state().applySnapshot({...old,status:{...old.status,statusRevision:5},snapshotRevision:5}),true)
  f.store.setState({inspectEgressIp: async () => {lookups++}})
  await f.state().selectPolicyOutbound('selector','node_3')
  assert.equal(f.calls.filter(c=>c[0]==='policy/select').length,1)
  assert.equal(lookups,0)
  assert.equal(f.state().status.statusRevision,5)
})

test('the rule editor accepts optional port constraints and rejects a bad range as a unit', () => {
  const { validRulePorts } = load('@shared/types')
  assert.ok(validRulePorts(''))
  assert.ok(validRulePorts('80, 1000 - 1030;443/42:42, 65535'))
  assert.equal(validRulePorts('443, 1030-1000'), false)
  assert.equal(validRulePorts('65536'), false)
})
