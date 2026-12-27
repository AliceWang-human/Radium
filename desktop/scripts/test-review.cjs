// Offline renderer regressions. No live endpoints.
'use strict'
const { test } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { setImmediate: flush } = require('node:timers/promises')

// Reuse the project's TypeScript renderer harness. Suppress registration of
// its own tests here because those run separately in the baseline suite.
const harness = fs.readFileSync(path.join(__dirname, 'test-mac-per-app.cjs'), 'utf8')
const folders = "['PerAppScopeView', 'ChainEditorDialog']"
assert.ok(harness.includes(folders), 'review component mapping after a fixture change')
const identity = "macEdition: edition, isMacDesktop: true"
assert.ok(harness.includes(identity), 'review desktop identity fixture')
const { screen, storeFixture } = new Function('require', '__dirname',
  harness.replace(identity, identity + ', isRadium: true')
    .replace(folders, "['PerAppScopeView', 'ChainEditorDialog', 'RuleSetsDialog']") +
  '\nreturn {screen,storeFixture}\n'
)(name => name === 'node:test' ? { test() {} } : require(name), __dirname)

function deferred() {
  let resolve
  const promise = new Promise(done => { resolve = done })
  return { promise, resolve }
}
function record(t, observation) {
  t.diagnostic('OBS ' + JSON.stringify(observation))
}
function setup(condition, message) {
  if (!condition) throw new Error('fixture: ' + message)
}
function entry(tag) {
  return { tag, name: tag, sourceType: 'REMOTE_URL', ready: true, fileSizeBytes: 42, format: 'binary' }
}

async function policies(scoped) {
  const fx = await storeFixture()
  const { f, store, get, snapshot } = fx
  const settings = { ...get().settings, policyGroupsEnabled: true }
  snapshot.settings = settings
  store.setState({ settings })
  Object.assign(f.state, {
    settings, runtimeGroups: [], viewingGroupId: scoped ? 2 : 1,
    groups: [{id: 1, name: 'A'}, {id: 2, name: 'B', importMode: 'FULL_CONFIG'}],
    policyGroups: [{id: 5, tag: 'Local', originGroupId: 0}, {id: 6, tag: 'Remote', originGroupId: 2}],
    rules: [11, 12].map(id => ({id, name: 'rule-' + id, enabled: true, outbound: 'direct', originGroupId: 0})),
    savePolicyGroup: get().savePolicyGroup, saveRule: get().saveRule,
    applyPolicyTemplate: get().applyPolicyTemplate
  })
  f.render('ProxiesPage')
  return fx
}

test('R14 scoped view must not immediately reset the global template', async t => {
  const { f, api, snapshot } = await policies(true)
  const shown = f.find('PolicyGroupsPanel').models.map(group => group.tag)
  setup(shown.join() === 'Remote', 'only B visible')
  const calls = []
  api.reply = async (method, params) => {
    calls.push({ method, params })
    return { ...snapshot, snapshotRevision: 2 }
  }
  const action = f.find('PrismPopoverMenu').actions.find(item => item.glyph === 'Sync')
  if (action && !action.disabled) action.onClick()
  await flush()
  record(t, { shown, calls })
  assert.equal(calls.filter(x => x.method === 'policy/applyTemplate' && !x.params.groupId).length, 0)
})

async function editGroup(t, failLast) {
  const { f, api, snapshot } = await policies(false)
  f.render().find(n => n.tag === 'PrismTopIconButton' && n.glyph === 'Add').onClick()
  f.render()
  const editor = f.find('PolicyGroupEditorDialog')
  setup(editor.initial.id === 0 && editor.rules.length === 2, 'new group with two rules')
  const accepted = []
  const sent = []
  const state = () => ({...snapshot, snapshotRevision: accepted.length + 1})
  api.reply = async (method, params) => {
    sent.push(method)
    if (method === 'policy/save') {
      assert.deepEqual(Array.from(params.bindings, b => b.id), [11, 12])
      if (failLast) throw new Error('fixture: last rule failed')
      accepted.push('group', 'rule-11', 'rule-12')
      return {group: {...params.group, id: 7}, state: state()}
    }
    throw new Error('unexpected method ' + method)
  }
  let result
  try {
    result = await editor.onSave({...editor.initial, tag: 'Study'}, [11,12])
  } catch (err) {
    if (err.message !== 'fixture: last rule failed') throw err
    result = false
  }
  record(t, { sent, accepted, result })
  return { result, accepted }
}
test('C15 control both bindings succeed', async t => {
  const { result, accepted } = await editGroup(t, false)
  assert.equal(result, true)
  assert.deepEqual(accepted, ['group', 'rule-11', 'rule-12'])
})
test('R15 last rule failure should not leave earlier independent writes', async t => {
  const { result, accepted } = await editGroup(t, true)
  setup(result === false, 'failure was surfaced')
  assert.deepEqual(accepted, [])
})

test('R16 bulk refresh should prevent conflicting item deletion while pending', async t => {
  const f = screen()
  const wait = deferred()
  const deleted = []
  Object.assign(f.state, {
    ruleSetEntries: [entry('sample')], ruleSetCatalog: [],
    loadRuleSets: async () => {}, updateRuleSets: () => wait.promise,
    deleteCustomRuleSet: async tag => { deleted.push(tag) }
  })
  const render = () => f.render('RuleSetsDialog', {open: true, onClose() {}})
  const bulk = nodes => nodes.find(n => n.tag === 'PrismPillButton' && n.glyph === 'Sync')
  const pending = bulk(render()).onClick()
  const busy = render()
  setup(bulk(busy).disabled, 'bulk refresh busy')
  const button = busy.find(n => n.tag === 'button' && n.children?.glyph === 'Delete')
  if (button && !button.disabled) {
    button.onClick()
    const confirm = render().find(n => n.tag === 'PrismConfirmDialog' && n.open)
    if (confirm && !confirm.disabled) confirm.onConfirm()
  }
  record(t, { bulkBusy: true, deleted })
  wait.resolve()
  await pending
  assert.deepEqual(deleted, [])
})

test('R17 partial refresh must distinguish failed entries from a clean success', async t => {
  const { api, get, store } = await storeFixture()
  const entries = [entry('a'), {...entry('b'), lastError: 'fixture update failed'}]
  store.setState({toasts: [], ruleSetEntries: entries.map(e => entry(e.tag))})
  api.reply = async method => {
    if (method === 'ruleset/updateAll') return { updated: 1 }
    if (method === 'ruleset/list') return { entries }
    throw new Error(method)
  }
  await get().updateRuleSets()
  await flush()
  const list = get().ruleSetEntries
  setup(list.length === 2 && list[1].lastError, 'failed item returned')
  const notices = get().toasts.map(({ tone, message }) => ({tone, message}))
  record(t, { failed: list.filter(e => e.lastError).length, notices })
  assert.ok(notices.some(n => n.tone !== 'success' || /fail|partial|失败/i.test(n.message)))
})

test('R18 old ruleset list must not restore a deleted row in the view', async t => {
  const { api, get } = await storeFixture()
  const old = deferred()
  let count = 0
  api.reply = async method => {
    if (method === 'ruleset/delete') return {}
    if (method === 'ruleset/list') return ++count === 1 ? old.promise : {entries: []}
    throw new Error(method)
  }
  const pending = get().loadRuleSets()
  await get().deleteCustomRuleSet('sample')
  setup(count === 2 && !get().ruleSetEntries.length, 'post-delete list applied')
  old.resolve({entries: [entry('sample')]})
  await pending
  record(t, { afterDelete: [], afterOldReply: get().ruleSetEntries.map(e => e.tag) })
  assert.equal(get().ruleSetEntries.length, 0)
})

async function failedPreference(t, canReload) {
  const { get, snapshot, store, api } = await storeFixture()
  const settings = { ...get().settings, urlTestConcurrency: 8 }
  store.setState({ settings })
  const calls = []
  api.rpc = async method => {
    calls.push(method)
    if (method === 'state/get' && canReload) return { ...snapshot, settings, snapshotRevision: 2 }
    throw new Error('fixture: save or reload failed')
  }
  const response = await get().updateSettings({urlTestConcurrency: 1}, false)
  setup(response.ok === false && calls[0] === 'settings/update', 'save failed')
  record(t, { canReload, calls, ok: response.ok, before: 8, now: get().settings.urlTestConcurrency })
  assert.equal(get().settings.urlTestConcurrency, 8)
}
test('C19 control rejected preference with successful readback', t => failedPreference(t, true))
test('R19 rejected preference with failed readback should revert', t => failedPreference(t, false))

async function lateSnapshot(t, subscription) {
  const { get, snapshot, api } = await storeFixture()
  const wait = deferred()
  const old = { ...snapshot, serverInstanceId: 'core-A', snapshotRevision: 2 }
  get().applySnapshot(old)
  let called
  api.reply = method => { called = method; return wait.promise }
  const pending = subscription ? get().refreshAllSubscriptions([1]) : get().saveProfile({id: 1})
  setup(called === (subscription ? 'subscription/refreshAll' : 'profile/save'), 'action started')
  api.emit('coreDisconnected')
  const before = get().coreDisconnected
  setup(before, 'disconnect event applied')
  wait.resolve({state: {...old, snapshotRevision: 3}, updatedGroups: 1, totalNodes: 3, results: []})
  await pending
  record(t, { called, disconnectedBeforeReply: before, disconnectedAfterReply: get().coreDisconnected })
  assert.equal(get().coreDisconnected, true)
}
test('C20 control old profile save after disconnect is ignored', t => lateSnapshot(t, false))
test('R20 old subscription response should preserve disconnected state', t => lateSnapshot(t, true))

async function peerSwitch(t, switchPeer) {
  const f = screen()
  const wait = deferred()
  f.globals.document = { body: {} }
  f.mocks['react-dom'] = { createPortal: element => element }
  f.state.settings.tailscale = {enabled: true}
  const peers = ['Alpha', 'Beta'].map((hostName, i) => ({
    hostName, stableId: 'id-' + i, online: true, tailscaleIps: ['192.0.2.' + (i + 1)]
  }))
  f.state.tailscaleStatus = {running: true, endpointActive: true, backendState: 'Running', peers}
  f.state.refreshTailscaleStatus = async () => {}
  let pinged
  f.state.pingTailscalePeer = ip => { pinged = ip; return wait.promise }
  const open = index => {
    const ip = peers[index].tailscaleIps[0]
    f.render('TailscalePage').find(n => n.tag === 'button' && JSON.stringify(n).includes(ip)).onClick()
    const modal = f.render().find(n => n.tag === 'PrismDialog' && n.open)
    setup(modal?.title === peers[index].hostName, 'selected peer ' + index)
    return modal
  }
  const speed = () => f.render().find(n => n.tag === 'PrismSettingRow' && n.glyph === 'Speed')
  const first = open(0)
  speed().onClick()
  setup(pinged === peers[0].tailscaleIps[0], 'ping first peer')
  if (switchPeer) {
    first.onClose()
    f.render()
    open(1)
  }
  wait.resolve({ isDirect: true, latencyMs: 123 })
  await flush()
  const subtitle = speed().subtitle || ''
  const shown = f.render().find(n => n.tag === 'PrismDialog' && n.open).title
  record(t, { pinged, shown, subtitle })
  assert.equal(subtitle.includes('123'), !switchPeer)
}
test('C21 control ping appears for the same peer', t => peerSwitch(t, false))
test('R21 old ping should not be attached to another peer', t => peerSwitch(t, true))

test('O22 observe ownership of a manually created group in B', async t => {
  const { f, api, snapshot } = await policies(true)
  f.render().find(n => n.tag === 'PrismTopIconButton' && n.glyph === 'Add').onClick()
  f.render()
  const editor = f.find('PolicyGroupEditorDialog')
  let payload
  api.reply = async (method, params) => {
    setup(method === 'policy/save', 'group save')
    payload = params.group
    return {group: {...payload, id: 7}, state: {...snapshot, snapshotRevision: 2}}
  }
  const result = await editor.onSave({...editor.initial, tag: 'Study'}, [])
  assert.ok(result && payload)
  assert.equal(payload.userManaged, true)
  assert.equal(payload.originGroupId, 2)
  record(t, { originGroupId: payload.originGroupId, sourceGroupIds: payload.sourceGroupIds,
    userManaged: payload.userManaged ?? null })
})

test('R05 newest latency must survive an older result for the same node', async t => {
  const { api, get, store } = await storeFixture()
  store.setState({profiles: [{id: 1, latencyMs: 80}]})
  const pending = []
  api.reply = (method, params) => {
    const wait = deferred()
    pending.push({method, id: params.probeId, done: wait.resolve})
    return wait.promise
  }
  const old = get().testProfiles([1])
  const recent = get().testProfiles([1])
  setup(pending.length === 2 && pending[0].id !== pending[1].id &&
    pending.every(p => p.method === 'urltest/batch'), 'two independent probes')
  const complete = (p, latencyMs) => {
    api.emit('urlTestResult', {profileId: 1, probeId: p.id, latencyMs})
    p.done({tested: 1})
  }
  complete(pending[1], 20)
  await recent
  const afterNew = get().profiles[0].latencyMs
  setup(afterNew === 20, 'new result received')
  complete(pending[0], 100)
  await old
  record(t, {afterNew, afterOld: get().profiles[0].latencyMs})
  assert.equal(get().profiles[0].latencyMs, 20)
})

test('R06 incomplete batch must distinguish untested nodes on return', async t => {
  const { api, get, store } = await storeFixture()
  store.setState({profiles: [{id: 1, latencyMs: 80}, {id: 2, latencyMs: 90}], toasts: []})
  let id
  api.reply = async (method, params) => {
    id = params.probeId
    api.emit('urlTestResult', {profileId: 1, probeId: id, latencyMs: 20})
    return {tested: 1, results: {'1': 20}}
  }
  await get().testProfiles([1, 2])
  setup(id && get().profiles[0].latencyMs === 20, 'first node completed')
  const { profiles, profileBatch, testingProfileIds, toasts } = get()
  record(t, {latencies: profiles.map(p => p.latencyMs), profileBatch, testingProfileIds, notices: toasts.length})
  assert.ok(toasts.length)
  assert.deepEqual(get().retryProfileIds, [2])
  assert.equal(profiles[1].latencyMs, 90)
  assert.equal(profileBatch, null)
})

test('R06 dismissed and unsupported IDs cannot enter the retry queue', async () => {
  const {api, get} = await storeFixture()
  api.reply = async () => ({
    total: 4, tested: 2, results: {1: 45, 2: 0}, failed: [2], skipped: [3], incomplete: [4], deadlineExceeded: true
  })
  await get().testProfiles([1, 2, 3, 4])
  assert.deepEqual(get().retryProfileIds, [4])
  assert.match(get().toasts.at(-1).message, /2\/4/)
})

test('R07 stop after the current group preserves progress and never starts the next request', async () => {
  const {api, get, snapshot} = await storeFixture()
  const first = deferred(), called = []
  api.reply = async (method, params) => {
    assert.equal(method, 'subscription/refreshAll')
    called.push([...params.groupIds])
    return first.promise
  }
  await get().refreshAllSubscriptions([])
  const pending = get().refreshAllSubscriptions([1, 2, 2, 3])
  assert.deepEqual({...get().refreshProgress}, {done: 0, total: 3, stopping: false})
  get().stopRefresh()
  first.resolve({state: snapshot, updatedGroups: 1, totalNodes: 9, results: [{groupId: 1, status: 'updated'}]})
  const result = await pending
  assert.deepEqual(called, [[1]])
  assert.deepEqual(Array.from(result.results, x => x.status), ['updated', 'skipped', 'skipped'])
  assert.equal(result.totalNodes, 9)
  assert.equal(get().refreshProgress, undefined)
})

test('R16 and R17 overlapping update buttons share one run and report only this run', async () => {
  const {api, get} = await storeFixture()
  const first = deferred()
  let runs = 0
  api.reply = async method => {
    if (method === 'ruleset/list') return {entries: [{...entry('historical'), lastError: 'old'}]}
    if (method === 'ruleset/updateAll') { runs++; return first.promise }
    throw new Error(method)
  }
  const pending = get().updateRuleSets()
  assert.equal(get().ruleSetUpdating, true)
  await get().updateRuleSets()
  first.resolve({updated: 0, failedTags: ['current'], skippedTags: ['skipped'], retainedTags: ['current']})
  await pending
  assert.equal(runs, 1)
  assert.equal(get().ruleSetUpdating, false)
  assert.deepEqual(get().ruleSetSkippedTags, ['skipped'])
  assert.deepEqual(get().ruleSetFailedTags, ['current'])
  const notice = get().toasts.at(-1)
  assert.equal(notice.tone, 'error')
  assert.match(notice.message, /current/)
  assert.doesNotMatch(notice.message, /historical/)
})

test('R18 a failed reload marks the last confirmed list stale until retry succeeds', async () => {
  const {api, get, store} = await storeFixture()
  store.setState({ruleSetEntries: [entry('before')]})
  api.reply = async () => { throw new Error('retry later') }
  await get().loadRuleSets()
  assert.equal(get().ruleSetListStale, true)
  assert.equal(get().ruleSetEntries[0].tag, 'before')
  api.reply = async () => ({entries: []})
  await get().loadRuleSets()
  assert.equal(get().ruleSetListStale, false)
  assert.deepEqual(get().ruleSetEntries, [])
})

// Positive defensive checks. All bodies and snapshots are synthetic.
test('D01 recovery from a stopped session retries stop and never starts the core', async t => {
  const { api, get, snapshot } = await storeFixture()
  const status = {...snapshot.status, state: 'STOPPED', proxyRecoveryPending: true}
  get().applySnapshot({...snapshot, status, snapshotRevision: 2})
  const calls = []
  api.reply = async method => {
    calls.push(method)
    return {...snapshot, snapshotRevision: 3, status: {...status, proxyRecoveryPending: false}}
  }
  api.emit('macGrantRequested', 'tun')
  const prompt = get().tunPromptOpen
  await get().toggleCore()
  record(t, { calls, prompt, after: get().status.state })
  assert.equal(prompt, false)
  assert.deepEqual(calls, ['core/stop'])
  assert.equal(get().status.state, 'STOPPED')
  assert.equal(get().status.proxyRecoveryPending, false)
})
test('D02 mode switch waits for acknowledgement and leaves old value on rejection', async t => {
  const { api, get } = await storeFixture()
  const wait = deferred()
  const calls = []
  api.reply = async method => {
    calls.push(method)
    await wait.promise
    throw new Error('fixture: rejected')
  }
  const request = get().updateSettings({tunEnabled: true}, true)
  await flush()
  const during = get().settings.tunEnabled
  const overlap = await get().updateSettings({tunEnabled: true}, true)
  wait.resolve()
  const response = await request
  record(t, { calls, during, after: get().settings.tunEnabled, overlap: overlap.error })
  assert.deepEqual(calls, ['settings/update'])
  assert.equal(overlap.error, 'busy')
  assert.equal(response.ok, false)
  assert.equal(during, false)
  assert.equal(get().settings.tunEnabled, false)
})
test('D03 sync draft stays separate from a concurrent unrelated preference', async t => {
  const { api, get, snapshot } = await storeFixture()
  const wait = deferred()
  const sample = 'synthetic-value'
  let second, seen = false
  api.reply = async (method, params) => {
    setup(method === 'settings/update', 'settings only')
    if (params.fields.includes('webdavPassword')) {
      seen = params.settings.webdavPassword === sample
      await wait.promise
      return {...snapshot, webdavPasswordSet: true, snapshotRevision: 3}
    }
    second = params
    return {...snapshot, settings: params.settings, snapshotRevision: 2}
  }
  const pending = get().updateSettings({webdavPassword: sample})
  await flush()
  const concurrent = await get().updateSettings({urlTestConcurrency: 4})
  wait.resolve()
  const result = await pending
  setup(seen && second && concurrent.ok && result.ok, 'both writes finished')
  const copied = JSON.stringify(second).includes(sample)
  const retained = JSON.stringify(get()).includes(sample)
  record(t, {copied, retained, configuredFlag: get().webdavPasswordSet})
  assert.equal(copied || retained, false)
  assert.equal(get().webdavPasswordSet, true)
})
test('D04 a verified release can prepare a live update but not race a transition', t => {
  const f = screen()
  const { canPrepareMacUpdate } = f.mocks['@/utils/macAccess']
  const status = {state:'STOPPED', serverInstanceId:'core-A', macNetwork:{edition:'release'}}
  const idle = { status, coreDisconnected:false, macNetworkAction:null, macServiceAction:null }
  assert.equal(canPrepareMacUpdate(idle), true)
  const active = { ...status, state: 'RUNNING', tunActive: true, systemProxyActive: true }
  assert.equal(canPrepareMacUpdate({ ...idle, status: active }), true)
  assert.equal(canPrepareMacUpdate({ ...idle, status: active, macNetworkAction: 'mode' }), false)
  const states = [
    ...['systemProxyActive', 'systemProxyWaiting', 'tunActive', 'coreCleanupPending',
      'proxyRecoveryPending', 'macStopDeferred'].map(key => ({status:{...status, [key]:true}})),
    {coreDisconnected:true}, {macNetworkAction:'mode'}, {macServiceAction:'revoke'},
    {status:{...status, state:'STARTING'}}, {status:{...status, serverInstanceId:''}},
    {status:{...status, macNetwork:{edition:'lab'}}}
  ]
  const blocked = states.filter(change => !canPrepareMacUpdate({...idle, ...change})).length
  record(t, { blocked, cases: states.length })
  assert.equal(blocked, states.length)
})
test('D05 state events stay ignored while disconnected and after instance replacement', async t => {
  const { api, snapshot, get } = await storeFixture()
  const before = {...snapshot, serverInstanceId:'core-A', snapshotRevision:2}
  const late = {...before, snapshotRevision:50, settings:{...before.settings, mixedPort:18080}}
  get().applySnapshot(before)
  api.emit('coreDisconnected')
  api.emit('stateSync', late)
  assert.equal(get().coreDisconnected, true)
  assert.equal(get().settings.mixedPort, before.settings.mixedPort)
  snapshot.serverInstanceId = 'core-B'
  snapshot.settings = {...snapshot.settings, mixedPort:18081}
  api.emit('coreReconnected')
  await flush()
  assert.equal(get().coreDisconnected, false)
  assert.equal(get().settings.mixedPort, 18081)
  api.emit('stateSync', late)
  record(t, { active: 18081, afterRetiredEvent: get().settings.mixedPort })
  assert.equal(get().settings.mixedPort, 18081)
})

const policyProfiles = () => [1, 2, 3].map(id => ({
  id, groupId: id === 1 ? 1 : 2, name: 'Server ' + id, protocol: 'SSH',
  config: { protocol: 'SSH', server: 's' + id + '.example', sourceName: 'Line ' + id }
}))

test('Policy preview binds imported filters to their own source and keeps explicit members on unsupported syntax', async () => {
  const { f } = await policies(true)
  const { buildDesktopPolicyModels, policyProfileIds } = f.mocks['@/components/PolicyGroupsPanel']
  const dto = { tag: 'Auto', originGroupId: 2, memberRefs: ['node:3', 'direct'], sourceGroupIds: [-1] }
  const model = (includeRegex, active = 1, rt = [], originGroupId = 2) =>
    buildDesktopPolicyModels([{ ...dto, includeRegex, originGroupId }], rt, policyProfiles(), false, false, active)
  assert.deepEqual([...policyProfileIds(model('(?i)line 2'))], [3, 2])
  assert.deepEqual([...policyProfileIds(model('', 0, [], 0))], [3])
  const invalid = model('[')
  assert.equal(invalid[0].previewUnavailable, true)
  assert.deepEqual([...policyProfileIds(invalid)], [3])
  const live = model('[', 2, [{ tag: 'Auto', all: ['node_2'] }])
  assert.equal(live[0].previewUnavailable, false)
  assert.deepEqual([...policyProfileIds(live)], [2])
})

test('Policy search, per-group test, batch test and local node switch use the same visible scope', async () => {
  const { f } = await policies(true)
  const tested = []
  Object.assign(f.state, {
    setFocusedPolicyGroupTag: tag => {f.state.focusedPolicyGroupTag=tag},
    updateSettings: (patch,reload) => {
      assert.equal(reload,false)
      assert.equal(patch.proxyViewModeChosen,true)
      f.state.settings={...f.state.settings,...patch}
    },
    profiles: policyProfiles(), testProfiles: ids => tested.push([...ids]),
    testPolicyGroup: () => assert.fail('must not test a live group in another subscription'),
    policyGroups: [
      { tag: 'Asia', originGroupId: 2, memberRefs: ['node:2', 'node:3', 'direct'] },
      { tag: 'Other', originGroupId: 2, memberRefs: ['node:3'] }
    ]
  })
  const testButton = () => f.render().find(n => n.tag === 'PrismPillButton' && n.glyph === 'Bolt')
  testButton().onClick()
  f.find('PrismSearchBar').onChange(' S3.exAmple ')
  testButton().onClick()
  f.find('PolicyGroupsPanel').onTestGroup('Asia')
  f.state.testingProfileIds = { 3: true }
  assert.equal(testButton().disabled, true)
  f.find('PolicyGroupsPanel').onTestGroup('Asia')
  f.state.testingProfileIds = {}
  f.find('PrismSearchBar').onChange('asia')
  testButton().onClick()
  f.find('PrismSearchBar').onChange('absent')
  assert.equal(testButton().disabled, true)
  assert.deepEqual(tested, [[2, 3], [3], [3], [2, 3]])
  const switchTo = text => f.render().find(n => n.tag === 'PrismPillButton' && n.children === text).onClick()
  switchTo('节点列表')
  testButton().onClick()
  assert.equal(f.find('PolicyGroupsPanel'), undefined)
  assert.equal(f.find('PrismSearchBar').value, '')
  assert.deepEqual(tested.at(-1), [2, 3])
  switchTo('策略组')
  f.render()
  assert.equal(f.find('PolicyGroupsPanel').models.length, 2)
  assert.equal(f.state.settings.policyGroupsEnabled, true)
  assert.equal(f.writes.length, 0)
})

test('Saved node view distinguishes a search miss from an empty group without changing its scope', async () => {
  const {f} = await policies(true)
  const settings = {...f.state.settings, proxyViewMode: 'NODES', proxyViewModeChosen: true}
  Object.assign(f.state, {settings, profiles: policyProfiles()})
  f.render()
  assert.equal(f.find('PolicyGroupsPanel'), undefined)
  f.find('PrismSearchBar').onChange('Server 1')
  const miss = f.render()
  assert.equal(miss.find(n => n.role === 'status').children, '没有匹配的节点')
  miss.find(n => n.tag === 'PrismPillButton' && n.children === '清空搜索').onClick()
  const list = f.render()
  assert.equal(f.find('PrismSearchBar').value, '')
  assert.equal(f.state.viewingGroupId, 2)
  assert.ok(list.some(n => n.tag === 'PrismFluidGrid'))
  f.state.profiles = policyProfiles().slice(0, 1)
  assert.ok(!f.render().some(n => n.children === '清空搜索' || n.children === '没有匹配的节点'))
  f.state.settings = {...settings, proxyViewModeChosen: false}
  f.render()
  assert.ok(f.find('PolicyGroupsPanel'), 'legacy, implicit preferences retain their policy default')
})

test('Node selection is a focusable native action and stays independent of menu and probe actions', async () => {
  const {f} = await policies(true)
  const selected = [], probed = []
  Object.assign(f.state, {
    settings: {...f.state.settings, proxyViewMode:'NODES', proxyViewModeChosen:true, selectedProfileId:2},
    profiles: policyProfiles(), selectProfile: id => selected.push(id), testProfiles: ids => probed.push(...ids)
  })
  function renderCard() {
    const list = f.render()
    f.find('PrismFluidGrid').children(2)
    const rows = f.find('PrismGridRows')
    const node = rows.items[0]
    assert.equal(node.id, 2)
    rows.children(node)
    const action = list.find(n => n.tag === 'button' && n.className?.includes('hb-node-select'))
    assert.equal(action.type, 'button')
    assert.equal(action.tabIndex ?? 0, 0)
    return {action, rows, node, list}
  }
  const {action, rows, node, list} = renderCard()
  assert.equal(action['aria-label'], node.name)
  assert.equal(action['aria-pressed'], true)
  action.onFocus()
  assert.equal(rows.keepItem(node), true)
  assert.equal(rows.keepItem(rows.items[1]), false)
  action.onBlur()
  assert.equal(rows.keepItem(node), false)
  action.onClick()
  list.find(n => n.tag === 'button' && n['aria-label']?.includes(node.name) && n !== action &&
    !n['aria-label'].includes('更多操作')).onClick({stopPropagation(){}})
  assert.deepEqual(probed, [2])
  f.state.status = {...f.state.status, selectionRecoveryPending:true}
  const unconfirmed = renderCard().action
  assert.equal(unconfirmed['aria-pressed'], false)
  assert.equal(unconfirmed['aria-disabled'], true)
  unconfirmed.onClick()
  assert.deepEqual(selected, [2])
  f.state.status = {...f.state.status, selectionRecoveryPending:false}
  f.state.settings = {...f.state.settings, outboundMode:'DIRECT'}
  const disabled = renderCard().action
  assert.equal(disabled['aria-pressed'], false)
  assert.equal(disabled['aria-disabled'], true)
  disabled.onClick()
  assert.deepEqual(selected, [2])
})

test('Traffic reset asks before each scope and dispatches only what was confirmed', async () => {
  const { f, api, get, snapshot } = await storeFixture()
  Object.assign(f.state, { resetTraffic: get().resetTraffic, trafficResetBusy: false })
  const calls = []
  api.reply = async (name, params) => {
    calls.push([name, { ...params }])
    return name === 'profiles/resetTraffic' ? { ...snapshot, snapshotRevision: 2 } : {}
  }
  for (const [label, hint, method, payload] of [
    ['仅清空历史记录', '保留节点累计流量', 'traffic/reset', { includeProfiles: false }],
    ['仅重置节点累计流量', '保留历史图表', 'profiles/resetTraffic', {}],
    ['清空历史记录和节点累计流量', '所有节点的累计流量', 'traffic/reset', { includeProfiles: true }]
  ]) {
    const open = () => {
      f.render('TrafficStatsPage')
      const action = f.find('PrismPopoverMenu').actions.find(x => x.label === label)
      assert.equal(action.danger, true)
      action.onClick()
      f.render()
      const modal = f.find('PrismConfirmDialog')
      assert.ok(modal.open && modal.hint.includes(hint))
      return modal
    }
    open().onClose()
    await flush()
    assert.equal(calls.length, 0)
    const confirm = open()
    confirm.onConfirm()
    confirm.onConfirm()
    await flush()
    assert.deepEqual(calls.splice(0), [[method, payload]])
    assert.equal(get().trafficResetBusy, false)
  }
})

test('Traffic reset reports failed writes separately from a failed readback', async () => {
  const { api, get } = await storeFixture()
  api.rpc = async () => { throw Error('private') }
  assert.equal(await get().resetTraffic('history'), false)
  assert.equal(get().trafficResetBusy, false)
  api.rpc = async method => {
    if (method === 'state/get') throw Error('private')
    assert.equal(method, 'traffic/reset')
    return {}
  }
  assert.equal(await get().resetTraffic('all'), true)
  assert.equal(get().trafficResetBusy, false)
})

test('Policy cards and the dashboard distinguish untested, failed, invalid and timed-out profiles', async () => {
  const { f } = await policies(true)
  const { buildDesktopPolicyModels, probeFailureLabel } = f.mocks['@/components/PolicyGroupsPanel']
  const label = probeFailureLabel('Timeout', (_cn, _tw, en) => en)
  const group = { tag: 'Auto', memberRefs: ['node:2'], originGroupId: 2 }
  for (const [reason, expected] of [[undefined, '--'], ['timeout', 'Timeout'], ['configuration', 'Invalid config'], ['failed', 'Failed'], ['other', '--']]) {
    const node = { ...policyProfiles()[1], latencyMs: 0, measurement: reason && { reason } }
    for (const summaryOnly of [false, true]) {
      const [shown] = buildDesktopPolicyModels([group], [], [node], false, true, 2, { summaryOnly })
      assert.equal(label(shown.failureReason), expected)
      if (!summaryOnly) assert.equal(label(shown.candidates[0].failureReason), expected)
    }
  }
  const live = { tag: 'Auto', all: ['node_2'], selected: 'node_2', delays: {node_2: -1}, delayMs: -1 }
  const [shown] = buildDesktopPolicyModels([group], [live], [{ ...policyProfiles()[1], latencyMs: 42 }], false, true, 2)
  assert.equal(shown.resolvedLatencyMs, 42)
  assert.equal(shown.candidates[0].latencyMs, 42)
})

test('Mac node and subscription pages move crowded actions below the title in compact windows', async () => {
  const { f } = await policies(true)
  Object.assign(f.state, { deferredSubscriptionIds: [], routingProfiles: [] })
  for (const page of ['ProxiesPage', 'ProfilesPage']) {
    f.render(page)
    assert.equal(f.find('PrismPageShell').stackActions, true, page)
  }
})

test('Traffic thresholds keep exact bytes on reopen and reject malformed values without saving', () => {
  const f = screen()
  const writes = []
  f.globals.localStorage = { getItem: () => null, setItem: (_, v) => writes.push(JSON.parse(v)) }
  const open = () => {
    f.render('TrafficStatsPage')
    f.find('PrismPopoverMenu').actions.find(a => a.glyph === 'Filter').onClick()
    f.render()
  }
  const save = value => {
    if (value !== undefined) f.find('PrismTextField').onChange(value)
    f.render()
    f.find('form').onSubmit({preventDefault() {}})
  }
  open()
  save('1.2345')
  const exact = Math.floor(1.2345 * 1024 ** 2)
  assert.equal(writes[0].minBytes, exact)
  const badge = f.render().find(x => x.tag === 'button' && x.onClick === f.find('PrismPopoverMenu').actions.find(a => a.glyph === 'Filter').onClick)
  assert.ok(badge)
  badge.onClick()
  f.render()
  save()
  assert.equal(writes[1].minBytes, exact)
  open()
  for (const invalid of ['-1', '.', '1.2.3', '15abc', '1e3', '99999999999999999']) {
    save(invalid)
    assert.equal(writes.length, 2)
    assert.ok(f.render().some(x => x.role === 'alert'))
    assert.equal(f.find('PrismDialog').open, true)
  }
  save('')
  assert.equal(writes[2].minBytes, 0)
})

test('App and domain ranking use the same filtered byte totals and expand independently', async () => {
  const f = screen()
  const sample = { proxyUp: 120, proxyDown: 170, directUp: 20, directDown: 40 }
  let ready
  f.mocks['@/utils/visibility'].pollWhileVisible = (_, fn) => { ready = fn(() => true) }
  f.state.fetchTrafficStats = async range => ({
    range, ...sample, buckets: [], apps: [{...sample, appId:'demo.app', label: 'Demo App'}],
    domains: [{...sample, domain:'edge.invalid'}]
  })
  f.render('TrafficStatsPage')
  await ready
  const visible = (items, value) => items.some(x => x.tag === 'span' && x.children === value)
  for (const [tab, name] of [['apps','Demo App'], ['domains','edge.invalid']]) {
    f.render()
    f.byTab('apps').onChange(tab)
    const rows = f.render()
    assert.ok(visible(rows, name) && visible(rows, '350'))
    rows.find(x => x.tag === 'button' && x['aria-expanded'] === false).onClick()
    const details = f.render()
    for (const n of ['290','60','210','140']) assert.ok(visible(details, n), name+' '+n)
  }
  f.find('PrismPopoverMenu').actions[0].onClick()
  for (const tab of ['apps', 'domains']) {
    f.render()
    f.byTab('apps').onChange(tab)
    const direct = f.render()
    assert.ok(visible(direct, '60') && !visible(direct, '350'))
  }
})
