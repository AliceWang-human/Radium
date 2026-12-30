// Offline fixture for the real profile actions, dialogs and Zustand store.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const vm = require('node:vm')
const ts = require('typescript')

const compiled = new Map()
const secret = 'https://example.invalid/sub?token=private-fixture'
const state = { marker: 'committed' }
const success = { count: 3, pgCount: 1, ruleCount: 2, state }
const mild = ['节点 第 2 项，与当前内核不兼容，可能无法连接']
const blocked = ['proxy-groups 第 1 项，load-balance 会变成 urltest', 'rules 第 3 项，未映射的规则将被跳过']
const plain = value => JSON.parse(JSON.stringify(value))

function fixture(...replies) {
  const nodes = [], hooks = [], calls = [], snapshots = []
  let index
  const jsx = (tag, props) => {
    if (typeof tag === 'function') return tag(props)
    const node = { tag, ...props }
    nodes.push(node)
    return node
  }
  const prism = new Proxy({}, { get: (_, k) => k })
  const deps = {
    'react/jsx-runtime': { jsx, jsxs: jsx },
    react: {
      useState(initial) {
        const i = index++
        if (!(i in hooks)) hooks[i] = initial
        return [hooks[i], next => { hooks[i] = typeof next === 'function' ? next(hooks[i]) : next }]
      }
    },
    zustand: require('zustand'),
    '@/utils/identity': { isMacDesktop: true, macEdition: 'release', defaultMixedPort: 17891 },
    '@/prism/PrismKit': prism, '@/prism/HacIcon': prism, '@/prism/PrismLayout': prism,
    '@/components/QrImportDialog': prism, '@/components/OverridesDialog': prism
  }
  const hacbox = {
    async rpc(method, params) {
      calls.push(plain({ method, params }))
      const reply = replies.shift()
      if (reply instanceof Error) throw reply
      return reply
    }
  }
  function load(file) {
    if (!compiled.has(file)) {
      const source = fs.readFileSync(path.join(__dirname, '../src/renderer/src', file), 'utf8')
      compiled.set(file, new vm.Script(ts.transpile(source, {
        module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true
      }, file), { filename: file }))
    }
    const exports = {}
    compiled.get(file).runInNewContext({
      exports, window: { hacbox, matchMedia: () => ({ matches: false }) }, require: id => id === '@shared/rpc-errors' ? require('./test-support/rpc-errors.cjs') : ['./probes', './session', './logFeed', './navigation', './egressCache', './egress', './appInventory', './updates'].includes(id) ? load('store/' + id.slice(2) + '.ts') : deps[id],
      setTimeout: () => 0, URL
    })
    return exports
  }
  deps['@shared/types'] = load('../../shared/types.ts')
  deps['@/i18n/locale'] = load('i18n/locale.ts')
  for (const name of ['utils/macAccess', 'utils/format', 'i18n/strings']) deps['@/' + name] = load(name + '.ts')
  const store = load('store/useAppStore.ts')
  const { getState: get, setState: set } = store.useAppStore
  set({
    applySnapshot: s => snapshots.push(s), settings: { language: 'EN', policyGroupsEnabled: true },
    groups: [{ id: 7, name: 'Example', type: 'SUBSCRIPTION', subscriptionUrl: secret, editRevision: 'rev7' }]
  })
  deps['@/store/useAppStore'] = { ...store, useAppStore: Object.assign(select => select(get()), { getState: get }) }
  deps['@/components/GroupChangeDialog'] = load('components/GroupChangeDialog.tsx')
  const feedback = deps['@/components/SubscriptionFeedback'] = load('components/SubscriptionFeedback.tsx')
  const { ProfilesPage } = load('pages/ProfilesPage.tsx')
  const render = () => { index = nodes.length = 0; ProfilesPage() }
  const find = (tag, check = () => true) => nodes.find(n => n.tag === tag && check(n))
  const button = label => find('PrismPillButton', n => [n.children].flat().join('').startsWith(label))
  const dialog = () => nodes.filter(n => n.tag === 'PrismDialog' && n.open).at(-1)
  const settle = async () => { await new Promise(setImmediate); render() }
  function input(mode, full = true) {
    find('PrismPillButton', n => n.glyph === 'Add').onClick()
    render()
    find('PrismSegmentedControl').onChange(mode)
    render()
    find('PrismTextField', n => n.required).onChange(secret)
    if (full) find('PrismSegmentedControl', n => n.value === 'NODES_ONLY').onChange('FULL_CONFIG')
    render()
  }
  render()
  return {
    calls, snapshots, get, set, find, button, dialog, settle, input, feedback,
    submit: () => find('form').onSubmit({ preventDefault() {} }),
    save: () => nodes.filter(n => n.tag === 'form').at(-1).onSubmit({ preventDefault() {} }),
    refresh: () => find('button', n => n['aria-label']).onClick(),
    all: () => find('PrismTopIconButton', n => n.glyph === 'Sync').onClick()
  }
}

for (const [action, method] of [['sub', 'subscription/add'], ['paste', 'subscription/importRaw'], ['refresh', 'subscription/refresh']]) {
  test(method + ' confirms the displayed warnings and preview ID before applying state', async () => {
    const previewId = 'opaque-preview-identifier'
    const f = fixture({ needsConfirmation: true, warnings: mild, previewId }, { ...success, warnings: mild })
    if (action === 'refresh') f.refresh()
    else { f.input(action); f.submit() }
    await f.settle()
    assert.equal(f.calls[0].method, method)
    assert.equal(f.calls[0].params.confirmedWarnings, undefined)
    assert.equal(f.calls[0].params.confirmedPreviewId, undefined)
    assert.deepEqual(f.snapshots, [])
    assert.equal(f.get().toasts.length, 0)
    assert.match(JSON.stringify(f.dialog()), /节点 第 2 项/)
    assert.doesNotMatch(JSON.stringify(f.dialog()), /private-fixture|opaque-preview-identifier/)
    f.button('Confirm and save').onClick()
    await f.settle()
    assert.deepEqual(f.calls[1], {
      method, params: { ...f.calls[0].params, confirmedWarnings: mild, confirmedPreviewId: previewId }
    })
    assert.deepEqual(f.snapshots, [state])
    assert.equal(f.dialog(), undefined)
    assert.deepEqual(plain(f.get().toasts.map(t => t.tone)), ['success'])
  })
}

test('high-impact changes cannot be accepted and the draft is preserved for nodes-only import', async () => {
  const f = fixture({ blocked: true, warnings: blocked }, success)
  f.input('sub')
  f.submit()
  await f.settle()
  assert.match(JSON.stringify(f.dialog()), /load-balance.*rules 第 3 项/)
  assert.equal(f.button('Confirm and save'), undefined)
  assert.deepEqual(f.snapshots, [])
  f.dialog().onClose()
  await f.settle()
  f.find('PrismSegmentedControl', n => n.value === 'FULL_CONFIG').onChange('NODES_ONLY')
  await f.settle()
  f.submit()
  await f.settle()
  assert.equal(f.calls[1].params.importMode, 'NODES_ONLY')
  assert.equal(f.calls[1].params.url, secret)
  assert.deepEqual(f.snapshots, [state])
})

test('canceling a preview never resends credentials or confirms the next import', async () => {
  const f = fixture({ needsConfirmation: true, warnings: mild, previewId: 'discarded' }, new Error(secret))
  f.input('paste')
  f.submit()
  await f.settle()
  f.dialog().onClose()
  await f.settle()
  assert.equal(f.calls.length, 1)
  f.submit()
  await f.settle()
  assert.deepEqual(f.calls[1], f.calls[0])
  assert.equal(f.get().toasts[0].tone, 'error')
  assert.doesNotMatch(JSON.stringify(f.get().toasts), /private-fixture/)
  assert.deepEqual(f.snapshots, [])
})

test('v1.0.5 counts and snapshots remain compatible, without disclosing old parser diagnostics', async () => {
  const f = fixture(success, success, { ...success, warnings: [secret] }, success)
  const api = f.get()
  assert.equal(await api.addSubscription(secret), 3)
  assert.deepEqual(plain(await api.importRawFullConfig('Example', 'yaml', 'FULL_CONFIG')), { count: 3, pgCount: 1, ruleCount: 2 })
  assert.equal(await api.refreshSubscription(7), 3)
  assert.match(f.get().toasts[0].message, /compatibility warnings/)
  assert.doesNotMatch(JSON.stringify(f.get().toasts), /private-fixture/)
  f.input('paste', false)
  f.submit()
  await f.settle()
  assert.equal(f.calls[3].method, 'import/text')
  assert.equal(f.snapshots.length, 4)
})

test('batch results distinguish empty, old zero totals, skipped, all failed and all successful updates', async () => {
  for (const [results, tone, label] of [
    [undefined, 'info', /No subscriptions updated/],
    [[], 'info', /No subscriptions to update/],
    [[{ status: 'skipped', reasonCode: 'missingURL' }], 'info', /No subscriptions to update/],
    [[{ status: 'failed', reasonCode: 'busy' }], 'error', /Update failed/],
    [[{ status: 'success', count: 3 }], 'success', /Updated 1/]
  ]) {
    const total = tone === 'success' ? 1 : 0
    const f = fixture({ state, updatedGroups: total, totalNodes: 3 * total, results })
    f.all()
    await f.settle()
    assert.equal(f.get().toasts[0].tone, tone)
    assert.match(f.get().toasts[0].message, label)
    assert.deepEqual(f.calls, [{ method: 'subscription/refreshAll', params: { groupIds: [7] } }])
    assert.deepEqual(f.snapshots, [state])
  }
})

test('partial updates can retry failures without touching successes, skipped groups or pending reviews', async () => {
  const results = [
    { groupId: 1, status: 'success', count: 3 },
    { groupId: 2, status: 'failed', reasonCode: 'busy' },
    { groupId: 3, status: 'failed', reasonCode: 'failed', reason: secret },
    { groupId: 4, status: 'skipped', reasonCode: 'missingURL' },
    { groupId: 5, status: 'failed', reasonCode: 'blocked', warnings: blocked },
    { groupId: 7, status: 'failed', reasonCode: 'confirmation', warnings: mild }
  ]
  const f = fixture(
    { state, updatedGroups: 1, totalNodes: 3, results },
    ...[2, 3].map(groupId => ({state, updatedGroups: 1, totalNodes: 3, results: [{ groupId, status: 'success', count: 3 }]})),
    { needsConfirmation: true, warnings: mild }, success
  )
  f.all()
  await f.settle()
  assert.equal(f.get().toasts[0].tone, 'info')
  assert.match(f.dialog().title, /Partially updated.*1 updated, 4 failed, 1 skipped/)
  assert.match(JSON.stringify(f.dialog()), /Busy.*missing subscription URL.*load-balance/)
  assert.doesNotMatch(JSON.stringify(f.dialog()), /private-fixture/)
  f.button('Retry failed updates').onClick()
  await f.settle()
  assert.deepEqual(f.calls.slice(1), [2, 3].map(id => ({ method: 'subscription/refreshAll', params: { groupIds: [id] } })))
  assert.equal(f.button('Retry failed updates'), undefined)
  assert.match(f.dialog().title, /3 updated, 2 failed, 1 skipped/)
  f.button('Review update').onClick()
  await f.settle()
  assert.deepEqual(f.calls[3], { method: 'subscription/refresh', params: { groupId: 7 } })
  f.button('Confirm and save').onClick()
  await f.settle()
  assert.match(f.dialog().title, /4 updated, 1 failed, 1 skipped/)
  assert.equal(f.snapshots.length, 4)
})

test('busy, preserved configuration and reload errors retain useful details without exposing URLs', async () => {
  const f = fixture(
    new Error('subscription is already refreshing'),
    new Error(secret + ' existing configuration preserved'),
    new Error('failed to reload running core: ' + secret),
    new Error(secret)
  )
  for (const expected of [/busy/, /previous configuration/, /running core/]) {
    f.refresh()
    await f.settle()
    assert.match(f.get().toasts.at(-1).message, expected)
  }
  assert.equal(f.get().toasts[0].tone, 'info')
  assert.doesNotMatch(JSON.stringify(f.get().toasts), /private-fixture/)
  await assert.rejects(f.find('QrImportDialog').onDecoded(secret), err => {
    assert.match(err.message, /Import failed/)
    assert.doesNotMatch(err.message, /private-fixture/)
    return true
  })
  assert.deepEqual(f.snapshots, [])
})

test('a changed preview is shown again and the next confirmation uses only the updated warnings', async () => {
  const next = ['route.rules 第 5 项，resolve 将由桌面端设置控制']
  const f = fixture({ needsConfirmation: true, warnings: mild }, { needsConfirmation: true, warnings: next }, success)
  f.refresh()
  await f.settle()
  f.button('Confirm and save').onClick()
  await f.settle()
  assert.deepEqual(f.snapshots, [])
  assert.match(JSON.stringify(f.dialog()), /route.rules 第 5 项/)
  assert.doesNotMatch(JSON.stringify(f.dialog()), /节点 第 2 项/)
  f.button('Confirm and save').onClick()
  await f.settle()
  assert.deepEqual(f.calls[2].params.confirmedWarnings, next)
  assert.equal(f.calls[2].params.confirmedPreviewId, undefined)
  assert.deepEqual(f.snapshots, [state])
})

test('a re-fetched subscription with the same warnings but a new identity needs a new confirmation', async () => {
  const f = fixture(
    { needsConfirmation: true, warnings: mild, previewId: 'source-version-one' },
    { needsConfirmation: true, warnings: mild, previewId: 'source-version-two' },
    success
  )
  f.input('sub')
  f.submit()
  await f.settle()
  f.button('Confirm and save').onClick()
  await f.settle()
  assert.equal(f.calls[1].params.confirmedPreviewId, 'source-version-one')
  assert.equal(f.calls.length, 2)
  assert.deepEqual(f.snapshots, [])
  assert.equal(f.get().toasts.length, 0)
  assert.match(JSON.stringify(f.dialog()), /source changed since your last review/)
  assert.doesNotMatch(JSON.stringify(f.dialog()), /source-version|private-fixture/)
  f.button('Confirm and save').onClick()
  await f.settle()
  assert.equal(f.calls[2].params.confirmedPreviewId, 'source-version-two')
  assert.deepEqual(f.calls[2].params.confirmedWarnings, mild)
  assert.deepEqual(f.snapshots, [state])
})

test('large subscription previews render one page at a time and retain the complete confirmation', async () => {
  const warnings = Array.from({ length: 20001 }, (_, i) => 'diagnostic-' + i)
  const f = fixture({ needsConfirmation: true, warnings, previewId: 'large-source' }, success)
  f.refresh()
  await f.settle()
  const visible = () => JSON.stringify(f.dialog()).match(/diagnostic-\d+/g)
  assert.match(JSON.stringify(f.dialog()), /20001 warnings/)
  assert.deepEqual(visible(), warnings.slice(0, 20))
  assert.equal(f.button('Previous').disabled, true)
  f.button('Next').onClick()
  await f.settle()
  assert.deepEqual(visible(), warnings.slice(20, 40))
  f.button('Previous').onClick()
  await f.settle()
  assert.deepEqual(visible(), warnings.slice(0, 20))
  f.button('Confirm and save').onClick()
  await f.settle()
  assert.deepEqual(f.calls[1].params.confirmedWarnings, warnings)
  assert.equal(f.calls[1].params.confirmedPreviewId, 'large-source')
})

test('bulk reports page each group independently and stop at the last warning', async () => {
  const results = [1, 2].map(groupId => ({
    groupId, status: 'failed', reasonCode: 'blocked',
    warnings: Array.from({ length: 21 }, (_, i) => 'group-' + groupId + '-item-' + i)
  }))
  const f = fixture({ state, updatedGroups: 0, totalNodes: 0, results })
  f.all()
  await f.settle()
  f.button('Next').onClick()
  await f.settle()
  const rendered = JSON.stringify(f.dialog())
  assert.deepEqual(rendered.match(/group-1-item-\d+/g), ['group-1-item-20'])
  assert.deepEqual(rendered.match(/group-2-item-\d+/g), results[1].warnings.slice(0, 20))
  assert.equal(f.button('Next').disabled, true)
})

test('editing sends only changed fields with the original revision, never stale metadata', async () => {
  const f = fixture(state)
  f.find('PrismPopoverMenu').actions.find(item => item.glyph === 'Edit').onClick()
  await f.settle()
  f.find('input', n => n.value === 'Example').onChange({ target: { value: 'Renamed' } })
  await f.settle()
  await f.save()
  await f.settle()
  assert.deepEqual(f.calls, [{ method: 'group/edit', params: { id: 7, baseRevision: 'rev7', changes: { name: 'Renamed' } } }])
  assert.equal(f.dialog(), undefined)
  assert.deepEqual(f.snapshots, [state])
})

test('group edits preserve false and explicitly cleared fields and never fall back to group/save', async () => {
  const f = fixture(new Error(secret))
  const base = { ...f.get().groups[0], userAgent: 'custom', autoUpdate: true, routingProfileId: 'p', totalBytes: 44 }
  await assert.rejects(f.get().saveGroup({ ...base, userAgent: '', autoUpdate: false, routingProfileId: '', totalBytes: 33 }, base))
  await assert.rejects(f.get().saveGroup(base, { ...base, editRevision: undefined }))
  assert.deepEqual(f.calls, [{ method: 'group/edit', params: { id: 7, baseRevision: 'rev7',
    changes: { userAgent: '', autoUpdate: false, routingProfileId: '' } } }])
  assert.deepEqual(f.snapshots, [])
})

test('a conflicting save keeps the editor open without echoing the backend error', async () => {
  const f = fixture(new Error(secret))
  f.find('PrismPopoverMenu').actions.find(item => item.glyph === 'Edit').onClick()
  await f.settle()
  f.find('input', n => n.value === 'Example').onChange({ target: { value: 'Renamed' } })
  await f.settle()
  await f.save()
  await f.settle()
  assert.ok(f.dialog())
  assert.equal(f.calls.length, 1)
  assert.doesNotMatch(JSON.stringify(f.get().toasts), /token=/)
})

for (const [language, keep, remove, submit] of [
  ['ZH_CN', '切回完整配置后恢复', '切回完整配置无法恢复', '清除并切换'],
  ['ZH_TW', '切回完整設定後復原', '切回完整設定無法復原', '清除並切換'],
  ['EN', 'stay inactive until', 'will not restore them', 'Delete and switch']
]) {
  test('A01 only an explicit choice can remove local rules, with matching copy in ' + language, async () => {
    const f = fixture(state)
    f.set({
      settings: { ...f.get().settings, language, selectedGroupId: 7 },
      status: {state: 'STOPPED'}, configRevision: 41,
      groups: [{ ...f.get().groups[0], importMode: 'FULL_CONFIG' }],
      profiles: [{ id: 2, groupId: 7 }],
      rules: [{ id: 10, originGroupId: 7, profileId: '__user__' }],
      policyGroups: [{ id: 3, originGroupId: 7, userManaged: true }]
    })
    await f.settle()
    f.find('PrismPopoverMenu').actions.find(item => item.glyph === 'Edit').onClick()
    await f.settle()
    f.find('PrismSelect', n => n.value === 'FULL_CONFIG').onChange('NODES_ONLY')
    await f.settle()
    await f.save()
    await f.settle()
    const explanation = () => f.find('p', n => n['aria-live'] === 'polite').children
    const toggle = () => f.find('PrismSwitch', n => n.label && /自建|自訂|custom routing/.test(n.label))
    assert.equal(toggle().checked, false)
    assert.ok(explanation().includes(keep))
    assert.ok(!explanation().includes(remove))
    assert.doesNotMatch(JSON.stringify(f.dialog()), /private-fixture/)
    assert.deepEqual(f.calls, [])
    toggle().onChange(true)
    await f.settle()
    assert.ok(explanation().includes(remove))
    assert.ok(!explanation().includes(keep))
    assert.equal(f.button(submit).variant, 'danger')
    assert.deepEqual(f.calls, [])
    if (language === 'EN') {
      f.set({status:{ state:'RUNNING' }})
      await f.settle()
      assert.match(JSON.stringify(f.dialog()), /active connection/)
      f.set({configRevision:42})
      await f.settle()
      assert.equal(f.button(submit).disabled, true)
      assert.equal(toggle().disabled, true)
      assert.deepEqual(f.calls, [])
      return
    }
    f.button(submit).onClick()
    await f.settle()
    assert.deepEqual(f.calls, [{method:'group/edit', params:{
      id:7, baseRevision:'rev7', changes:{importMode:'NODES_ONLY'}, revision:41, discardCustom:true
    }}])
    assert.deepEqual(f.snapshots, [state])
  })
}

test('camera retries after a rejected QR and drops a stationary duplicate', async () => {
  const name = 'components/QrImportDialog.tsx'
  const code = ts.transpile(fs.readFileSync(path.join(__dirname, '../src/renderer/src', name), 'utf8'),
    {module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX}, name)
  const attempts = [], effects = [], exports = {}
  let next, payload = 'invalid', stopped = 0, closed = 0
  const video = {readyState:2, videoWidth:100, videoHeight:100, async play() {}}
  const react = {
    useState: value => [value === 'image' ? 'camera' : value, () => {}],
    useRef: value => ({current: value}), useEffect: fn => effects.push(fn),
    useCallback: fn => fn, useEffectEvent: fn => fn
  }
  function jsx(tag, props) { if (tag === 'video') props.ref.current = video }
  const mocks = {react, 'react/jsx-runtime': {jsx, jsxs:jsx}, jsqr: {default: () => ({data:payload})}}
  vm.runInNewContext(code, {exports, require: key => mocks[key] ?? {}, requestAnimationFrame: fn => fn(),
    window: {setTimeout(fn) { next = fn; return 1 }, clearTimeout() { next = null }},
    document: {createElement: () => ({getContext: () => ({drawImage(){},getImageData: () => ({data:[]})})})},
    navigator: {mediaDevices: {getUserMedia: async () => ({getTracks: () => [{stop(){stopped++}}]})}}
  })
  exports.QrImportDialog({open:true, isEnglish:true, onClose(){closed++}, async onDecoded(text) {
    attempts.push(text)
    if (text === 'invalid') throw new Error('invalid')
  }})
  const cleanups = effects.map(fn => fn())
  await new Promise(setImmediate)
  async function scan() { const fn = next; next = null; await fn() }
  await scan()
  await scan()
  payload = 'valid'
  await scan()
  assert.deepEqual(attempts, ['invalid','valid'])
  assert.equal(closed, 1)
  assert.equal(next, null)
  cleanups.forEach(fn => fn?.())
  assert.equal(stopped, 1)
  assert.equal(video.srcObject, null)
})
