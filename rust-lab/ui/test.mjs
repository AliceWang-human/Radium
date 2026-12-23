import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { test } from 'node:test'
import { setImmediate as flush } from 'node:timers/promises'
import { runInNewContext } from 'node:vm'

const require = createRequire(new URL('../../desktop/package.json', import.meta.url))
const ts = require('typescript')
const { createElement } = require('react')
const { renderToStaticMarkup } = require('react-dom/server')

function load(file, imports = {}, globals = {}) {
  const source = readFileSync(new URL(file, import.meta.url), 'utf8')
  const code = ts.transpile(source, {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022,
    jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true
  }, file)
  const exports = {}
  runInNewContext(code, { exports, require: id => imports[id] ?? require(id), ...globals }, { filename: file })
  return exports
}

const shared = { '../../desktop/src/shared/types': load('../../desktop/src/shared/types.ts') }
const { readSnapshot, initial } = load('./monitor.ts', shared)
const { Dashboard } = load('./Dashboard.tsx', {
  '../../desktop/src/renderer/src/prism/HacIcon': load('../../desktop/src/renderer/src/prism/HacIcon.tsx'),
  '../../desktop/src/renderer/src/assets/barium-lab.png': 'lab.png'
})
const render = snapshot => renderToStaticMarkup(createElement(Dashboard, { snapshot }))
const ready = {
  ...initial, phase: 'ready', pid: 789, version: 'sing-box 1.13.0 (go1.25.0 darwin/arm64)',
  instanceId: 'a123bcdef000', revision: 7, nodes: 21, groups: 4, rules: 0,
  logs: [{ level: 'info', message: '已读取快照' }]
}

test('render the version and counts, distinguishing empty data from missing snapshots', () => {
  const html = render(readSnapshot(ready))
  for (const value of ['已就绪', 'a123bcde', ready.version, '<dd>789</dd>', '<dd>7</dd>',
    '<dd>21</dd>', '<dd>4</dd>', '<dd>0</dd>', '已读取快照', '只读模式']) assert.ok(html.includes(value))
  assert.doesNotMatch(html, /a123bcdef000|<a |<form|<input|<iframe/)
  for (const phase of ['starting', 'error', 'stopped']) {
    assert.doesNotMatch(render({ ...ready, phase }), /<dd>21<\/dd>|已就绪/)
  }
})

test('never embed raw errors, links, sensitive fields or malformed counts', () => {
  const leak = 'https://example.invalid/secret?token=123'
  const snapshot = readSnapshot({
    ...ready, phase: 'error', error: leak, instanceId: leak, version: leak, extra: leak,
    logs: [leak, '路径 /Users/me', '口令 token', '消息\n敏感', '帐号 a@b'].map(message => ({ level: leak, message }))
  })
  assert.doesNotMatch(JSON.stringify(snapshot), /secret|token|Users|敏感|a@b/)
  assert.doesNotMatch(render(snapshot), /secret|token|Users|敏感|a@b/)
  for (const invalid of [{ rules: -1 }, { nodes: 0.5 }, { revision: NaN }, { groups: '4' }, { phase: 'other' }]) {
    assert.throws(() => readSnapshot({ ...ready, ...invalid }))
  }
})

function fixture(invoke) {
  const document = new EventTarget()
  let timer
  const window = Object.assign(new EventTarget(), {
    setTimeout(fn) { timer = fn; return 1 },
    clearTimeout() { timer = undefined }
  })
  const { monitor } = load('./monitor.ts', shared, { window, document })
  const updates = []
  const stop = monitor(invoke, state => updates.push(state))
  return { window, document, stop, updates, tick: () => timer() }
}

test('reject older revisions and retired instances, retain equal-revision logs and terminal status', async () => {
  const replies = [ready, { ...ready, revision: 6 }, { ...ready, logs: [] },
    { ...ready, instanceId: 'abc', revision: 1 }, ready, { ...initial, phase: 'stopped' }]
  const { tick, updates, stop } = fixture(async () => replies.shift())
  await flush()
  while (replies.length) await tick()
  stop()
  assert.deepEqual(updates.map(row => [row.revision, row.logs.length, row.phase]), [
    [7, 1, 'ready'], [7, 0, 'ready'], [1, 1, 'ready'], [0, 0, 'stopped']
  ])
})

test('serialize reads, pause in background, resume and discard a reply after unmount', async () => {
  const commands = []
  let finish
  const { window, document, stop, updates } = fixture(command => {
    commands.push(command)
    return new Promise(resolve => { finish = resolve })
  })
  const hide = hidden => {
    document.hidden = hidden
    document.dispatchEvent(new Event('visibilitychange'))
  }
  window.dispatchEvent(new Event('focus'))
  hide(true)
  finish(ready)
  await flush()
  window.dispatchEvent(new Event('focus'))
  assert.deepEqual(commands, ['lab_snapshot'])
  hide(false)
  stop()
  finish(ready)
  await flush()
  window.dispatchEvent(new Event('focus'))
  assert.deepEqual(commands, ['lab_snapshot', 'lab_snapshot'])
  assert.equal(updates.length, 1)
})

test('recover from a rejected IPC read without exposing its payload', async () => {
  let attempts = 0
  const { tick, updates, stop } = fixture(async () => {
    if (!attempts++) throw new Error('private payload')
    return ready
  })
  await flush()
  assert.equal(updates[0].phase, 'error')
  assert.doesNotMatch(render(updates[0]), /private payload/)
  await tick()
  stop()
  assert.equal(updates[1].phase, 'ready')
})

test('signal visibility only after two frames, cancel when readiness is lost', () => {
  const commands = []
  let frame
  const { afterPaint } = load('./monitor.ts', shared, {
    requestAnimationFrame(fn) { frame = fn; return 1 },
    cancelAnimationFrame() { frame = undefined }
  })
  const invoke = async command => commands.push(command)
  const cancel = afterPaint(invoke)
  frame()
  cancel()
  assert.equal(frame, undefined)
  afterPaint(invoke)
  frame()
  assert.deepEqual(commands, [])
  frame()
  assert.deepEqual(commands, ['lab_visible'])
})

test('consume the early snapshot once, keeping visibility and further reads independent', async () => {
  const { withInitialRead } = load('./monitor.ts', shared, { document: { hidden: false } })
  const commands = []
  const invoke = async command => {
    commands.push(command)
    return { ...ready, revision: 8 }
  }
  const read = withInitialRead(invoke, Promise.resolve(ready))
  await read('lab_visible')
  assert.equal((await read('lab_snapshot')).revision, 7)
  assert.equal((await read('lab_snapshot')).revision, 8)
  assert.deepEqual(commands, ['lab_visible', 'lab_snapshot'])
  assert.equal(withInitialRead(invoke), invoke)
})

test('discard early data on a hidden launch and retry a failed early read', async () => {
  const document = { hidden: true }
  const { withInitialRead } = load('./monitor.ts', shared, { document })
  const invoke = async () => ready
  const read = withInitialRead(invoke, Promise.resolve(initial))
  document.hidden = false
  assert.equal(await read('lab_snapshot'), ready)
  for (const failed of [Promise.resolve(null), Promise.reject(new Error('private payload'))]) {
    assert.equal(await withInitialRead(invoke, failed)('lab_snapshot'), ready)
  }
})

test('the early reply goes through the same validation and revision checks as polling', async () => {
  const { withInitialRead } = load('./monitor.ts', shared, { document: { hidden: false } })
  const replies = [{ ...ready, revision: 6 }, { ...ready, revision: 8 }]
  const stream = fixture(withInitialRead(async () => replies.shift(), Promise.resolve(ready)))
  await flush()
  await stream.tick()
  await stream.tick()
  stream.stop()
  assert.deepEqual(stream.updates.map(state => state.revision), [7, 8])
  const invalid = { ...ready, nodes: -1, error: 'private payload' }
  const retry = fixture(withInitialRead(async () => ready, Promise.resolve(invalid)))
  await flush()
  assert.equal(retry.updates[0].phase, 'error')
  assert.doesNotMatch(render(retry.updates[0]), /private payload|已就绪/)
  await retry.tick()
  retry.stop()
  assert.equal(retry.updates[1].phase, 'ready')
})
