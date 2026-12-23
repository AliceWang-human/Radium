// Run with node scripts/test-lightweight.cjs. No Electron process or OS proxy is needed.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const ts = require('typescript')

let timer
let now = 0
const sandbox = {
  exports: {},
  AbortController,
  performance: { now: () => now },
  setTimeout(fn, ms) {
    assert.equal(timer, undefined, 'more than one deadline')
    timer = { fn, ms, due: now + ms }
    return timer
  },
  clearTimeout(handle) {
    if (timer === handle) timer = undefined
  }
}
const source = fs.readFileSync(path.join(__dirname, '../src/main/lightweight.ts'), 'utf8')
vm.runInNewContext(ts.transpile(source, { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }), sandbox)
const { LightweightController } = sandbox.exports

function tick() {
  const current = timer
  timer = undefined
  now = current.due
  return current.fn()
}

async function run() {
  const calls = []
  let busy = false
  const controller = new LightweightController(async (mode, current) => {
    await Promise.resolve()
    if (busy || !current()) return 'busy'
    calls.push(mode)
    return 'done'
  })
  controller.configure({}, true)
  controller.setHidden(true)
  assert.equal(timer, undefined)

  const settings = { autoLightweight: true, lightweightMode: 'CORE' }
  controller.configure(settings, true)
  const deadline = timer
  assert.equal(timer.ms, 60000)
  controller.configure({ ...settings }, true)
  assert.equal(timer, deadline, 'state refresh must not postpone idle release')

  // A duplicate hide and a core restart near the deadline keep the original budget.
  now = 52000
  controller.setHidden(true)
  controller.configure(settings, false)
  assert.equal(timer.ms, 8000)
  now = 58000
  controller.configure(settings, true)
  assert.equal(timer.ms, 2000)
  assert.equal(timer.due, deadline.due)

  const handoff = tick()
  controller.setHidden(false)
  await handoff
  assert.deepEqual(calls, [])
  assert.equal(timer, undefined)

  controller.setHidden(true)
  controller.configure({ ...settings, lightweightDelaySec: 3 }, false)
  assert.equal(timer.ms, 3000)
  await tick()
  assert.deepEqual(calls, ['TRAY'])
  assert.equal(timer, undefined, 'a disconnected core must not poll in tray mode')

  now += 2000
  controller.configure({ ...settings, lightweightDelaySec: 3 }, true)
  assert.equal(timer.ms, 0, 'the window has already been hidden long enough')
  busy = true
  await tick()
  assert.equal(timer.ms, 3000, 'short retry after an open menu or active update')
  busy = false
  await tick()
  assert.deepEqual(calls, ['TRAY', 'CORE'])

  controller.setHidden(false)
  controller.configure({ ...settings, lightweightDelaySec: 300 }, true)
  assert.equal(timer, undefined, 'visible windows never count down')
  controller.setHidden(true)
  assert.equal(timer.ms, 300000)
  busy = true
  await tick()
  assert.equal(timer.ms, 3000, 'retry must not repeat the five-minute delay')
  controller.setHidden(false)
  assert.equal(timer, undefined, 'show cancels the pending retry')
  busy = false

  controller.setHidden(true)
  const pending = tick()
  controller.configure(settings, false)
  assert.equal(timer, undefined, 'do not overlap handoffs')
  await pending
  assert.equal(timer.ms, 0)
  await tick()
  assert.deepEqual(calls, ['TRAY', 'CORE', 'TRAY'])
  controller.setHidden(false)
  controller.setHidden(true)
  assert.equal(timer.ms, 60000, 'hiding again starts a fresh deadline')
  controller.configure({ autoLightweight: true }, true)
  controller.configure({ autoLightweight: false }, true)
  assert.equal(timer, undefined)
  console.log('Lightweight lifecycle checks passed')
}

run().catch((err) => {
  console.error(err)
  process.exitCode = 1
})
