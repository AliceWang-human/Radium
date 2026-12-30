// Render both polling effects with fake document events, timers and pending
// responses. No Electron window, installed apps, network or user data.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const { setImmediate: flush } = require('node:timers/promises')
const vm = require('node:vm')
const ts = require('typescript')

function compile(file) {
  const source = fs.readFileSync(path.join(__dirname, '../src/renderer/src', file), 'utf8')
  return new vm.Script(ts.transpile(source, {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX
  }, file))
}

const utility = compile('utils/visibility.ts')
const sharedTypes = compile('../../shared/types.ts')
const pages = [
  ['ConnectionsPage', 1200],
  ['TrafficStatsPage', 5000]
]

function fixture(page, script, { hidden = false, mac = true, profiles = [] } = {}) {
  const timers = new Set()
  const listeners = new Set()
  const cleanup = []
  const requests = []
  const commits = []
  const snapshots = []
  let sequence = 0
  const document = {
    hidden,
    addEventListener(name, fn) { assert.equal(name, 'visibilitychange'); listeners.add(fn) },
    removeEventListener(name, fn) { assert.equal(name, 'visibilitychange'); listeners.delete(fn) }
  }
  const request = (range = 'connections') => new Promise((resolve, reject) => {
    const id = requests.length
    requests.push({ resolve: () => resolve({ id, range }), reject: () => reject(new Error('offline')) })
  })
  const state = {
    settings: {}, profiles, connections: [], groups: [], rules: [], policyGroups: [], installedApps: [],
    loadInstalledApps() {},
    fetchTrafficStats: request,
    async refreshConnections() {
      const id = ++sequence
      const result = await request()
      if (id === sequence) commits.push(result.id)
    },
    clearConnections() { sequence++ }
  }
  const jsx = (_type, props) => props
  const components = new Proxy({}, { get: (_, key) => key })
  const modules = {
    react: {
      useState(value) {
        return [typeof value === 'function' ? value() : value, next => {
          if (next?.range) {
            commits.push(next.id)
            snapshots.push(next)
          }
        }]
      },
      useMemo: fn => fn(), useCallback: fn => fn,
      useEffect(fn) { const stop = fn(); if (stop) cleanup.push(stop) }
    },
    'react/jsx-runtime': { jsx, jsxs: jsx },
    '@/utils/identity': { isMacDesktop: mac, isMacLab: mac },
    '@/utils/format': { formatBytes: String },
    '@/store/useAppStore': { useAppStore: Object.assign(select => select(state), { getState: () => state }) },
    '@/i18n/strings': { resolveStrings: () => ({ connectionsActive: String }) },
    '@/prism/PrismKit': components, '@/prism/HacIcon': components, '@/prism/PrismLayout': components
  }
  const load = code => {
    const exports = {}
    code.runInNewContext({
      exports, document, localStorage: { getItem: () => null },
      require(id) { assert.ok(id in modules, id); return modules[id] },
      setTimeout(fn, delay) { const timer = { fn, delay }; timers.add(timer); return timer },
      clearTimeout: timer => timers.delete(timer)
    })
    return exports
  }
  modules['@/utils/visibility'] = load(utility)
  modules['@shared/types'] = load(sharedTypes)
  load(script)[page]({})
  return {
    state, requests, commits, timers, listeners, snapshots,
    hide(value) { document.hidden = value; for (const fn of listeners) fn() },
    tick(delay) {
      assert.equal(timers.size, 1)
      const [timer] = timers
      assert.equal(timer.delay, delay)
      timers.delete(timer)
      void timer.fn()
    },
    dispose() { for (const stop of cleanup) stop() }
  }
}

test('traffic totals keep the labels captured before a restore that reuses the ID', async () => {
  const profiles = [{ id: 1, name: 'Old', protocol: 'SOCKS5', config: { password: 'private' } }]
  const f = fixture('TrafficStatsPage', compile('pages/TrafficStatsPage.tsx'), { profiles })
  profiles[0] = { ...profiles[0], name: 'New', protocol: 'HTTP' }
  f.requests[0].resolve()
  await flush()
  const labels = f.snapshots[0].labels
  assert.deepEqual({ ...labels.get(1) }, { name: 'Old', protocol: 'SOCKS5' })
  assert.equal(labels.has(0), false)
  f.dispose()
})

test('a restored configuration invalidates the old traffic request but the next poll uses the new labels', async () => {
  const f = fixture('TrafficStatsPage', compile('pages/TrafficStatsPage.tsx'), { profiles: [{ id: 1, name: 'Old' }] })
  f.state.configRevision = 9
  f.state.profiles = [{ id: 1, name: 'Restored' }]
  f.requests[0].resolve()
  await flush()
  assert.equal(f.snapshots.length, 0)
  f.tick(5000)
  f.requests[1].resolve()
  await flush()
  assert.equal(f.snapshots[0].labels.get(1).name, 'Restored')
  f.dispose()
})

for (const [page, delay] of pages) {
  const script = compile('pages/' + page + '.tsx')
  test(page + ' pauses on Mac while hidden and refreshes once on restore', async () => {
    const f = fixture(page, script, { hidden: true })
    assert.equal(f.requests.length, 0)
    assert.equal(f.timers.size, 0)
    assert.equal(f.listeners.size, 1)
    for (let i = 0; i < 20; i++) {
      f.hide(false)
      f.hide(false)
      assert.equal(f.requests.length, i + 1)
      f.requests[i].resolve()
      await flush()
      assert.equal(f.commits.at(-1), i)
      assert.equal(f.timers.size, 1)
      f.hide(true)
      assert.equal(f.timers.size, 0)
    }
    f.dispose()
    assert.equal(f.listeners.size, 0)
    f.hide(false)
    assert.equal(f.requests.length, 20)
  })

  test(page + ' coalesces restores while busy and drops late responses while hidden or unmounted', async () => {
    const f = fixture(page, script)
    for (let i = 0; i < 10; i++) {
      f.hide(true)
      f.hide(false)
    }
    assert.equal(f.requests.length, 1)
    f.requests[0].resolve()
    await flush()
    assert.deepEqual(f.commits, [])
    assert.equal(f.requests.length, 2)
    assert.equal(f.timers.size, 0)
    f.hide(true)
    f.requests[1].resolve()
    await flush()
    assert.deepEqual(f.commits, [])
    assert.equal(f.timers.size, 0)
    f.hide(false)
    f.requests[2].resolve()
    await flush()
    f.tick(delay)
    f.dispose()
    f.requests[3].resolve()
    await flush()
    assert.deepEqual(f.commits, [2])
    assert.equal(f.listeners.size, 0)
    assert.equal(f.timers.size, 0)
  })

  test(page + ' retries on the ordinary interval after an error and cleans up the idle timer', async () => {
    const f = fixture(page, script)
    f.requests[0].reject()
    await flush()
    f.tick(delay)
    f.requests[1].resolve()
    await flush()
    assert.deepEqual(f.commits, [1])
    f.dispose()
    assert.equal(f.timers.size, 0)
    assert.equal(f.listeners.size, 0)
  })

  test(page + ' keeps Windows polling while hidden without subscribing to visibility changes', async () => {
    const f = fixture(page, script, { hidden: true, mac: false })
    assert.equal(f.listeners.size, 0)
    assert.equal(f.requests.length, 1)
    f.requests[0].resolve()
    await flush()
    f.tick(delay)
    f.hide(false)
    f.hide(true)
    f.requests[1].resolve()
    await flush()
    assert.deepEqual(f.commits, [0, 1])
    f.dispose()
    assert.equal(f.timers.size, 0)
  })
}

test('connection filters follow the resolved route and count each matching socket once', () => {
  const api = {}
  sharedTypes.runInNewContext({ exports: api })
  const common = { domain: 'media.example', process: '', processName: '', destination: '', rule: '', outbound: 'proxy' }
  const rows = [{ ...common, direct: true }, { ...common, direct: false },
    { ...common, domain: 'other.example', outbound: 'DiReCt' }]
  const all = api.selectConnections(rows, '', 'all')
  assert.equal(all.filtered, rows)
  assert.equal(all.direct, 2)
  assert.equal(all.proxy, 1)
  const result = api.selectConnections(rows, ' MEDIA ', 'direct')
  assert.equal(result.direct, 1)
  assert.equal(result.proxy, 1)
  assert.equal(result.filtered.length, 1)
  assert.equal(result.filtered[0], rows[0])
  assert.equal(api.selectConnections(rows, '', 'proxy').filtered[0], rows[1])
})
