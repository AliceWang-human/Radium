// Run after npm run build with electron scripts/test-node-grid.cjs.
// Use the actual preload, renderer and native scroll container with isolated IPC.
const assert = require('node:assert/strict')
const { join } = require('node:path')
const { setTimeout: wait } = require('node:timers/promises')
const { app, BrowserWindow, ipcMain } = require('electron')

const out = join(__dirname, '..', 'out')
const profiles = Array.from({ length: 600 }, (_, i) => ({
  id: i + 1,
  groupId: 1,
  name: 'Example ' + (i + 1),
  protocol: 'VLESS',
  config: { protocol: 'VLESS', server: 'node.example', serverPort: 443 },
  latencyMs: i % 7 ? 50 : -1
}))
const snapshot = {
  settings: {
    language: 'EN',
    themeMode: 'LIGHT',
    outboundMode: 'RULE',
    selectedGroupId: 1,
    selectedProfileId: 1,
    autoCheckUpdate: false,
    proxyGridColumns: 3
  },
  groups: [{ id: 1, name: 'Test', type: 'LOCAL' }],
  profiles,
  status: { state: 'RUNNING', activeProfileId: 1 },
  privilege: { serviceInstalled: true, tunReady: true }
}

async function run() {
  const calls = []
  ipcMain.handle('hacbox:meta', () => ({ platform: 'win32' }))
  ipcMain.handle('hacbox:window:isMaximized', () => false)
  ipcMain.handle('hacbox:window:setBg', () => {})
  ipcMain.handle('hacbox:update:getState', () => null)
  ipcMain.handle('hacbox:nav:consumePending', () => null)
  ipcMain.handle('hacbox:rpc', (_, { method, params }) => {
    calls.push({ method, params })
    if (['state/get', 'profile/select', 'policy/select'].includes(method)) return snapshot
    return null
  })

  const win = new BrowserWindow({
    width: 1120,
    height: 740,
    show: false,
    frame: false,
    webPreferences: {
      preload: join(out, 'preload', 'index.js'),
      partition: 'grid-test',
      contextIsolation: true,
      sandbox: false,
      backgroundThrottling: false
    }
  })
  const contents = win.webContents
  const js = (src) => contents.executeJavaScript(src)
  async function until(condition, message) {
    for (let i = 0; i < 120; i++) {
      if (await js(condition)) return
      await wait(50)
    }
    assert.fail(message)
  }

  await win.loadFile(join(out, 'renderer', 'index.html'))
  await js(`
    window.page = () => document.querySelector('main [data-prism-scroll]')
    window.named = (name) => Array.from(document.querySelectorAll('button, span, div'))
      .find(el => el.textContent === name)
    window.cards = () => Array.from(page().querySelectorAll('.hb-card'))
    window.setSearch = (text) => {
      const input = document.querySelector('main input')
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, text)
      input.dispatchEvent(new Event('input', { bubbles: true }))
    }
    void 0
  `)
  await until("!!named('Proxies')", 'Application did not bootstrap')
  await js("named('Proxies').click()")
  await until('page()?.scrollHeight > 10000 && cards().length > 0', 'Missing node grid')
  const total = await js('page().scrollHeight')
  assert.ok(await js('cards().length < 120'), 'Off-screen cards were mounted')
  await js('page().scrollTop = page().scrollHeight / 2')
  await until("!!named('Example 303')", 'Jumping over the preload margin left a blank viewport')
  await js("named('Example 303').closest('.hb-card').querySelector('[data-node-menu]').focus()")
  await js('page().scrollTop = 0')
  await until("!named('Example 330')", 'Off-screen rows were not released')
  assert.ok(await js("document.activeElement.closest('.hb-card')?.textContent.includes('Example 303')"))
  await js('page().scrollTop = page().scrollHeight / 2')
  await until("!!named('Example 330')", 'Returning to the focused row did not restore its neighbors')
  await js("document.activeElement.click()")
  await until("!!document.querySelector('.hb-popover-surface')", 'Node menu did not open')
  await js("document.querySelector('.hb-popover-surface button').click()")
  await until("!document.querySelector('.hb-popover-surface')", 'Node menu did not close')
  assert.deepEqual(calls.find((c) => c.method === 'urltest/batch')?.params.profileIds, [303])
  await js('page().scrollTop = page().scrollHeight')
  await until("!!named('Example 590')", 'Final rows did not mount')
  assert.equal(await js('page().scrollHeight'), total)
  await js("named('Example 600').click()")
  await wait(100)
  assert.equal(calls.find((c) => c.method === 'profile/select')?.params.profileId, 600)

  await js("setSearch('Example 317')")
  await until("cards().length === 1 && !!named('Example 317')", 'Search skipped an off-screen node')
  await js("setSearch('')")
  await until('page().scrollHeight === ' + total, 'Clearing the filter lost rows')
  snapshot.settings.proxyGridColumns = 1
  contents.send('hacbox:coreEvent', { method: 'event/stateSync', params: snapshot })
  await until('page().scrollHeight > ' + total * 3, 'Single-column layout did not account for server details')

  snapshot.settings.policyGroupsEnabled = true
  snapshot.runtimeGroups = ['Primary', 'Secondary'].map((tag) => ({
    tag,
    type: 'selector',
    selectable: true,
    all: profiles.map((p) => 'node_' + p.id),
    selected: 'node_1',
    resolved: 'node_1'
  }))
  contents.send('hacbox:coreEvent', { method: 'event/stateSync', params: snapshot })
  await until("!!named('Primary') && !!named('Secondary') && page().scrollHeight > 10000", 'Policy group did not open')
  await js("document.getAnimations().filter(a => a.transitionProperty === 'grid-template-rows').forEach(a => a.finish())")
  const height = await js('page().scrollHeight')
  contents.send('hacbox:coreEvent', { method: 'event/urlTestResult', params: { profileId: 498, latencyMs: 45 } })
  await until('page().scrollHeight > ' + height, 'Off-screen latency result did not update its row height')
  await js("named('Primary').click()")
  await until("!page().querySelector('[data-sample]')", 'Folded groups retained the grid')
  // A same-frame open->close must still release the collapsed group without transitionend.
  await js("named('Secondary').click(); Promise.resolve().then(() => named('Secondary').click())")
  await wait(450)
  assert.equal(await js("page().querySelectorAll('[data-sample]').length"), 0, 'Same-frame toggle leaked folded grid')
  await js("named('Secondary').click()")
  await until('page().scrollHeight > 40000', 'Reopening the group lost its height')
  await js('page().scrollTop = page().scrollHeight')
  await until("!!named('Example 595')", 'Missing final members after switching groups')
  await js("named('Example 595').click()")
  await wait(100)
  const selection = calls.find((c) => c.method === 'policy/select')
  assert.equal(selection?.params.groupTag, 'Secondary')
  assert.equal(selection?.params.targetTag, 'node_595')
  console.log('Desktop node grid checks passed')
}

setTimeout(() => app.exit(2), 45000)
app.whenReady().then(run).then(() => app.exit(0)).catch((error) => {
  console.error(error)
  app.exit(1)
})
