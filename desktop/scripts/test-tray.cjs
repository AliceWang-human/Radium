const assert = require('node:assert/strict')
const { EventEmitter, once } = require('node:events')
const { join } = require('node:path')
const { readFileSync } = require('node:fs')
const vm = require('node:vm')
const ts = require('typescript')
const { app, BrowserWindow, ipcMain } = require('electron')

/**
 * Run from desktop after npm run build:
 *   npx --no-install electron scripts/test-tray.cjs
 *
 * Exercise the built preload and React menu in a hidden window. All IPC stays
 * local to this test so clicking a menu item never starts the core or changes
 * the user's system proxy.
 */
const out = join(__dirname, '..', 'out')
const events = new EventEmitter()
const source = readFileSync(join(__dirname, '../src/shared/tray-state.ts'), 'utf8')
const sandbox = { exports: {} }
vm.runInNewContext(ts.transpile(source, { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }), sandbox)
const { buildTrayState } = sandbox.exports
const settings = { language: 'EN', themeMode: 'LIGHT', selectedProfileId: 14 }
const status = { state: 'STOPPED' }

async function checkMenu(win, snapshot, pushed) {
  const contents = win.webContents
  await contents.loadURL('about:blank')
  const requested = once(events, 'request')
  const measured = once(events, 'resize')

  await win.loadFile(join(out, 'renderer', 'index.html'), { hash: 'tray' })
  const [reply] = await requested
  assert.equal(events.listenerCount('resize'), 1, 'Menu measured before receiving its first snapshot')

  // Hold the initial reply until a newer push has already populated the menu.
  if (pushed) {
    contents.send('hacbox:trayState', buildTrayState(pushed))
  } else {
    reply(snapshot && buildTrayState(snapshot))
  }

  const [size] = await measured
  assert.ok(size.width > 0 && size.height > 0)
  if (pushed) reply(snapshot && buildTrayState(snapshot))

  // Allow the renderer to commit the late reply before checking the selected node.
  const text = await contents.executeJavaScript(`
    new Promise((resolve) => {
      requestAnimationFrame(() => requestAnimationFrame(() => resolve(document.body.innerText)))
    })
  `)
  assert.ok(text.length > 0, 'The tray menu rendered without content')
  if (pushed) assert.match(text, /Profile 14/)

  const clicked = once(events, 'action')
  await contents.executeJavaScript('document.querySelector("button").click()')
  const [action] = await clicked
  assert.equal(action.type, 'showMain')
}

async function run() {
  ipcMain.handle('hacbox:tray:getState', () => {
    return new Promise((resolve) => events.emit('request', resolve))
  })
  ipcMain.handle('hacbox:tray:resize', (_event, size) => {
    events.emit('resize', size)
  })
  ipcMain.handle('hacbox:tray:action', (_event, action) => {
    events.emit('action', action)
  })
  ipcMain.handle('hacbox:tray:failed', () => {
    console.error('Tray renderer failed')
    app.exit(1)
  })

  const win = new BrowserWindow({
    show: false,
    frame: false,
    transparent: true,
    webPreferences: {
      preload: join(out, 'preload', 'index.js'),
      partition: 'tray-test',
      sandbox: false,
      contextIsolation: true,
      nodeIntegration: false,
      backgroundThrottling: false
    }
  })

  // Offline core, legacy empty list, current empty list and an out-of-order
  // snapshot with the selected profile beyond the quick picker's first 12 rows.
  await checkMenu(win, null)
  await checkMenu(win, { settings, status, profiles: null })
  await checkMenu(win, { settings, status, profiles: [] })

  const profiles = Array.from({ length: 14 }, (_, i) => ({ id: i + 1, name: `Profile ${i + 1}` }))
  await checkMenu(win, { settings, status, profiles: [] }, { settings, status, profiles })
  const full = {
    settings: { ...settings, policyGroupsEnabled: true, secret: 'not-for-the-menu' },
    status: { state: 'RUNNING' },
    profiles: profiles.map((p) => ({ ...p, groupId: p.id === 1 ? 2 : 1, config: { server: 'private.example' } })),
    runtimeGroups: [{ tag: 'Main', type: 'selector', selectable: true, all: ['node_2'], resolved: 'node_14' }],
    policyGroups: [{ tag: 'Main', sourceGroupIds: [-1] }, { tag: 'Main', originGroupId: 1, sourceGroupIds: [1] }]
  }
  const menu = buildTrayState(full)
  assert.equal(menu.activeProfile.name, 'Profile 14')
  assert.deepEqual(Array.from(menu.profiles, (p) => p.id), [2])
  assert.doesNotMatch(JSON.stringify(menu), /private\.example|not-for-the-menu/)
  full.policyGroups.pop()
  full.runtimeGroups[0].resolved = 'direct'
  const direct = buildTrayState(full)
  assert.deepEqual(Array.from(direct.profiles, (p) => p.id), [1, 2])
  assert.equal(direct.activeProfile, undefined)
  const large = buildTrayState({ settings, status, profiles })
  assert.equal(large.profiles.length, 12)
  assert.equal(large.activeProfile.id, 14)

  // The switch reflects user intent. The live check belongs to the Windows session.
  const connected = { settings: { ...settings, systemProxyEnabled: true }, status: { state: 'RUNNING' } }
  for (const [check, waiting, expected] of [
    ['CHECKING', false, 'Checking'],
    [undefined, false, ''],
    ['FAILED', false, 'Inactive'],
    ['OFF', false, ''],
    ['EXTERNAL', false, 'Overridden'],
    ['ACTIVE', true, 'Waiting Net'],
    ['ACTIVE', false, '']
  ]) {
    connected.status.systemProxyWaiting = waiting
    // Hidden Chromium windows can throttle requestAnimationFrame to 1 Hz.
    // Each case changes the label, so wait for that DOM update directly.
    const expectedLabel = 'System Proxy' + expected
    win.webContents.send('hacbox:trayState', buildTrayState(connected, null, check))
    const label = await win.webContents.executeJavaScript(`
      new Promise((resolve) => {
        const read = () => {
          const button = Array.from(document.querySelectorAll('button')).find(el => el.textContent.includes('System Proxy'))
          if (button?.textContent === ${JSON.stringify(expectedLabel)}) {
            observer.disconnect()
            resolve(button.textContent)
          }
        }
        const observer = new MutationObserver(read)
        observer.observe(document.body, { subtree: true, childList: true, characterData: true })
        read()
      })
    `)
    assert.equal(label, expectedLabel)
  }

  // Update available notice renders in the tray popup and triggers openUpdates on click.
  const withUpdate = buildTrayState({ settings, status, profiles }, { version: '0.2.9', ready: false })
  assert.equal(withUpdate.updateAvailable.version, '0.2.9')
  assert.equal(withUpdate.updateAvailable.ready, false)
  await win.webContents.loadURL('about:blank')
  const requestedUpd = once(events, 'request')
  const measuredUpd = once(events, 'resize')
  await win.loadFile(join(out, 'renderer', 'index.html'), { hash: 'tray' })
  const [replyUpd] = await requestedUpd
  replyUpd(withUpdate)
  await measuredUpd
  const updText = await win.webContents.executeJavaScript(`
    new Promise((resolve) => {
      requestAnimationFrame(() => requestAnimationFrame(() => resolve(document.body.innerText)))
    })
  `)
  assert.match(updText, /Update v0\.2\.9/)
  const clickedUpd = once(events, 'action')
  await win.webContents.executeJavaScript('document.querySelectorAll("button")[1].click()')
  const [updAction] = await clickedUpd
  assert.equal(updAction.type, 'openUpdates')

  console.log('Tray menu regression checks passed')
}

setTimeout(() => {
  console.error('Timed out waiting for the tray renderer')
  app.exit(1)
}, 20_000)

app.whenReady()
  .then(run)
  .then(() => app.exit(0))
  .catch((error) => {
    console.error(error)
    app.exit(1)
  })
