// Run after npm run build with electron scripts/test-app-list-refresh.cjs [empty|race|bundles|reverse|sync|nonforce|twowrites|newread|enable|clear|readDuringWrite].
// Verifies RoutingPage and PerAppScopeView app-list refresh behavior in the actual Electron renderer.
const assert = require('node:assert/strict')
const { mkdtempSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join } = require('node:path')
const { setTimeout: wait } = require('node:timers/promises')
const { app, BrowserWindow, ipcMain } = require('electron')

const out = join(__dirname, '..', 'out')
const mode = process.argv[2] || 'empty'
const userDataDir = mkdtempSync(join(tmpdir(), 'hacbox-app-list-test-'))
app.setPath('userData', userDataDir)
app.disableHardwareAcceleration()

const counts = new Map()
const count = (key) => counts.get(key) || 0
const recordedRequests = []
const writtenTools = new Set()
const syncTargetFixture = 'fixture-proxy:2080'
if (mode === 'clear') writtenTools.add('git')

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
  profiles: [
    {
      id: 1,
      groupId: 1,
      name: 'Test',
      protocol: 'VLESS',
      config: { protocol: 'VLESS', server: 'node.example', serverPort: 443 },
      latencyMs: 45
    }
  ],
  rules: [
    {
      id: 1,
      enabled: true,
      outbound: 'direct',
      name: 'Probe',
      processNames: mode === 'empty' || mode === 'nonforce' ? 'missing.exe' : '',
      processPaths: '',
      processPathRegexes: '',
      domainSuffixes: '',
      domains: '',
      domainKeywords: '',
      ruleSets: '',
      ports: '',
      network: '',
      ipCidrs: ''
    }
  ],
  status: { state: 'RUNNING', activeProfileId: 1 },
  privilege: { serviceInstalled: true, tunReady: true }
}

async function run() {
  ipcMain.handle('hacbox:meta', () => ({ platform: 'win32' }))
  ipcMain.handle('hacbox:window:isMaximized', () => false)
  ipcMain.handle('hacbox:window:setBg', () => {})
  ipcMain.handle('hacbox:update:getState', () => null)
  ipcMain.handle('hacbox:nav:consumePending', () => null)
  ipcMain.handle('hacbox:rpc', (_, { method, params }) => {
    counts.set(method, count(method) + 1)
    if (method.startsWith('apps/')) {
      recordedRequests.push({ method, params })
    }
    if (method === 'state/get') return snapshot
    if (mode === 'empty' && method === 'apps/installed') {
      return wait(45).then(() => null)
    }
    if (mode === 'nonforce' && method === 'apps/installed') {
      return [{ id: 'first', execPath: 'first.exe', name: 'First' }]
    }
    if (mode === 'race' && ['apps/installed', 'apps/running'].includes(method)) {
      const slow = count(method) === 1
      const name =
        method === 'apps/running'
          ? slow
            ? 'old.exe'
            : 'new.exe'
          : slow
            ? 'before.exe'
            : 'after.exe'
      return wait(slow ? 850 : 25).then(() => [{ name, id: name, execPath: name }])
    }
    if (mode === 'bundles') {
      const fresh = count('apps/installed') > 1
      if (method === 'apps/installed') {
        const items = [{ id: 'first', execPath: 'first.exe', name: 'First' }]
        if (fresh) items.push({ id: 'fixture', execPath: 'fixture.exe', name: 'Fixture' })
        return items
      }
      if (method === 'apps/bundles') {
        return [
          {
            name: 'Fixture App',
            id: 'fixture',
            category: 'dev_tools',
            installed: fresh,
            enabled: false,
            processHints: ['fixture.exe'],
            detectedPaths: []
          }
        ]
      }
    }
    if (mode === 'reverse' || mode === 'sync') {
      const fresh = count('apps/bundles') > 1
      if (method === 'apps/installed') {
        const items = [{ id: 'first', execPath: 'first.exe', name: 'First' }]
        if (fresh) items.push({ id: 'fixture', execPath: 'fixture.exe', name: 'Fixture' })
        return items
      }
      if (method === 'apps/bundles' || method === 'apps/syncLocalTool') {
        const syncing = method === 'apps/syncLocalTool'
        const result = [
          {
            name: 'Fixture App',
            id: 'fixture',
            category: 'dev_tools',
            installed: fresh,
            enabled: false,
            processHints: ['fixture.exe'],
            detectedPaths: [],
            supportsSync: true,
            syncActive: syncing
          }
        ]
        return wait(!syncing && fresh && mode === 'sync' ? 1100 : 30).then(() => result)
      }
    }
    if (mode === 'twowrites' || mode === 'newread') {
      const fresh = count('apps/bundles') > 1
      if (method === 'apps/installed') {
        const items = [{ id: 'first', execPath: 'first.exe', name: 'First' }]
        if (fresh) items.push({ id: 'fixture', execPath: 'fixture.exe', name: 'Fixture' })
        return items
      }
      if (method === 'apps/bundles' || method === 'apps/syncLocalTool') {
        const syncing = method === 'apps/syncLocalTool'
        if (syncing && params?.id) writtenTools.add(params.id)
        const result = ['git', 'npm_pnpm'].map((id, i) => ({
          name: i ? 'Second App' : 'Fixture App',
          id,
          category: 'dev_tools',
          installed: fresh,
          enabled: false,
          processHints: ['fixture.exe'],
          detectedPaths: [],
          supportsSync: true,
          syncActive: writtenTools.has(id)
        }))
        return wait(syncing && count(method) === 1 ? 1000 : 30).then(() => result)
      }
    }
    if (mode === 'enable' || mode === 'clear' || mode === 'readDuringWrite') {
      const fresh = count('apps/bundles') > 1
      if (method === 'apps/installed') {
        const items = [{ id: 'first', execPath: 'first.exe', name: 'First' }]
        if (fresh) items.push({ id: 'fixture', execPath: 'fixture.exe', name: 'Fixture' })
        return items
      }
      if (method === 'apps/bundles' || method === 'apps/syncLocalTool') {
        const syncing = method === 'apps/syncLocalTool'
        return (async () => {
          if (syncing) {
            if (mode === 'readDuringWrite') await wait(360)
            if (params?.enable) writtenTools.add(params.id)
            else writtenTools.delete(params?.id)
          }
          const result = [
            {
              id: 'git',
              name: 'Fixture App',
              category: 'dev_tools',
              installed: fresh,
              enabled: false,
              processHints: ['fixture.exe'],
              detectedPaths: [],
              supportsSync: true,
              syncActive: writtenTools.has('git'),
              syncTarget: writtenTools.has('git') ? syncTargetFixture : undefined
            }
          ]
          await wait(!syncing && fresh ? 900 : 30)
          return result
        })()
      }
    }
    return null
  })

  const win = new BrowserWindow({
    width: 1120,
    height: 740,
    show: false,
    frame: false,
    webPreferences: {
      preload: join(out, 'preload', 'index.js'),
      partition: 'test-app-list',
      contextIsolation: true,
      sandbox: false,
      backgroundThrottling: false
    }
  })

  const js = (code) => win.webContents.executeJavaScript(code)
  async function find(name, click = false) {
    const selector = 'named(' + JSON.stringify(name) + ')'
    for (let i = 0; i < 120; i++) {
      if (await js('!!' + selector)) {
        if (click) await js(selector + '.click()')
        return
      }
      await wait(40)
    }
    throw new Error('Missing item: ' + name)
  }

  await win.loadFile(join(out, 'renderer', 'index.html'))
  await js(
    `window.named = name => Array.from(document.querySelectorAll('button, span, div')).find(el => el.textContent === name); void 0`
  )
  await find('Tools', true)
  await find('Routing')

  if (mode === 'empty') {
    await find('Routing', true)
    await find('Probe')
    await js(`document.querySelector('button[aria-label="Edit"]').click()`)
    await find('Pick Apps')
    await wait(700)
    assert.equal(count('apps/installed'), 1, 'Empty scan must not loop while editing a rule')
    await wait(700)
    assert.equal(count('apps/installed'), 1, 'Repeated wait must remain capped at 1 auto-scan per editor open')
    console.log('PASS [empty]: apps/installed calls =', count('apps/installed'))
    return
  }

  if (mode === 'nonforce') {
    await find('Routing', true)
    await find('Probe')
    await js(`document.querySelector('button[aria-label="Edit"]').click()`)
    await find('Pick Apps')
    await wait(300)
    assert.equal(recordedRequests.length, 1, 'Expected 1 non-forced apps/installed request')
    assert.deepEqual(recordedRequests[0], { method: 'apps/installed', params: { refresh: false } })
    console.log('PASS [nonforce]: request =', recordedRequests[0])
    return
  }

  if (mode === 'race') {
    await find('Routing', true)
    await find('Probe')
    await js(`document.querySelector('button[aria-label="Edit"]').click()`)
    await find('Pick Apps', true)
    await find('Pick Apps or Processes')
    await js(`Array.from(document.querySelectorAll('button[aria-label="Refresh"]')).at(-1).click()`)
    const names = () => js(`['old.exe','new.exe','before.exe','after.exe'].filter(s => !!named(s))`)
    await wait(220)
    const during = await names()
    assert.deepEqual(during.sort(), ['after.exe', 'new.exe'], 'Fast second refresh must render newest lists')
    await wait(950)
    const after = await names()
    assert.deepEqual(
      after.sort(),
      ['after.exe', 'new.exe'],
      'Slow stale responses from request #1 must never overwrite request #2'
    )
    console.log('PASS [race]: during =', during, 'after =', after)
    return
  }

  if (mode === 'bundles') {
    async function visitBridge() {
      await find('App Bridge', true)
      await find('Fixture App')
      await wait(350)
      return {
        installedCalls: count('apps/installed'),
        bundleCalls: count('apps/bundles'),
        hasGreenDot: await js(`!!named('Fixture App').parentElement.querySelector('[style*=hb-green]')`)
      }
    }
    const first = await visitBridge()
    assert.equal(first.installedCalls, 1)
    assert.equal(first.bundleCalls, 1)
    assert.equal(first.hasGreenDot, false)

    await find('Routing', true)
    await find('Probe')
    await wait(250)

    const second = await visitBridge()
    assert.equal(second.installedCalls, 2)
    assert.equal(second.bundleCalls, 2)
    assert.equal(second.hasGreenDot, true, 'App Bundles installed indicator must sync on revisit')
    console.log('PASS [bundles]: first =', first, 'second =', second)
    return
  }

  if (mode === 'reverse' || mode === 'sync') {
    await find('App Bridge', true)
    await find('Fixture App')
    await wait(380)
    const inspect = () =>
      js(`({
        dot: !!named('Fixture App').parentElement.querySelector('[style*=hb-green]'),
        installed: document.body.innerText.split('\\n').find(l => l.startsWith('Installed (')),
        synced: !!named('Synced')
      })`)
    const before = await inspect()
    assert.equal(before.dot, false)
    assert.equal(before.installed, 'Installed (1)')

    await js(`Array.from(document.querySelectorAll('button[aria-label="Refresh"]')).at(-1).click()`)
    await wait(120)
    if (mode === 'sync') {
      await js(`Array.from(document.querySelectorAll('button')).find(el => el.textContent.trim() === 'Sync Config').click()`)
    }
    await wait(260)
    const mid = await inspect()
    if (mode === 'reverse') {
      assert.equal(mid.dot, true, 'Bundles refresh must update green dot')
      assert.equal(mid.installed, 'Installed (2)', 'Bundles refresh must also refresh Installed count without extra OS scan')
      // Verify the follow-up apps/installed request passed { refresh: false } (0 extra OS scan).
      const lastInstalledReq = [...recordedRequests].reverse().find((r) => r.method === 'apps/installed')
      assert.deepEqual(lastInstalledReq, { method: 'apps/installed', params: { refresh: false } })
      console.log('PASS [reverse]: mid =', mid, 'lastInstalledReq =', lastInstalledReq)
      return
    }
    assert.equal(mid.synced, true, 'Sync Config must show Synced immediately')
    await wait(1150)
    const after = await inspect()
    assert.equal(after.synced, true, 'Late slow apps/bundles response must not revert Synced state')
    assert.equal(after.dot, true, 'Slow apps/bundles response must still apply fresh install green dot')
    assert.equal(after.installed, 'Installed (2)', 'Follow-up installed count must also update')
    console.log('PASS [sync]: mid =', mid, 'after =', after)
    return
  }

  if (mode === 'enable' || mode === 'clear' || mode === 'readDuringWrite') {
    await find('App Bridge', true)
    await find('Fixture App')
    await wait(380)
    const clickSync = () =>
      js(`Array.from(document.querySelectorAll('button')).find(el => ['Sync Config','Synced'].includes(el.textContent.trim())).click()`)
    const refresh = () =>
      js(`Array.from(document.querySelectorAll('button[aria-label="Refresh"]')).at(-1).click()`)
    const inspect = () =>
      js(`({
        dot: !!named('Fixture App').parentElement.querySelector('[style*=hb-green]'),
        installed: document.body.innerText.split('\\n').find(l => l.startsWith('Installed (')),
        synced: !!named('Synced')
      })`)
    await clickSync()
    if (mode === 'readDuringWrite') {
      await wait(110)
      await refresh()
    }
    await wait(500)
    await wait(850)
    const after = await inspect()
    assert.equal(after.synced, writtenTools.has('git'), 'Sync state must match saved tool state')
    if (mode === 'readDuringWrite') {
      assert.equal(after.dot, true, 'Concurrent refresh must also update install green dot')
      console.log('PASS [readDuringWrite]: after =', after)
      return
    }
    await js(`named('Fixture App').dispatchEvent(new MouseEvent('mouseover', { bubbles: true, relatedTarget: null })); void 0`)
    await wait(450)
    const tip = await js(`document.querySelector('[role="tooltip"]')?.textContent || ''`)
    assert.equal(tip.includes(syncTargetFixture), after.synced, 'Tooltip must reflect updated syncTarget')
    console.log('PASS [' + mode + ']: after =', after, 'tipHasTarget =', tip.includes(syncTargetFixture))
    return
  }

  if (mode === 'twowrites' || mode === 'newread') {
    await find('App Bridge', true)
    await find('Fixture App')
    await wait(380)
    const inspect = () =>
      js(`({
        dot: !!named('Fixture App').parentElement.querySelector('[style*=hb-green]'),
        installed: document.body.innerText.split('\\n').find(l => l.startsWith('Installed (')),
        synced: Array.from(document.querySelectorAll('button')).filter(el => el.textContent.trim() === 'Synced').length
      })`)
    const clickSync = (idx) =>
      js(`Array.from(document.querySelectorAll('button')).filter(el => el.textContent.trim() === 'Sync Config')[${idx}].click()`)
    await clickSync(0)
    await wait(110)
    if (mode === 'twowrites') {
      await clickSync(1)
    } else {
      await js(`Array.from(document.querySelectorAll('button[aria-label="Refresh"]')).at(-1).click()`)
    }
    await wait(320)
    await wait(1050)
    const after = await inspect()
    if (mode === 'twowrites') {
      assert.equal(writtenTools.size, 2)
      assert.equal(after.synced, 2, 'Slow first tool sync response must not revert second synced tool')
      console.log('PASS [twowrites]: after =', after)
      return
    }
    assert.equal(after.installed, 'Installed (2)')
    assert.equal(after.dot, true, 'Slow earlier tool sync response must not clobber newer install marker')
    assert.equal(after.synced, 1, 'Target tool syncActive must still apply cleanly')
    console.log('PASS [newread]: after =', after)
    return
  }

  throw new Error('Unknown mode: ' + mode)
}

const watchdog = setTimeout(() => {
  console.error('Timed out in mode:', mode)
  app.exit(2)
}, 30000)

app
  .whenReady()
  .then(run)
  .then(() => {
    clearTimeout(watchdog)
    try {
      rmSync(userDataDir, { recursive: true, force: true })
    } catch {}
    app.exit(0)
  })
  .catch((err) => {
    clearTimeout(watchdog)
    console.error(err)
    try {
      rmSync(userDataDir, { recursive: true, force: true })
    } catch {}
    app.exit(1)
  })
