// One-shot control for the Rust shell benchmark. Same bundle, fixture, Go Lab and paint signal.
const { app, BrowserWindow, ipcMain, session } = require('electron')
const { spawn } = require('node:child_process')
const fs = require('node:fs')
const { tmpdir } = require('node:os')
const { join, isAbsolute } = require('node:path')
const { createInterface } = require('node:readline')
const { pathToFileURL } = require('node:url')

const resources = process.argv.at(-1)
const dist = join(__dirname, '../ui/dist')
const index = pathToFileURL(join(dist, 'index.html')).href
const assets = pathToFileURL(join(dist, 'assets') + '/').href
const home = fs.mkdtempSync(join(tmpdir(), 'barium-bench-'))
const data = join(home, 'Library/Application Support/Boreal Lab')
process.env.HOME = process.env.TMPDIR = process.env.CFFIXED_USER_HOME = home
app.setPath('home', home)
for (const name of ['appData', 'userData', 'sessionData', 'temp', 'crashDumps']) {
  const folder = join(home, name)
  fs.mkdirSync(folder, { mode: 0o700 })
  app.setPath(name, folder)
}
app.setAppLogsPath(join(home, 'logs'))
app.commandLine.appendSwitch('disable-background-networking')
app.on('quit', () => fs.rmSync(home, { recursive: true, force: true }))

let core, win
let snapshot = { phase: 'starting', pid: null, version: '', instanceId: '', revision: 0,
  nodes: 0, groups: 0, rules: 0, logs: [], error: null }
let measured = false
let ending = false

function finish(success = false) {
  if (ending) return
  ending = true
  if (!success) process.exitCode = 1
  if (!core) return app.quit()
  core.stdin.end()
  setTimeout(() => core?.kill('SIGKILL'), 2000).unref()
}
app.on('before-quit', event => {
  if (core) {
    event.preventDefault()
    finish()
  }
})
setTimeout(() => finish(), 15000).unref()

function startCore() {
  if (!isAbsolute(resources)) throw new Error('Missing Lab resources')
  fs.mkdirSync(data, { recursive: true, mode: 0o700 })
  fs.copyFileSync(join(__dirname, '../fixtures/seed.json'), join(data, 'hacbox-state.json'))
  core = spawn(join(resources, 'bin/boreal-lab-core'),
    ['--stdio', '--data-dir', data, '--ruleset-dir', join(resources, 'rulesets')], {
      cwd: home, stdio: ['pipe', 'pipe', 'ignore'],
      env: { HOME: home, TMPDIR: home, CFFIXED_USER_HOME: home, PATH: '/usr/bin:/bin:/usr/sbin:/sbin' }
    })
  core.on('error', () => finish())
  core.stdin.on('error', () => finish())
  core.once('close', code => {
    if (!ending || code !== 0) process.exitCode = 1
    core = null
    app.quit()
  })
  const pending = new Set()
  const send = (id, method, params = {}) => {
    pending.add(id)
    core.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n')
  }
  createInterface({ input: core.stdout }).on('line', line => {
    if (ending) return
    try {
      const { id, result, error } = JSON.parse(line)
      if (id === undefined) return // Never forward raw notifications to the page.
      if (error || !pending.delete(id)) return finish()
      if (id === 1) {
        if (result.pong !== true) return finish()
        snapshot.version = result.version
        send(2, 'logs/setStream', { enabled: true })
        return send(3, 'state/get')
      } else if (id === 2) {
        if (result.enabled !== true) return finish()
      } else {
        if (result.status?.state !== 'STOPPED' || result.status.macNetwork?.edition !== 'lab') return finish()
        snapshot = {
          ...snapshot, pid: core.pid, revision: result.snapshotRevision,
          instanceId: result.serverInstanceId, nodes: result.profiles.length,
          groups: result.groups?.length ?? 0, rules: result.rules?.length ?? 0,
          logs: [{ level: 'info', message: '已读取快照' }]
        }
      }
      if (!pending.size) snapshot.phase = 'ready'
    } catch { finish() }
  })
  send(1, 'ping')
}

app.whenReady().then(async () => {
  startCore()
  const isolated = session.fromPartition('benchmark', { cache: false })
  isolated.setPermissionRequestHandler((_contents, _permission, callback) => callback(false))
  isolated.setPermissionCheckHandler(() => false)
  isolated.webRequest.onBeforeRequest(({ url }, callback) => {
    callback({ cancel: url !== index && !url.startsWith(assets) })
  })
  win = new BrowserWindow({
    width: 980, height: 680, useContentSize: true, title: 'Barium Rust Lab',
    webPreferences: { preload: join(__dirname, 'preload.cjs'), session: isolated,
      nodeIntegration: false, contextIsolation: true, sandbox: true, devTools: false }
  })
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  win.webContents.on('will-navigate', event => event.preventDefault())
  const trusted = event => event.senderFrame === win.webContents.mainFrame && event.senderFrame.url === index
  ipcMain.handle('lab_snapshot', event => trusted(event) ? snapshot : null)
  ipcMain.handle('lab_visible', event => {
    if (!trusted(event) || ending || measured || snapshot.phase !== 'ready') return
    measured = true
    process.stdout.write(JSON.stringify({ ready: true, pid: core.pid, nodes: snapshot.nodes }) + '\n')
    setTimeout(() => finish(true), 650)
  })
  await win.loadURL(index)
}).catch(() => finish())
