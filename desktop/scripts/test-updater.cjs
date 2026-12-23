// Run with node scripts/test-updater.cjs. Sessions, update storage and deadlines
// are isolated so the suite never contacts GitHub or changes the system proxy.
const assert = require('node:assert/strict')
const crypto = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const { Readable } = require('node:stream')
const { test } = require('node:test')
const { setImmediate: flush } = require('node:timers/promises')
const vm = require('node:vm')
const ts = require('typescript')

function compile(name) {
  const source = fs.readFileSync(path.join(__dirname, '../src/main', name + '.ts'), 'utf8')
  return new vm.Script(ts.transpile(source, { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }))
}

const network = compile('update-network')
const updater = compile('updater')
const mockPackageBytes = Buffer.from('hacbox-mock-release-package')
const hash = crypto.createHash('sha256').update(mockPackageBytes).digest('hex')
const zip = 'HacBox-win-x64.zip'
const meta = 'desktop-release-meta.json'
const sums = 'SHA256SUMS-desktop.txt'

function listing(names = [zip], digest = 'sha256:' + hash, tag = 'v1.2.3') {
  const assets = names.map((name, i) => ({
    name,
    browser_download_url: 'https://example.org/' + name,
    digest: i === 0 ? digest : ''
  }))
  return JSON.stringify([{ tag_name: tag, assets }])
}

function fixture(fetch, platform = 'win32', arch = 'x64', opts = {}) {
  const requests = []
  const timers = new Set()
  const snapshot = { status: { state: 'RUNNING' }, settings: { outboundMode: 'RULE', mixedPort: 8080 } }
  const core = { call: async () => snapshot }
  const electron = {
    app: { getPath: () => 'mock', ...(opts.isPackaged ? { isPackaged: true } : {}) },
    session: {
      fromPartition(name) {
        const proxy = name === 'hacbox-updater-proxy'
        return {
          async setProxy(config) {
            if (proxy) assert.equal(config.proxyRules, 'http://127.0.0.1:8080')
            else assert.equal(config.mode, 'direct')
          },
          async fetch(url, init) {
            const req = { url, proxy, ...init }
            requests.push(req)
            return fetch(req)
          }
        }
      }
    }
  }
  const mocks = {
    electron,
    './app-version': { getAppVersion: () => '1.0.0' },
    'node:fs': {
      mkdirSync() {},
      writeFileSync() {},
      rmSync() { if (opts.rmSyncError) throw opts.rmSyncError },
      readdirSync: () => [],
      statSync: () => ({ size: mockPackageBytes.length }),
      createReadStream: () => Readable.from([mockPackageBytes]),
      existsSync: (file) => file === 'ready.zip' || file.endsWith('pending-1.2.3.part')
    }
  }
  function load(script) {
    const exports = {}
    script.runInNewContext({
      exports,
      require: (name) => mocks[name] || require(name),
      process: { platform, arch },
      AbortController,
      AbortSignal,
      TextDecoder,
      URL,
      setTimeout(fn, ms) {
        const timer = { fn, ms }
        timers.add(timer)
        return timer
      },
      clearTimeout: (timer) => timers.delete(timer)
    })
    return exports
  }
  mocks['./update-network'] = load(network)
  const { DesktopUpdater, buildWindowsUpdatePlan, STATIC_UPDATE_FEED_URL } = load(updater)
  let nowMs = opts.nowMs ?? 1_000_000_000
  const stateEvents = []
  const updaterOpts = opts.useDefaultFeed
    ? { now: () => nowMs }
    : { feedUrl: 'feedUrl' in opts ? opts.feedUrl : null, now: () => nowMs }
  const app = new DesktopUpdater(
    core,
    () => null,
    () => {},
    (st) => stateEvents.push(st),
    updaterOpts
  )
  async function fire(ms) {
    await flush()
    const timer = [...timers].find((t) => t.ms === ms)
    assert.ok(timer, 'missing timer at ' + ms + 'ms')
    timers.delete(timer)
    timer.fn()
  }
  return {
    app,
    snapshot,
    core,
    requests,
    timers,
    fire,
    buildWindowsUpdatePlan,
    STATIC_UPDATE_FEED_URL,
    stateEvents,
    advanceClock: (delta) => { nowMs += delta },
    setClock: (v) => { nowMs = v }
  }
}

function pendingBody() {
  let writer
  const response = new Response(new ReadableStream({
    start(controller) {
      writer = controller
      writer.enqueue(Buffer.from('['))
    }
  }))
  return { response, writer }
}

test('alternating proxy, DIRECT and stopped checks use fresh routing and share concurrent work', async () => {
  const { app, snapshot, requests, timers } = fixture(() => new Response(listing()))
  const first = app.check()
  assert.equal(app.check(), first)
  assert.equal((await first).release.updateAsset.sha256, hash)
  snapshot.settings.outboundMode = 'DIRECT'
  await app.check()
  snapshot.settings.outboundMode = 'RULE'
  snapshot.status.state = 'STOPPED'
  await app.check()
  snapshot.status.state = 'RUNNING'
  await app.check()
  assert.deepEqual(requests.map((r) => r.proxy), [true, false, false, true])
  assert.ok(requests.every((r) => !r.signal.aborted))
  assert.equal(timers.size, 0)
})

test('a slow proxy can still win after the direct attempt fails', async () => {
  const { response, writer } = pendingBody()
  const { app, fire, timers } = fixture(({ proxy }) => proxy ? response : new Response('busy', { status: 503 }))
  const check = app.check()
  await fire(1200)
  await flush()
  assert.equal(app.getState().phase, 'CHECKING')
  writer.enqueue(Buffer.from(listing().slice(1)))
  writer.close()
  assert.equal((await check).hasUpdate, true)
  assert.equal(timers.size, 0)
})

test('only the pending proxy is cancelled when direct wins after headers', async () => {
  const { response } = pendingBody()
  const { app, requests, fire, timers } = fixture(({ proxy }) => proxy ? response : new Response(listing()))
  const check = app.check()
  await fire(1200)
  assert.equal((await check).hasUpdate, true)
  assert.deepEqual(requests.map((r) => r.signal.aborted), [true, false])
  assert.equal(response.body.locked, false)
  assert.equal(timers.size, 0)
})

test('transport failures, invalid documents and oversized bodies fall back immediately', async () => {
  for (const fail of [
    () => { throw new Error('connection refused') },
    () => new Response('busy', { status: 403 }),
    () => new Response('busy', { status: 503 }),
    () => new Response('<html>login</html>'),
    () => new Response('[{"tag_name":"v1","assets":[{}]}]'),
    () => new Response(new Uint8Array(4 * 1024 * 1024 + 1)),
    () => {
      const { response, writer } = pendingBody()
      writer.error(new Error('stream was reset: CANCEL'))
      return response
    }
  ]) {
    const { app, requests, timers } = fixture(({ proxy }) => proxy ? fail() : new Response(listing()))
    assert.equal((await app.check()).hasUpdate, true)
    assert.deepEqual(requests.map((r) => r.proxy), [true, false])
    assert.equal(timers.size, 0)
  }
})

test('manifest and checksum failures retry independently and require an exact filename', async () => {
  const { app, requests } = fixture(({ url, proxy }) => {
    if (url.endsWith(meta)) return new Response(proxy ? '{}' : '{"version":"1.2.3"}')
    if (url.endsWith(sums)) return new Response(hash + (proxy ? '  old-' : '  ./') + zip)
    return new Response(listing([zip, meta, sums], ''))
  })
  const result = await app.check()
  assert.equal(result.release.updateAsset.sha256, hash)
  assert.deepEqual(requests.map((r) => r.proxy), [true, true, false, true, false])
})

test('macOS selects the matching archive and rejects an unrelated manifest hash', async () => {
  const name = 'HacBox-macos-arm64.zip'
  const { app, requests } = fixture(({ url, proxy }) => {
    if (!url.endsWith(meta)) return new Response(listing([zip, name, meta], ''))
    const entry = { name: proxy ? zip : name, sha256: hash }
    return Response.json({ version: '1.2.3', assets: { 'darwin-arm64-zip': entry } })
  }, 'darwin', 'arm64')
  const result = await app.check()
  assert.equal(result.release.updateAsset.name, name)
  assert.equal(result.release.updateAsset.sha256, hash)
  assert.deepEqual(requests.map((r) => r.proxy), [true, true, false])
})

test('failed advertised metadata preserves a verified package and the previous result', async () => {
  let failed
  const { app } = fixture(({ url }) => {
    if (!failed) return new Response(listing())
    if (url.endsWith(failed)) return new Response('busy', { status: 503 })
    return new Response(listing([zip, failed], ''))
  })
  const previous = await app.check()
  app.setState({ phase: 'READY', readyFilePath: 'ready.zip', targetVersion: '1.2.3', sha256Verified: true })
  assert.equal((await app.check()).phase, 'READY')
  for (failed of [meta, sums]) {
    const result = await app.check()
    assert.equal(result.phase, 'READY')
    assert.equal(result.sha256Verified, true)
    assert.equal(result.release.updateAsset.sha256, previous.release.updateAsset.sha256)
    assert.ok(result.error.includes(failed))
  }
})

test('a legacy release with no checksum source warns only when an update is available', async () => {
  const { app } = fixture(() => new Response(listing([zip], '')))
  const result = await app.check()
  assert.equal(result.hasUpdate, true)
  assert.match(result.error, /SHA-256/)

  const current = fixture(() => new Response(listing([zip], '', 'v1.0.0')))
  const upToDate = await current.app.check()
  assert.equal(upToDate.hasUpdate, false)
  assert.equal(upToDate.error, null)
})

test('dual-route failure prefers an explicit HTTP status error over transport noise', async () => {
  const proxyHttp = fixture(({ proxy }) => {
    if (proxy) return new Response('rate limited', { status: 403 })
    throw new Error('connection reset')
  })
  const first = await proxyHttp.app.check()
  assert.equal(first.phase, 'FAILED')
  assert.match(first.error, /频率受限/)

  const directHttp = fixture(({ proxy }) => {
    if (proxy) throw new Error('connection refused')
    return new Response('unavailable', { status: 503 })
  })
  const second = await directHttp.app.check()
  assert.equal(second.phase, 'FAILED')
  assert.match(second.error, /503/)
})

test('body timeout closes a stalled direct stream and releases the check lock', async () => {
  const { response } = pendingBody()
  const { app, snapshot, fire, timers } = fixture(() => response)
  snapshot.settings.outboundMode = 'DIRECT'
  const check = app.check()
  await fire(10000)
  const result = await check
  assert.equal(result.phase, 'FAILED')
  assert.match(result.error, /超时/)
  assert.equal(response.body.locked, false)
  assert.equal(timers.size, 0)
})

test('a late core snapshot cannot start a stale check after the overall deadline', async () => {
  const { app, core, requests, snapshot, fire, timers } = fixture(() => new Response(listing()))
  let release
  core.call = () => new Promise((resolve) => { release = resolve })
  const check = app.check()
  await fire(30000)
  assert.match((await check).error, /超时/)
  core.call = async () => snapshot
  const fresh = await app.check()
  release(snapshot)
  await flush()
  assert.equal(requests.length, 1)
  assert.equal(app.getState().release, fresh.release)
  assert.equal(timers.size, 0)
})

test('an active transfer or install cannot be overwritten by a check', async () => {
  const { app, requests } = fixture(() => new Response(listing()))
  for (const phase of ['DOWNLOADING', 'VERIFYING', 'INSTALLING']) {
    app.setState({ phase })
    assert.equal(app.isPackageBusy(), true)
    assert.equal((await app.check()).phase, phase)
  }
  for (const phase of ['IDLE', 'CHECKING', 'PAUSED', 'READY', 'FAILED']) {
    app.setState({ phase })
    assert.equal(app.isPackageBusy(), false)
  }
  assert.equal(requests.length, 0)
})

test('rechecking the same release preserves paused progress even on network failure', async () => {
  let fail = false
  const { app } = fixture(() => fail ? new Response('busy', { status: 503 }) : new Response(listing()))
  await app.check()
  app.setState({ phase: 'PAUSED', targetVersion: '1.2.3', downloadedBytes: 128 })
  assert.equal((await app.check()).phase, 'PAUSED')
  fail = true
  const result = await app.check()
  assert.equal(result.phase, 'PAUSED')
  assert.equal(result.downloadedBytes, 128)
  assert.match(result.error, /503/)
})

test('download preparation owns the update state while the core snapshot is pending', async () => {
  const { app, core, requests } = fixture(() => new Response(listing()))
  await app.check()
  let reject
  core.call = () => new Promise((_, fail) => { reject = fail })
  const first = app.download()
  assert.equal(app.isPackageBusy(), true)
  assert.equal(app.download(), first)
  assert.equal((await app.check()).phase, 'IDLE')
  assert.equal(requests.length, 1)
  reject(new Error('core offline'))
  const result = await first
  assert.equal(result.phase, 'FAILED')
  assert.match(result.error, /core offline/)
  assert.equal(app.isPackageBusy(), false)
  core.call = async () => ({ status: { state: 'STOPPED' }, settings: {} })
  assert.equal((await app.check()).phase, 'IDLE')
})

test('resumable downloads keep Range, stream once and respect user cancellation', async () => {
  const { app, requests, timers } = fixture(() => new Response('tail', { status: 206 }))
  const controller = new AbortController()
  const init = { signal: controller.signal, headers: { Range: 'bytes=128-' } }
  const { res } = await app.fetchWithFallback('https://example.org/file', init, 8080)
  assert.equal(res.bodyUsed, false)
  assert.equal(await res.text(), 'tail')
  assert.equal(requests[0].headers.Range, 'bytes=128-')
  controller.abort()
  await assert.rejects(app.fetchWithFallback('https://example.org/file', init, 8080), { name: 'AbortError' })
  assert.equal(requests.length, 1)
  assert.equal(timers.size, 0)
})

test('Windows native update plan relaunches HacBox with --show and contains no PowerShell', () => {
  const { buildWindowsUpdatePlan } = fixture(() => new Response(listing()))
  const plan = buildWindowsUpdatePlan({
    pidToWait: 1234,
    sourceDir: 'C:\\stage',
    installDir: 'C:\\Program Files\\HacBox',
    stageDir: 'C:\\stage',
    pkgPath: 'C:\\stage\\update.zip',
    exePath: 'C:\\Program Files\\HacBox\\HacBox.exe',
    logPath: 'C:\\stage\\apply-update.log',
    endpointPath: 'C:\\stage\\service-endpoint.json'
  })
  assert.deepEqual(Array.from(plan.relaunchArgs), ['--show'])
  const updaterSource = fs.readFileSync(path.join(__dirname, '../src/main/updater.ts'), 'utf8')
  assert.equal(/powershell\.exe|wscript\.exe|\.ps1\b|\.vbs\b/i.test(updaterSource), false)
})

test('silent check cannot overwrite newer INSTALLING or cancelled IDLE state', async () => {
  // 1) Silent check resolves after install begins
  let held1 = false
  let releaseOk
  const f1 = fixture(() => {
    if (!held1) {
      held1 = true
      return new Promise((resolve) => { releaseOk = resolve })
    }
    return new Response('', { status: 404 })
  })
  f1.app.setState({ phase: 'READY', readyFilePath: 'ready.zip', targetVersion: '1.2.3', checkedAtMs: 0 })
  const pending1 = f1.app.check({ silent: true })
  await flush()
  f1.app.setState({ phase: 'INSTALLING' })
  releaseOk(new Response(listing()))
  await pending1
  assert.equal(f1.app.getState().phase, 'INSTALLING')

  // 2) Silent check rejects after user cancels ready package
  let held2 = false
  let rejectCheck
  const f2 = fixture(() => {
    if (!held2) {
      held2 = true
      return new Promise((_, reject) => { rejectCheck = reject })
    }
    return Promise.reject(new Error('network reset'))
  })
  f2.app.setState({ phase: 'READY', readyFilePath: 'ready.zip', targetVersion: '1.2.3', checkedAtMs: 0 })
  const pending2 = f2.app.check({ silent: true })
  await flush()
  f2.app.cancel()
  assert.equal(f2.app.getState().phase, 'IDLE')
  rejectCheck(new Error('network reset'))
  await pending2
  assert.equal(f2.app.getState().phase, 'IDLE')
  assert.equal(f2.app.getState().readyFilePath, '')
})

test('cancel while awaiting download headers stays IDLE while pause transitions to PAUSED', async () => {
  const f1 = fixture(() => new Response(listing()))
  await f1.app.check()
  let signalReady1
  const ready1 = new Promise((r) => { signalReady1 = r })
  f1.app.fetchWithFallback = async (_url, init) => new Promise((_res, reject) => {
    init.signal.addEventListener('abort', () => reject(new DOMException('cancel', 'AbortError')))
    signalReady1()
  })
  const dl1 = f1.app.download()
  await ready1
  assert.equal(f1.app.getState().phase, 'DOWNLOADING')
  assert.equal(f1.app.cancel().phase, 'IDLE')
  await dl1
  assert.equal(f1.app.getState().phase, 'IDLE')

  const f2 = fixture(() => new Response(listing()))
  await f2.app.check()
  let signalReady2
  const ready2 = new Promise((r) => { signalReady2 = r })
  f2.app.fetchWithFallback = async (_url, init) => new Promise((_res, reject) => {
    init.signal.addEventListener('abort', () => reject(new DOMException('pause', 'AbortError')))
    signalReady2()
  })
  const dl2 = f2.app.download()
  await ready2
  f2.app.pause()
  await dl2
  assert.equal(f2.app.getState().phase, 'PAUSED')
})

test('corrupted package transitions to FAILED even if rmSync throws EBUSY', async () => {
  const { app } = fixture(() => new Response(listing()), 'win32', 'x64', {
    isPackaged: true,
    rmSyncError: new Error('EBUSY')
  })
  await app.check()
  const release = app.getState().release
  app.setState({
    phase: 'READY',
    readyFilePath: 'ready.zip',
    targetVersion: '1.2.3',
    release: { ...release, updateAsset: { ...release.updateAsset, sha256: 'ff'.repeat(32) } }
  })
  app.applyWindowsUpdate = async () => { throw new Error('must not install corrupted package') }
  await assert.rejects(app.installAndRestart(), /EBUSY|SHA-256/)
  assert.equal(app.getState().phase, 'FAILED')
  assert.equal(app.getState().readyFilePath, '')
})

test('static update feed resolves Windows update in one request and avoids GitHub API', async () => {
  const EXPECTED_FEED_URL = 'https://hacrubin.github.io/HacBox/updates/latest.json'
  const feedPayload = JSON.stringify({
    schemaVersion: 1,
    generatedAt: '2026-12-18T12:00:00Z',
    desktop: {
      'win32-x64': {
        tag: 'v1.4.0',
        version: '1.4.0',
        singBoxVersion: '1.14.6',
        releaseNotes: 'Fast CDN manifest',
        htmlUrl: 'https://github.com/hacrubin/HacBox/releases/tag/v1.4.0',
        assets: {
          'win32-x64-zip': {
            assetId: '501',
            name: 'HacBox-v1.4.0-win-x64.zip',
            size: 12345,
            downloadUrl: 'https://github.com/hacrubin/HacBox/releases/download/v1.4.0/HacBox-v1.4.0-win-x64.zip',
            sha256: hash
          }
        }
      }
    }
  })
  const { app, requests, stateEvents, STATIC_UPDATE_FEED_URL } = fixture(
    ({ url }) => {
      if (url === EXPECTED_FEED_URL) return new Response(feedPayload)
      throw new Error('GitHub API must not be called when static feed succeeds')
    },
    'win32',
    'x64',
    { useDefaultFeed: true }
  )
  assert.equal(STATIC_UPDATE_FEED_URL, EXPECTED_FEED_URL)
  const res = await app.check()
  assert.equal(res.hasUpdate, true)
  assert.equal(res.release.latestVersion, '1.4.0')
  assert.equal(res.release.updateAsset.sha256, hash)
  assert.equal(requests.length, 1)
  assert.equal(requests[0].url, EXPECTED_FEED_URL)
  assert.ok(stateEvents.some((s) => s.hasUpdate && s.release?.latestVersion === '1.4.0'))
})

test('invalid, missing-checksum, or untrusted static feed falls back to GitHub Releases API', async () => {
  const badResponses = [
    () => new Response('not found', { status: 404 }),
    () => new Response('<html>portal</html>'),
    () => new Response(JSON.stringify({ schemaVersion: 2, desktop: {} })),
    () =>
      new Response(
        JSON.stringify({
          schemaVersion: 1,
          desktop: {
            'win32-x64': {
              tag: 'v9.0.0',
              version: '9.0.0',
              assets: {
                'win32-x64-zip': {
                  name: 'HacBox-v9.0.0-win-x64.zip',
                  downloadUrl: 'https://github.com/hacrubin/HacBox/releases/download/v9.0.0/HacBox-v9.0.0-win-x64.zip',
                  sha256: ''
                }
              }
            }
          }
        })
      ),
    () =>
      new Response(
        JSON.stringify({
          schemaVersion: 1,
          desktop: {
            'win32-x64': {
              tag: 'v9.0.0',
              version: '9.0.0',
              assets: {
                'win32-x64-zip': {
                  name: 'HacBox-v9.0.0-win-x64.zip',
                  downloadUrl: 'https://evil.example/HacBox-v9.0.0-win-x64.zip',
                  sha256: hash
                }
              }
            }
          }
        })
      ),
    () =>
      new Response(
        JSON.stringify({
          schemaVersion: 1,
          desktop: {
            'win32-x64': {
              tag: 'v9.0.0',
              version: '9.0.0',
              assets: {
                'win32-x64-zip': {
                  name: 'HacBox-v9.0.0-win-x64.zip',
                  downloadUrl: 'https://github.com/hacrubin/HacBox/releases/download/v9.0.0/../../other/win.zip',
                  sha256: hash
                }
              }
            }
          }
        })
      )
  ]
  for (const makeBad of badResponses) {
    const { app, requests, STATIC_UPDATE_FEED_URL } = fixture(
      ({ url }) => (url === STATIC_UPDATE_FEED_URL ? makeBad() : new Response(listing())),
      'win32',
      'x64',
      { useDefaultFeed: true }
    )
    const res = await app.check()
    assert.equal(res.hasUpdate, true)
    assert.equal(res.release.latestVersion, '1.2.3')
    assert.ok(requests.some((r) => r.url === STATIC_UPDATE_FEED_URL))
    assert.ok(requests.some((r) => r.url.includes('api.github.com')))
  }
})

test('silent auto-checks enforce 12h cooldown, 10m backoff, immediate proxy retry and in-flight handoff', async () => {
  const HOUR = 60 * 60 * 1000
  const MIN = 60 * 1000

  // 1) Unproxied startup fails -> foreground within 10m backs off -> proxy_connected retries immediately and succeeds -> 12h cooldown
  let allowSucceed = false
  const f1 = fixture(({ proxy }) => {
    if (!proxy && !allowSucceed) return new Response('blocked', { status: 503 })
    return new Response(listing())
  })
  f1.snapshot.status.state = 'STOPPED'
  await f1.app.check({ silent: true, trigger: 'startup' })
  assert.equal(f1.requests.length, 1)
  assert.equal(f1.app.getState().checkedAtMs, 0)

  f1.advanceClock(3 * MIN)
  await f1.app.check({ silent: true, trigger: 'foreground' })
  assert.equal(f1.requests.length, 1, 'foreground within 10m failure backoff must be skipped')

  f1.advanceClock(5_000)
  f1.snapshot.status.state = 'RUNNING'
  await f1.app.check({ silent: true, trigger: 'proxy_connected' })
  assert.equal(f1.requests.length, 2, 'proxy_connected must bypass 10m direct backoff')
  assert.equal(f1.requests[1].proxy, true)
  assert.equal(f1.app.getState().hasUpdate, true)

  f1.advanceClock(11 * HOUR)
  await f1.app.check({ silent: true, trigger: 'foreground' })
  await f1.app.check({ silent: true, trigger: 'periodic' })
  assert.equal(f1.requests.length, 2, '12h success cooldown must suppress repeat auto checks')

  f1.advanceClock(HOUR)
  await f1.app.check({ silent: true, trigger: 'periodic' })
  assert.equal(f1.requests.length, 3, 'periodic check runs after 12h cooldown expires')

  // Clock rollback must not permanently stall auto checks
  f1.advanceClock(-2 * HOUR)
  await f1.app.check({ silent: true, trigger: 'foreground' })
  assert.equal(f1.requests.length, 4)

  // 2) Unproxied startup still in flight when proxy connects -> queued follow-up fires automatically after direct fails
  let rejectDirect
  const f2 = fixture(({ proxy }) => {
    if (!proxy) return new Promise((_res, rej) => { rejectDirect = rej })
    return new Response(listing())
  })
  f2.snapshot.status.state = 'STOPPED'
  const directPending = f2.app.check({ silent: true, trigger: 'startup' })
  await flush()
  f2.snapshot.status.state = 'RUNNING'
  f2.app.check({ silent: true, trigger: 'proxy_connected', canAutoCheck: () => true })
  assert.equal(f2.requests.length, 1)
  rejectDirect(new Error('direct timeout'))
  await directPending
  await flush()
  await flush()
  assert.equal(f2.requests.length, 2)
  assert.equal(f2.requests[1].proxy, true)
  assert.equal(f2.app.getState().hasUpdate, true)

  // 3) Disabling autoCheck cancels the queued proxy follow-up
  let rejectDirect3
  let canAuto3 = true
  const f3 = fixture(({ proxy }) => {
    if (!proxy) return new Promise((_res, rej) => { rejectDirect3 = rej })
    return new Response(listing())
  })
  f3.snapshot.status.state = 'STOPPED'
  const p3 = f3.app.check({ silent: true, trigger: 'startup' })
  await flush()
  f3.snapshot.status.state = 'RUNNING'
  f3.app.check({ silent: true, trigger: 'proxy_connected', canAutoCheck: () => canAuto3 })
  canAuto3 = false
  f3.app.clearPendingAutoRetries()
  rejectDirect3(new Error('direct timeout'))
  await p3
  await flush()
  assert.equal(f3.requests.length, 1)
})

test('stale static feed verifies with GitHub API and never drops READY package on verification failure', async () => {
  const EXPECTED_FEED_URL = 'https://hacrubin.github.io/HacBox/updates/latest.json'
  const staleFeed = JSON.stringify({
    schemaVersion: 1,
    desktop: {
      'win32-x64': {
        tag: 'v1.0.0',
        version: '1.0.0',
        assets: {
          'win32-x64-zip': {
            name: 'HacBox-v1.0.0-win-x64.zip',
            downloadUrl: 'https://github.com/hacrubin/HacBox/releases/download/v1.0.0/HacBox-v1.0.0-win-x64.zip',
            sha256: hash
          }
        }
      }
    }
  })

  let phaseMode = 'initial-api'
  const f = fixture(
    ({ url }) => {
      if (phaseMode === 'initial-api') {
        if (url === EXPECTED_FEED_URL) return new Response('missing', { status: 404 })
        return new Response(listing())
      }
      if (phaseMode === 'stale-api-down') {
        if (url === EXPECTED_FEED_URL) return new Response(staleFeed)
        return new Response('unavailable', { status: 503 })
      }
      if (url === EXPECTED_FEED_URL) return new Response(staleFeed)
      return new Response(listing([zip], 'sha256:' + hash, 'v1.0.0'))
    },
    'win32',
    'x64',
    { useDefaultFeed: true }
  )

  await f.app.check()
  const initialCheckedAt = f.app.getState().checkedAtMs
  f.app.setState({ phase: 'READY', readyFilePath: 'ready.zip', targetVersion: '1.2.3', sha256Verified: true })

  // Stale feed + GitHub API unavailable -> must keep READY 1.2.3 and not advance checkedAtMs cooldown.
  f.advanceClock(13 * 60 * 60 * 1000)
  phaseMode = 'stale-api-down'
  const silentRes = await f.app.check({ silent: true, trigger: 'foreground' })
  assert.equal(silentRes.phase, 'READY')
  assert.equal(silentRes.hasUpdate, true)
  assert.equal(silentRes.release.latestVersion, '1.2.3')
  assert.equal(silentRes.checkedAtMs, initialCheckedAt)

  // Genuine rollback confirmed by authoritative GitHub Releases API is accepted.
  phaseMode = 'confirmed-rollback'
  const rollbackRes = await f.app.check()
  assert.equal(rollbackRes.hasUpdate, false)
  assert.equal(rollbackRes.release.latestVersion, '1.0.0')
})

test('proxy_connected aborts without direct request if disconnected, and download preempts silent check', async () => {
  // 1) proxy_connected must not send a direct request when core switches to DIRECT before launch.
  const f1 = fixture(() => new Response(listing()))
  f1.snapshot.settings.outboundMode = 'DIRECT'
  await f1.app.check({ silent: true, trigger: 'proxy_connected' })
  assert.equal(f1.requests.length, 0)
  // Retry slot must still be available once proxy returns.
  f1.snapshot.settings.outboundMode = 'RULE'
  await f1.app.check({ silent: true, trigger: 'proxy_connected' })
  assert.equal(f1.requests.length, 1)
  assert.equal(f1.requests[0].proxy, true)

  // 2) Manual download during an in-flight silent check preempts the check and starts downloading immediately.
  let holdCheck = false
  let abortedSilent = false
  let dlRequests = 0
  const f2 = fixture(({ url, signal }) => {
    if (url.includes(zip)) {
      dlRequests++
      return new Response(mockPackageBytes, { status: 200 })
    }
    if (holdCheck) {
      return new Promise((_res, rej) => {
        signal.addEventListener('abort', () => {
          abortedSilent = true
          rej(signal.reason || new Error('aborted'))
        })
      })
    }
    return new Response(listing())
  })
  await f2.app.check()
  assert.equal(f2.app.getState().hasUpdate, true)
  f2.advanceClock(13 * 60 * 60 * 1000)
  holdCheck = true
  const silentCheck = f2.app.check({ silent: true, trigger: 'foreground' })
  await flush()
  f2.app.fetchWithFallback = async () => {
    dlRequests++
    return { res: new Response(mockPackageBytes, { status: 200 }), viaProxy: true }
  }
  const dlPromise = f2.app.download()
  await flush()
  assert.equal(abortedSilent, true)
  assert.equal(dlRequests > 0 || f2.app.getState().phase === 'READY' || f2.app.getState().phase === 'DOWNLOADING', true)
  await silentCheck.catch(() => undefined)
  await dlPromise.catch(() => undefined)

  // 3) Prerelease-only repository & .zip.sha256 sidecar must never be advertised as a stable update.
  const f3 = fixture(() =>
    new Response(
      JSON.stringify([
        {
          tag_name: 'v1.5.0-beta.1',
          prerelease: true,
          assets: [{ name: 'HacBox-v1.5.0-beta.1-win-x64.zip', browser_download_url: 'https://example.org/beta.zip', digest: 'sha256:' + hash }]
        },
        {
          tag_name: 'v1.4.0',
          prerelease: false,
          assets: [{ name: 'HacBox-v1.4.0-win-x64.zip.sha256', browser_download_url: 'https://example.org/win.zip.sha256', digest: 'sha256:' + hash }]
        }
      ])
    )
  )
  const r3 = await f3.app.check()
  assert.equal(r3.hasUpdate, false)
})
