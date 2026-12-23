// Entirely offline: fake GitHub responses, temporary files and a stub installer.
const { test } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const vm = require('node:vm')
const ts = require('typescript')
const { createHash } = require('node:crypto')

const compile = file => new vm.Script(ts.transpile(fs.readFileSync(path.join(__dirname, '../src/main', file), 'utf8'), {
  module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022
}))
const program = compile('mac-updates.ts')
const downloader = compile('mac-update-download.ts')
const repo = { owner: 'example', repo: 'Barium' }
const image = Buffer.from('temporary offline package')
const asset = {
  name: 'Barium-v1.1.0-macos-arm64.dmg', id: 42, size: image.length, state: 'uploaded',
  digest: 'sha256:' + createHash('sha256').update(image).digest('hex'),
  browser_download_url: 'https://github.com/example/Barium/releases/download/v1.1.0/Barium-v1.1.0-macos-arm64.dmg'
}
const cdn = 'https://release-assets.githubusercontent.com/github-production-release-asset/123/fake?signature=example'
const release = (tag = 'v1.1.0', fields = {}) => ({
  tag_name: tag, draft: false, prerelease: false, body: '  Notes  ',
  html_url: 'https://github.com/example/Barium/releases/tag/' + tag, ...fields
})

function fixture(t, source = repo, arch = 'arm64') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'release-check-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  let now = 1_000_000
  const timers = new Map()
  const calls = [], events = [], downloads = [], installs = []
  const f = {
    dir, calls, events, downloads, installs, timers,
    file: path.join(dir, 'release-check.json'),
    advance(ms) { now += ms },
    timeout(delay = 12_000) { [...timers].find(([, ms]) => ms === delay)[0]() },
    reply: () => Response.json(release()),
    redirects: [cdn],
    package: () => new Response(image),
    install: async () => {}
  }
  const modules = {
    '../shared/release-source.json': source,
    'node:fs': fs, 'node:fs/promises': fs.promises, 'node:path': path, 'node:crypto': require('node:crypto'),
    electron: {
      session: {
        fromPartition(name, { cache }) {
          assert.equal(cache, false)
          if (name === 'barium-release-packages') {
            let before
            return {
              webRequest: { onBeforeRequest(handler) { before = handler } },
              fetch(url, options) {
                downloads.push({ url, options })
                for (const target of [url, ...f.redirects]) {
                  let blocked
                  before({ method: options.method, url: target }, response => { blocked = response.cancel })
                  if (blocked !== false) throw new Error('rejected redirect')
                }
                return f.package(options.signal)
              }
            }
          }
          assert.equal(name, 'barium-release-checks')
          return {
            fetch(url, options) {
              calls.push({ url, options })
              return f.reply(options.signal)
            }
          }
        }
      }
    }
  }
  const run = (script, exports = {}) => {
    script.runInNewContext({
      exports, require(name) { assert(name in modules); return modules[name] },
      Buffer, AbortController, URL, process: { arch }, Date: { now: () => now },
      setTimeout(fn, delay) { const timer = () => fn(); timers.set(timer, delay); return timer },
      clearTimeout(timer) { timers.delete(timer) }
    })
    return exports
  }
  modules['./mac-update-download'] = run(downloader)
  const { MacReleaseChecker } = run(program)
  f.create = () => new MacReleaseChecker(dir, '1.0.0', state => events.push(state), (...args) => {
    installs.push(args)
    return f.install(...args)
  })
  f.client = f.create()
  return f
}

test('checking the configured public release never downloads a package or sends credentials', async t => {
  const f = fixture(t)
  assert.equal(f.client.getState().macAutomatic, true)
  const st = await f.client.check({ silent: true })
  assert.equal(st.hasUpdate, true)
  assert.equal(st.release.latestTag, 'v1.1.0')
  assert.equal(st.release.htmlUrl, 'https://github.com/example/Barium/releases/tag/v1.1.0')
  assert.equal(st.release.releaseNotes, 'Notes')
  assert.equal(st.release.updateAsset, null)
  assert.equal(st.release.installerAsset, null)
  assert.equal(st.readyFilePath, '')
  assert.equal(st.currentVersion, '1.0.0')
  assert.equal(f.calls.length, 1)
  assert.equal(f.calls[0].url, 'https://api.github.com/repos/example/Barium/releases/latest')
  const options = f.calls[0].options
  assert.equal(options.method, 'GET')
  assert.equal(options.credentials, 'omit')
  assert.equal(options.redirect, 'error')
  assert.equal(options.cache, 'no-store')
  assert.deepEqual(Object.keys(options.headers).sort(), ['Accept', 'User-Agent'])
  assert.equal(options.body, undefined)
  assert.deepEqual(f.events.map(s => s.phase), ['CHECKING', 'IDLE'])
  assert.deepEqual(fs.readdirSync(f.dir), [])
})

test('missing, unsafe or upstream configuration stays offline, including manual requests', async t => {
  for (const source of [
    { ...repo, owner: '' }, { ...repo, owner: 'x/y' }, { ...repo, repo: '../repo' },
    { ...repo, repo: 'repo?query' }, { owner: 'hacrubin', repo: 'HacBox' }
  ]) {
    const f = fixture(t, source)
    assert.equal(f.client.getState().macAutomatic, undefined)
    assert.throws(() => f.client.setAutomatic(true))
    await f.client.check({ silent: true })
    await f.client.check()
    assert.equal(f.calls.length, 0)
  }
})

test('numeric stable versions only, no draft, prerelease, repository mismatch or arbitrary URL', async t => {
  const f = fixture(t)
  for (const tag of ['v1.0.0', 'v0.99.10', 'v1.0.1', 'v1.10.0', 'v2.0.0']) {
    f.reply = () => Response.json(release(tag))
    const state = await f.client.check()
    assert.equal(state.phase, 'IDLE')
    assert.equal(state.hasUpdate, ['v1.0.1','v1.10.0','v2.0.0'].includes(tag))
  }
  const clean = f.create()
  for (const r of [
    release('v2.0.0-beta.1'), release('v2.0.0.1'), release('v01.0.1'), release('1.0.2'),
    release('v2.0.0/other'), release('v2.0.0', { draft: true }), release('v2.0.0', { prerelease: true }),
    release('v2.0.0', { html_url: 'https://github.com/example/Other/releases/tag/v2.0.0' }),
    release('v2.0.0', { html_url: 'https://example.invalid/download' }), {}
  ]) {
    f.reply = () => Response.json(r)
    const st = await clean.check()
    assert.equal(st.phase, 'FAILED')
    assert.equal(st.hasUpdate, false)
    assert.equal(st.release, null)
  }
})

test('automatic preference is per-device and survives relaunch, manual checks work while off', async t => {
  const f = fixture(t)
  assert.throws(() => f.client.setAutomatic('true'))
  f.client.setAutomatic(false)
  assert.equal(fs.statSync(f.file).mode & 0o777, 0o600)
  const next = f.create()
  assert.equal(next.getState().macAutomatic, false)
  await next.check({ silent: true })
  assert.equal(f.calls.length, 0)
  assert.equal((await next.check()).hasUpdate, true)
  assert.equal(f.calls.length, 1)
  next.setAutomatic(true)
  assert.equal(f.create().getState().macAutomatic, true)
  fs.writeFileSync(f.file, 'bad')
  assert.equal(f.create().getState().macAutomatic, false)
  const other = path.join(f.dir, 'other')
  fs.renameSync(f.file, other)
  fs.symlinkSync(other, f.file)
  assert.equal(f.create().getState().macAutomatic, false)
  next.setAutomatic(false)
  assert.equal(fs.readFileSync(other, 'utf8'), 'bad')
})

test('concurrent triggers coalesce and successful checks are throttled, manual checks can retry', async t => {
  const f = fixture(t)
  const p = f.client.check({ silent: true })
  assert.equal(f.client.check(), p)
  await p
  f.advance(6 * 3600_000 - 1)
  await f.client.check({ silent: true })
  assert.equal(f.calls.length, 1)
  f.advance(1)
  await f.client.check({ silent: true })
  assert.equal(f.calls.length, 2)
  await f.client.check()
  assert.equal(f.calls.length, 3)
})

test('timeout, malformed and oversized metadata, and network errors cannot be mistaken for up-to-date', async t => {
  const f = fixture(t)
  f.reply = () => new Promise(() => {})
  const p = f.client.check({ silent: true })
  f.timeout()
  assert.equal((await p).phase, 'FAILED')
  assert.equal(f.calls[0].options.signal.aborted, true)
  f.advance(30 * 60_000 - 1)
  await f.client.check({ silent: true })
  assert.equal(f.calls.length, 1)
  f.reply = () => new Response('Not found', { status: 404 })
  f.advance(1)
  assert.equal((await f.client.check({ silent: true })).phase, 'FAILED')
  assert.equal(f.calls.length, 2)
  for (const cb of [
    () => new Response('{'), () => new Response('x'.repeat(512 * 1024 + 1)),
    () => Response.json(release(), { headers: { 'content-length': '530000' } }),
    () => { throw new Error('private connection details') }
  ]) {
    f.reply = cb
    const state = await f.client.check()
    assert.equal(state.phase, 'FAILED')
    assert.equal(state.error, 'mac_update_unavailable')
    assert.equal(state.checkedAtMs, 0)
  }
})

test('opting out or quitting cancels an in-flight operation and ignores late metadata', async t => {
  for (const action of ['optout', 'cancel']) {
    const f = fixture(t)
    let finish
    f.reply = () => new Promise(resolve => { finish = resolve })
    const p = f.client.check({ silent: true })
    if (action === 'optout') f.client.setAutomatic(false)
    else f.client.cancel()
    assert.equal(f.calls[0].options.signal.aborted, true)
    assert.equal((await p).phase, 'IDLE')
    finish(Response.json(release()))
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(f.client.getState().hasUpdate, false)
    assert.equal(f.events.some(state => state.hasUpdate), false)
  }
})

async function available(t) {
  const f = fixture(t)
  const body = '# Changes\n\n' + '- Long release notes\n'.repeat(300) + '~~~js\nconst example = true\n~~~'
  f.reply = () => Response.json(release(undefined, { assets: [asset], body }))
  const checked = await f.client.check()
  assert.equal(checked.release.releaseNotes, body)
  assert.equal(checked.release.installerAsset.sha256, asset.digest.slice(7))
  assert.equal(checked.release.installerAsset.name, asset.name)
  assert.equal(f.downloads.length, 0)
  return f
}

test('only a unique, uploaded, bounded DMG for this exact version, repository and CPU is eligible', async t => {
  const f = fixture(t)
  for (const bad of [
    { name: 'Barium-v1.1.0-macos-x64.dmg' }, { name: '../' + asset.name }, { name: 'Barium-Lab-' + asset.name },
    { browser_download_url: asset.browser_download_url + '?extra' }, { browser_download_url: 'https://example.org/x' },
    { browser_download_url: asset.browser_download_url.replace('example', 'other') },
    { state: 'new' }, { digest: null }, { digest: 'sha256:1234' }, { digest: 'md5:' + asset.digest.slice(7) },
    { size: 0 }, { size: 513 * 1024 * 1024 }, { size: 1.1 }, { id: '123' }, { id: -1 }
  ]) {
    f.reply = () => Response.json(release(undefined, { assets: [{ ...asset, ...bad }] }))
    assert.equal((await f.client.check()).release.installerAsset, null)
    assert.equal((await f.client.download()).error, 'mac_update_no_asset')
  }
  f.reply = () => Response.json(release(undefined, { assets: [asset, asset] }))
  assert.equal((await f.client.check()).release.installerAsset, null)
  assert.equal(f.downloads.length, 0)
  const other = fixture(t, repo, 'x64')
  other.reply = () => Response.json(release(undefined, { assets: [asset] }))
  assert.equal((await other.client.check()).release.installerAsset, null)
})

test('checks, download, verification and explicit install are serialized and clean up on success', async t => {
  const f = await available(t)
  const c = f.client
  f.package = () => new Response(new ReadableStream({
    pull (controller) {
      if (this.sent) return controller.close()
      this.sent = true
      f.advance(1000)
      controller.enqueue(image.subarray(0, 5))
      controller.enqueue(image.subarray(5))
    }
  }, { highWaterMark: 0 }), { headers: { 'content-length': String(image.length) } })
  const p = c.download()
  assert.equal(c.download(), p)
  assert.equal(c.isPackageBusy(), true)
  assert.equal((await c.check()).phase, 'DOWNLOADING')
  const ready = await p
  assert.equal(ready.phase, 'READY')
  assert.equal(ready.sha256Verified, true)
  assert.equal(ready.targetVersion, '1.1.0')
  assert.equal(ready.downloadedBytes, image.length)
  assert.equal(ready.totalBytes, image.length)
  assert.equal(ready.readyFilePath, '')
  assert.ok(f.events.some(s => s.phase === 'DOWNLOADING' && s.speedBytesPerSec > 0))
  assert.equal(f.installs.length, 0)
  assert.equal(f.downloads.length, 1)
  assert.equal(f.downloads[0].url, asset.browser_download_url)
  assert.equal(f.downloads[0].options.credentials, 'omit')
  assert.equal(f.downloads[0].options.cache, 'no-store')
  assert.equal((await c.check()).phase, 'READY')
  assert.equal(f.calls.length, 1)
  assert.equal(c.setAutomatic(false).phase, 'READY')
  f.install = async (file, info, version) => {
    assert.equal(version, '1.1.0')
    assert.equal(info.assetId, '42')
    assert.equal(path.basename(file), asset.name)
    assert.equal(fs.statSync(file).mode & 0o777, 0o600)
    assert.equal(fs.statSync(path.dirname(file)).mode & 0o077, 0)
    assert.deepEqual(fs.readFileSync(file), image)
    assert.equal(c.cancel().phase, 'INSTALLING')
  }
  const installing = c.installAndRestart()
  assert.equal(c.installAndRestart(), installing)
  assert.equal((await installing).phase, 'INSTALLING')
  assert.equal(f.installs.length, 1)
  assert.deepEqual(fs.readdirSync(f.dir), ['release-check.json'])
  assert.equal(f.timers.size, 0)
})

test('storage redirects are gated before the request including intermediate hops', async t => {
  const f = await available(t)
  let fetched = 0
  f.package = () => { fetched++; return new Response(image) }
  for (const redirects of [
    [cdn.replace('https:', 'http:')], [cdn.replace('.com/', '.com.example.org/')],
    [cdn.replace('https://', 'https://user@')], [cdn.replace('.com/', '.com:444/')],
    [cdn.replace('github-production-release-asset', 'other')], [cdn, 'https://127.0.0.1/', cdn],
    [cdn, cdn, cdn, cdn]
  ]) {
    f.redirects = redirects
    assert.equal((await f.client.download()).error, 'mac_update_download_failed')
    assert.deepEqual(fs.readdirSync(f.dir), [])
  }
  assert.equal(fetched, 0)
  f.redirects = [cdn]
  assert.equal((await f.client.download()).phase, 'READY')
  assert.equal(fetched, 1)
  f.client.shutdown()
  assert.deepEqual(fs.readdirSync(f.dir), [])
})

test('bad size, status, digest, truncation and network failures never produce an installable image', async t => {
  const f = await available(t)
  for (const reply of [
    () => new Response(image, { status: 206 }),
    () => new Response(image, { headers: { 'content-length': '999' } }),
    () => new Response(image.subarray(2)), () => new Response(Buffer.concat([image, image])),
    () => new Response(Buffer.alloc(image.length)), () => { throw new Error('secret error') }
  ]) {
    f.package = reply
    const failed = await f.client.download()
    assert.equal(failed.phase, 'FAILED')
    assert.ok(['mac_update_invalid', 'mac_update_download_failed'].includes(failed.error))
    assert.equal(failed.sha256Verified, false)
    assert.equal(f.client.isPackageBusy(), false)
    await f.client.installAndRestart()
    assert.deepEqual(fs.readdirSync(f.dir), [])
    assert.equal(f.installs.length, 0)
  }
  f.package = () => new Response(image)
  assert.equal((await f.client.download()).phase, 'READY')
  assert.equal(f.client.cancel().phase, 'IDLE')
  assert.deepEqual(fs.readdirSync(f.dir), [])
})

test('aborting a stalled stream by cancel, shutdown or either deadline leaves no partial package', async t => {
  for (const reason of ['cancel', 'shutdown', 45_000, 20 * 60_000]) {
    const f = await available(t)
    f.package = () => new Response(new ReadableStream({ start(c) { c.enqueue(image.subarray(0, 5)) } }))
    const p = f.client.download()
    await new Promise(resolve => setImmediate(resolve))
    if (typeof reason === 'number') f.timeout(reason)
    else f.client[reason]()
    assert.equal((await p).phase, typeof reason === 'number' ? 'FAILED' : 'IDLE')
    assert.equal(f.downloads[0].options.signal.aborted, true)
    assert.equal(f.timers.size, 0)
    assert.deepEqual(fs.readdirSync(f.dir), [])
  }
})

test('expired metadata and late responses cannot start or replace a newer download', async t => {
  const f = await available(t)
  let finish
  f.package = () => new Promise(resolve => { finish = resolve })
  const stale = f.client.download()
  await new Promise(resolve => setImmediate(resolve))
  f.timeout(45_000)
  assert.equal((await stale).error, 'mac_update_download_failed')
  f.package = () => new Response(image)
  const retry = f.client.download()
  finish(new Response(image))
  assert.equal((await retry).phase, 'READY')
  assert.equal(fs.readdirSync(f.dir).length, 1)
  f.client.cancel()
  f.reply = () => new Response('Not found', { status: 404 })
  assert.equal((await f.client.check()).error, 'mac_update_unavailable')
  await f.client.download()
  assert.equal(f.downloads.length, 2)
  assert.deepEqual(fs.readdirSync(f.dir), [])
})

test('installer refuses tampering, replacement with symlink and missing file', async t => {
  const f = await available(t)
  for (const action of ['corrupt', 'symlink', 'remove']) {
    assert.equal((await f.client.download()).phase, 'READY')
    const file = path.join(f.dir, fs.readdirSync(f.dir)[0], asset.name)
    if (action === 'corrupt') fs.writeFileSync(file, Buffer.alloc(image.length))
    else {
      fs.unlinkSync(file)
      if (action === 'symlink') fs.symlinkSync(__filename, file)
    }
    assert.equal((await f.client.installAndRestart()).error, 'mac_update_invalid')
    assert.equal(f.installs.length, 0)
    assert.deepEqual(fs.readdirSync(f.dir), [])
  }
})

test('busy, cancelled and recoverable install failures keep the verified file and redact internal errors', async t => {
  const f = await available(t)
  await f.client.download()
  for (const [reason, expected] of [
    ['mac_update_busy', 'mac_update_busy'], ['mac_update_location', 'mac_update_location'],
    ['mac_update_cancelled', null], ['/path/to/private data', 'mac_update_install_failed']
  ]) {
    f.install = async () => { throw new Error(reason) }
    const state = await f.client.installAndRestart()
    assert.equal(state.phase, 'READY')
    assert.equal(state.error, expected)
    assert.equal(state.sha256Verified, true)
    assert.equal(f.downloads.length, 1)
  }
  f.install = async () => { throw new Error('mac_update_invalid') }
  assert.equal((await f.client.installAndRestart()).error, 'mac_update_invalid')
  assert.deepEqual(fs.readdirSync(f.dir), [])
})
