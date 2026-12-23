// Run on a trusted local release build. Usage: node scripts/test-mac-update-image.cjs <built DMG>
// Only the swap utility runs. No Electron app, network, live core or user profile.
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const { createHash } = require('node:crypto')
const fs = require('node:fs')
const { join, resolve, basename } = require('node:path')
const { Readable } = require('node:stream')
const vm = require('node:vm')
const ts = require('typescript')
const version = require('../package.json').version
const { owner, repo } = require('../src/shared/release-source.json')
const app = resolve(__dirname, '../dist/release/mac-arm64/Barium.app')
const dmg = resolve(process.argv[2])
const name = basename(dmg)
const tag = 'v' + version
assert.equal(name, 'Barium-' + tag + '-macos-arm64.dmg')
assert.equal(process.platform, 'darwin')
assert.notEqual(process.getuid(), 0)
execFileSync('/usr/bin/codesign', ['--verify', '--strict', '--deep', app])
const size = fs.statSync(dmg).size
const digest = 'sha256:' + createHash('sha256').update(fs.readFileSync(dmg)).digest('hex')
const url = 'https://github.com/' + owner + '/' + repo + '/releases/'
const root = fs.mkdtempSync('/private/tmp/barium-swap-test-')
const live = join(root, 'Barium.app')
const inode = () => fs.statSync(live, { bigint: true }).ino
const runtime = {
  platform: process.platform, arch: process.arch, argv: [], execPath: join(live, 'Contents/MacOS/Barium'),
  getuid: process.getuid, getSystemVersion: () => execFileSync('/usr/bin/sw_vers', ['-productVersion'], { encoding: 'utf8' }).trim()
}
let decision = 1, busy = false, failRestart = false, jobs = 0
const modules = {
  '../shared/mac-lab.json': require('../src/shared/mac-release.json'),
  '../shared/release-source.json': require('../src/shared/release-source.json'),
  electron: {
    dialog: { showMessageBox: async () => ({ response: decision }) },
    app: { isPackaged: true, getLocale: () => 'zh-CN', relaunch(opts) {
      assert.equal(opts.execPath, runtime.execPath)
      if (failRestart) throw new Error('relaunch error')
      runtime.argv = opts.args
    } },
    session: { fromPartition: (partition) => ({
      webRequest: { onBeforeRequest() {} },
      fetch: async () => partition === 'barium-release-packages'
        ? new Response(Readable.toWeb(fs.createReadStream(dmg)))
        : Response.json({ tag_name: tag, draft: false, prerelease: false, html_url: url + 'tag/' + tag,
          assets: [{ name, size, digest, id: 123, state: 'uploaded', browser_download_url: url + 'download/' + tag + '/' + name }] })
    }) }
  }
}
function load(module) {
  const file = join(__dirname, '../src/main', module + '.ts')
  const source = fs.readFileSync(file, 'utf8').replace("'/Applications/Barium.app'", JSON.stringify(live))
  assert(!source.includes('/Applications/Barium.app'))
  const exports = {}
  vm.runInNewContext(ts.transpile(source, {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022
  }), {
    process: runtime, exports, URL, Buffer, AbortController, setTimeout, clearTimeout,
    require: name => name.startsWith('node:') ? require(name) : modules[name]
  }, { filename: file })
  return exports
}
async function check() {
  execFileSync('/usr/bin/ditto', [app, live])
  const original = inode()
  modules['./mac-update-download'] = load('mac-update-download')
  const { installMacUpdate, finishMacUpdate } = load('mac-install')
  const { MacReleaseChecker } = load('mac-updates')
  const core = {
    assertMacUpdateIdle: async () => {},
    commitMacUpdate: async install => {
      jobs++
      if (busy) throw new Error('mac_update_busy')
      install()
    }
  }
  const checker = new MacReleaseChecker(root, '0.0.1', () => {}, (...args) =>
    installMacUpdate(core, ...args, () => false))
  assert.equal((await checker.check()).hasUpdate, true)
  assert.equal((await checker.download()).phase, 'READY')
  assert.equal((await checker.installAndRestart()).phase, 'READY')
  assert.equal(jobs, 0)
  assert.equal(inode(), original)
  decision = 0
  busy = true
  assert.equal((await checker.installAndRestart()).error, 'mac_update_busy')
  assert.equal(inode(), original)
  busy = false
  failRestart = true
  assert.equal((await checker.installAndRestart()).error, 'mac_update_install_failed')
  assert.equal(inode(), original)
  failRestart = false
  assert.equal((await checker.installAndRestart()).phase, 'INSTALLING')
  assert.equal(jobs, 3)
  assert.notEqual(inode(), original)
  assert(runtime.argv.includes('--after-update'))
  assert(fs.readdirSync(root).some(file => file.startsWith('.Barium-update-')))
  await finishMacUpdate()
  assert.deepEqual(fs.readdirSync(root), ['Barium.app'])
  execFileSync('/usr/bin/codesign', ['--verify', '--strict', '--deep', live])
  console.log(tag, size, 'bytes: download, verify, cancel, busy, swap, rollback, relaunch request, cleanup passed')
}
check().catch(error => { console.error(error); process.exitCode = 1 }).finally(() => {
  // Never descend into a disk image if a detach failed.
  if (fs.readdirSync(root).every(p => p === 'Barium.app' || p.startsWith('.Barium-update-'))) {
    fs.rmSync(root, { recursive: true })
  } else console.warn('Check test directory for retained downloads:', root)
})
