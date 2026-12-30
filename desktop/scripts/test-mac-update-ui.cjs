// Offline renderer tests. Actual App, update page and store with an in-memory preload.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const vm = require('node:vm')
const ts = require('typescript')
const React = require('react')
const { renderToStaticMarkup } = require('react-dom/server')

const compiled = new Map()
const release = {
  latestVersion: '1.1.0', latestTag: 'v1.1.0', installerAsset: { size: 4096 },
  releaseNotes: '## 本次更新\n- **修复**'
}
const verified = { phase: 'READY', sha256Verified: true, targetVersion: release.latestVersion }
function fixture(edition = 'release') {
  const buttons = new Map(), calls = []
  const api = {
    updateCheck: async () => { calls.push('check'); return { ...get().updateState, release, hasUpdate: true } },
    updateDownload: async () => { calls.push('download'); return { ...get().updateState, phase: 'DOWNLOADING' } },
    updateCancel: async () => { calls.push('cancel'); return { ...get().updateState, phase: 'IDLE' } },
    updateInstallAndRestart: async () => { calls.push('install') },
    updateOpenRelease: async () => { calls.push('external') }
  }
  let prompt
  const frame = ({ children }) => children
  const ignored = new Proxy({}, { get: () => () => null })
  const modules = {
    react: React, 'react/jsx-runtime': require('react/jsx-runtime'), zustand: require('zustand'),
    '@/utils/identity': { isMacDesktop: true, macEdition: edition, isMacLab: edition === 'lab', appName: 'Barium' },
    '@/prism/PrismLayout': { PrismPageShell: frame, PrismViewportProvider: frame, usePrismViewport: () => ({}) },
    '@/prism/PrismKit': {
      PrismPillButton(props) { buttons.set(props.children, props); return props.children },
      PrismToastHost: () => null, PrismSegmentedControl: () => null
    },
    '@/components/StartupUpdateDialog': { StartupUpdateDialog(props) { prompt = props; return null } }
  }
  function load(file) {
    if (!compiled.has(file)) {
      const source = fs.readFileSync(path.join(__dirname, '../src/renderer/src', file), 'utf8')
      compiled.set(file, new vm.Script(ts.transpile(source, {
        module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true
      }, file), { filename: file }))
    }
    const exports = {}
    compiled.get(file).runInNewContext({
      exports, URL, require: id => id === '@shared/rpc-errors' ? require('./test-support/rpc-errors.cjs') : ['./probes', './session', './logFeed', './navigation', './egressCache', './egress', './appInventory', './updates'].includes(id) ? load('store/' + id.slice(2) + '.ts') : modules[id] || ignored, setTimeout: () => 0,
      window: { hacbox: api, matchMedia: () => ({ matches: false }) }
    })
    return exports
  }
  modules['@shared/types'] = load('../../shared/types.ts')
  modules['@/i18n/locale'] = load('i18n/locale.ts')
  for (const name of ['utils/macAccess', 'utils/format', 'i18n/strings', 'theme/palettes']) {
    modules['@/' + name] = load(name + '.ts')
  }
  const { getState: get, setState: set } = load('store/useAppStore.ts').useAppStore
  modules['@/store/useAppStore'] = { useAppStore: select => select(get()) }
  modules['@/components/ReleaseNotesMarkdown'] = load('components/ReleaseNotesMarkdown.tsx')
  const { UpdatePage } = load('pages/UpdatePage.tsx')
  const App = load('App.tsx').default
  set({ ready: true, status: { state: 'STOPPED' }, settings: { language: 'ZH_CN' },
    updateState: { currentVersion: '1.0.4', hasUpdate: true, release, phase: 'IDLE', macAutomatic: true } })
  const update = patch => set({ updateState: { ...get().updateState, ...patch } })
  const render = component => renderToStaticMarkup(React.createElement(component))
  return {
    get, set, calls, buttons, api, update,
    page(patch = {}) { buttons.clear(); update(patch); return render(UpdatePage) },
    startup() { render(App); return prompt }
  }
}

test('the startup action opens Updates and downloads once without a browser or installation', async () => {
  const f = fixture()
  const dialog = f.startup()
  assert.equal(dialog.open, true)
  assert.equal(dialog.actionLabel, '下载更新')
  dialog.onUpdateNow()
  assert.equal(f.get().subPage, 'updates')
  assert.equal(f.get().updateTab, 'app')
  await new Promise(setImmediate)
  assert.deepEqual(f.calls, ['download'])
  assert.match(f.page({ downloadedBytes: 1024, speedBytesPerSec: 2048 }), /25%.*2.00 KB\/s/)
  assert.deepEqual([...f.buttons.keys()], ['取消下载'])
  f.buttons.get('取消下载').onClick()
  await new Promise(setImmediate)
  assert.deepEqual(f.calls, ['download', 'cancel'])
  assert.match(f.page(), /下载更新/)
})

test('manual checks, formatted release notes and actionable errors remain available with automatic checks off', async () => {
  const f = fixture()
  f.page({ macAutomatic: false, hasUpdate: false, release: null })
  f.buttons.get('检查更新').onClick()
  await new Promise(setImmediate)
  assert.deepEqual(f.calls, ['check'])
  assert.equal(f.startup().open, false)
  assert.match(f.page(), /发现新版本.*下载更新/)
  const html = f.page({ hasUpdate: false, currentVersion: release.latestVersion })
  assert.match(html, /已是最新版本.*<h2[^>]*>本次更新<\/h2>.*<strong[^>]*>修复/)
  assert.doesNotMatch(html, /##|\*\*|下载更新/)
  assert.match(f.page({ release: { ...release, releaseNotes: '' } }), /此版本暂无更新日志/)
  assert.match(f.page({ hasUpdate: true, release: { ...release, installerAsset: null } }), /尚无适用于这台 Mac/)
  assert.deepEqual([...f.buttons.keys()], ['检查更新'])
  assert.match(f.page({ release, phase: 'FAILED', error: 'mac_update_unavailable' }), /无法检查更新/)
  assert.deepEqual([...f.buttons.keys()], ['检查更新'])
  for (const error of ['mac_update_invalid', 'mac_update_download_failed']) {
    assert.match(f.page({ error }), /重新下载/)
  }
  assert.doesNotMatch(f.page({ error: 'private diagnostics' }), /private diagnostics/)
})

test('a missing installer opens details only, and no automatic download occurs on startup', () => {
  const f = fixture()
  f.set({ settings: { language: 'ZH_TW' } })
  f.update({ release: { ...release, installerAsset: null } })
  const dialog = f.startup()
  assert.equal(dialog.actionLabel, '查看更新')
  dialog.onUpdateNow()
  assert.match(f.page(), /尚無適用於這台 Mac/)
  assert.deepEqual(f.calls, [])
})

test('installation requires the verified target and an idle Barium session, including after retries', async () => {
  const f = fixture()
  for (const patch of [{ phase: 'VERIFYING' }, { ...verified, sha256Verified: false }, { ...verified, targetVersion: '1.0.9' }]) {
    assert.doesNotMatch(f.page(patch), /安装并重启/)
    await f.get().installAndRestartDesktopUpdate()
  }
  f.update(verified)
  for (const status of [{ state: 'RUNNING' }, { state: 'STOPPING' }, { state: 'STOPPED', proxyRecoveryPending: true }]) {
    f.set({ status })
    assert.match(f.page(), /请先断开 Barium/)
    assert.equal(f.buttons.get('安装并重启').disabled, true)
    await f.get().installAndRestartDesktopUpdate()
  }
  assert.deepEqual(f.calls, [])
  f.set({ status: { state: 'STOPPED' }, settings: { language: 'EN', themeMode: 'DARK' } })
  assert.match(f.page({ error: 'mac_update_location' }), /Applications\/Barium.app/)
  f.buttons.get('Install and Restart').onClick()
  assert.deepEqual(f.calls, ['install'])
})

test('a stale download completion cannot undo a cancellation', async () => {
  const f = fixture()
  let finish
  f.api.updateDownload = () => new Promise(resolve => { finish = resolve })
  const pending = f.get().downloadDesktopUpdate()
  f.update({ phase: 'DOWNLOADING' })
  await f.get().cancelDesktopUpdate()
  finish({ ...f.get().updateState, ...verified })
  await pending
  assert.equal(f.get().updateState.phase, 'IDLE')
})

test('Lab and unconfigured builds reject even stale release controls', async () => {
  for (const edition of ['lab', 'unavailable']) {
    const f = fixture(edition)
    assert.equal(f.startup().open, false)
    assert.doesNotMatch(f.page(), /下载更新|检查更新|发布页|本次更新/)
    await f.get().checkDesktopUpdate()
    await f.get().downloadDesktopUpdate()
    f.update(verified)
    await f.get().installAndRestartDesktopUpdate()
    await f.get().cancelDesktopUpdate()
    assert.deepEqual(f.calls, [])
  }
})
