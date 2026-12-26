import { macFallbackVersion } from '@/utils/identity'
import type { useAppStore } from '@/store/useAppStore'
import type { StateSnapshot } from '@shared/types'

async function until(condition: () => boolean, timeout = 8000) {
  const start = performance.now()
  while (!condition()) {
    if (performance.now() - start > timeout) throw new Error('timeout')
    await new Promise(resolve => setTimeout(resolve, 35))
  }
  await new Promise<void>(ok => requestAnimationFrame(() => requestAnimationFrame(() => ok())))
}

// The smoke host disables the updater. Supply local renderer state only,
// without an update source, a live session or a change to persisted settings.
async function checkUpdateIcon(store: typeof useAppStore) {
  const { updateState, updateTab, meta, subPage } = store.getState()
  const wrapper = '.radium-update-hero .radium-icon-wrapper'
  const artwork = () => document.querySelector<HTMLImageElement>(wrapper + ' .radium-artwork')
  const motion = !matchMedia('(prefers-reduced-motion: reduce)').matches
  function animated(selector: string) {
    const el = document.querySelector(wrapper + ' ' + selector)
    if (!el) throw new Error('missing ' + selector)
    const style = getComputedStyle(el)
    if (motion ? style.animationDuration !== '3s' || style.animationIterationCount !== 'infinite'
      : style.animationName !== 'none') throw new Error('unexpected motion for ' + selector)
    return el
  }
  try {
    store.setState({ subPage: 'updates', updateTab: 'app', updateState: {
      phase: 'IDLE', macAutomatic: false, currentVersion: meta?.appVersion ?? '', checkedAtMs: 0,
      hasUpdate: false, release: null, downloadedBytes: 0, totalBytes: 0, speedBytesPerSec: 0,
      readyFilePath: '', targetVersion: '', error: null
    } })
    await until(() => artwork()?.naturalWidth === 512 && (artwork()?.width ?? 0) > 0)
    if (meta?.appVersion === macFallbackVersion) {
      const notes = document.querySelector('.radium-notes-version')
      if (notes?.textContent !== 'v' + meta.appVersion || !notes.closest('section')?.querySelector('li')) {
        throw new Error('missing bundled release notes or unexpected version')
      }
    }
    const clip = getComputedStyle(artwork()!).clipPath
    if (!clip.startsWith('inset(10%') || !clip.includes('round')) throw new Error('square icon margin')
    if (document.querySelector(wrapper + ' :is(.radium-status-dot, .radium-orbit)')) {
      throw new Error('unexpected status dot or orbit')
    }
    const halo = animated('.radium-halo')
    const logo = animated('.radium-logo')
    const wave = animated('.radium-wave')
    // Check actual WebKit frames with the proxy stopped, not just a CSS declaration.
    if (motion) {
      const ink = getComputedStyle(wave.parentElement!)
      const mask = ink.getPropertyValue('-webkit-mask-image') || ink.maskImage
      if (!mask.includes('radium-r-mask')) throw new Error('missing R mask')
      const image = new Image()
      image.src = mask.slice(4, -1).replace(/^["']|["']$/g, '')
      await until(() => image.naturalWidth === 512 && wave.getBoundingClientRect().height > 0)
      const opacity = () => Number(getComputedStyle(halo).opacity)
      const width = logo.parentElement!.getBoundingClientRect().width
      const scale = () => logo.getBoundingClientRect().width / width
      const offset = () => new DOMMatrixReadOnly(getComputedStyle(wave).transform)
      // The light crosses the letter diagonally during the bright plateau.
      await until(() => opacity() < .2 && scale() < .98)
      await until(() => opacity() > .7 && scale() > 1.05 && offset().e < -5 && offset().f < -3)
      await until(() => opacity() > .7 && scale() > 1.05 && offset().e > 5 && offset().f > 3)
      await until(() => opacity() < .05 && Math.abs(scale() - 1) < .01)
    } else if (halo.getBoundingClientRect().width || wave.getBoundingClientRect().width) {
      throw new Error('decorative lights visible with reduced motion')
    }
  } finally {
    store.setState({ subPage, updateState, updateTab })
  }
}

// Activated only by the native smoke-test mode, with a disposable synthetic store.
export async function smoke(store: typeof useAppStore, route: (item: string) => void, network: boolean,
  stage: (value: string) => void) {
  const api = window.hacbox
  // The WebView imports the App chunk lazily. Its first commit and the
  // initial state snapshot can take longer than an ordinary page change.
  await until(() => {
    const state = store.getState()
    stage(state.coreDisconnected ? 'offline' : state.ready ? 'seed' :
      document.querySelector('[data-page]') ? 'bootstrap' : 'mount')
    return state.ready && state.profiles.length === 3
  }, 30000)
  stage('snapshot')
  const first = await api.rpc<StateSnapshot>('state/get')
  if (!first.serverInstanceId || first.status.state !== 'STOPPED') throw new Error('unexpected state')
  for (const page of ['profiles', 'proxies', 'routing', 'logs', 'traffic_stats', 'developer_tools',
    'cloud_sync', 'settings', 'dashboard']) {
    stage(page)
    route(page)
    await until(() => {
      const node = document.querySelector('[data-page="' + page + '"]')
      const bounds = node?.getBoundingClientRect()
      return !!node?.textContent?.trim() && !!bounds && bounds.width > 200 && bounds.height > 100
    })
    await window.__TAURI__.core.invoke('test_step', { page })
  }
  stage('icon')
  if (network) await checkUpdateIcon(store)
  stage('sync')
  // A synthetic mutation must reach the actual renderer through stateSync,
  // independently of the return value of the RPC.
  const saved = await api.rpc<{ profile: { id: number } }>('profile/save', {
    name: 'Smoke HTTP', groupId: 1, protocol: 'HTTP',
    config: { protocol: 'HTTP', server: '192.0.2.42', serverPort: 8080 }
  })
  await until(() => store.getState().profiles.some(p => p.id === saved.profile.id))
  await api.rpc('profile/delete', { profileId: saved.profile.id })
  await until(() => store.getState().profiles.length === 3)
  stage('theme')
  for (const themeMode of ['LIGHT', 'DARK', 'SYSTEM'] as const) {
    const result = await store.getState().updateSettings({ themeMode }, false)
    if (!result.ok) throw new Error('theme update failed')
    const dark = themeMode === 'DARK' || (themeMode === 'SYSTEM' && matchMedia('(prefers-color-scheme: dark)').matches)
    await until(() => document.documentElement.dataset.theme === (dark ? 'dark' : 'light'))
  }
  stage('rpc')
  await api.rpc('logs/setStream', { enabled: true })
  await api.rpc('logs/recent')
  await api.rpc('policy/list')
  await api.rpc('traffic/stats', { range: 'day' })
  await api.rpc('urltest/cancel')
  const state = await api.rpc<StateSnapshot>('profile/select', { profileId: 1 })
  if (state.serverInstanceId !== first.serverInstanceId || state.status.state !== 'STOPPED') throw new Error('instance')
  await window.__TAURI__.core.invoke('finish_test', { success: true })
}
