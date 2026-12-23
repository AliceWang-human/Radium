import type { useAppStore } from '@/store/useAppStore'
import type { StateSnapshot } from '@shared/types'

async function until(condition: () => boolean) {
  const start = performance.now()
  while (!condition()) {
    if (performance.now() - start > 8000) throw new Error('timeout')
    await new Promise(resolve => setTimeout(resolve, 35))
  }
  await new Promise<void>(ok => requestAnimationFrame(() => requestAnimationFrame(() => ok())))
}

// Activated only by the native smoke-test mode, with a disposable synthetic store.
export async function smoke(store: typeof useAppStore, route: (item: string) => void) {
  const api = window.hacbox
  await until(() => store.getState().ready && store.getState().profiles.length === 3)
  const first = await api.rpc<StateSnapshot>('state/get')
  if (!first.serverInstanceId || first.status.state !== 'STOPPED') throw new Error('unexpected state')
  for (const page of ['profiles', 'proxies', 'routing', 'logs', 'traffic_stats', 'developer_tools',
    'cloud_sync', 'settings', 'dashboard']) {
    route(page)
    await until(() => {
      const node = document.querySelector('[data-page="' + page + '"]')
      const bounds = node?.getBoundingClientRect()
      return !!node?.textContent?.trim() && !!bounds && bounds.width > 200 && bounds.height > 100
    })
    await window.__TAURI__.core.invoke('test_step', { page })
  }
  // A synthetic mutation must reach the actual renderer through stateSync,
  // independently of the return value of the RPC.
  const saved = await api.rpc<{ profile: { id: number } }>('profile/save', {
    name: 'Smoke HTTP', groupId: 1, protocol: 'HTTP',
    config: { protocol: 'HTTP', server: '192.0.2.42', serverPort: 8080 }
  })
  await until(() => store.getState().profiles.some(p => p.id === saved.profile.id))
  await api.rpc('profile/delete', { profileId: saved.profile.id })
  await until(() => store.getState().profiles.length === 3)
  for (const themeMode of ['LIGHT', 'DARK', 'SYSTEM'] as const) {
    const result = await store.getState().updateSettings({ themeMode }, false)
    if (!result.ok) throw new Error('theme update failed')
    const dark = themeMode === 'DARK' || (themeMode === 'SYSTEM' && matchMedia('(prefers-color-scheme: dark)').matches)
    await until(() => document.documentElement.dataset.theme === (dark ? 'dark' : 'light'))
  }
  await api.rpc('logs/setStream', { enabled: true })
  await api.rpc('logs/recent')
  await api.rpc('policy/list')
  await api.rpc('traffic/stats', { range: 'day' })
  await api.rpc('urltest/cancel')
  const state = await api.rpc<StateSnapshot>('profile/select', { profileId: 1 })
  if (state.serverInstanceId !== first.serverInstanceId || state.status.state !== 'STOPPED') throw new Error('instance')
  await window.__TAURI__.core.invoke('finish_test', { success: true })
}
