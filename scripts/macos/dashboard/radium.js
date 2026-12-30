// Keep the dashboard's server settings in this page only. There is no service
// worker, automatic login on reload, or secret in history / persistent storage.
// Only the pinned dashboard's theme and language enums may survive a reload.
// All server definitions, custom JSON and credentials stay in this document.
function dashboardStorage(servers) {
  const memory = new Map([['sing-box-dashboard.servers', JSON.stringify({ servers, activeId: 'radium' })]])
  const allowed = new Map([
    ['sing-box-dashboard.theme', ['auto', 'light', 'dark']],
    ['sing-box-dashboard.language', ['auto', 'en', 'zh-Hans', 'zh-Hant', 'fa', 'ru']]
  ])
  let prefs
  try {
    prefs = window.localStorage
    for (const [key, choices] of allowed) {
      const value = prefs.getItem(key)
      if (choices.includes(value)) memory.set(key, value)
    }
  } catch { /* Private browsing can disable storage. */ }
  function removeItem(key) {
    memory.delete(key)
    if (allowed.has(key)) {
      try { prefs?.removeItem(key) } catch {}
    }
  }
  return {
    getItem: key => memory.get(key) ?? null,
    setItem(key, input) {
      const value = String(input)
      memory.set(key, value)
      if (allowed.get(key)?.includes(value)) {
        try { prefs?.setItem(key, value) } catch {}
      }
    },
    removeItem,
    clear() { for (const key of memory.keys()) removeItem(key) }
  }
}

async function openDashboard() {
  const ticket = /^#radium=(\d{1,5})\.([0-9a-f]{48})$/.exec(location.hash)
  history.replaceState(null, '', location.pathname)
  if (!ticket || location.hostname !== '127.0.0.1' || window !== window.top) throw new Error()
  const response = await fetch('http://127.0.0.1:' + ticket[1] + '/bootstrap', {
    method: 'POST', body: ticket[2], credentials: 'omit', cache: 'no-store', redirect: 'error'
  })
  if (!response.ok) throw new Error()
  const { secret } = await response.json()
  if (!secret) throw new Error()
  const servers = [{ id: 'radium', name: 'Radium', url: location.origin, secret }]
  Object.defineProperty(window, 'localStorage', { value: dashboardStorage(servers) })
  await import(document.querySelector('script[data-main]').dataset.main)
}

openDashboard().catch(() => {
  document.getElementById('root').textContent =
    /^zh/i.test(navigator.language) ? '面板连接已失效。请在 Radium 的「工具 → 设置 → 本机仪表盘」点「在浏览器中打开」。' :
      'In Radium, go to Tools → Settings → Local dashboard and choose Open in browser.'
})
