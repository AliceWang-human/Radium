// Keep the dashboard's server settings in this page only. There is no service
// worker, automatic login on reload, or secret in history / persistent storage.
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
  const memory = new Map([['sing-box-dashboard.servers', JSON.stringify({ servers, activeId: 'radium' })]])
  Object.defineProperty(window, 'localStorage', { value: {
    getItem: key => memory.get(key) ?? null,
    setItem: (key, value) => memory.set(key, String(value)),
    removeItem: key => memory.delete(key),
    clear: () => memory.clear()
  } })
  await import(document.querySelector('script[data-main]').dataset.main)
}

openDashboard().catch(() => {
  document.getElementById('root').textContent =
    /^zh/i.test(navigator.language) ? '面板连接已失效，请在 Radium 设置中重新打开。' :
      'Open the dashboard again from Radium settings.'
})
