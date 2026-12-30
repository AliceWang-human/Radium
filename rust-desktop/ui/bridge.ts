import { writes } from '@shared/write-contract'
import { commandError } from '@shared/rpc-errors'
import type { BackupResult, BackupIssue } from '@shared/mac-backup'
import { CoreOperations } from '@shared/operations'
import { canMacHandoff, macNetworkAuthorized, type StateSnapshot, type DesktopUpdateState, type LoginItemState } from '@shared/types'
import type { HacBoxBridge } from '../../desktop/src/preload'
import { buildTrayState, type TrayMenuState } from '@shared/tray-state'
import type { useAppStore } from '@/store/useAppStore'
type Message = { method: string, params: unknown, sessionGeneration?: number }
type Environment = { test: boolean, network: boolean, updates: boolean, dataDir: string, appVersion: string, sessionGeneration?:number, trial?:boolean }
declare const __BARIUM_RUST_NETWORK__: boolean
const network = __BARIUM_RUST_NETWORK__
declare global {
  interface Window {
    __TAURI__: {
      core: { invoke: <T>(command: string, params?: Record<string, unknown>) => Promise<T> }
      event: { listen: <T>(name: string, handler: (e: { payload: T }) => void) => Promise<() => void> }
    }
  }
}

const { core, event } = window.__TAURI__
async function request<T>(command: string, params?: Record<string, unknown>): Promise<T> {
  try { return await core.invoke<T>(command, params) }
  catch (e) { throw commandError(e) }
}
function channel<T>() {
  const handlers = new Set<(data: T) => void>()
  return {
    subscribe(fn: (data: T) => void) {
      handlers.add(fn)
      return () => { handlers.delete(fn) }
    },
    send(value: T) { handlers.forEach(fn => fn(value)) }
  }
}
const messages = channel<Message>()
const windows = channel<boolean>()
const routes = channel<string>()
const menus = channel<TrayMenuState>()
let menu: TrayMenuState | null = null
const native = <T>(action: string, value?: unknown) => request<T>('native_action', { action, value: value ?? null })
const unsupported = async (): Promise<never> => { throw new Error('此功能尚未在 Rust Lab 中启用') }
const updates = channel<DesktopUpdateState>()
let updatesEnabled = false
let latestUpdate: DesktopUpdateState | null = null
// Native replies race with progress events and with one another, in particular
// when a download finishes after a pause, cancellation or another download.
function receiveUpdate(state: DesktopUpdateState): DesktopUpdateState {
  if (latestUpdate && state.macRevision !== undefined && latestUpdate.macRevision !== undefined) {
    if (state.macRevision < latestUpdate.macRevision) return latestUpdate
    // update_ready can attach the startup result to an otherwise unchanged
    // snapshot. Do not let a delayed event erase that confirmation.
    if (state.macRevision === latestUpdate.macRevision && (!state.macResult || latestUpdate.macResult)) return latestUpdate
  }
  latestUpdate = state
  updates.send(state)
  return state
}
async function update(action: 'get' | 'check' | 'enable' | 'disable' | 'open' | 'download' | 'pause' | 'cancel' | 'install') {
  if (!updatesEnabled) return unsupported()
  return receiveUpdate(await request<DesktopUpdateState>('update', { action }))
}
let perform: (item: string) => Promise<void> = unsupported
// The Go log stream belongs to the stdio connection. Preserve only the current
// subscriber intent across a retry, even if the previous connection failed.
let streamWanted = false
let streamRevision = 0
let streamPending = Promise.resolve()
function serialStream<T>(call: () => Promise<T>) {
  const result = streamPending.then(call)
  streamPending = result.then(() => undefined, () => undefined)
  return result
}
let sessionGeneration = 0
let connectedGeneration = 0
let transportEpoch = 0
const directRpc = async <T>(method: string, params?: unknown) => {
  const epoch = transportEpoch
  const spec = writes.get(method)
  if (spec && !spec.request(params)) throw new Error('invalid_command_fields')
  const result = await request<T>('desktop_rpc', { method, params: params ?? {} })
  if (epoch !== transportEpoch) throw new Error(spec ? 'operation_outcome_unknown' : 'core_disconnected')
  if (spec && !spec.result(result)) throw new Error('operation_outcome_unknown')
  return result
}
const operations = new CoreOperations(directRpc)
function rpc<T>(method: string, params?: unknown): Promise<T> {
  const call = () => operations.run<T>(method, params)
  if (method !== 'logs/setStream') return call()
  streamWanted = (params as { enabled?: unknown } | undefined)?.enabled === true
  // Serialize subscribe/unsubscribe to avoid a late enable after leaving Logs.
  streamRevision++
  return serialStream(call)
}
function onCore(message: Message) {
  const generation = message.sessionGeneration
  if (generation && Number.isSafeInteger(generation)) {
    if (generation < sessionGeneration) return
    sessionGeneration = generation
    if (message.method === 'event/coreReconnected') {
      if (generation <= connectedGeneration) return
      connectedGeneration = generation
    }
  }
  if (message.method === 'event/coreDisconnected' || message.method === 'event/coreReconnected') {
    transportEpoch++
    operations.detach()
  }
  if (message.method === 'event/coreReconnected' && streamWanted) {
    void rpc('logs/setStream', { enabled: true }).catch(() => undefined)
  }
  messages.send(message)
}

// A returning Settings page must read the result of any pending change.
let loginPending = Promise.resolve()
function macLoginItem(enabled?: boolean): Promise<LoginItemState> {
  const result = loginPending.then(() => enabled === undefined
    ? native<LoginItemState>('login_read') : native<LoginItemState>('login', enabled))
  loginPending = result.then(() => undefined, () => undefined)
  return result
}

async function retryCore() {
  const info = await request<{mode:'background'|'stdio';sessionGeneration:number}>('retry_core')
  onCore({method:'event/coreReconnected',sessionGeneration:info.sessionGeneration,params:info})
  return info
}

let committed: { version:string; epoch:number } | undefined
let trialPending = false
let checkCommit: (() => void) | undefined

const api: HacBoxBridge = {
  isolatedToolHome: true,
  isMacLab: !network,
  macCapabilities: network ? Object.freeze({
    contract: 1, platform: 'darwin', product: 'Radium', handoff: true,
    perApp: true, ruleSets: true, mcp: true, idleIp: true, loginItem: true
  } as const) : undefined,
  macEdition: network ? 'release' : 'lab',
  ...(network && { macOperations: operations, macHandoff: () => perform('handoff') }),
  macDashboard: network ? () => native<void>('dashboard') : undefined,
  macMcp: network ? action => native<string>('mcp-' + action) : undefined,
  rpc,
  retryCore: async () => { await retryCore() },
  reconnectCore: retryCore,
  macTrialPending: () => trialPending,
  macRendererReady: (version, epoch) => {
    committed = {version,epoch}
    checkCommit?.()
  },
  getMeta: async () => {
    const { dataDir, appVersion } = await request<Environment>('environment')
    return { platform: 'darwin', arch: 'arm64', isDev: false, dataDir, appVersion }
  },
  macShare: network ? {
    qr: text => native<string>('share-qr', text),
    save: (format, text) => native<boolean>(format === 'png' ? 'share-png' : 'share-txt', text)
  } : undefined,
  macBackup: {
    storage: select => native('storage', select),
    planGroup: id => request('backup', { action: 'planGroup', id: String(id) }),
    saveGroup: (id, token, password) => request('backup', { action: 'saveGroup', id: id + ':' + token, password }),
    save: password => request('backup', { action: 'save', password }),
    choose: () => request('backup', { action: 'choose' }),
    preview: (id, password) => request('backup', { action: 'preview', id, password }),
    confirm: async id => {
      try {
        // Only the native file picker owns the payload, password and preview.
        const result = await operations.run<{ok: boolean; state?: StateSnapshot}>('backup/import', undefined, async receipt => {
          const r = await request<BackupResult<boolean>>('backup', { action: 'confirm', id, receipt })
          if (!r.ok) throw new Error(r.error)
          return { ok: r.value }
        })
        // Missing acknowledgement and missed broadcast: the operation lookup
        // already fetched the committed snapshot from the same server.
        if (result.state) messages.send({method: 'event/stateSync', params: result.state})
        return { ok: true, value: result.ok }
      } catch (error) {
        const code = (error as Error).message
        const issue: BackupIssue = code?.startsWith('backup_') ? code as BackupIssue : 'backup_unconfirmed'
        return { ok: false, error: issue }
      }
    },
    discard: id => request('backup', { action: 'discard', id })
  },
  windowAction: action => native(action),
  isMaximized: () => native('maximized'),
  readClipboard: () => native('clipboard'),
  readClipboardImage: () => native('image'),
  writeClipboard: (text, sensitive = false) => native(network && sensitive ? 'copy-sensitive' : 'copy', text),
  pickPath: mode => native('pick', mode),
  openDataDir: () => native('data'),
  openExternal: url => native('external', url),
  macLoginItem,
  // Never persist a second copy of the login state through updateSettings.
  setLaunchAtLogin: unsupported,
  setThemeBackground: hex => native('background', hex),
  onCoreEvent: messages.subscribe,
  onWindowStateChange: windows.subscribe,
  onNavigate: routes.subscribe,
  consumePendingRoute: async () => null,
  trayGetState: async () => menu,
  onTrayState: menus.subscribe,
  trayAction: async (action) => {
    switch (action.type) {
      case 'showMain': return native('show')
      case 'quit': return native('quit')
      case 'setMode': return perform(action.mode)
      case 'selectProfile': return perform('node/' + action.profileId)
      case 'toggleCore': return perform('toggle')
      default: return unsupported()
    }
  },
  trayResize: unsupported, trayFailed: unsupported, trayHide: unsupported,
  updateGetState: async () => updatesEnabled ? update('get') : null,
  onUpdateStateChange: updates.subscribe,
  updateCheck: () => update('check'),
  updateSetAutomatic: enabled => update(enabled ? 'enable' : 'disable'),
  updateOpenRelease: async () => { await update('open') },
  updateDownload: () => update('download'),
  updatePause: () => update('pause'),
  updateCancel: () => update('cancel'),
  updateInstallAndRestart: async () => { await update('install') }
}
Object.defineProperty(window, 'hacbox', { value: Object.freeze(api) })

async function bindMenu(store: typeof useAppStore, route: (item: string) => void, test: boolean) {
  // Keep the native queue separate from App's updater-only consumePendingRoute.
  const navigate = async () => {
    const page = await request<string | null>('menu_ready')
    if (page) route(page)
  }
  await event.listen('lab-navigate', () => {
    void navigate().catch(() => store.getState().toast(text()('无法打开菜单页面', '無法開啟選單頁面', 'Could not open the requested page'), 'error'))
  })
  await navigate()

  // Load identity only after the native bridge has been installed.
  const { modeRequest, isCurrentRequest, macProxyWarning, macActiveModes, macPowerState, macText } = await import('@/utils/macAccess')
  type App = ReturnType<typeof store.getState>
  function operation(app: App, mode: 'systemProxy' | 'tun') {
    const m = network && modeRequest(app, mode)
    if (!m || m.stopping) return null
    if (mode === 'systemProxy' && (m.proxyActive || (m.proxy && macProxyWarning(app.status, app.settings)))) return 'stop'
    if (m.recovery) return null
    if (mode === 'tun' && m.tunActive && (!m.ready || !m.proxyAvailable || !m.proxyActive)) return 'stop'
    if (!m.ready || !m.proxyAvailable || m.proxyWaiting) return null
    return m.running ? 'mode' : 'start'
  }
  const text = () => macText(store.getState().settings?.language || 'SYSTEM')
  function listener(app: App) {
    const st = app.status
    const port = st?.mixedPort
    if (!network || test || !app.ready || app.coreDisconnected || st?.state !== 'RUNNING' ||
      !st.serverInstanceId || !port || !Number.isInteger(port) || port < 1024 || port > 65535) return ''
    return JSON.stringify([st.serverInstanceId, st.connectedSinceMs, port, app.connectionEpoch])
  }
  let binding = '', checked = '', probeSequence = 0
  async function verifyPort(port: number) {
    const result = await rpc<{state: string, port: number}>('localPort/check', { port })
    return result.state === 'ready' && result.port === port
  }
  function refreshListener(app: App) {
    const next = listener(app)
    if (binding === next) return
    binding = next
    checked = ''
    const seq = ++probeSequence
    if (!next) return
    void verifyPort(app.status!.mixedPort).then(ok => {
      if (ok && seq === probeSequence && listener(store.getState()) === next) {
        checked = next
        publish()
      }
    }).catch(() => {})
  }
  let version = 0
  let previous = ''
  let performing = false
  const blocked = (app: App) =>
    test || app.updateState?.phase === 'INSTALLING' ||
    app.coreDisconnected || !app.ready || !app.settings || !app.status ||
    app.macNetworkAction || app.macServiceAction || app.status.macStopDeferred || app.status.coreCleanupPending ||
    app.status.lastError?.includes('core_restart_required') ||
    (app.status.state !== 'RUNNING' && app.status.state !== 'STOPPED')

  const holdsWindow = (app: App) => !!(app.refreshProgress || app.ruleSetUpdating || app.coreWritePending || app.profileBatch)
  const editing = () => !!document.querySelector('[role="dialog"], dialog[open], [data-lightweight-draft]')
  const busy = (app: App) => performing || blocked(app)
  const canCancel = (app: App) => network && !test && app.ready && !app.coreDisconnected && !!app.status &&
    !app.macServiceAction && app.updateState?.phase !== 'INSTALLING' && !app.status.macStopDeferred &&
    !app.status.lastError?.includes('core_restart_required') && macPowerState(app.status, app.macNetworkAction).cancel
  let probeMenuTimer: number | undefined
  function publish() {
    window.clearTimeout(probeMenuTimer)
    probeMenuTimer = undefined
    const app = store.getState()
    const { settings, status, groups, profiles, rules, policyGroups, runtimeGroups, privilege } = app
    menu = app.ready && !app.coreDisconnected && settings && status && privilege
      ? buildTrayState({ settings, status, groups, profiles, rules, policyGroups, runtimeGroups, privilege,
          timestamp: 0 }, null, app.systemProxyCheck)
      : null
    refreshListener(app)
    const warning = network && menu ? macProxyWarning(status, settings) : null
    const state = {
      status: app.coreDisconnected ? 'OFFLINE' : menu?.status.state ?? 'LOADING',
      mode: menu?.settings.outboundMode ?? '',
      theme: menu?.settings.themeMode ?? '',
      active: menu?.activeProfile,
      profiles: menu?.profiles ?? [],
      ...(network && {
        locale: text()('zh', 'tw', 'en'),
        listener_ready: !!binding && checked === binding,
        session_key: JSON.stringify([status?.serverInstanceId, status?.connectedSinceMs, status?.mixedPort,
          settings?.selectedProfileId, settings?.mixedPort, settings?.tunMtu, settings?.tunStack,
          settings?.tunEnabled, settings?.systemProxyEnabled, status?.systemProxyWaiting]),
        automatic: !!settings?.autoLightweight && !holdsWindow(app),
        core_only: settings?.lightweightMode === 'CORE',
        delay: Number.isInteger(settings?.lightweightDelaySec) ? Math.min(3600, Math.max(1, settings!.lightweightDelaySec || 60)) : 60,
        handoff: !busy(app) && !holdsWindow(app) && canMacHandoff(app),
        recovery: !!warning?.recovery,
        unconfirmed: !!warning && !warning.recovery,
        authorized: macNetworkAuthorized(privilege),
        cancelling: !!menu && canCancel(app),
        proxy_active: !!menu && !warning && macActiveModes(status).proxyActive,
        tun_active: !!menu && macActiveModes(status).tunActive,
        proxy_enabled: !busy(app) && !!operation(app, 'systemProxy'),
        tun_enabled: !busy(app) && !!operation(app, 'tun')
      }),
      busy: Boolean(busy(app))
    }
    // Stats and logs must not rebuild the native menu on each tick. No raw
    // settings, credentials, or subscription URLs cross this IPC boundary.
    // Invalidate delayed actions on core replacement or listener changes even
    // if the visible labels happen to be identical.
    const key = JSON.stringify([state, app.connectionEpoch, app.macCommandId,
      network && modeRequest(app, 'systemProxy'), network && modeRequest(app, 'tun'),
      status?.mixedPort, settings?.mixedPort, settings?.selectedProfileId, status?.connectedSinceMs, status?.serverInstanceId,
      settings?.systemProxyEnabled, settings?.tunEnabled, status?.proxyRecoveryPending])
    if (previous === key) return
    previous = key
    if (menu) menus.send(menu)
    const sent = ++version
    void request<string | null>('menu_state', { state: { ...state, version: sent } }).then(action => {
      // Only a single menu click made while the renderer was absent, bound
      // to this exact session and mode, can be returned by the native host.
      if (typeof action === 'string' && sent === version) return runMenuAction(action)
    }).catch(() => {
      if (sent === version) {
        previous = ''
        app.toast(text()('无法刷新托盘', '無法重新整理選單', 'Could not refresh the menu'), 'error')
      }
    })
  }

  function menuError(item: string) {
    const t = text()
    if (item.startsWith('copy-')) return t('未能复制代理地址，请检查端口和剪贴板', '未能複製代理位址，請檢查連接埠與剪貼簿', 'Could not copy the proxy address. Check the port and clipboard.')
    if (item.startsWith('node/')) return t('切换节点失败', '切換節點失敗', 'Could not switch nodes.')
    if (item === 'handoff') return t('切换到后台运行失败', '切換到背景執行失敗', 'Could not switch to background mode.')
    if (['LIGHT', 'DARK', 'SYSTEM'].includes(item)) return t('更改主题失败', '變更主題失敗', 'Could not change the theme.')
    if (['RULE', 'GLOBAL', 'DIRECT'].includes(item)) return t('切换出站模式失败', '切換出站模式失敗', 'Could not change the outbound mode.')
    return t('更改代理状态失败，请在仪表盘查看详情', '變更代理狀態失敗，請在儀表板查看詳情', 'Could not change proxy status. Check the dashboard.')
  }
  function runMenuAction(item: string) {
    return perform(item).catch(() => store.getState().toast(menuError(item), 'error'))
  }

  perform = async item => {
    const app = store.getState()
    if (!menu) return
    // A pending start may be waiting for a helper. Never queue its cancel behind state/get.
    if (item === 'toggle' && canCancel(app)) {
      await app.toggleCore(app)
      return
    }
    if (busy(app)) return
    if (item === 'handoff') {
      if (!network || !canMacHandoff(app)) return
      if (holdsWindow(app)) {
        app.toast(text()('任务仍在进行，请稍后再退出界面。','工作仍在進行，請稍後再退出介面。','Wait for pending tasks to finish before closing the interface.'), 'info')
        return
      }
      if (editing()) {
        app.toast(text()('请先完成或取消当前编辑，再退出界面。','請先完成或取消目前的編輯，再退出介面。','Finish or cancel editing before closing the interface.'), 'info')
        return
      }
    }
    performing = true
    publish()
    try {
      switch (item) {
        case 'copy-http': case 'copy-socks5': {
          const expected = listener(app)
          const port = app.status?.mixedPort
          if (!port || !expected || expected !== checked) break
          if (!await verifyPort(port)) {
            checked = ''
            throw new Error('listener unavailable')
          }
          const fresh = await rpc<StateSnapshot>('state/get')
          const current = store.getState()
          if (blocked(current) || expected !== listener(current) ||
            expected !== listener({ ...app, status: fresh.status })) break
          await api.writeClipboard((item === 'copy-http' ? 'http' : 'socks5') + '://127.0.0.1:' + port)
          break
        }
        case 'handoff':
          await native('handoff').catch(() => app.toast(text()('未能交给后台运行，请确认连接状态后重试。','無法移交給背景執行，請檢查連線後重試。','Could not hand off. Check the connection and try again.'), 'error'))
          break
        case 'systemProxy': case 'tun': {
          const req = modeRequest(app, item)
          const action = operation(app, item)
          if (!req || !action) break
          // A menu can remain open through a grant, port or core change.
          const fresh = await rpc<StateSnapshot>('state/get')
          const current = store.getState()
          const verified = { ...app, settings: fresh.settings, status: fresh.status, privilege: fresh.privilege }
          if (fresh.status.mixedPort !== app.status?.mixedPort || current.status?.mixedPort !== app.status?.mixedPort ||
            blocked(current) || !isCurrentRequest(req, current) || !isCurrentRequest(req, verified) ||
            operation(current, item) !== action || operation(verified, item) !== action) break
          if (action === 'mode') {
            const tunEnabled = item === 'tun' ? !req.tunActive : req.tunActive
            await app.updateSettings({ systemProxyEnabled: true, tunEnabled }, item === 'tun' || tunEnabled)
          } else {
            await app.toggleCore({ ...app, macMode: action === 'start' ? item : undefined })
          }
          break
        }
        case 'toggle':
          if (network) {
            const req = modeRequest(app, 'systemProxy')
            if (!req) break
            const fresh = await rpc<StateSnapshot>('state/get')
            const current = store.getState()
            if (blocked(current) || !isCurrentRequest(req, current) ||
                !isCurrentRequest(req, { ...app, settings: fresh.settings, status: fresh.status, privilege: fresh.privilege }) ||
                fresh.status.mixedPort !== app.status?.mixedPort || current.status?.mixedPort !== app.status?.mixedPort) break
          }
          await app.toggleCore(app)
          break
        case 'RULE': case 'GLOBAL': case 'DIRECT':
          if (item !== app.settings?.outboundMode) await app.updateSettings({ outboundMode: item }, true)
          break
        case 'LIGHT': case 'DARK': case 'SYSTEM':
          if (item !== app.settings?.themeMode) await app.updateSettings({ themeMode: item }, false)
          break
        default: {
          const node = menu?.profiles.find(p => item === 'node/' + p.id)
          if (node && app.settings?.outboundMode !== 'DIRECT') await app.selectProfile(node.id)
        }
      }
    } finally {
      // macOS toggles checkmarks before dispatch. Reapply the confirmed state
      // even when the operation failed or the user clicked the active choice.
      performing = false
      publish()
    }
  }
  if (network && !test) {
    await event.listen<number>('lab-idle', ({ payload }) => {
      const app = store.getState()
      const phase = app.updateState?.phase
      if (busy(app) || !app.settings?.autoLightweight || holdsWindow(app) || app.macStateIssue ||
          (phase && !['IDLE', 'FAILED', 'PAUSED', 'READY'].includes(phase)) ||
          !document.body || editing()) return
      const core = app.settings.lightweightMode === 'CORE' && app.status?.state === 'RUNNING'
      if (core && !canMacHandoff(app)) return
      const attempt = { generation: payload, version, core }
      if (core) {
        void request('idle_ready', attempt).catch(() => undefined)
        return
      }
      // The native close operation pauses logs immediately before destroying
      // the window. Queue it with subscriptions so a new listener cannot be
      // switched off while a cancelled close is still in flight.
      const revision = streamRevision
      const transport = transportEpoch
      void serialStream(async () => {
        if (transport !== transportEpoch || revision !== streamRevision || version !== attempt.version ||
            busy(store.getState()) || holdsWindow(store.getState()) || editing()) return
        try {
          await request('idle_ready', attempt)
        } catch {
          if (!streamWanted || transport !== transportEpoch || revision !== streamRevision) return
          await directRpc('logs/setStream', { enabled: true })
          if (streamWanted && transport === transportEpoch && revision === streamRevision) {
            messages.send({method: 'event/logResumed', params: {}})
          }
        }
      }).catch(() => { /* The reconnect handler owns the next stream. */ })
    })
    await event.listen('lab-reprobe', () => {
      if (binding && checked !== binding) { binding = ''; refreshListener(store.getState()) }
    })
  }
  await event.listen<string>('lab-menu', ({ payload }) => {
    const split = payload.indexOf('/')
    if (split > 0 && payload.slice(0, split) === String(version)) {
      void runMenuAction(payload.slice(split + 1))
    }
  })
  store.subscribe((next, prev) => {
    // A latency batch cannot change membership. Ignore measurements not
    // visible in the quick picker before projecting the large profile list.
    const changes = next.probeChanges !== prev.probeChanges && next.probeChanges
    const visibleProfileChange = next.profiles !== prev.profiles && (!changes ||
      menu?.profiles.some(p => changes.has(p.id)) || (menu?.activeProfile && changes.has(menu.activeProfile.id)))
    if (next.settings !== prev.settings || next.status !== prev.status || next.systemProxyCheck !== prev.systemProxyCheck ||
      next.groups !== prev.groups || next.rules !== prev.rules || next.policyGroups !== prev.policyGroups ||
      next.macNetworkAction !== prev.macNetworkAction ||
      next.macServiceAction !== prev.macServiceAction || next.privilege !== prev.privilege ||
      next.connectionEpoch !== prev.connectionEpoch || next.macCommandId !== prev.macCommandId ||
      next.coreWritePending !== prev.coreWritePending || !!next.refreshProgress !== !!prev.refreshProgress ||
      next.ruleSetUpdating !== prev.ruleSetUpdating || !!next.profileBatch !== !!prev.profileBatch ||
      next.coreDisconnected !== prev.coreDisconnected || next.ready !== prev.ready ||
      next.updateState?.phase !== prev.updateState?.phase) publish()
    else if (visibleProfileChange || next.runtimeGroups !== prev.runtimeGroups) {
      if (!changes) publish()
      else probeMenuTimer ??= window.setTimeout(publish, 250)
    }
  })
  publish()
}

// Bootstrap sets meta only after a successful state/get. Wait for the real
// React page to paint as well, so a blank or disconnected renderer cannot
// cause the installer to discard the last known working bundle.
function confirmOnRender(store: typeof useAppStore, appVersion: string) {
  // The installer owns the outer 60 s rollback timer. A slow paint or a
  // transient busy reply must not permanently unsubscribe a healthy renderer.
  const deadline = Date.now() + 55_000
  let pending = false
  let finished = false
  let retries = 0
  function healthy() {
    const app = store.getState()
    return committed?.version === appVersion && committed.epoch === app.connectionEpoch &&
      app.ready && app.settings && app.privilege && !app.coreDisconnected && !app.macStateIssue &&
      app.status?.serverInstanceId && app.meta?.appVersion === appVersion &&
      app.updateState?.currentVersion === appVersion && typeof app.updateState.macAutomatic === 'boolean'
  }
  function finish(error: boolean) {
    finished = true
    checkCommit = undefined
    unsubscribe()
    if (error) store.getState().toast('无法确认本次更新的启动状态。', 'error')
  }
  function check() {
    if (finished || pending || !healthy()) return
    if (Date.now() >= deadline) return finish(true)
    pending = true
    let painted: Element | null = null
    function frame() {
      if (!healthy()) { pending = false; return }
      if (Date.now() >= deadline) return finish(true)
      const page = document.querySelector('main [data-page][data-core-ready="true"]')
      if (!page?.textContent?.trim() || !page.isConnected || !page.getClientRects().length || painted !== page) {
        painted = page
        requestAnimationFrame(frame)
        return
      }
      void request('update_ready', { appVersion }).then(() => {
        finish(false)
        trialPending = false
        messages.send({ method: 'event/updateVerified', params: {} })
        void update('get').catch(() => undefined)
      }, e => {
        if ((e as Error).message !== 'mac_update_busy' || retries >= 6 || Date.now() >= deadline) return finish(true)
        setTimeout(() => { pending = false; check() }, Math.min(200 * 2 ** retries++, 2500))
      })
    }
    requestAnimationFrame(frame)
  }
  const unsubscribe = store.subscribe(check)
  checkCommit = check
  check()
}

// Only report a fixed test stage. Never send a renderer exception or a
// backend message to the test log.
let startupStage = 'bridge'
async function start() {
  const [env] = await Promise.all([
    request<Environment>('environment'),
    event.listen<Message>('lab-core', e => onCore(e.payload)),
    event.listen<boolean>('lab-window', e => windows.send(e.payload)),
    event.listen<boolean>('lab-fullscreen', e => {
      if (network) document.documentElement?.toggleAttribute('data-mac-fullscreen', e.payload === true)
    })
  ])
  // Reject a stale asset bundle before loading the renderer or initializing
  // any operation from saved preferences.
  if (env.network !== network) throw new Error('桌面组件版本不匹配')
  trialPending = !!env.trial
  sessionGeneration = Math.max(sessionGeneration, env.sessionGeneration ?? 0)
  updatesEnabled = network && env.updates === true && !env.test
  if (updatesEnabled) await event.listen<DesktopUpdateState>('lab-update', e => receiveUpdate(e.payload))
  startupStage = 'renderer'
  await import('../../desktop/src/renderer/src/main')
  const { useAppStore: store } = await import('@/store/useAppStore')
  const route = (item: string) => {
    const app = store.getState()
    switch (item) {
      case 'dashboard': case 'profiles': case 'proxies': case 'tools': app.setTab(item); break
      case 'settings': case 'logs': case 'traffic_stats': case 'routing':
      case 'developer_tools': case 'cloud_sync': app.setTab('tools'); app.openSubPage(item); break
      default: routes.send(item)
    }
  }
  startupStage = 'menu'
  await bindMenu(store, route, env.test)
  if (updatesEnabled && env.trial !== false) confirmOnRender(store, env.appVersion)
  if (env.test) {
    const { smoke } = await import('./smoke')
    await smoke(store, route, network, stage => { startupStage = stage })
  }
}
void start().catch(() => {
  const label = document.querySelector('.startup')
  if (label) label.textContent = '启动失败，请退出后重试。'
  void request('finish_test', { success: false, stage: startupStage }).catch(() => {})
})
