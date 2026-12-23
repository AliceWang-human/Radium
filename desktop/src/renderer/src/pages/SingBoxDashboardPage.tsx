import { appName, isMacLab, isMacDesktop } from '@/utils/identity'
import { macPowerState, macProxyWarning, macText } from '@/utils/macAccess'
import React, { useCallback, useEffect, useRef, useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import { PrismPillButton, PrismTopIconButton } from '@/prism/PrismKit'
import { PrismPageShell } from '@/prism/PrismLayout'
import { useAppStore } from '@/store/useAppStore'

interface WebviewElement extends HTMLElement {
  src: string
  reload: () => void
  executeJavaScript: (code: string, userGesture?: boolean) => Promise<unknown>
}

function buildSeedScript(expectedOrigin: string, hostPort: string, secret: string, activate: boolean): string {
  return `(function () {
    if (document.contentType === "text/plain" && /404 page not found/i.test(document.body && document.body.innerText || "")) {
      return "missing";
    }
    if (window.location.origin !== ${JSON.stringify(expectedOrigin)} || !window.location.pathname.startsWith("/dashboard/")) {
      return "untrusted";
    }
    if (document.title !== "sing-box dashboard" || !document.getElementById("root")) {
      return "untrusted";
    }
    var KEY = "sing-box-dashboard.servers", ID = ${JSON.stringify(isMacLab ? 'boreal-lab' : isMacDesktop ? 'boreal' : 'hacbox')};
    var url = ${JSON.stringify(hostPort)}, secret = ${JSON.stringify(secret)};
    try {
      var state = null;
      try { state = JSON.parse(localStorage.getItem(KEY)); } catch (e) {}
      if (!state || typeof state !== "object" || Array.isArray(state)) state = {};
      var servers = Array.isArray(state.servers) ? state.servers : [];
      var entry = null;
      for (var i = 0; i < servers.length; i++) {
        if (servers[i] && servers[i].id === ID) { entry = servers[i]; break; }
      }
      var changed = false;
      if (!entry) {
        servers.push({ id: ID, name: ${JSON.stringify(appName)}, url: url, secret: secret });
        changed = true;
      } else if (entry.url !== url || entry.secret !== secret) {
        entry.url = url;
        entry.secret = secret;
        changed = true;
      }
      var activeValid = servers.some(function (s) {
        return s && s.id === state.activeId && typeof s.url === "string" && s.url !== "";
      });
      if (${activate ? 'true' : 'false'} ? state.activeId !== ID : !activeValid) {
        state.activeId = ID;
        changed = true;
      }
      if (!changed) return "ok";
      state.servers = servers;
      localStorage.setItem(KEY, JSON.stringify(state));
      return "seeded";
    } catch (e) {
      return "error";
    }
  })();`
}

const MOUNT_CHECK_SCRIPT = `(function () {
  var root = document.getElementById("root");
  if (root && root.childElementCount > 0) return "mounted";
  try {
    var entries = performance.getEntriesByType("resource") || [];
    for (var i = 0; i < entries.length; i++) {
      var e = entries[i];
      if (e && typeof e.name === "string" && e.name.indexOf("/dashboard/assets/") >= 0 && typeof e.responseStatus === "number" && e.responseStatus >= 400) {
        return "missing_asset";
      }
    }
  } catch (err) {}
  return "pending";
})();`

type ViewPhase = 'loading' | 'ready' | 'missing' | 'error'

export const SingBoxDashboardPage: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
  const settings = useAppStore((s) => s.settings)
  const status = useAppStore((s) => s.status)
  const coreDisconnected = useAppStore((s) => s.coreDisconnected)
  const connectionEpoch = useAppStore((s) => s.connectionEpoch)
  const macCommandId = useAppStore((s) => s.macCommandId)
  const networkAction = useAppStore((s) => s.macNetworkAction)
  const goBack = useAppStore((s) => s.goBack)
  const setToolsDetail = useAppStore((s) => s.setToolsDetail)
  const openSubPage = useAppStore((s) => s.openSubPage)
  const toggleCore = useAppStore((s) => s.toggleCore)
  const toast = useAppStore((s) => s.toast)

  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const native = settings?.externalController?.native
  const enabled = Boolean(native?.enabled && native?.dashboard)
  const coreState = status?.state || 'STOPPED'
  const warning = macProxyWarning(status, settings)
  const isRunning = !coreDisconnected && coreState === 'RUNNING'
  const power = macPowerState(status, networkAction)
  const isTransitioning = coreDisconnected || power.cancel || power.disabled
  const toggle = () => void toggleCore({ status, connectionEpoch, macCommandId, settings })

  const port = native?.port || 9091
  const secret = native?.secret || ''
  const activeNativePort = status?.activeNativePort || 0
  const nativeDashboardReady = Boolean(status?.nativeDashboardReady)
  const controllerEpoch = status?.controllerEpoch || 0
  const serverInstanceId = status?.serverInstanceId || ''
  const runtimeReady = !coreDisconnected && enabled && isRunning && nativeDashboardReady && activeNativePort === port
  const hostPort = `127.0.0.1:${port}`
  const expectedOrigin = `http://${hostPort}`
  const dashboardUrl = `${expectedOrigin}/dashboard/`

  const [phase, setPhase] = useState<ViewPhase>('loading')
  const [errorDetail, setErrorDetail] = useState('')
  const [reloadNonce, setReloadNonce] = useState(0)
  const [sessionEpoch, setSessionEpoch] = useState(0)

  const webviewRef = useRef<WebviewElement | null>(null)
  const seedReloadsRef = useRef(0)
  const activateRef = useRef(true)
  const prevSessionSigRef = useRef<string | null>(null)

  const triggerReload = useCallback(() => {
    seedReloadsRef.current = 0
    activateRef.current = true
    setErrorDetail('')
    setPhase('loading')
    setReloadNonce((n) => n + 1)
  }, [])

  // Keep raw secret out of React keys / DOM attributes: bump an opaque integer epoch whenever
  // the live session tuple (port, secret, connectionEpoch, serverInstanceId, controllerEpoch,
  // runtimeReady) changes so an already-mounted dashboard cleanly remounts and re-seeds even
  // when reconnecting to the same service instance with the same controllerEpoch.
  const sessionSig = `${port}\0${secret}\0${connectionEpoch}\0${serverInstanceId}\0${controllerEpoch}\0${runtimeReady ? 1 : 0}`
  useEffect(() => {
    if (prevSessionSigRef.current === null) {
      prevSessionSigRef.current = sessionSig
      return
    }
    if (prevSessionSigRef.current !== sessionSig) {
      prevSessionSigRef.current = sessionSig
      seedReloadsRef.current = 0
      activateRef.current = true
      setErrorDetail('')
      setPhase('loading')
      setSessionEpoch((n) => n + 1)
    }
  }, [sessionSig])

  useEffect(() => {
    if (!runtimeReady) return
    const el = webviewRef.current
    if (!el) return

    let disposed = false
    let settled = false
    let pollTimer: number | null = null
    let loadWatchdogTimer: number | null = null

    const clearPoll = () => {
      if (pollTimer !== null) {
        window.clearTimeout(pollTimer)
        pollTimer = null
      }
    }

    const clearWatchdog = () => {
      if (loadWatchdogTimer !== null) {
        window.clearTimeout(loadWatchdogTimer)
        loadWatchdogTimer = null
      }
    }

    const finishPhase = (next: ViewPhase, detail = '') => {
      if (disposed) return
      settled = true
      clearPoll()
      clearWatchdog()
      if (detail) setErrorDetail(detail)
      setPhase(next)
    }

    const armLoadWatchdog = () => {
      clearWatchdog()
      loadWatchdogTimer = window.setTimeout(() => {
        if (disposed || settled) return
        finishPhase('error', strings.sbDashTimeoutDesc)
      }, 8000)
    }

    // Start the overall timeout immediately on mount so even a rejected will-attach-webview
    // (where did-finish-load never fires) exits loading cleanly instead of spinning forever.
    armLoadWatchdog()

    const waitForMount = (startedAt: number) => {
      if (disposed || settled) return
      void el
        .executeJavaScript(MOUNT_CHECK_SCRIPT, false)
        .then((state) => {
          if (disposed || settled) return
          if (state === 'mounted') {
            activateRef.current = false
            seedReloadsRef.current = 0
            finishPhase('ready')
            return
          }
          if (state === 'missing_asset') {
            finishPhase('missing', strings.sbDashMissingDesc)
            return
          }
          if (Date.now() - startedAt >= 8000) {
            finishPhase('missing', strings.sbDashTimeoutDesc)
            return
          }
          pollTimer = window.setTimeout(() => waitForMount(startedAt), 200)
        })
        .catch(() => {
          if (!disposed && !settled) {
            finishPhase('error', strings.controllerOpenError)
          }
        })
    }

    const onDidFinishLoad = () => {
      if (disposed || settled) return
      clearPoll()
      armLoadWatchdog()
      void el
        .executeJavaScript(buildSeedScript(expectedOrigin, hostPort, secret, activateRef.current), false)
        .then((result) => {
          if (disposed || settled) return
          if (result === 'missing') {
            finishPhase('missing')
            return
          }
          if (result === 'untrusted') {
            finishPhase('error', strings.sbDashInactiveDesc)
            return
          }
          if (result === 'error') {
            finishPhase('error', strings.controllerOpenError)
            return
          }
          if (result === 'seeded') {
            if (seedReloadsRef.current < 2) {
              seedReloadsRef.current += 1
              armLoadWatchdog()
              el.reload()
              return
            }
            finishPhase('error', strings.controllerOpenError)
            return
          }
          waitForMount(Date.now())
        })
        .catch(() => {
          if (!disposed && !settled) {
            finishPhase('error', strings.controllerOpenError)
          }
        })
    }

    const onDidFailLoad = (event: Event) => {
      const e = event as Event & { errorCode?: number; errorDescription?: string; isMainFrame?: boolean }
      if (disposed || settled || e.isMainFrame === false || e.errorCode === -3) return
      finishPhase('error', e.errorDescription || `HTTP error (${e.errorCode ?? 'unknown'})`)
    }

    const onRenderProcessGone = () => {
      if (disposed || settled) return
      finishPhase('error', strings.controllerOpenError)
    }

    const onDestroyed = () => {
      if (disposed || settled) return
      finishPhase('error', strings.controllerOpenError)
    }

    el.addEventListener('did-finish-load', onDidFinishLoad)
    el.addEventListener('did-fail-load', onDidFailLoad)
    el.addEventListener('render-process-gone', onRenderProcessGone)
    el.addEventListener('destroyed', onDestroyed)
    return () => {
      disposed = true
      clearPoll()
      clearWatchdog()
      el.removeEventListener('did-finish-load', onDidFinishLoad)
      el.removeEventListener('did-fail-load', onDidFailLoad)
      el.removeEventListener('render-process-gone', onRenderProcessGone)
      el.removeEventListener('destroyed', onDestroyed)
    }
  }, [
    runtimeReady,
    expectedOrigin,
    hostPort,
    secret,
    sessionEpoch,
    reloadNonce,
    strings.controllerOpenError,
    strings.sbDashInactiveDesc,
    strings.sbDashMissingDesc,
    strings.sbDashTimeoutDesc
  ])

  const openSettings = () => {
    if (embedded) {
      setToolsDetail('settings')
    } else {
      setToolsDetail('settings')
      openSubPage('settings')
    }
  }

  const renderStateCard = (opts: {
    glyph: 'Code' | 'Play' | 'Stop' | 'Info'
    title: string
    description: string
    actionLabel?: string
    onAction?: () => void
    loading?: boolean
  }) => (
    <div className="flex-1 flex items-center justify-center p-6">
      <div
        className="hb-card max-w-sm w-full px-6 py-7 flex flex-col items-center text-center gap-3.5"
        style={{ borderRadius: 24 }}
      >
        <div
          className="h-12 w-12 rounded-2xl flex items-center justify-center"
          style={{ backgroundColor: 'rgba(var(--hb-primary-rgb), 0.12)', color: 'var(--hb-primary)' }}
        >
          {opts.loading ? (
            <span
              className="h-5 w-5 rounded-full border-2 animate-spin"
              style={{ borderColor: 'var(--hb-primary)', borderTopColor: 'transparent' }}
            />
          ) : (
            <HacIcon glyph={opts.glyph} size={22} />
          )}
        </div>
        <div className="space-y-1.5">
          <div className="text-[15.5px] font-semibold" style={{ color: 'var(--hb-text)' }}>
            {opts.title}
          </div>
          <p className="text-[13px] leading-relaxed" style={{ color: 'var(--hb-text-muted)' }}>
            {opts.description}
          </p>
        </div>
        {opts.actionLabel && opts.onAction && (
          <div className="pt-1">
            <PrismPillButton variant="primary" onClick={opts.onAction}>
              {opts.actionLabel}
            </PrismPillButton>
          </div>
        )}
      </div>
    </div>
  )

  return (
    <PrismPageShell
      title={strings.navSingBoxDashboard}
      showBack={!embedded}
      onBack={goBack}
      embedded={embedded}
      scroll={false}
      actions={
        runtimeReady ? (
          <div className="flex items-center gap-2">
            <PrismTopIconButton glyph="Sync" title={strings.sbDashReload} onClick={triggerReload} />
            <PrismTopIconButton
              glyph="Link"
              title={strings.sbDashOpenBrowser}
              onClick={() =>
                void window.hacbox.openExternal(dashboardUrl).catch(() => toast(strings.controllerOpenError, 'error'))
              }
            />
          </div>
        ) : undefined
      }
    >
      {!enabled ? (
        renderStateCard({
          glyph: 'Code',
          title: strings.sbDashOffTitle,
          description: strings.sbDashOffDesc,
          actionLabel: strings.sbDashOpenSettings,
          onAction: openSettings
        })
      ) : isTransitioning ? (
        renderStateCard({
          glyph: 'Play',
          title: coreDisconnected || power.cancel || (coreState === 'STARTING' && networkAction !== 'stop')
            ? strings.statusConnecting : strings.statusDisconnecting,
          description: strings.sbDashLoading,
          actionLabel: !coreDisconnected && power.cancel ? macText(settings?.language)('取消连接', '取消連線', 'Cancel connection') : undefined,
          onAction: toggle,
          loading: true
        })
      ) : !isRunning ? (
        renderStateCard({
          glyph: warning ? 'Stop' : 'Play',
          title: strings.sbDashStoppedTitle,
          description: warning?.label || strings.sbDashStoppedDesc,
          actionLabel: warning?.retry || strings.sbDashConnect,
          onAction: toggle
        })
      ) : !runtimeReady ? (
        renderStateCard({
          glyph: 'Info',
          title: activeNativePort === port && !nativeDashboardReady ? strings.sbDashMissingTitle : strings.sbDashInactiveTitle,
          description:
            activeNativePort === port && !nativeDashboardReady ? strings.sbDashMissingDesc : strings.sbDashInactiveDesc,
          actionLabel: strings.sbDashOpenSettings,
          onAction: openSettings
        })
      ) : (
        <div
          className="relative flex-1 min-h-0 w-full rounded-[20px] overflow-hidden"
          style={{
            backgroundColor: 'var(--hb-card)',
            border: '1px solid var(--hb-card-border)'
          }}
        >
          {React.createElement('webview', {
            key: `${port}:${sessionEpoch}:${reloadNonce}`,
            ref: (node: WebviewElement | null) => {
              webviewRef.current = node
            },
            src: dashboardUrl,
            partition: 'singbox-dashboard',
            className: 'w-full h-full border-0',
            style: {
              visibility: phase === 'ready' ? 'visible' : 'hidden'
            }
          })}

          {phase === 'loading' && (
            <div className="absolute inset-0 flex flex-col items-center justify-center gap-3">
              <span
                className="h-6 w-6 rounded-full border-2 animate-spin"
                style={{ borderColor: 'var(--hb-primary)', borderTopColor: 'transparent' }}
              />
              <span className="text-[13px]" style={{ color: 'var(--hb-text-muted)' }}>
                {strings.sbDashLoading}
              </span>
            </div>
          )}

          {phase === 'missing' && (
            <div className="absolute inset-0 flex">
              {renderStateCard({
                glyph: 'Info',
                title: strings.sbDashMissingTitle,
                description: errorDetail || strings.sbDashMissingDesc,
                actionLabel: strings.sbDashRetry,
                onAction: triggerReload
              })}
            </div>
          )}

          {phase === 'error' && (
            <div className="absolute inset-0 flex">
              {renderStateCard({
                glyph: 'Info',
                title: strings.controllerOpenError,
                description: errorDetail || dashboardUrl,
                actionLabel: strings.sbDashRetry,
                onAction: triggerReload
              })}
            </div>
          )}
        </div>
      )}
    </PrismPageShell>
  )
}
