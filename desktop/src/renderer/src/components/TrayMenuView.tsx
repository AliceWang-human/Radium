import React, { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { resolveStrings, systemProxyBadge } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import { applyPrismTheme } from '@/theme/palettes'
import { resolveWinBridgeRuntimeState, type OutboundMode } from '@shared/types'
import type { TrayMenuState } from '@shared/tray-state'

/**
 * Adaptive-width Prism Tray Popover (Windows).
 * Sizes tightly to content width/height via ResizeObserver — zero wasted blank margins,
 * full Light/Dark/OLED theme parity, inline mode pill, and expandable quick node picker.
 */
export const TrayMenuView: React.FC = () => {
  // A null snapshot still gives us a usable menu while the core is offline.
  // Only the initial undefined state should defer layout and keep the window hidden.
  const [snap, setSnap] = useState<TrayMenuState | null>()
  const initialized = snap !== undefined
  const [nodesOpen, setNodesOpen] = useState(false)
  const [systemDark, setSystemDark] = useState(
    () => window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false
  )
  const rootRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    // Subscribe first so a late reply to trayGetState cannot replace a newer push.
    let waitingForInitialState = true
    const off = window.hacbox.onTrayState((s) => {
      waitingForInitialState = false
      setSnap(s)
    })
    void window.hacbox
      .trayGetState()
      .catch(() => null)
      .then((s) => {
        if (waitingForInitialState) setSnap(s ?? null)
      })

    return () => {
      waitingForInitialState = false
      off()
    }
  }, [])

  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const onTheme = (e: MediaQueryListEvent) => setSystemDark(e.matches)
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') void window.hacbox.trayHide()
    }
    const onBlur = () => setNodesOpen(false)
    mq.addEventListener('change', onTheme)
    window.addEventListener('keydown', onKey)
    window.addEventListener('blur', onBlur)
    return () => {
      mq.removeEventListener('change', onTheme)
      window.removeEventListener('keydown', onKey)
      window.removeEventListener('blur', onBlur)
    }
  }, [])

  // Apply the resolved theme before the first measurement reaches the main process.
  useLayoutEffect(() => {
    if (!initialized) return
    const mode = snap?.settings.themeMode || 'SYSTEM'
    const isDark = mode === 'DARK' || (mode === 'SYSTEM' && systemDark)
    applyPrismTheme(isDark, Boolean(snap?.settings.pureBlackDark), snap?.settings.seedColorIndex || 0)
  }, [
    initialized,
    snap?.settings.themeMode,
    snap?.settings.pureBlackDark,
    snap?.settings.seedColorIndex,
    systemDark
  ])

  // Dynamically measure exact rendered width & height and sync the frameless popup bounds
  useLayoutEffect(() => {
    const el = rootRef.current
    if (!el) return
    const report = () => {
      const rect = el.getBoundingClientRect()
      if (rect.width > 0 && rect.height > 0) {
        void window.hacbox.trayResize(Math.ceil(rect.width), Math.ceil(rect.height))
      }
    }
    report()
    const ro = new ResizeObserver(report)
    ro.observe(el)
    return () => ro.disconnect()
  }, [
    initialized,
    nodesOpen,
    snap?.settings.language,
    snap?.updateAvailable?.version,
    snap?.updateAvailable?.ready
  ])

  if (!initialized) return null

  const lang = snap?.settings.language || 'ZH_CN'
  const strings = resolveStrings(lang)
  const isEn = lang === 'EN'
  const isTw = lang === 'ZH_TW'
  const running = snap?.status.state === 'RUNNING'
  const outboundMode: OutboundMode = snap?.settings.outboundMode || 'RULE'
  const updateAvailable = snap?.updateAvailable?.version ? snap.updateAvailable : null

  const profiles = snap?.profiles || []
  const activeProfile = snap?.activeProfile
  const selectedId = activeProfile?.id

  const rowCls =
    'hb-tray-row w-full flex items-center justify-between gap-2.5 px-2.5 py-[7px] rounded-[11px] text-[12.5px] font-medium hb-interactive cursor-pointer active:scale-[0.98] text-left whitespace-nowrap'

  return (
    <div ref={rootRef} className="inline-block p-[1px]">
      <div
        className="w-max min-w-[172px] max-w-[216px] rounded-[16px] p-1.5 space-y-0.5"
        style={{
          backgroundColor: 'var(--hb-card)',
          border: '1px solid var(--hb-tooltip-border)',
          color: 'var(--hb-text)'
        }}
      >
        <button
          type="button"
          className={rowCls}
          onClick={() => void window.hacbox.trayAction({ type: 'showMain' })}
        >
          <span className="flex items-center gap-2">
            <HacIcon glyph="Brand" size={14} color="var(--hb-primary)" filled />
            <span>{isEn ? 'Show HacBox' : '显示主窗口'}</span>
          </span>
        </button>

        {updateAvailable && (
          <button
            type="button"
            className={rowCls}
            style={{
              backgroundColor: 'rgba(var(--hb-primary-rgb), 0.10)',
              color: 'var(--hb-primary)'
            }}
            onClick={() => void window.hacbox.trayAction({ type: 'openUpdates' })}
          >
            <span className="flex items-center gap-2 min-w-0">
              <HacIcon glyph="Update" size={14} color="var(--hb-primary)" />
              <span className="truncate">
                {updateAvailable.ready
                  ? isEn
                    ? `Install v${updateAvailable.version}`
                    : isTw
                      ? `更新已就緒 v${updateAvailable.version}`
                      : `更新已就绪 v${updateAvailable.version}`
                  : isEn
                    ? `Update v${updateAvailable.version}`
                    : isTw
                      ? `發現新版本 v${updateAvailable.version}`
                      : `发现新版本 v${updateAvailable.version}`}
              </span>
            </span>
          </button>
        )}

        <div className="my-1 mx-2" style={{ height: 1, backgroundColor: 'var(--hb-divider)' }} />

        <button
          type="button"
          className={rowCls}
          onClick={() => void window.hacbox.trayAction({ type: 'toggleCore' })}
        >
          <span className="flex items-center gap-2">
            <span
              className="h-2 w-2 rounded-full shrink-0"
              style={{ backgroundColor: running ? 'var(--hb-primary)' : 'var(--hb-text-faint)' }}
            />
            <span>{running ? (isEn ? 'Disconnect' : '断开代理') : isEn ? 'Connect' : '连接代理'}</span>
          </span>
          <span
            className="text-[10.5px] font-semibold"
            style={{ color: running ? 'var(--hb-primary)' : 'var(--hb-text-faint)' }}
          >
            {running ? (isEn ? 'ON' : '运行中') : isEn ? 'OFF' : '已断开'}
          </span>
        </button>

        {/* Inline compact 3-mode segmented strip */}
        <div className="px-1 py-1">
          <div
            className="grid grid-cols-3 gap-0.5 p-0.5 rounded-[10px]"
            style={{ backgroundColor: 'var(--hb-block)' }}
          >
            {(
              [
                ['RULE', strings.modeRule],
                ['GLOBAL', strings.modeGlobal],
                ['DIRECT', strings.modeDirect]
              ] as [OutboundMode, string][]
            ).map(([mode, label]) => {
              const active = outboundMode === mode
              return (
                <button
                  key={mode}
                  type="button"
                  onClick={() => void window.hacbox.trayAction({ type: 'setMode', mode })}
                  className="py-1 rounded-[8px] text-[11.5px] hb-interactive cursor-pointer text-center"
                  style={{
                    backgroundColor: active ? 'var(--hb-card)' : 'transparent',
                    color: active ? 'var(--hb-primary)' : 'var(--hb-text-muted)',
                    fontWeight: active ? 600 : 500
                  }}
                >
                  {label}
                </button>
              )
            })}
          </div>
        </div>

        {/* Inline expandable quick node switcher */}
        <button
          type="button"
          className={rowCls}
          onClick={() => setNodesOpen((v) => !v)}
        >
          <span className="truncate max-w-[144px] flex-1 min-w-0">
            {activeProfile ? activeProfile.name : isEn ? 'Switch Node' : '切换节点'}
          </span>
          <HacIcon
            glyph={nodesOpen ? 'ChevronDown' : 'ChevronRight'}
            size={12}
            color="var(--hb-text-faint)"
          />
        </button>

        {nodesOpen && (
          <div
            className="mx-1 mb-1 p-1 rounded-[12px] max-h-[156px] overflow-y-auto space-y-0.5"
            style={{ backgroundColor: 'var(--hb-block)' }}
          >
            {profiles.length === 0 ? (
              <div className="px-2 py-2 text-[11.5px] text-center" style={{ color: 'var(--hb-text-faint)' }}>
                {isEn ? 'No nodes' : '暂无节点'}
              </div>
            ) : (
              profiles.map((p) => {
                const selected = p.id === selectedId
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => {
                      void window.hacbox.trayAction({ type: 'selectProfile', profileId: p.id })
                      setNodesOpen(false)
                    }}
                    className="w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded-[8px] text-[11.5px] hb-interactive cursor-pointer hover:bg-black/[0.04] dark:hover:bg-white/[0.06]"
                    style={{
                      backgroundColor: selected ? 'rgba(var(--hb-primary-rgb), 0.12)' : undefined,
                      color: selected ? 'var(--hb-primary)' : 'var(--hb-text)',
                      fontWeight: selected ? 600 : 400
                    }}
                  >
                    <span className="truncate">{p.name}</span>
                    {p.latencyMs > 0 && (
                      <span className="text-[10.5px] hb-mono shrink-0" style={{ color: 'var(--hb-text-faint)' }}>
                        {p.latencyMs}ms
                      </span>
                    )}
                  </button>
                )
              })
            )}
          </div>
        )}

        <div className="my-1 mx-2" style={{ height: 1, backgroundColor: 'var(--hb-divider)' }} />

        {(
          [
            ['systemProxyEnabled', isEn ? 'System Proxy' : '系统代理'],
            ['winBridgeEnabled', isEn ? 'App Bridge' : '透明代理'],
            ['tunEnabled', isEn ? 'TUN Mode' : 'TUN 模式']
          ] as const
        ).map(([key, label]) => {
          const checked = Boolean(snap?.settings[key])
          const bridgeState =
            key === 'winBridgeEnabled' ? resolveWinBridgeRuntimeState(snap?.status, snap?.settings) : 'OFF'
          const bridgeStatusText =
            key === 'winBridgeEnabled' && checked
              ? bridgeState === 'WAITING_NETWORK'
                ? isEn
                  ? 'Waiting'
                  : '等待网络'
                : bridgeState === 'RECOVERING'
                  ? isEn
                    ? 'Recovering'
                    : '恢复中'
                  : bridgeState === 'FAILED'
                    ? isEn
                      ? 'Inactive'
                      : '已失效'
                    : bridgeState === 'STANDBY'
                      ? isEn
                        ? 'Standby'
                        : '待机'
                      : null
              : null
          const check = snap?.status.systemProxyCheck
          const proxyStatusText = key === 'systemProxyEnabled' && checked && running && check && check !== 'OFF'
            ? systemProxyBadge(strings, snap?.status.systemProxyWaiting, check)
            : undefined
          const proxyFailed = proxyStatusText && !snap?.status.systemProxyWaiting && check === 'FAILED'
          const statusText = proxyStatusText || bridgeStatusText
          const statusColor =
            bridgeState === 'FAILED' || proxyFailed
              ? 'var(--hb-red)'
              : proxyStatusText || bridgeState === 'WAITING_NETWORK' || bridgeState === 'RECOVERING'
                ? 'var(--hb-amber)'
                : 'var(--hb-primary)'
          return (
            <button
              key={key}
              type="button"
              className={rowCls}
              onClick={() => void window.hacbox.trayAction({ type: 'toggleFlag', key })}
            >
              <span style={{ color: checked ? 'var(--hb-text)' : 'var(--hb-text-muted)' }}>{label}</span>
              {statusText ? (
                <span className="text-[10.5px] font-medium shrink-0" style={{ color: statusColor }}>
                  {statusText}
                </span>
              ) : checked ? (
                <HacIcon glyph="Check" size={13} color="var(--hb-primary)" />
              ) : (
                <span className="w-[13px]" />
              )}
            </button>
          )
        })}

        <div className="my-1 mx-2" style={{ height: 1, backgroundColor: 'var(--hb-divider)' }} />

        <button
          type="button"
          className={`${rowCls} hb-tray-row-danger`}
          style={{ color: 'var(--hb-red)' }}
          onClick={() => void window.hacbox.trayAction({ type: 'quit' })}
        >
          <span>{isEn ? 'Quit HacBox' : '退出 HacBox'}</span>
        </button>
      </div>
    </div>
  )
}
