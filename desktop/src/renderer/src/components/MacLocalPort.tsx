import React, { useEffect, useRef, useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { PrismDialog, PrismPillButton, PrismTextField, TinyTagPill } from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { defaultMixedPort } from '@/utils/identity'
import type { AppLanguage } from '@shared/types'

type ProbeState = 'ready' | 'available' | 'busy' | 'reserved' | 'custom' | 'unreachable' | 'changing'
type Probe = { port: number; state: ProbeState }
type CopyKind = 'HTTP' | 'SOCKS5' | 'shell'

function labels(lang: AppLanguage) {
  const strings = resolveStrings(lang)
  return (cn: string, tw: string, en: string) =>
    strings === resolveStrings('EN') ? en : strings === resolveStrings('ZH_TW') ? tw : cn
}

function validPort(port: number) {
  return Number.isInteger(port) && port >= 1024 && port <= 65535
}

function copyValue(kind: CopyKind, port: number) {
  if (!validPort(port)) throw new Error('Invalid local port')
  const http = `http://127.0.0.1:${port}`
  const socks = `socks5h://127.0.0.1:${port}`
  if (kind === 'shell') return `export http_proxy='${http}' https_proxy='${http}' all_proxy='${socks}'`
  return kind === 'HTTP' ? http : `socks5://127.0.0.1:${port}`
}

function useLocalProbe(port: number) {
  const state = useAppStore((s) => s.status?.state)
  const since = useAppStore((s) => s.status?.connectedSinceMs)
  const epoch = useAppStore((s) => s.connectionEpoch)
  const offline = useAppStore((s) => s.coreDisconnected)
  const [revision, refresh] = useState(0)
  const [result, setResult] = useState<{ key: string; state: ProbeState }>()
  const key = [epoch, since, port, state, offline, revision].join('/')
  const checkable = !offline && validPort(port) && (state === 'RUNNING' || state === 'STOPPED')

  useEffect(() => {
    if (!checkable) return
    let generation = 0
    let timer: ReturnType<typeof setTimeout>
    const check = () => {
      clearTimeout(timer)
      const id = ++generation
      setResult(undefined)
      if (document.hidden) return
      // Coalesce focus + visibility changes. A single retry covers startup contention.
      const run = async (retry: boolean) => {
        try {
          const reply = await window.hacbox.rpc<Probe>('localPort/check', { port })
          if (id !== generation) return
          if (reply.state === 'changing' && retry) {
            timer = setTimeout(() => void run(false), 600)
            return
          }
          const outdated = (reply.state === 'ready' && state !== 'RUNNING') ||
            (reply.state === 'available' && state !== 'STOPPED')
          setResult({ key, state: outdated || reply.port !== port ? 'changing' : reply.state })
        } catch {
          if (id === generation) setResult({ key, state: 'unreachable' })
        }
      }
      timer = setTimeout(() => void run(true), 100)
    }
    check()
    // A wake may replace the listener without changing the port or duration.
    const unsubscribe = window.hacbox.onCoreEvent(({ method }) => {
      if (method === 'event/networkResumed') check()
    })
    document.addEventListener('visibilitychange', check)
    window.addEventListener('focus', check)
    return () => {
      generation++
      clearTimeout(timer)
      unsubscribe()
      document.removeEventListener('visibilitychange', check)
      window.removeEventListener('focus', check)
    }
  }, [key, checkable, port, state])
  const status = offline ? 'offline' : !checkable ? 'changing' : result?.key === key ? result.state : 'checking'
  return { status, checkable, recheck: () => refresh((r) => r + 1) } as const
}

export function MacLocalPortPanel({ onEdit, showLegacyNotice = true }: { onEdit: () => void; showLegacyNotice?: boolean }) {
  const lang = useAppStore((s) => s.settings?.language || 'ZH_CN')
  const port = useAppStore((s) => s.settings?.mixedPort ?? defaultMixedPort)
  const toast = useAppStore((s) => s.toast)
  const retryCore = useAppStore((s) => s.retryCore)
  const recoveryPending = useAppStore((s) => s.status?.proxyRecoveryPending)
  const [retrying, setRetrying] = useState(false)
  const { status, checkable, recheck } = useLocalProbe(port)
  const t = labels(lang)
  const strings = resolveStrings(lang)
  const label = {
    checking: t('检测中', '檢查中', 'Checking'),
    offline: t('核心离线', '核心離線', 'Core offline'),
    changing: t('状态更新中', '狀態更新中', 'Updating'),
    available: t('空闲 · 未启动', '閒置 · 未啟動', 'Free · Stopped'),
    busy: t('端口已占用', '連接埠已佔用', 'In use'),
    reserved: t('API 已占用', 'API 已佔用', 'API conflict'),
    ready: t('本地握手正常', '本機交握正常', 'Handshake OK'),
    custom: t('自定义入站', '自訂入站', 'Custom inbound'),
    unreachable: t('自检失败', '自檢失敗', 'Check failed')
  }[status]
  const ready = status === 'ready'
  const retry = async () => {
    if (retrying) return
    setRetrying(true)
    try { await retryCore() } finally { setRetrying(false) }
  }
  const warning = ['offline', 'busy', 'reserved', 'unreachable'].includes(status)
  const copy = async (kind: CopyKind) => {
    if (!ready) return
    try {
      await window.hacbox.writeClipboard(copyValue(kind, port))
      toast(strings.copied, 'success')
    } catch {
      toast(t('无法复制', '無法複製', 'Copy failed'), 'error')
    }
  }
  return (
    <div className="space-y-2.5 min-w-0">
      {showLegacyNotice && recoveryPending && (
        <p role="alert" className="text-[13px] leading-relaxed" style={{ color: 'var(--hb-amber)' }}>
          {t('旧版代理恢复记录待核实。已保留原记录，未修改系统设置。请检查 macOS 网络代理。',
            '舊版代理復原記錄待核實。已保留原記錄，未修改系統設定。請檢查 macOS 網路代理。',
            'Previous proxy recovery needs review. The record was kept and system settings were left unchanged. Check macOS network proxies.')}
        </p>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[13px] font-semibold">{t('仅本地端口', '僅本機連接埠', 'Loopback only')}</span>
        <span role="status">
          <TinyTagPill text={label} accentColor={ready ? 'var(--hb-green)' : warning ? 'var(--hb-amber)' : 'var(--hb-text-muted)'} />
        </span>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="hb-mono hb-select-text text-[15px] font-semibold">{`127.0.0.1:${port}`}</span>
        <div className="flex gap-1.5">
          {status === 'offline' ? (
            <PrismPillButton size="sm" variant="primary" disabled={retrying} onClick={retry}>
              {t('重连核心', '重新連接核心', 'Retry core')}
            </PrismPillButton>
          ) : (
            <PrismPillButton size="sm" variant="ghost" disabled={!checkable || status === 'checking'} onClick={recheck}>
              {t('自检', '自檢', 'Check')}
            </PrismPillButton>
          )}
          <PrismPillButton size="sm" variant={warning ? 'primary' : 'ghost'} disabled={!checkable} onClick={onEdit}>
            {strings.edit}
          </PrismPillButton>
        </div>
      </div>
      <div className="flex flex-wrap gap-1.5">
        {(['HTTP', 'SOCKS5', 'shell'] as const).map((kind) => (
          <PrismPillButton key={kind} glyph="Copy" size="sm" disabled={!ready} onClick={() => void copy(kind)}>
            {kind === 'shell' ? t('终端命令', '終端機指令', 'Shell') : kind}
          </PrismPillButton>
        ))}
      </div>
    </div>
  )
}

export function MacPortDialog({ onClose }: { onClose: () => void }) {
  const settings = useAppStore((s) => s.settings)
  const updateSettings = useAppStore((s) => s.updateSettings)
  const toast = useAppStore((s) => s.toast)
  const offline = useAppStore((s) => s.coreDisconnected)
  const lang = settings?.language || 'ZH_CN'
  const t = labels(lang)
  const strings = resolveStrings(lang)
  const current = settings?.mixedPort ?? defaultMixedPort
  const [input, setInput] = useState(String(current))
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const active = useRef(false)
  const working = useRef(false)
  useEffect(() => {
    active.current = true
    return () => { active.current = false }
  }, [])
  const port = /^\d{1,5}$/.test(input) ? Number(input) : NaN
  const api = settings?.externalController
  const conflict = (api?.enabled && port === api.port) || (api?.native?.enabled && port === api.native.port)
  const validation = !validPort(port) ? strings.controllerPortError : conflict ? strings.controllerConflict : ''
  const submit = async (suggest: boolean) => {
    if (working.current || offline || !settings || (!suggest && (validation || current === port))) return
    working.current = true
    setPending(true)
    setError('')
    try {
      const result = suggest
        ? await window.hacbox.rpc<Probe>('localPort/suggest')
        : await window.hacbox.rpc<Probe>('localPort/check', { port })
      if (!active.current) return
      if (result.state !== 'available' || !validPort(result.port) || (!suggest && result.port !== port)) {
        setError(result.state === 'reserved' ? strings.controllerConflict : strings.controllerBusy)
        return
      }
      if (suggest) {
        setInput(String(result.port))
        return
      }
      const saved = await updateSettings({ mixedPort: port }, true)
      if (!active.current) return
      if (saved.ok) {
        if (saved.toolSyncWarning) {
          toast(t('端口已切换，部分工具未同步。请检查「开发工具」。',
            '連接埠已切換，部分工具未同步。請檢查「開發工具」。',
            'Port changed. Some tools were not updated. Check Developer Tools.'), 'error')
        } else toast(strings.localProxySaved, 'success')
        onClose()
      } else {
        setError(saved.error?.includes('local_port_busy') ? strings.controllerBusy : saved.error || strings.controllerBusy)
      }
    } catch {
      setError(t('无法验证端口，请重试', '無法驗證連接埠，請重試', 'Could not check this port. Try again.'))
    } finally {
      working.current = false
      if (active.current) setPending(false)
    }
  }
  return (
    <PrismDialog open title={strings.localProxyDialogTitle} onClose={() => { if (!pending) onClose() }} widthClass="max-w-md">
      <form className="space-y-4" onSubmit={(event) => { event.preventDefault(); void submit(false) }}>
        <p className="text-[13px]" style={{ color: 'var(--hb-text-muted)' }}>
          {t('HTTP 和 SOCKS5 共用 127.0.0.1。运行中保存会重连，已授权的开发工具会同步端口。',
             'HTTP 和 SOCKS5 共用 127.0.0.1。執行中儲存會重新連線，已授權的開發工具會同步連接埠。',
             'HTTP and SOCKS5 share 127.0.0.1. Saving reconnects a running proxy and updates authorized developer tools.')}
        </p>
        <PrismTextField mono label={strings.mixedPortLabel} value={input} disabled={pending}
          onChange={(value) => { setInput(value.trim()); setError('') }} />
        {(validation || error) && <p role="alert" className="text-[12px]" style={{ color: 'var(--hb-red)' }}>{validation || error}</p>}
        <div className="flex flex-wrap gap-2 items-center">
          <PrismPillButton size="sm" glyph="Search" disabled={offline || pending} onClick={() => void submit(true)}>
            {t('推荐空闲端口', '建議可用連接埠', 'Suggest free port')}
          </PrismPillButton>
          <div className="flex-1" />
          <PrismPillButton variant="ghost" onClick={onClose} disabled={pending}>{strings.cancel}</PrismPillButton>
          <PrismPillButton type="submit" variant="primary" disabled={offline || pending || !!validation || port === current}>
            {strings.save}
          </PrismPillButton>
        </div>
      </form>
    </PrismDialog>
  )
}
