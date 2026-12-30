import { resolvedLanguage } from '@/i18n/locale'
import React, { useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import {
  PrismDialog,
  PrismGroupLabel,
  PrismGroupedCard,
  PrismHairlineDivider,
  PrismPillButton,
  PrismSettingRow,
  PrismSwitchRow,
  PrismTextField
} from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { isMacDesktop, isRadium } from '@/utils/identity'
import type { AppSettings, ControllerEndpoint, ExternalControllerSettings } from '@shared/types'

const defaultPanel = 'https://d.metacubex.one'
const defaultHost = '127.0.0.1'

function newSecret(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
    byte.toString(16).padStart(2, '0')
  ).join('')
}

function parseControllerHost(raw?: string): string | null {
  const trimmed = (raw || '').trim()
  if (!trimmed) return defaultHost
  if (trimmed.toLowerCase() === 'localhost') return defaultHost
  let host = trimmed
  let bracketed = false
  if (host.startsWith('[') || host.endsWith(']')) {
    if (host.length < 3 || !host.startsWith('[') || !host.endsWith(']')) return null
    host = host.slice(1, -1)
    bracketed = true
  }
  if (/[\s@/?#%\\]/.test(host)) return null
  if (!bracketed && isStrictIPv4(host)) return host
  if (!host.includes(':')) return null
  try {
    const parsed = new URL(`http://[${host}]`)
    const h = parsed.hostname.toLowerCase()
    if (!h.startsWith('[') || !h.endsWith(']')) return null
    const v6 = h.slice(1, -1)
    // Match Go netip.Addr.Unmap() and Android ExternalControllerSettings.normalizeHost.
    const mapped = v6.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/)
    if (mapped) {
      const hi = parseInt(mapped[1], 16)
      const lo = parseInt(mapped[2], 16)
      return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`
    }
    return v6
  } catch {
    return null
  }
}

// CheckLabController uses netip.IsLoopback after unmapping IPv4-in-IPv6.
// The remote panel URL has a separate validation policy.
function normalizeControllerHost(raw?: string): string | null {
  const host = parseControllerHost(raw)
  if (!isMacDesktop || !host || host === '::1' || host.startsWith('127.')) return host
  return null
}

function isLoopbackHost(host: string): boolean {
  return host === '127.0.0.1' || host === '::1'
}

function isWildcardHost(host: string): boolean {
  return host === '0.0.0.0' || host === '::'
}

function formatHostPort(host: string, port: number): string {
  return host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`
}

function localOriginFor(host: string, port: number): string {
  if (host === '0.0.0.0') return `http://127.0.0.1:${port}`
  if (host === '::') return `http://[::1]:${port}`
  return `http://${formatHostPort(host, port)}`
}

function hostsOverlapLoopbackV4(host: string): boolean {
  return host === '127.0.0.1' || host === '0.0.0.0' || host === '::'
}

function hasInvalidPercentEscape(raw: string): boolean {
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] === '%' && !/^[0-9a-fA-F]{2}$/.test(raw.slice(i + 1, i + 3))) {
      return true
    }
  }
  return false
}

function isStrictIPv4(host: string): boolean {
  const parts = host.split('.')
  if (parts.length !== 4) return false
  return parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)
}

// Match Go controller.panelOrigin before persisting a URL or handing it to the OS.
export function isValidPanelUrl(value: string): boolean {
  if (!value) return true
  if (!/^https?:\/\//i.test(value) || /[?#\\\s]/.test(value) || hasInvalidPercentEscape(value)) {
    return false
  }
  const rest = value.replace(/^https?:\/\//i, '')
  const slashIdx = rest.indexOf('/')
  const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx)
  if (!authority || /[@%]/.test(authority) || authority.endsWith(':')) return false

  let rawHost = ''
  let rawPort = ''
  let isBracketedIPv6 = false
  if (authority.startsWith('[')) {
    const closeIdx = authority.indexOf(']')
    if (closeIdx === -1) return false
    rawHost = authority.slice(1, closeIdx)
    const after = authority.slice(closeIdx + 1)
    if (after !== '') {
      if (!after.startsWith(':')) return false
      rawPort = after.slice(1)
    }
    if (!rawHost.includes(':') || /[\[\]]/.test(rawHost)) return false
    isBracketedIPv6 = true
  } else {
    if (/[\[\]]/.test(authority)) return false
    const colonIdx = authority.indexOf(':')
    if (colonIdx !== -1) {
      if (authority.indexOf(':', colonIdx + 1) !== -1) return false
      rawHost = authority.slice(0, colonIdx)
      rawPort = authority.slice(colonIdx + 1)
    } else {
      rawHost = authority
    }
    if (!rawHost) return false
  }

  if (rawPort !== '') {
    if (!/^[1-9]\d{0,4}$/.test(rawPort)) return false
    const portNum = Number(rawPort)
    if (portNum < 1 || portNum > 65535) return false
  }

  let isLoopback = false
  if (!isBracketedIPv6) {
    const lowerHost = rawHost.toLowerCase()
    if (isStrictIPv4(lowerHost)) {
      isLoopback = lowerHost === '127.0.0.1'
    } else {
      const labels = lowerHost.split('.')
      const lastLabel = labels[labels.length - 1]
      if (labels.length === 0 || !lastLabel || /^\d+$/.test(lastLabel) || /^0x[0-9a-f]*$/i.test(lastLabel)) {
        return false
      }
      if (labels.some((part) => !/^[a-z0-9-]{1,63}$/.test(part) || part.startsWith('-') || part.endsWith('-'))) {
        return false
      }
      isLoopback = lowerHost === 'localhost'
    }
  }

  try {
    const url = new URL(value)
    if (isBracketedIPv6) {
      if (!url.hostname.startsWith('[') || !url.hostname.endsWith(']')) return false
      isLoopback = url.hostname.toLowerCase() === '[::1]'
    }
    return url.protocol === 'https:' || (url.protocol === 'http:' && isLoopback)
  } catch {
    return false
  }
}

type Editor = 'port' | 'secret' | 'panel'

export function panelOrigin(value: string): string {
  return value && isValidPanelUrl(value) ? new URL(value).origin : ''
}

export const ExternalControllerRows: React.FC<{ settings: AppSettings }> = ({ settings }) => {
  const strings = resolveStrings(settings.language)
  const control = settings.externalController
  const [saving, setSaving] = useState(false)
  const updateSettings = useAppStore((s) => s.updateSettings)

  if (!control) return null
  const save = async (next: ExternalControllerSettings) => {
    setSaving(true)
    try {
      const res = await updateSettings({ externalController: next }, true)
      return { res, current: useAppStore.getState().settings?.externalController }
    } finally {
      setSaving(false)
    }
  }

  return (
    <section>
      <PrismGroupLabel text={strings.controllerTitle} />
      <PrismGroupedCard>
        <ApiSection settings={settings} native={false} saving={saving} save={save} />
        {control.native && (
          <>
            <PrismHairlineDivider startIndent={control.enabled ? 18 : 52} />
            <ApiSection settings={settings} native saving={saving} save={save} />
          </>
        )}
      </PrismGroupedCard>
    </section>
  )
}

const ApiSection: React.FC<{
  settings: AppSettings
  native: boolean
  saving: boolean
  save: (next: ExternalControllerSettings) => Promise<{
    res: {
      ok: boolean
      busyPort?: boolean
      hostUnavailable?: boolean
      busyKind?: 'clash' | 'native'
      busyPortNum?: number
      error?: string
    }
    current: ExternalControllerSettings | undefined
  }>
}> = ({ settings, native, saving, save }) => {
  const strings = resolveStrings(settings.language)
  const toast = useAppStore((s) => s.toast)
  const panelReady = useAppStore(({ status, coreDisconnected }) => native && !coreDisconnected &&
    status?.state === 'RUNNING' && status.nativeDashboardReady && status.activeNativePort === settings.externalController.native.port)
  const panel = resolvedLanguage(settings.language) === 'EN' ? ['Local dashboard', 'Open in browser', 'Reopen from here after refreshing the page']
    : resolvedLanguage(settings.language) === 'ZH_TW' ? ['本機儀表板', '在瀏覽器中開啟', '重新整理頁面後，請從這裡再次開啟']
      : ['本机仪表盘', '在浏览器中打开', '刷新页面后，请从这里重新打开']
  const [editor, setEditor] = useState<Editor | null>(null)
  const [draft, setDraft] = useState('')
  const [hostDraft, setHostDraft] = useState(defaultHost)
  const [visible, setVisible] = useState(false)
  const [copied, setCopied] = useState(false)
  const [busyPort, setBusyPort] = useState<number>()
  const [unavailableHost, setUnavailableHost] = useState<string>()

  React.useEffect(() => {
    setCopied(false)
  }, [editor, draft])

  React.useEffect(() => {
    if (!copied) return
    const timer = window.setTimeout(() => setCopied(false), 1600)
    return () => window.clearTimeout(timer)
  }, [copied])

  const control = settings.externalController
  const api = native ? control.native : control
  const other = native ? control : control.native
  const currentHost = native ? defaultHost : (normalizeControllerHost(control.host) ?? defaultHost)
  const address = formatHostPort(currentHost, api.port)
  const name = native ? 'sing-box API' : 'Clash API'

  const edit = (field: Editor, busy?: number) => {
    if (saving) return
    setVisible(false)
    setBusyPort(busy)
    setUnavailableHost(undefined)
    if (field === 'port') {
      setHostDraft(currentHost)
      setDraft(String(api.port))
    } else {
      setDraft(field === 'secret' ? api.secret : control.panelUrl)
    }
    setEditor(field)
  }
  const close = () => {
    setEditor(null)
    setDraft('')
    setHostDraft(defaultHost)
    setVisible(false)
    setBusyPort(undefined)
    setUnavailableHost(undefined)
  }
  const conflict = (port: number, host: string = currentHost) => {
    if (port === settings.mixedPort) return true
    if (!other?.enabled || port !== other.port) return false
    const clashHost = native ? (normalizeControllerHost(control.host) ?? defaultHost) : host
    return hostsOverlapLoopbackV4(clashHost)
  }

  const apply = async (
    patch: Partial<ControllerEndpoint> & { host?: string; panelUrl?: string; dashboard?: boolean },
    keepEditorOpen = false
  ): Promise<boolean> => {
    if (saving) return false
    const next = native
      ? { ...control, native: { ...control.native, ...patch } }
      : { ...control, ...patch }
    const target = native ? next.native : next
    const targetHost = native ? defaultHost : (normalizeControllerHost(next.host) ?? defaultHost)
    // A disabled controller imported from another platform can still carry a
    // wildcard. Never reuse that host when enabling it from the switch.
    if (isMacDesktop && next.enabled) next.host = normalizeControllerHost(next.host) ?? defaultHost
    if (!native && patch.host !== undefined) {
      next.host = targetHost
    }
    if (target.enabled && conflict(target.port, targetHost)) {
      edit('port')
      return false
    }
    if (target.enabled && !target.secret) target.secret = newSecret()
    const unchanged = Object.entries(patch).every(([key, value]) => {
      if (key === 'host' && !native) return currentHost === value
      return api[key as keyof typeof api] === value
    })
    if (unchanged) {
      if (!keepEditorOpen) close()
      return true
    }
    const { res } = await save(next)
    if (!res.ok) {
      // Only open the port/host editor when the daemon reports an error for this API.
      const expectedKind = native ? 'native' : 'clash'
      if (res.hostUnavailable && target.enabled && (!res.busyKind || res.busyKind === expectedKind)) {
        setBusyPort(undefined)
        setUnavailableHost(targetHost)
        setHostDraft(targetHost)
        setDraft(String(target.port))
        setEditor('port')
      } else if (res.busyPort && target.enabled && (!res.busyKind || res.busyKind === expectedKind)) {
        const busyNum = res.busyPortNum ?? target.port
        setUnavailableHost(undefined)
        setBusyPort(busyNum)
        setHostDraft(targetHost)
        setDraft(String(busyNum))
        setEditor('port')
      }
      return false
    }
    if (!keepEditorOpen) close()
    return true
  }

  const copy = async (value: string, sensitive = false) => {
    try {
      await window.hacbox.writeClipboard(value, sensitive)
      if (editor === 'secret') setCopied(true)
      toast(strings.copied, 'success')
    } catch (err) {
      toast((err as Error).message, 'error')
    }
  }

  const normalizedHost = native ? defaultHost : normalizeControllerHost(hostDraft)
  const port = Number(draft)
  const url = draft.trim().split('#')[0]
  const error = (() => {
    if (editor === 'port') {
      if (!native && normalizedHost === null) {
        if (!isMacDesktop) return strings.controllerHostError
        const locale = settings.language === 'SYSTEM' ? navigator.language : settings.language
        return !/^zh/i.test(locale) ? 'Use a local loopback address such as 127.0.0.1 or ::1.'
          : /^zh[-_](tw|hk|hant|mo)/i.test(locale) ? '請輸入本機回環位址，例如 127.0.0.1 或 ::1。'
          : '请输入本机回环地址，例如 127.0.0.1 或 ::1。'
      }
      if (!native && normalizedHost && unavailableHost === normalizedHost) return strings.controllerHostUnavailable
      if (!/^\d{1,5}$/.test(draft) || port < 1024 || port > 65535) return strings.controllerPortError
      if (conflict(port, normalizedHost ?? defaultHost)) return strings.controllerConflict
      if (busyPort === port) return strings.controllerBusy
    }
    if (editor === 'secret' && !/^[!-~]{8,128}$/.test(draft)) return strings.controllerSecretError
    if (editor === 'panel') {
      if (!isValidPanelUrl(url)) return strings.controllerUrlError
      if (panelOrigin(url) === localOriginFor(currentHost, api.port)) return strings.controllerSameUrl
    }
    return ''
  })()

  const title =
    editor === 'port'
      ? native
        ? strings.controllerPort
        : strings.controllerAddress
      : editor === 'secret'
        ? strings.controllerSecret
        : strings.controllerPanel

  const portDirty =
    editor === 'port' && (!api.enabled || port !== api.port || (!native && normalizedHost !== currentHost))
  const secretDirty = editor === 'secret' && draft !== api.secret
  const panelDirty = editor === 'panel' && url !== control.panelUrl

  return (
    <>
      <PrismSwitchRow
        glyph={native ? 'Code' : 'Tune'}
        title={name}
        checked={api.enabled}
        disabled={saving}
        detached={api.enabled}
        onChange={(enabled) => void apply({ enabled })}
      />
      {api.enabled && (
        <div className="px-3 pb-3 pt-0.5">
          <div className="rounded-[16px] overflow-hidden" style={{ backgroundColor: 'var(--hb-block)' }}>
            <PrismSettingRow
              title={native ? strings.controllerPort : strings.controllerAddress}
              valueText={address}
              onClick={() => edit('port')}
            />
            <PrismHairlineDivider startIndent={18} />
            <PrismSettingRow
              title={strings.controllerSecret}
              valueText="••••••••"
              onClick={() => edit('secret')}
            />
            <PrismHairlineDivider startIndent={18} />
            {native ? (
              <>
                <PrismSwitchRow
                  title={isRadium ? panel[0] : strings.controllerNativePanel}
                  checked={control.native.dashboard}
                  disabled={saving}
                  onChange={(dashboard) => void apply({ dashboard })}
                />
                {isRadium && panelReady && control.native.dashboard && window.hacbox.macDashboard && (
                  <>
                    <PrismHairlineDivider startIndent={18} />
                    <PrismSettingRow
                      title={panel[1]}
                      subtitle={panel[2]}
                      onClick={() => void window.hacbox.macDashboard?.().catch(() => toast(strings.controllerOpenError, 'error'))}
                    />
                  </>
                )}
              </>
            ) : (
              <PrismSettingRow
                title={strings.controllerPanel}
                valueText={panelOrigin(control.panelUrl) ? new URL(panelOrigin(control.panelUrl)).host : strings.controllerEmpty}
                onClick={() => edit('panel')}
              />
            )}
          </div>
        </div>
      )}
      {editor && (
        <PrismDialog open title={title} onClose={close} widthClass="max-w-md">
          <form
            className="space-y-4"
            onSubmit={(event) => {
              event.preventDefault()
              if (error || saving) return
              if (editor === 'port') {
                void apply(native ? { enabled: true, port } : { enabled: true, host: normalizedHost ?? defaultHost, port })
              }
              if (editor === 'secret') void apply({ secret: draft })
              if (editor === 'panel') void apply({ panelUrl: url })
            }}
          >
            <div className="space-y-2.5">
              {editor === 'port' && !native && (
                <div className="space-y-2">
                  <PrismTextField
                    label={strings.controllerHost}
                    value={hostDraft}
                    disabled={saving}
                    onChange={(value) => {
                      if (saving) return
                      setBusyPort(undefined)
                      setUnavailableHost(undefined)
                      setHostDraft(value)
                    }}
                    placeholder="127.0.0.1"
                    mono
                  />
                  <div className="flex flex-wrap gap-1.5">
                    {(isMacDesktop ? [defaultHost, '::1'] : [defaultHost, '0.0.0.0', '::1']).map((preset) => (
                      <PrismPillButton
                        key={preset}
                        size="sm"
                        variant={normalizedHost === preset ? 'primary' : 'secondary'}
                        disabled={saving}
                        onClick={() => {
                          setBusyPort(undefined)
                          setUnavailableHost(undefined)
                          setHostDraft(preset)
                        }}
                      >
                        {preset}
                      </PrismPillButton>
                    ))}
                  </div>
                  {!isMacDesktop && normalizedHost && !isLoopbackHost(normalizedHost) && (
                    <p className="text-[12px] pl-0.5 leading-snug" style={{ color: 'var(--hb-amber)' }}>
                      {strings.controllerNonLoopbackHint}
                    </p>
                  )}
                </div>
              )}
              <PrismTextField
                label={editor === 'port' && !native ? strings.controllerPort : undefined}
                value={draft}
                disabled={saving}
                onChange={(value) => {
                  if (saving) return
                  if (editor === 'port' && !/^\d{0,5}$/.test(value)) return
                  setBusyPort(undefined)
                  setDraft(value)
                }}
                type={editor === 'secret' && !visible ? 'password' : 'text'}
                placeholder={editor === 'panel' ? strings.controllerEmpty : editor === 'port' ? '9090' : title}
                mono
                trailing={
                  editor === 'secret' ? (
                    <button
                      type="button"
                      aria-label={visible ? strings.controllerHide : strings.controllerShow}
                      title={visible ? strings.controllerHide : strings.controllerShow}
                      onClick={() => setVisible((v) => !v)}
                      className="h-7 w-7 rounded-full flex items-center justify-center hb-interactive hover:bg-black/[0.06] dark:hover:bg-white/[0.08] active:scale-92 cursor-pointer"
                      style={{ color: 'var(--hb-text-muted)' }}
                    >
                      <HacIcon glyph={visible ? 'EyeOff' : 'Eye'} size={15} />
                    </button>
                  ) : undefined
                }
              />
              {error && (
                <p role="alert" className="text-[12.5px] pl-1" style={{ color: 'var(--hb-red)' }}>
                  {error}
                </p>
              )}
              <div className="flex flex-wrap gap-2">
                {editor === 'port' && (
                  <PrismPillButton
                    size="sm"
                    variant="secondary"
                    disabled={!!error || saving}
                    onClick={() => {
                      const submittedPort = port
                      const submittedHost = normalizedHost ?? defaultHost
                      const shouldSave = portDirty
                      void (async () => {
                        if (shouldSave) {
                          const ok = await apply(
                            native ? { enabled: true, port: submittedPort } : { enabled: true, host: submittedHost, port: submittedPort }
                          )
                          if (!ok) return
                          const st = useAppStore.getState().status
                          if (st?.state !== 'RUNNING') {
                            toast(strings.controllerSavedPendingStart, 'info')
                            return
                          }
                          const livePort = native ? st.activeNativePort : st.activeClashPort
                          if (livePort !== submittedPort || (!native && st.activeClashHost && st.activeClashHost !== submittedHost)) {
                            toast(strings.controllerOpenError, 'error')
                            return
                          }
                        }
                        await copy(localOriginFor(submittedHost, submittedPort))
                      })()
                    }}
                  >
                    {portDirty
                      ? strings.controllerSaveAndCopy
                      : !native && normalizedHost && isWildcardHost(normalizedHost)
                        ? strings.controllerCopyLocalAddress
                        : strings.controllerCopyAddress}
                  </PrismPillButton>
                )}
                {editor === 'secret' && (
                  <>
                    <PrismPillButton size="sm" variant="secondary" disabled={saving} onClick={() => setDraft(newSecret())}>
                      {strings.controllerGenerate}
                    </PrismPillButton>
                    <PrismPillButton
                      size="sm"
                      variant="secondary"
                      disabled={!!error || saving}
                      glyph={copied ? 'Check' : undefined}
                      onClick={() => {
                        const submittedSecret = draft
                        const shouldSave = secretDirty
                        const expectedPort = api.port
                        void (async () => {
                          if (shouldSave) {
                            // Keep the editor mounted until the clipboard write can show feedback.
                            const ok = await apply({ secret: submittedSecret }, true)
                            if (!ok) return
                            const st = useAppStore.getState().status
                            if (st?.state !== 'RUNNING') {
                              toast(strings.controllerSavedPendingStart, 'info')
                              return
                            }
                            const livePort = native ? st.activeNativePort : st.activeClashPort
                            if (livePort !== expectedPort) {
                              toast(strings.controllerOpenError, 'error')
                              return
                            }
                          }
                          await copy(submittedSecret, true)
                        })()
                      }}
                    >
                      {secretDirty ? strings.controllerSaveAndCopy : strings.controllerCopy}
                    </PrismPillButton>
                  </>
                )}
                {editor === 'panel' && (
                  <>
                    <PrismPillButton size="sm" variant="secondary" disabled={saving} onClick={() => setDraft(defaultPanel)}>
                      MetaCubeXD
                    </PrismPillButton>
                    <PrismPillButton size="sm" variant="secondary" disabled={saving} onClick={() => setDraft('')}>
                      {strings.controllerNone}
                    </PrismPillButton>
                    {url && !error && (
                      <PrismPillButton
                        size="sm"
                        variant="secondary"
                        disabled={saving}
                        onClick={() => {
                          const submittedUrl = url
                          const shouldSave = panelDirty
                          const expectedPort = api.port
                          void (async () => {
                            if (shouldSave) {
                              const ok = await apply({ panelUrl: submittedUrl })
                              if (!ok) return
                              const st = useAppStore.getState().status
                              if (st?.state !== 'RUNNING') {
                                toast(strings.controllerSavedPendingStart, 'info')
                                return
                              }
                              if (st.activeClashPort !== expectedPort) {
                                toast(strings.controllerOpenError, 'error')
                                return
                              }
                            }
                            await window.hacbox
                              .openExternal(submittedUrl)
                              .catch(() => toast(strings.controllerOpenError, 'error'))
                          })()
                        }}
                      >
                        {panelDirty ? strings.controllerSaveAndOpen : strings.controllerOpen}
                      </PrismPillButton>
                    )}
                  </>
                )}
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <PrismPillButton variant="ghost" onClick={close}>
                {strings.cancel}
              </PrismPillButton>
              <PrismPillButton type="submit" variant="primary" disabled={!!error || saving}>
                {strings.save}
              </PrismPillButton>
            </div>
          </form>
        </PrismDialog>
      )}
    </>
  )
}
