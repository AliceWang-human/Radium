import React, { useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { macText } from '@/utils/macAccess'
import { isMacDesktop, isMacLab } from '@/utils/identity'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import {
  PrismCard,
  PrismConfirmDialog,
  PrismDialog,
  PrismGroupLabel,
  PrismGroupedCard,
  PrismHairlineDivider,
  PrismPillButton,
  PrismSegmentedControl,
  PrismSelect,
  PrismSettingRow,
  PrismSwitchRow,
  PrismTextField,
  PulsingStatusDot,
  TinyTagPill
} from '@/prism/PrismKit'
import { PrismPageShell } from '@/prism/PrismLayout'
import { useAppStore } from '@/store/useAppStore'
import type { TailscaleConfig, TailscalePeerStatus, TailscalePingResult } from '@shared/types'

function validateControlUrl(raw: string): boolean {
  const trimmed = raw.trim()
  if (!trimmed) return true
  try {
    const u = new URL(trimmed)
    return (u.protocol === 'http:' || u.protocol === 'https:') && Boolean(u.host)
  } catch {
    return false
  }
}

function peerDisplayName(peer: TailscalePeerStatus, suffix?: string): string {
  const host = (peer.hostName || '').trim()
  if (host) return host
  const dns = (peer.dnsName || '').replace(/\.$/, '').trim()
  if (suffix && dns.endsWith(`.${suffix}`)) {
    return dns.slice(0, -(suffix.length + 1)) || dns
  }
  return dns || peer.tailscaleIps?.[0] || peer.stableId
}

function formatUnixSec(tsSec?: number): string {
  if (!tsSec || tsSec <= 0) return ''
  try {
    return new Date(tsSec * 1000).toLocaleString()
  } catch {
    return ''
  }
}

export const TailscalePage: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
  const settings = useAppStore((s) => s.settings)
  const status = useAppStore((s) => s.status)
  const tsStatus = useAppStore((s) => s.tailscaleStatus)
  const updateSettings = useAppStore((s) => s.updateSettings)
  const refreshTailscaleStatus = useAppStore((s) => s.refreshTailscaleStatus)
  const setTailscaleExitNode = useAppStore((s) => s.setTailscaleExitNode)
  const pingTailscalePeer = useAppStore((s) => s.pingTailscalePeer)
  const logoutTailscale = useAppStore((s) => s.logoutTailscale)
  const goBack = useAppStore((s) => s.goBack)
  const toast = useAppStore((s) => s.toast)

  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const locale = settings?.language === 'SYSTEM' ? navigator.language : settings?.language || 'ZH_CN'
  const localNote = !/^zh/i.test(locale)
    ? 'To reach Tailscale through Barium Lab, configure the app to use the local proxy address on the dashboard.'
    : /^zh[-_](tw|hk|hant|mo)/i.test(locale) ? '若要透過 Barium Lab 存取 Tailscale，請在應用程式中設定首頁顯示的本機代理位址。'
    : '通过 Barium Lab 访问 Tailscale 时，请在应用中设置首页显示的本地代理地址。'
  const coreRunning = status?.state === 'RUNNING'
  const tsCfg: TailscaleConfig = settings?.tailscale || { enabled: false, detourMode: 'DIRECT' }

  const [tab, setTab] = useState<'status' | 'settings'>('status')
  const [hostname, setHostname] = useState(tsCfg.hostname || '')
  const [controlUrl, setControlUrl] = useState(tsCfg.controlUrl || '')
  const t = macText(settings?.language)
  const savedKey = useAppStore(s => s.tailscaleAuthKeySet)
  const [clearKey, setClearKey] = useState(false)
  const [authKey, setAuthKey] = useState(isMacDesktop ? '' : tsCfg.authKey || '')
  const [showAuthKey, setShowAuthKey] = useState(false)
  const [ephemeral, setEphemeral] = useState(Boolean(tsCfg.ephemeral))
  const [acceptRoutes, setAcceptRoutes] = useState(Boolean(tsCfg.acceptRoutes))
  const [exitNodeAllowLanAccess, setExitNodeAllowLanAccess] = useState(Boolean(tsCfg.exitNodeAllowLanAccess))
  const [detourMode, setDetourMode] = useState<'DIRECT' | 'PROXY'>(
    (tsCfg.detourMode || '').toUpperCase() === 'PROXY' ? 'PROXY' : 'DIRECT'
  )
  const [saving, setSaving] = useState(false)
  const [switchingExit, setSwitchingExit] = useState(false)
  const [signOutConfirmOpen, setSignOutConfirmOpen] = useState(false)
  const [signingOut, setSigningOut] = useState(false)

  const [selectedPeerId, setSelectedPeerId] = useState<string | null>(null)
  const [pinging, setPinging] = useState(false)
  const [pingResult, setPingResult] = useState<TailscalePingResult | null>(null)
  const [pingError, setPingError] = useState('')

  const savingRef = useRef(false)
  const buildTailscaleSig = (cfg: TailscaleConfig) =>
    JSON.stringify([
      cfg.hostname || '',
      cfg.controlUrl || '',
      cfg.authKey || '',
      Boolean(cfg.ephemeral),
      Boolean(cfg.acceptRoutes),
      Boolean(cfg.exitNodeAllowLanAccess),
      (cfg.detourMode || '').toUpperCase() === 'PROXY' ? 'PROXY' : 'DIRECT'
    ])
  const lastSyncedSigRef = useRef(buildTailscaleSig(tsCfg))

  useEffect(() => {
    void refreshTailscaleStatus().catch(() => undefined)
  }, [refreshTailscaleStatus, coreRunning, tsCfg.enabled])

  useEffect(() => {
    if (savingRef.current) return
    const nextSig = buildTailscaleSig(tsCfg)
    if (nextSig === lastSyncedSigRef.current) return
    lastSyncedSigRef.current = nextSig
    setHostname(tsCfg.hostname || '')
    setControlUrl(tsCfg.controlUrl || '')
    setAuthKey(isMacDesktop ? '' : tsCfg.authKey || '')
    setShowAuthKey(false)
    setClearKey(false)
    setEphemeral(Boolean(tsCfg.ephemeral))
    setAcceptRoutes(Boolean(tsCfg.acceptRoutes))
    setExitNodeAllowLanAccess(Boolean(tsCfg.exitNodeAllowLanAccess))
    setDetourMode((tsCfg.detourMode || '').toUpperCase() === 'PROXY' ? 'PROXY' : 'DIRECT')
  }, [
    tsCfg.hostname,
    tsCfg.controlUrl,
    tsCfg.authKey,
    tsCfg.ephemeral,
    tsCfg.acceptRoutes,
    tsCfg.exitNodeAllowLanAccess,
    tsCfg.detourMode
  ])

  const resetKeyDraft = () => {
    if (isMacDesktop) setAuthKey('')
    setShowAuthKey(false)
    setClearKey(false)
  }
  const controlUrlValid = validateControlUrl(controlUrl)
  const settingsDirty =
    hostname.trim() !== (tsCfg.hostname || '').trim() ||
    controlUrl.trim() !== (tsCfg.controlUrl || '').trim() ||
    clearKey || authKey.trim() !== (tsCfg.authKey || '').trim() ||
    ephemeral !== Boolean(tsCfg.ephemeral) ||
    acceptRoutes !== Boolean(tsCfg.acceptRoutes) ||
    exitNodeAllowLanAccess !== Boolean(tsCfg.exitNodeAllowLanAccess) ||
    detourMode !== ((tsCfg.detourMode || '').toUpperCase() === 'PROXY' ? 'PROXY' : 'DIRECT')

  const copyValue = async (val: string, sensitive = false) => {
    if (!val) return
    try {
      await window.hacbox.writeClipboard(val, sensitive)
      toast(strings.copied, 'success')
    } catch (err) {
      toast((err as Error).message, 'error')
    }
  }

  const toggleEnabled = async (nextEnabled: boolean) => {
    setSaving(true)
    try {
      const nextCfg: TailscaleConfig = {
        ...tsCfg,
        enabled: nextEnabled
      }
      await updateSettings({ tailscale: nextCfg }, true, ['enabled'])
    } catch (err) {
      toast((err as Error).message, 'error')
    } finally {
      setSaving(false)
    }
  }

  const handleSaveSettings = async () => {
    if (!controlUrlValid) {
      toast(strings.tailscaleControlUrlInvalid, 'error')
      return
    }
    const nextHostname = hostname.trim()
    const nextControlUrl = controlUrl.trim()
    const nextAuthKey = authKey.trim()
    const curDetourMode: 'DIRECT' | 'PROXY' =
      (tsCfg.detourMode || '').toUpperCase() === 'PROXY' ? 'PROXY' : 'DIRECT'
    const changedFields: string[] = []
    if (nextHostname !== (tsCfg.hostname || '').trim()) changedFields.push('hostname')
    if (nextControlUrl !== (tsCfg.controlUrl || '').trim()) changedFields.push('controlUrl')
    if (clearKey || nextAuthKey !== (tsCfg.authKey || '').trim()) changedFields.push('authKey')
    if (savedKey && changedFields.includes('controlUrl') && !changedFields.includes('authKey')) {
      toast(t('更换控制服务器前，请重新输入或清除密钥。', '更換控制伺服器前，請重新輸入或清除金鑰。', 'Re-enter or clear the saved key before changing servers.'), 'error')
      return
    }
    if (ephemeral !== Boolean(tsCfg.ephemeral)) changedFields.push('ephemeral')
    if (acceptRoutes !== Boolean(tsCfg.acceptRoutes)) changedFields.push('acceptRoutes')
    if (exitNodeAllowLanAccess !== Boolean(tsCfg.exitNodeAllowLanAccess)) {
      changedFields.push('exitNodeAllowLanAccess')
    }
    if (detourMode !== curDetourMode) changedFields.push('detourMode')
    if (changedFields.length === 0) return

    savingRef.current = true
    setSaving(true)
    try {
      const nextCfg: TailscaleConfig = {
        ...tsCfg,
        hostname: nextHostname,
        controlUrl: nextControlUrl,
        authKey: nextAuthKey,
        ephemeral,
        acceptRoutes,
        exitNodeAllowLanAccess,
        detourMode
      }
      const res = await updateSettings({ tailscale: nextCfg }, Boolean(tsCfg.enabled), changedFields)
      if (res.ok) {
        lastSyncedSigRef.current = buildTailscaleSig(isMacDesktop ? { ...nextCfg, authKey: '' } : nextCfg)
        resetKeyDraft()
        toast(strings.tailscaleSettingsSaved, 'success')
      }
    } catch (err) {
      toast((err as Error).message, 'error')
    } finally {
      savingRef.current = false
      setSaving(false)
    }
  }

  const handleSelectExitNode = async (stableId: string) => {
    setSwitchingExit(true)
    try {
      const peer = (tsStatus.peers || []).find((p) => p.stableId === stableId)
      const exitValue = stableId ? peer?.tailscaleIps?.[0] || peer?.hostName || stableId : ''
      await setTailscaleExitNode(stableId, exitValue)
    } catch (err) {
      toast((err as Error).message, 'error')
    } finally {
      setSwitchingExit(false)
    }
  }

  const handleClearSavedExit = async () => {
    setSwitchingExit(true)
    try {
      await setTailscaleExitNode('', '')
    } catch (err) {
      toast((err as Error).message, 'error')
    } finally {
      setSwitchingExit(false)
    }
  }

  const handleSignOut = async () => {
    setSigningOut(true)
    try {
      await logoutTailscale()
      setSignOutConfirmOpen(false)
      toast(strings.tailscaleSignOutDone, 'success')
      setTab('status')
    } catch (err) {
      toast((err as Error).message, 'error')
    } finally {
      setSigningOut(false)
    }
  }

  const peers = tsStatus.peers || []
  const onlinePeers = useMemo(() => peers.filter((p) => p.online), [peers])
  const offlinePeers = useMemo(() => peers.filter((p) => !p.online), [peers])
  const exitCandidates = useMemo(
    () => peers.filter((p) => p.exitNodeOption && p.online && (p.tailscaleIps?.length || 0) > 0),
    [peers]
  )
  const selectedPeer = useMemo(
    () => peers.find((p) => p.stableId === selectedPeerId) || null,
    [peers, selectedPeerId]
  )

  const pingGeneration = useRef(0)
  const handleOpenPeer = (peer: TailscalePeerStatus) => {
    ++pingGeneration.current
    setSelectedPeerId(peer.stableId)
    setPingResult(null)
    setPingError('')
    setPinging(false)
  }

  const handlePingSelectedPeer = async () => {
    const ip = selectedPeer?.tailscaleIps?.[0]
    if (!ip || pinging) return
    const generation = ++pingGeneration.current
    setPinging(true)
    setPingError('')
    try {
      const res = await pingTailscalePeer(ip, 8000)
      if (generation !== pingGeneration.current) return
      if (res.error) {
        setPingResult(null)
        setPingError(res.error)
      } else {
        setPingResult(res)
      }
    } catch (err) {
      if (generation !== pingGeneration.current) return
      setPingResult(null)
      setPingError(String(err).includes('mac_probe_cancelled') ? '' : (err as Error).message)
    } finally {
      if (generation === pingGeneration.current) setPinging(false)
    }
  }

  const phase = useMemo(() => {
    if (!tsCfg.enabled) return 'off' as const
    if (!coreRunning) return 'idle' as const
    if (tsStatus.running && !tsStatus.endpointActive && !tsStatus.error) return 'inactive' as const
    if (tsStatus.backendState === 'Running') return 'connected' as const
    if (tsStatus.backendState === 'NeedsLogin') return 'needsLogin' as const
    if (tsStatus.backendState === 'NeedsMachineAuth') return 'needsApproval' as const
    if (tsStatus.error) return 'failed' as const
    return 'connecting' as const
  }, [tsCfg.enabled, coreRunning, tsStatus.running, tsStatus.endpointActive, tsStatus.backendState, tsStatus.error])

  const activeExitId = tsStatus.exitNode?.stableId || ''
  const exitOptions = useMemo(() => {
    const opts: { value: string; label: string }[] = [{ value: '', label: strings.tailscaleExitNodeNone }]
    for (const p of exitCandidates) {
      const label = peerDisplayName(p, tsStatus.magicDnsSuffix)
      opts.push({ value: p.stableId, label })
    }
    if (activeExitId && !opts.some((o) => o.value === activeExitId) && tsStatus.exitNode) {
      opts.push({
        value: activeExitId,
        label: peerDisplayName(tsStatus.exitNode, tsStatus.magicDnsSuffix)
      })
    }
    return opts
  }, [exitCandidates, activeExitId, tsStatus.exitNode, tsStatus.magicDnsSuffix, strings.tailscaleExitNodeNone])

  const renderPeerRow = (peer: TailscalePeerStatus) => {
    const name = peerDisplayName(peer, tsStatus.magicDnsSuffix)
    const primaryIp = peer.tailscaleIps?.[0] || ''
    const isCurrentExit = peer.exitNode || (Boolean(activeExitId) && peer.stableId === activeExitId)
    return (
      <button
        key={peer.stableId}
        type="button"
        onClick={() => handleOpenPeer(peer)}
        className="w-full flex items-center gap-3 px-4 py-3 text-left transition-colors hover:bg-[var(--hb-block)] cursor-pointer"
      >
        <span
          className="w-2.5 h-2.5 rounded-full shrink-0"
          style={{
            backgroundColor: peer.online ? 'var(--hb-green)' : 'var(--hb-text-muted)',
            opacity: peer.online ? 1 : 0.35
          }}
        />
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2 min-w-0">
            <span className="text-[14px] font-medium truncate">{name}</span>
            {isCurrentExit && <TinyTagPill text={strings.tailscaleCurrentExitBadge} accentColor="var(--hb-primary)" />}
            {!isCurrentExit && peer.exitNodeOption && <TinyTagPill text={strings.tailscaleExitOptionBadge} />}
          </div>
          {primaryIp && (
            <div className="text-[12px] font-mono truncate mt-0.5" style={{ color: 'var(--hb-text-muted)' }}>
              {primaryIp}
              {peer.os ? ` · ${peer.os}` : ''}
            </div>
          )}
        </div>
        <HacIcon glyph="ChevronRight" size={16} color="var(--hb-text-muted)" />
      </button>
    )
  }

  return (
    <PrismPageShell
      title={strings.tailscaleTitle}
      embedded={embedded}
      onBack={embedded ? undefined : goBack}
      actions={
        <PrismSegmentedControl
          value={tab}
          options={[
            { value: 'status', label: strings.tailscaleTabStatus },
            { value: 'settings', label: strings.tailscaleTabSettings }
          ]}
          onChange={(v) => { if (v === 'status') resetKeyDraft(); setTab(v as 'status' | 'settings') }}
        />
      }
    >
      <div className="max-w-3xl space-y-5">
        {/* Keep the same body-level lifecycle as a Prism editor. No draft data leaves React. */}
        {isMacDesktop && (settingsDirty || saving) && createPortal(<span hidden data-lightweight-draft="" />, document.body)}
        {tab === 'status' ? (
          phase !== 'connected' ? (
            <div className="space-y-4">
              <PrismCard className="p-7 flex flex-col items-center text-center">
                <div
                  className="w-14 h-14 rounded-2xl flex items-center justify-center mb-4"
                  style={{
                    backgroundColor:
                      phase === 'needsLogin' || phase === 'needsApproval'
                        ? 'rgba(245, 158, 11, 0.14)'
                        : phase === 'failed'
                          ? 'rgba(239, 68, 68, 0.12)'
                          : 'rgba(var(--hb-primary-rgb), 0.12)'
                  }}
                >
                  <HacIcon
                    glyph="Tailscale"
                    size={28}
                    color={
                      phase === 'needsLogin' || phase === 'needsApproval'
                        ? 'var(--hb-amber)'
                        : phase === 'failed'
                          ? 'var(--hb-red)'
                          : 'var(--hb-primary)'
                    }
                  />
                </div>
                <h2 className="text-[17px] font-semibold tracking-tight">
                  {phase === 'off'
                    ? strings.tailscaleOff
                    : phase === 'idle'
                      ? strings.tailscaleIdle
                      : phase === 'inactive'
                        ? strings.tailscaleNotLoadedInConfig
                        : phase === 'needsLogin'
                          ? strings.tailscaleSignInTitle
                          : phase === 'needsApproval'
                            ? strings.tailscaleApprovalTitle
                            : phase === 'failed'
                              ? strings.tailscaleFailed
                              : strings.tailscaleConnecting}
                </h2>
                <p className="text-[13px] mt-1.5 max-w-md leading-relaxed" style={{ color: 'var(--hb-text-muted)' }}>
                  {phase === 'off'
                    ? strings.tailscaleEnableHint
                    : phase === 'idle'
                      ? strings.tailscaleStartHint
                      : phase === 'inactive'
                        ? strings.tailscaleNotLoadedDesc
                        : phase === 'needsLogin'
                          ? strings.tailscaleSignInDesc
                          : phase === 'needsApproval'
                            ? [
                                tsStatus.self ? peerDisplayName(tsStatus.self, tsStatus.magicDnsSuffix) : '',
                                strings.tailscaleApprovalDesc
                              ]
                                .filter(Boolean)
                                .join(' · ')
                            : phase === 'failed'
                              ? tsStatus.error || strings.tailscaleFailedHint
                              : strings.tailscaleConnectingDesc}
                </p>

                <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
                  {phase === 'off' && (
                    <PrismPillButton
                      variant="primary"
                      disabled={saving}
                      onClick={() => void toggleEnabled(true)}
                    >
                      {strings.tailscaleEnableBtn}
                    </PrismPillButton>
                  )}
                  {phase === 'needsLogin' && tsStatus.authUrl && (
                    <>
                      <PrismPillButton
                        variant="primary"
                        onClick={() => void window.hacbox.openExternal(tsStatus.authUrl!)}
                      >
                        {strings.tailscaleOpenBrowserLogin}
                      </PrismPillButton>
                      <PrismPillButton
                        variant="secondary"
                        glyph="Copy"
                        onClick={() => void copyValue(tsStatus.authUrl!, true)}
                      >
                        {strings.tailscaleCopyLoginLink}
                      </PrismPillButton>
                    </>
                  )}
                  {phase === 'failed' && (
                    <PrismPillButton variant="secondary" onClick={() => setTab('settings')}>
                      {strings.tailscaleTabSettings}
                    </PrismPillButton>
                  )}
                </div>
              </PrismCard>

              {Boolean(tsCfg.exitNode) && (
                <PrismGroupedCard>
                  <PrismSettingRow
                    title={strings.tailscaleSavedExitLabel(tsCfg.exitNode!)}
                    valueText={strings.delete}
                    showChevron={false}
                    onClick={() => void handleClearSavedExit()}
                  />
                </PrismGroupedCard>
              )}
            </div>
          ) : (
            <>
              {/* Connected summary hero */}
              <PrismCard className="p-5">
                <div className="flex items-center justify-between gap-4">
                  <div className="flex items-center gap-3.5 min-w-0">
                    <div
                      className="w-11 h-11 rounded-2xl flex items-center justify-center shrink-0"
                      style={{ backgroundColor: 'rgba(var(--hb-primary-rgb), 0.12)' }}
                    >
                      <HacIcon glyph="Tailscale" size={22} color="var(--hb-primary)" />
                    </div>
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <PulsingStatusDot active color="var(--hb-green)" />
                        <span className="text-[15.5px] font-semibold truncate">
                          {tsStatus.networkName || strings.tailscaleConnected}
                        </span>
                      </div>
                      {tsStatus.magicDnsSuffix && (
                        <div className="text-[12px] font-mono truncate mt-0.5" style={{ color: 'var(--hb-text-muted)' }}>
                          {tsStatus.magicDnsSuffix}
                        </div>
                      )}
                    </div>
                  </div>
                  <TinyTagPill
                    text={strings.tailscaleOnlineSection(onlinePeers.length)}
                    accentColor="var(--hb-green)"
                  />
                </div>
              </PrismCard>

              {/* Exit Node Selector */}
              <div>
                <PrismGroupedCard>
                  <div className="flex items-center justify-between gap-3 px-4 py-3">
                    <div className="flex items-center gap-3 min-w-0">
                      <HacIcon glyph="Route" size={18} color="var(--hb-primary)" />
                      <span className="text-[14px] font-medium">{strings.tailscaleExitNodeLabel}</span>
                    </div>
                    {exitOptions.length <= 1 ? (
                      <span className="text-[13px]" style={{ color: 'var(--hb-text-muted)' }}>
                        {strings.tailscaleExitNodeNoneAvailable}
                      </span>
                    ) : (
                      <div className={switchingExit ? 'opacity-60 pointer-events-none' : ''}>
                        <PrismSelect
                          value={activeExitId}
                          options={exitOptions}
                          align="right"
                          onChange={(val) => void handleSelectExitNode(val)}
                        />
                      </div>
                    )}
                  </div>
                </PrismGroupedCard>
                <p className="text-[12px] mt-1.5 px-1.5" style={{ color: 'var(--hb-text-muted)' }}>
                  {strings.tailscaleExitNodeNote}
                </p>
              </div>

              {/* This Device */}
              {tsStatus.self && (
                <div>
                  <PrismGroupLabel text={strings.tailscaleThisDevice} />
                  <PrismGroupedCard>
                    <PrismSettingRow
                      title={strings.tailscaleDeviceName}
                      valueText={peerDisplayName(tsStatus.self, tsStatus.magicDnsSuffix)}
                      showChevron={false}
                      trailing={<HacIcon glyph="Copy" size={15} color="var(--hb-text-muted)" />}
                      onClick={() => void copyValue(peerDisplayName(tsStatus.self!, tsStatus.magicDnsSuffix))}
                    />
                    {(tsStatus.self.tailscaleIps || []).map((ip) => (
                      <React.Fragment key={ip}>
                        <PrismHairlineDivider startIndent={16} />
                        <PrismSettingRow
                          title={ip.includes(':') ? 'IPv6' : 'IPv4'}
                          valueText={ip}
                          showChevron={false}
                          trailing={<HacIcon glyph="Copy" size={15} color="var(--hb-text-muted)" />}
                          onClick={() => void copyValue(ip)}
                        />
                      </React.Fragment>
                    ))}
                  </PrismGroupedCard>
                </div>
              )}

              {/* Peers list */}
              {peers.length === 0 ? (
                <PrismCard className="p-6 text-center text-[13px]" style={{ color: 'var(--hb-text-muted)' }}>
                  {strings.tailscaleNoPeers}
                </PrismCard>
              ) : (
                <>
                  {onlinePeers.length > 0 && (
                    <div>
                      <PrismGroupLabel text={strings.tailscaleOnlineSection(onlinePeers.length)} />
                      <PrismGroupedCard>
                        {onlinePeers.map((peer, idx) => (
                          <React.Fragment key={peer.stableId}>
                            {idx > 0 && <PrismHairlineDivider startIndent={38} />}
                            {renderPeerRow(peer)}
                          </React.Fragment>
                        ))}
                      </PrismGroupedCard>
                    </div>
                  )}
                  {offlinePeers.length > 0 && (
                    <div>
                      <PrismGroupLabel text={strings.tailscaleOfflineSection(offlinePeers.length)} />
                      <PrismGroupedCard>
                        {offlinePeers.map((peer, idx) => (
                          <React.Fragment key={peer.stableId}>
                            {idx > 0 && <PrismHairlineDivider startIndent={38} />}
                            {renderPeerRow(peer)}
                          </React.Fragment>
                        ))}
                      </PrismGroupedCard>
                    </div>
                  )}
                </>
              )}
            </>
          )
        ) : (
          /* Settings Tab (aligned with FlClash TailscaleView) */
          <div className="space-y-5">
            <div>
              <PrismGroupedCard>
                <PrismSwitchRow
                  glyph="Tailscale"
                  title={strings.tailscaleEnableLabel}
                  checked={Boolean(tsCfg.enabled)}
                  disabled={saving}
                  onChange={(v) => void toggleEnabled(v)}
                />
              </PrismGroupedCard>
              {(isMacLab || !settings?.tunEnabled) && (
                <p className="text-[12px] mt-1.5 px-1.5" style={{ color: 'var(--hb-text-muted)' }}>
                  {isMacLab ? localNote : strings.tailscaleTunOffNote}
                </p>
              )}
            </div>

            {/* Control Plane Proxy */}
            <div>
              <PrismGroupLabel text={strings.tailscaleDetourSection} />
              <PrismGroupedCard className="p-4 space-y-2.5">
                <PrismSegmentedControl
                  fullWidth
                  value={detourMode}
                  options={[
                    { value: 'DIRECT', label: strings.tailscaleDetourDirect },
                    { value: 'PROXY', label: strings.tailscaleDetourProxy }
                  ]}
                  onChange={(v) => setDetourMode(v as 'DIRECT' | 'PROXY')}
                />
                <p className="text-[12px] leading-relaxed" style={{ color: 'var(--hb-text-muted)' }}>
                  {strings.tailscaleDetourNote}
                </p>
              </PrismGroupedCard>
            </div>

            {/* This Device */}
            <div>
              <PrismGroupLabel text={strings.tailscaleThisDevice} />
              <PrismGroupedCard>
                <div className="p-4 space-y-2">
                  <PrismTextField
                    label={strings.tailscaleHostnameLabel}
                    value={hostname}
                    onChange={setHostname}
                  />
                  <p className="text-[11.5px] pl-1" style={{ color: 'var(--hb-text-muted)' }}>
                    {strings.tailscaleHostnameHint}
                  </p>
                </div>
                <PrismHairlineDivider startIndent={16} />
                <PrismSwitchRow
                  title={strings.tailscaleEphemeralLabel}
                  checked={ephemeral}
                  onChange={setEphemeral}
                />
              </PrismGroupedCard>
            </div>

            {/* Routing */}
            <div>
              <PrismGroupLabel text={strings.tailscaleRoutingSection} />
              <PrismGroupedCard>
                <PrismSwitchRow
                  title={strings.tailscaleAcceptRoutesLabel}
                  checked={acceptRoutes}
                  onChange={setAcceptRoutes}
                />
                <PrismHairlineDivider startIndent={16} />
                <PrismSwitchRow
                  title={strings.tailscaleExitLanLabel}
                  checked={exitNodeAllowLanAccess}
                  onChange={setExitNodeAllowLanAccess}
                />
              </PrismGroupedCard>
              {!isMacLab && settings?.bypassLan && acceptRoutes && (
                <p className="text-[12px] mt-1.5 px-1.5" style={{ color: 'var(--hb-text-muted)' }}>
                  {strings.tailscaleSubnetBypassNote}
                </p>
              )}
            </div>

            {/* Sign-In & Control Server */}
            <div>
              <PrismGroupLabel text={strings.tailscaleSignInSection} />
              <PrismGroupedCard className="p-4 space-y-4">
                <div>
                  <PrismTextField
                    label={strings.tailscaleControlUrlLabel}
                    value={controlUrl}
                    onChange={setControlUrl}
                    mono
                  />
                  <p
                    className="text-[11.5px] pl-1 mt-1"
                    style={{ color: controlUrlValid ? 'var(--hb-text-muted)' : 'var(--hb-red)' }}
                  >
                    {controlUrlValid ? strings.tailscaleControlUrlHint : strings.tailscaleControlUrlInvalid}
                  </p>
                </div>

                <div>
                  <PrismTextField
                    label={strings.tailscaleAuthKeyLabel}
                    value={authKey}
                    onChange={(v) => { setClearKey(false); setAuthKey(v) }}
                    placeholder={savedKey && !clearKey ? t('已保存，留空保持不变', '已儲存，留空保持不變', 'Saved. Leave blank to keep.') : undefined}
                    type={showAuthKey ? 'text' : 'password'}
                    mono
                    trailing={
                      <button
                        type="button"
                        onClick={() => setShowAuthKey((v) => !v)}
                        className="p-1 rounded-lg hover:bg-black/5 cursor-pointer"
                      >
                        <HacIcon glyph={showAuthKey ? 'EyeOff' : 'Eye'} size={16} color="var(--hb-text-muted)" />
                      </button>
                    }
                  />
                  <p className="text-[11.5px] pl-1 mt-1" style={{ color: 'var(--hb-text-muted)' }}>
                    {strings.tailscaleAuthKeyHint}
                    {savedKey && (
                      <button type="button" className="ml-2" style={{ color: 'var(--hb-primary)' }}
                        onClick={() => { setAuthKey(''); setShowAuthKey(false); setClearKey(v => !v) }}>
                        {clearKey ? t('撤销清除', '復原清除', 'Undo removal') : t('保存时清除密钥', '儲存時清除金鑰', 'Remove key on save')}
                      </button>
                    )}
                  </p>
                </div>
              </PrismGroupedCard>
            </div>

            {/* Save & Sign Out actions */}
            <div className="flex items-center justify-between gap-3 pt-1">
              <div>
                {tsCfg.enabled && coreRunning && tsStatus.endpointActive && tsStatus.backendState === 'Running' && (
                  <PrismPillButton
                    variant="ghost"
                    glyph="Logout"
                    disabled={signingOut}
                    onClick={() => setSignOutConfirmOpen(true)}
                  >
                    {strings.tailscaleSignOutBtn}
                  </PrismPillButton>
                )}
              </div>
              <PrismPillButton
                variant="primary"
                disabled={saving || !settingsDirty || !controlUrlValid}
                onClick={() => void handleSaveSettings()}
              >
                {strings.tailscaleSaveSettings}
              </PrismPillButton>
            </div>
          </div>
        )}
      </div>

      {/* Peer Detail Dialog (inspired by FlClash _PeerSheet) */}
      <PrismDialog
        open={Boolean(selectedPeer)}
        title={selectedPeer ? peerDisplayName(selectedPeer, tsStatus.magicDnsSuffix) : strings.tailscalePeerDetailTitle}
        onClose={() => { ++pingGeneration.current; setSelectedPeerId(null) }}
        widthClass="max-w-md"
      >
        {selectedPeer && (
          <div className="space-y-4">
            <PrismGroupedCard>
              <PrismSettingRow
                title={strings.tailscaleDeviceName}
                valueText={peerDisplayName(selectedPeer, tsStatus.magicDnsSuffix)}
                showChevron={false}
                trailing={<HacIcon glyph="Copy" size={14} color="var(--hb-text-muted)" />}
                onClick={() => void copyValue(peerDisplayName(selectedPeer, tsStatus.magicDnsSuffix))}
              />
              {(selectedPeer.exitNodeOption || selectedPeer.exitNode) && (
                <>
                  <PrismHairlineDivider startIndent={16} />
                  <PrismSettingRow
                    title={strings.tailscaleExitNodeLabel}
                    valueText={selectedPeer.exitNode ? strings.tailscaleCurrentExitBadge : strings.tailscaleExitOptionBadge}
                    showChevron={false}
                  />
                </>
              )}
              {(selectedPeer.tailscaleIps || []).map((ip) => (
                <React.Fragment key={ip}>
                  <PrismHairlineDivider startIndent={16} />
                  <PrismSettingRow
                    title={ip.includes(':') ? 'IPv6' : 'IPv4'}
                    valueText={ip}
                    showChevron={false}
                    trailing={<HacIcon glyph="Copy" size={14} color="var(--hb-text-muted)" />}
                    onClick={() => void copyValue(ip)}
                  />
                </React.Fragment>
              ))}
              {selectedPeer.dnsName && (
                <>
                  <PrismHairlineDivider startIndent={16} />
                  <PrismSettingRow
                    title={strings.tailscaleMagicDnsLabel}
                    valueText={selectedPeer.dnsName}
                    showChevron={false}
                    trailing={<HacIcon glyph="Copy" size={14} color="var(--hb-text-muted)" />}
                    onClick={() => void copyValue(selectedPeer.dnsName)}
                  />
                </>
              )}
              {selectedPeer.os && (
                <>
                  <PrismHairlineDivider startIndent={16} />
                  <PrismSettingRow title={strings.tailscalePeerOsLabel} valueText={selectedPeer.os} showChevron={false} />
                </>
              )}
              {!selectedPeer.online && selectedPeer.lastSeen && selectedPeer.lastSeen > 0 && (
                <>
                  <PrismHairlineDivider startIndent={16} />
                  <PrismSettingRow
                    title={strings.tailscalePeerLastSeenLabel}
                    valueText={formatUnixSec(selectedPeer.lastSeen)}
                    showChevron={false}
                  />
                </>
              )}
              {selectedPeer.keyExpiry && selectedPeer.keyExpiry > 0 && (
                <>
                  <PrismHairlineDivider startIndent={16} />
                  <PrismSettingRow
                    title={strings.tailscalePeerKeyExpiryLabel}
                    valueText={formatUnixSec(selectedPeer.keyExpiry)}
                    showChevron={false}
                  />
                </>
              )}
            </PrismGroupedCard>

            {selectedPeer.online && (selectedPeer.tailscaleIps?.length || 0) > 0 && (
              <PrismGroupedCard>
                <PrismSettingRow
                  glyph="Speed"
                  title={pinging ? strings.tailscalePinging : strings.tailscalePingBtn}
                  subtitle={
                    pingError
                      ? pingError
                      : pingResult
                        ? pingResult.isDirect
                          ? strings.tailscalePingDirect(Math.round(pingResult.latencyMs))
                          : strings.tailscalePingRelayed(
                              pingResult.derpRegionCode || pingResult.peerRelay || '',
                              Math.round(pingResult.latencyMs)
                            )
                        : undefined
                  }
                  showChevron={false}
                  onClick={() => void handlePingSelectedPeer()}
                />
              </PrismGroupedCard>
            )}
          </div>
        )}
      </PrismDialog>

      <PrismConfirmDialog
        open={signOutConfirmOpen}
        title={strings.tailscaleSignOutTitle}
        hint={strings.tailscaleSignOutHint}
        confirmText={strings.tailscaleSignOutBtn}
        cancelText={strings.cancel}
        onConfirm={() => void handleSignOut()}
        onClose={() => setSignOutConfirmOpen(false)}
      />
    </PrismPageShell>
  )
}
