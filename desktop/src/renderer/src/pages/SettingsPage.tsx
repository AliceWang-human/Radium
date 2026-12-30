import { ConfigDisclosure } from '@/components/SensitiveContent'
import { IntranetRow, ChangeHistoryRow } from '@/components/LocalChanges'
import { StorageCheck } from '@/components/StorageCheck'
import { MacBackupRows } from '@/components/MacBackup'
import { MacPortDialog } from '@/components/MacLocalPort'
import { MacNetworkService } from '@/components/MacNetworkService'
import { MacLoginItem } from '@/components/MacLoginItem'
import { MAC_COPYRIGHT, macNotice } from '@shared/mac-disclaimer'
import { canMacHandoff, desktopNetwork } from '@shared/types'
import { validDnsAddress } from '@/utils/configInputs'
import { macText } from '@/utils/macAccess'
import { appName, defaultMixedPort, isMacDesktop, isRadium, macCommands, macEdition, macFallbackVersion } from '@/utils/identity'
import React, { useEffect, useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { PrismMasonryColumns, PrismPageShell } from '@/prism/PrismLayout'
import {
  FlClashColorSwatch,
  PrismCard,
  PrismDialog,
  PrismConfirmDialog,
  PrismGroupLabel,
  PrismGroupedCard,
  PrismHairlineDivider,
  PrismPillButton,
  PrismSegmentedControl,
  PrismSettingRow,
  PrismSwitchRow,
  PrismTextField,
  ThemeModePreviewTile
} from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { HACBOX_PALETTES } from '@/theme/palettes'
import type { AppLanguage, AppSettings } from '@shared/types'
import { ExternalControllerRows } from './ExternalController'

interface TextEditorState {
  title: string
  value: string
  mono?: boolean
  type?: string
  placeholder?: string
  validate?: (val: string) => string | undefined
  onApply: (val: string) => void
}

export const SettingsPage: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
  const settings = useAppStore((s) => s.settings)
  const meta = useAppStore((s) => s.meta)
  const status = useAppStore((s) => isMacDesktop && s.coreDisconnected ? null : s.status)
  const networkBusy = useAppStore((s) => !!s.macNetworkAction || s.macServiceAction === 'revoke' ||
    s.coreDisconnected || !!s.status?.coreCleanupPending || !!s.status?.macStopDeferred ||
    s.status?.state === 'STARTING' || s.status?.state === 'STOPPING')
  const caps = desktopNetwork(macEdition, status?.macNetwork)
  const privilege = useAppStore((s) => s.privilege)
  const updateState = useAppStore((s) => s.updateState)
  const trial = useAppStore(s => s.macTrialPending)
  const setMacAutomatic = useAppStore((s) => s.setMacAutomatic)
  const refreshIdleIp = useAppStore(s => s.refreshIdleIp)
  const setRefreshIdleIp = useAppStore(s => s.setRefreshIdleIp)
  const updateSettings = useAppStore((s) => s.updateSettings)
  const installPrivilege = useAppStore((s) => s.installPrivilege)
  const uninstallPrivilege = useAppStore((s) => s.uninstallPrivilege)
  const bootstrap = useAppStore((s) => s.bootstrap)
  const openGuide = useAppStore((s) => s.openGuide)
  const openUpdateCenter = useAppStore((s) => s.openUpdateCenter)
  const goBack = useAppStore((s) => s.goBack)
  const toast = useAppStore((s) => s.toast)
  const handoffReady = useAppStore(canMacHandoff)
  const [detaching, setDetaching] = useState(false)

  const [systemDark, setSystemDark] = useState(
    () => window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false
  )
  const [privBusy, setPrivBusy] = useState(false)
  const [portOpen, setPortOpen] = useState(false)
  const [textEditor, setTextEditor] = useState<TextEditorState | null>(null)
  const editorError = textEditor?.validate?.(textEditor.value)
  const [networkReset, setNetworkReset] = useState(false)
  const [resetting, setResetting] = useState(false)
  const [previewJson, setPreviewJson] = useState<string | null>(null)
  const [importOpen, setImportOpen] = useState(false)
  const [importRaw, setImportRaw] = useState('')
  const [noticeOpen, setNoticeOpen] = useState(false)

  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const listener = (e: MediaQueryListEvent) => setSystemDark(e.matches)
    mq.addEventListener('change', listener)
    return () => mq.removeEventListener('change', listener)
  }, [])

  if (!settings) return null

  const strings = resolveStrings(settings.language || 'ZH_CN')
  const t = macText(settings.language)
  const resetTitle = t('刷新核心网络', '重新整理核心網路', 'Refresh core network')
  async function resetCoreNetwork() {
    setNetworkReset(false)
    if (resetting || networkBusy) return
    setResetting(true)
    try {
      const res = await window.hacbox.rpc<{ok: boolean}>('core/resetNetwork')
      if (!res.ok) throw new Error('not running')
      toast(t('已通知核心刷新网络并清理 DNS 缓存', '已通知核心重新整理網路並清理 DNS 快取', 'Core network refreshed and DNS cache cleared'), 'success')
    } catch {
      toast(t('刷新未确认，请检查核心运行状态。', '未能確認重新整理，請檢查核心執行狀態。', 'Refresh unconfirmed. Check the running core.'), 'error')
    } finally { setResetting(false) }
  }
  const validateDns = (value: string) => validDnsAddress(value) ? undefined : t(
    '请输入有效的 DNS 地址，检查协议、主机和端口（1–65535）。',
    '請輸入有效的 DNS 位址，檢查協定、主機和連接埠（1–65535）。',
    'Enter a valid DNS address. Check the protocol, host and port (1–65535).'
  )
  const notice = isMacDesktop
    ? macNotice(settings.language === 'SYSTEM' ? navigator.language : settings.language || 'ZH_CN',
      macEdition === 'lab', isRadium, updateState?.macAutomatic !== undefined)
    : null
  const isDark = settings.themeMode === 'DARK' || (settings.themeMode === 'SYSTEM' && systemDark)
  const safeAccentIdx = Math.max(0, Math.min(HACBOX_PALETTES.length - 1, settings.seedColorIndex || 0))
  const activeAccentName = strings.accentColorNames[safeAccentIdx] || HACBOX_PALETTES[safeAccentIdx].name

  const handleExportBackup = async () => {
    if (isMacDesktop) return
    try {
      const res = await window.hacbox.rpc<{ json: string }>('backup/export')
      await window.hacbox.writeClipboard(res.json, true)
      toast(strings.backupCopiedMsg, 'success')
    } catch (err) {
      toast((err as Error).message, 'error')
    }
  }

  const handleImportBackup = async () => {
    if (isMacDesktop) return
    try {
      await window.hacbox.rpc('backup/import', { json: importRaw })
      await bootstrap()
      setImportOpen(false)
      setImportRaw('')
      toast(strings.backupRestoredMsg, 'success')
    } catch (err) {
      toast((err as Error).message, 'error')
    }
  }

  const handlePreviewConfig = async () => {
    try {
      const res = await window.hacbox.rpc<{ configJson: string }>('core/previewConfig')
      setPreviewJson(res.configJson)
    } catch (err) {
      toast((err as Error).message, 'error')
    }
  }

  const leftColumn = (
    <>
      {/* 1. Appearance (zero verbose prose subtitles — 1:1 Android SettingsScreen purity) */}
      <section className="space-y-3">
        <div>
          <PrismGroupLabel text={strings.settingsAppearance} />
          <PrismCard padding="p-3.5" radius={24}>
            <div className="grid grid-cols-3 gap-3">
              <ThemeModePreviewTile
                mode="LIGHT"
                label={strings.themeLight}
                selected={settings.themeMode === 'LIGHT'}
                pureBlack={settings.pureBlackDark}
                onClick={() => void updateSettings({ themeMode: 'LIGHT' }, false)}
              />
              <ThemeModePreviewTile
                mode="DARK"
                label={strings.themeDark}
                selected={settings.themeMode === 'DARK'}
                pureBlack={settings.pureBlackDark}
                onClick={() => void updateSettings({ themeMode: 'DARK' }, false)}
              />
              <ThemeModePreviewTile
                mode="SYSTEM"
                label={strings.themeSystem}
                selected={settings.themeMode === 'SYSTEM'}
                pureBlack={settings.pureBlackDark}
                onClick={() => void updateSettings({ themeMode: 'SYSTEM' }, false)}
              />
            </div>
          </PrismCard>
        </div>

        <div>
          <div className="flex items-center justify-between px-3.5 pb-1.5 pt-1">
            <span className="text-[12px] font-medium" style={{ color: 'var(--hb-text-muted)' }}>
              {strings.accentColor}
            </span>
            <span className="text-[12px] font-semibold" style={{ color: 'var(--hb-primary)' }}>
              {activeAccentName}
            </span>
          </div>
          <PrismCard padding="px-3.5 py-3" radius={24}>
            <div className="grid grid-cols-4 sm:grid-cols-8 gap-1.5 justify-items-center">
              {HACBOX_PALETTES.map((pal, idx) => (
                <FlClashColorSwatch
                  key={pal.name}
                  color={isDark ? pal.primaryDark : pal.primaryLight}
                  name={strings.accentColorNames[idx] || pal.name}
                  selected={safeAccentIdx === idx}
                  onClick={() => void updateSettings({ seedColorIndex: idx }, false)}
                />
              ))}
            </div>
          </PrismCard>
        </div>

        <PrismGroupedCard>
          <PrismSwitchRow
            glyph="Tune"
            title={strings.pureBlack}
            checked={settings.pureBlackDark}
            onChange={(v) => void updateSettings({ pureBlackDark: v }, false)}
          />
          <PrismHairlineDivider startIndent={52} />
          <PrismSettingRow
            glyph="Info"
            title={strings.language}
            trailing={
              <PrismSegmentedControl
                value={settings.language}
                options={[
                  { value: 'SYSTEM', label: strings.langSystem },
                  { value: 'ZH_CN', label: '简中' },
                  { value: 'ZH_TW', label: '繁中' },
                  { value: 'EN', label: 'EN' }
                ]}
                onChange={(v) => void updateSettings({ language: v as AppLanguage }, false)}
              />
            }
          />
        </PrismGroupedCard>
      </section>

      {/* 2. System Integration */}
      <section>
        <PrismGroupLabel text={strings.settingsSystem} />
        <PrismGroupedCard>
          <PrismSettingRow
            glyph="Route"
            title={(settings.language || '').toUpperCase().startsWith('EN') ? 'Proxy Mode' : '代理模式'}
            trailing={
              <PrismSegmentedControl
                value={settings.policyGroupsEnabled ? 'POLICY' : 'NODES'}
                options={[
                  { value: 'NODES', label: (settings.language || '').toUpperCase().startsWith('EN') ? 'Nodes' : '节点' },
                  { value: 'POLICY', label: (settings.language || '').toUpperCase().startsWith('EN') ? 'Policy' : '策略组' }
                ]}
                onChange={(v) => {
                  const enabled = v === 'POLICY'
                  void (async () => {
                    const st = useAppStore.getState()
                    if (enabled && st.policyGroups.length === 0) {
                      // Applying the preset also enables policy mode and reloads the running core.
                      if (await st.applyPolicyTemplate()) st.setEgressTargetGroupTag(null)
                      return
                    }
                    st.setEgressTargetGroupTag(null)
                    await updateSettings({ policyGroupsEnabled: enabled }, true)
                  })()
                }}
              />
            }
          />
          {(!isMacDesktop || meta?.isDev === false) && (
            <>
              <PrismHairlineDivider startIndent={52} />
              {macCommands?.loginItem !== false && window.hacbox.macLoginItem ? (
                <MacLoginItem title={strings.launchAtLoginLabel} language={settings.language}
                  service={window.hacbox.macLoginItem} />
              ) : (
                <PrismSwitchRow
                  glyph="Play"
                  title={strings.launchAtLoginLabel}
                  checked={settings.launchAtLogin}
                  onChange={(v) => void updateSettings({ launchAtLogin: v }, false)}
                />
              )}
            </>
          )}
          <PrismHairlineDivider startIndent={52} />
          <PrismSwitchRow
            glyph="Bolt"
            title={strings.autoConnectLabel}
            checked={settings.autoConnect}
            onChange={(v) => void updateSettings({ autoConnect: v }, false)}
          />
          {isRadium && macCommands?.idleIp !== false && (
            <>
              <PrismHairlineDivider startIndent={52} />
              <PrismSwitchRow glyph="Sync"
                title={t('自动刷新直连 IP', '自動重新整理直連 IP', 'Refresh direct IP automatically')}
                checked={refreshIdleIp} onChange={setRefreshIdleIp}
              />
              <p className="pl-[52px] pr-4 pb-3 text-[12px] leading-normal text-[var(--hb-text-muted)]">
                {t('启动时若未连接，或断开后，向 IPQuery 查询一次 IP 和组织。',
                  '啟動時若未連線，或斷線後，向 IPQuery 查詢一次 IP 和組織。',
                  'Ask IPQuery for your IP and organization once at startup if disconnected, and once after disconnecting.')}
              </p>
            </>
          )}
          <PrismHairlineDivider startIndent={52} />
          <PrismSwitchRow
            glyph="Apps"
            title={isMacDesktop ? t('关闭窗口后在后台运行', '關閉視窗後在背景執行', 'Keep running when the window closes') : strings.closeToTrayLabel}
            subtitle={isMacDesktop ? settings.closeToTray
              ? t('红色按钮仅隐藏窗口，保持连接', '紅色按鈕只隱藏視窗，保留連線', 'Red button hides the window and keeps the connection')
              : t('红色按钮会请求断开并退出', '紅色按鈕會要求中斷連線並結束', 'Red button requests disconnect and quit')
              : undefined}
            checked={settings.closeToTray}
            onChange={(v) => void updateSettings({ closeToTray: v }, false)}
          />
          <PrismHairlineDivider startIndent={52} />
          <PrismSwitchRow
            glyph="Dashboard"
            title={strings.startMinimizedLabel}
            checked={settings.startMinimized}
            onChange={(v) => void updateSettings({ startMinimized: v }, false)}
          />
          <PrismHairlineDivider startIndent={52} />
          {macCommands?.handoff && !trial && (
            <PrismSettingRow
              glyph="Apps"
              title={t('仅保留代理进程', '只保留代理程序', 'Keep the proxy running')}
              wrapSubtitle
              subtitle={t('退出界面和菜单栏，重新打开 Radium 即可断开。', '結束介面和選單列，重新開啟 Radium 即可中斷連線。',
                'Close the window and menu bar item. Reopen Radium to disconnect.')}
              trailing={<PrismPillButton size="sm" disabled={!handoffReady || detaching}
                onClick={async () => {
                  if (!handoffReady || detaching || !window.hacbox.macHandoff) return
                  setDetaching(true)
                  try { await window.hacbox.macHandoff() }
                  finally { setDetaching(false) }
                }}>
                {detaching ? t('正在交接…', '正在交接…', 'Handing off…') : t('退出界面', '結束介面', 'Close interface')}
              </PrismPillButton>}
            />
          )}
          <PrismSwitchRow
            glyph="Tune"
            title={strings.autoLightweightLabel}
            checked={Boolean(settings.autoLightweight)}
            detached={Boolean(settings.autoLightweight)}
            onChange={(v) => void updateSettings({ autoLightweight: v }, false)}
          />
          {settings.autoLightweight && (
            <div className="px-3 pb-3 pt-0.5">
              <div className="rounded-[16px] overflow-hidden" style={{ backgroundColor: 'var(--hb-block)' }}>
                <PrismSettingRow
                  title={strings.lightweightModeLabel}
                  trailing={
                    <PrismSegmentedControl
                      variant="inset"
                      value={settings.lightweightMode === 'CORE' ? 'CORE' : 'TRAY'}
                      options={[
                        { value: 'TRAY', label: strings.lightweightTray, hint: strings.lightweightTrayHint },
                        { value: 'CORE', label: strings.lightweightCore, hint: strings.lightweightCoreHint.replace('HacBox', appName) }
                      ]}
                      onChange={(v) => void updateSettings({ lightweightMode: v === 'CORE' ? 'CORE' : 'TRAY' }, false)}
                    />
                  }
                />
                <PrismHairlineDivider startIndent={18} />
                <PrismSettingRow
                  title={strings.lightweightDelayLabel}
                  valueText={`${settings.lightweightDelaySec || 60}s`}
                  onClick={() =>
                    setTextEditor({
                      title: strings.lightweightDelayLabel,
                      value: String(settings.lightweightDelaySec || 60),
                      type: 'number',
                      mono: true,
                      validate: (v) =>
                        /^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= 3600
                          ? undefined
                          : strings.lightweightDelayRange,
                      onApply: (v) => void updateSettings({ lightweightDelaySec: Number(v) }, false)
                    })
                  }
                />
              </div>
            </div>
          )}
          {!isMacDesktop && caps.tun && privilege && (
            <>
              <PrismHairlineDivider startIndent={52} />
              <PrismSettingRow
                glyph="Key"
                title={strings.privServiceRowLabel}
                valueText={
                  privilege.tunReady
                    ? strings.tunReadyTag
                    : privilege.serviceInstalled && privilege.platform !== 'darwin'
                      ? strings.privNeedUpdateWin
                      : strings.tunNeedAuthTag
                }
                showChevron={false}
                trailing={
                  privilege.tunReady ? (
                    <PrismPillButton
                      size="sm"
                      variant="danger"
                      disabled={privBusy}
                      onClick={async () => {
                        setPrivBusy(true)
                        await uninstallPrivilege()
                        setPrivBusy(false)
                      }}
                    >
                      {strings.privUninstallWin}
                    </PrismPillButton>
                  ) : (
                    <PrismPillButton
                      size="sm"
                      variant="primary"
                      disabled={privBusy}
                      onClick={async () => {
                        setPrivBusy(true)
                        await installPrivilege()
                        setPrivBusy(false)
                      }}
                    >
                      {privBusy
                        ? strings.authorizing
                        : privilege.serviceInstalled
                          ? strings.privUpdateWin
                          : strings.privInstallWin}
                    </PrismPillButton>
                  )
                }
              />
            </>
          )}
        </PrismGroupedCard>
      </section>

      {/* 3. About & Backup */}
      <section>
        <PrismGroupLabel text={strings.settingsAbout} />
        <PrismGroupedCard>
          <PrismSettingRow
            glyph="Update"
            title={isMacDesktop ? macEdition === 'release' && (!isRadium || updateState?.macAutomatic !== undefined)
              ? t('软件更新', '軟體更新', 'Software Update') : appName : strings.navUpdates}
            valueText={
              updateState?.hasUpdate && updateState.release
                ? updateState.release.latestTag
                : `v${updateState?.currentVersion || meta?.appVersion || (isMacDesktop ? macFallbackVersion : '0.2.4')}`
            }
            onClick={() => openUpdateCenter('app')}
          />
          {(!isMacDesktop || (macEdition === 'release' && updateState?.macAutomatic !== undefined)) && (
            <>
              <PrismHairlineDivider startIndent={52} />
              <PrismSwitchRow
                glyph="Sync"
                title={strings.autoCheckUpdateLabel}
                checked={isMacDesktop ? updateState?.macAutomatic === true : settings.autoCheckUpdate !== false}
                onChange={(v) => isMacDesktop ? void setMacAutomatic(v) : void updateSettings({ autoCheckUpdate: v }, false)}
              />
            </>
          )}
          <PrismHairlineDivider startIndent={52} />
          <PrismSettingRow
            glyph="Help"
            title={strings.usageGuideTitle}
            onClick={openGuide}
          />
          {notice && (
            <>
              <PrismHairlineDivider startIndent={52} />
              <PrismSettingRow glyph="Info" title={notice.title} onClick={() => setNoticeOpen(true)} />
            </>
          )}
          <PrismHairlineDivider startIndent={52} />
          <PrismSettingRow
            glyph="Memory"
            title={strings.coreVersionLabel}
            valueText={`sing-box ${status?.singBoxVersion || '1.14.6'}`}
            showChevron={false}
          />
          <PrismHairlineDivider startIndent={52} />
          <PrismSettingRow
            glyph="Info"
            title={strings.platformLabel}
            valueText={`${meta?.platform || ''}/${meta?.arch || ''}`}
            showChevron={false}
          />
          <PrismHairlineDivider startIndent={52} />
          <PrismSettingRow
            glyph="Folder"
            title={strings.openDataDir}
            valueText={meta?.dataDir}
            onClick={() => void window.hacbox.openDataDir()}
          />
          <PrismHairlineDivider startIndent={52} />
          {isMacDesktop && <StorageCheck />}
          <PrismSettingRow
            glyph="Code"
            title={strings.previewConfigBtn}
            onClick={() => void handlePreviewConfig()}
          />
          <PrismHairlineDivider startIndent={52} />
          {isMacDesktop && status?.state === 'RUNNING' && <>
            <PrismSettingRow glyph="Sync" title={resetTitle} onClick={networkBusy || resetting ? undefined : () => setNetworkReset(true)} />
            <PrismHairlineDivider startIndent={52} />
          </>}
          {isMacDesktop && <ChangeHistoryRow />}
          {isMacDesktop ? <MacBackupRows /> : (
            <>
              <PrismSettingRow
                glyph="Download"
                title={strings.exportBackupBtn}
                onClick={() => void handleExportBackup()}
              />
              <PrismHairlineDivider startIndent={52} />
              <PrismSettingRow
                glyph="Clipboard"
                title={strings.importBackupBtn}
                onClick={() => setImportOpen(true)}
              />
            </>
          )}
        </PrismGroupedCard>
      </section>
    </>
  )

  const rightColumn = (
    <>
      {/* 4. Network & Core */}
      <section>
        <PrismGroupLabel text={strings.settingsCore} />
        <PrismGroupedCard>
          <PrismSettingRow
            glyph="LocalProxy"
            title={strings.mixedPortLabel}
            valueText={String(settings.mixedPort)}
            onClick={macEdition !== undefined ? () => setPortOpen(true) : () =>
              setTextEditor({
                title: strings.mixedPortLabel,
                value: String(settings.mixedPort),
                mono: true,
                type: 'number',
                onApply: (v) => {
                  const port = Math.max(1024, Math.min(65535, Number(v) || defaultMixedPort))
                  const api = settings.externalController
                  if ((api?.enabled && port === api.port) || (api?.native?.enabled && port === api.native.port)) {
                    toast(strings.controllerConflict, 'error')
                    return
                  }
                  void updateSettings({ mixedPort: port }, true)
                }
              })
            }
          />
          <PrismHairlineDivider startIndent={52} />
          {caps.allowLan && (
            <>
              <PrismSwitchRow
                glyph="Connections"
                title={strings.allowLanLabel}
                checked={settings.allowLan}
                onChange={(v) => void updateSettings({ allowLan: v }, true)}
              />
              <PrismHairlineDivider startIndent={52} />
            </>
          )}
          {isMacDesktop && (caps.systemProxy || caps.tun) && (
            <>
              <MacNetworkService />
              <PrismHairlineDivider startIndent={52} />
            </>
          )}
          {caps.tun && (
            <>
              <PrismSettingRow
                glyph="Memory"
                title={strings.tunStackLabel}
                trailing={
                  <PrismSegmentedControl
                    value={settings.tunStack}
                    options={[
                      { value: 'gvisor', label: 'gVisor' },
                      { value: 'mixed', label: 'Mixed' },
                      { value: 'system', label: 'System' }
                    ]}
                    onChange={(v) => void updateSettings({ tunStack: v as AppSettings['tunStack'] }, !isMacDesktop || settings.tunEnabled)}
                  />
                }
              />
              <PrismHairlineDivider startIndent={52} />
              <PrismSettingRow
                glyph="Tune"
                title={strings.tunMtuLabel}
                valueText={String(settings.tunMtu)}
                onClick={() =>
                  setTextEditor({
                    title: strings.tunMtuLabel,
                    value: String(settings.tunMtu),
                    validate: isMacDesktop ? (v) => /^\d+$/.test(v) && Number(v) >= 1280 && Number(v) <= 9000
                      ? undefined : t('请输入 1280 至 9000 的整数', '請輸入 1280 至 9000 的整數', 'Enter an integer from 1280 to 9000') : undefined,
                    mono: true,
                    type: 'number',
                    onApply: (v) => {
                      const mtu = Math.max(1280, Math.min(9000, Number(v) || settings.tunMtu))
                      void updateSettings({ tunMtu: mtu }, !isMacDesktop || settings.tunEnabled)
                    }
                  })
                }
              />
              <PrismHairlineDivider startIndent={52} />
              {!isMacDesktop && (
                <>
                  <PrismSwitchRow
                    glyph="Route"
                    title={strings.strictRouteLabel}
                    checked={settings.strictRoute}
                    onChange={(v) => void updateSettings({ strictRoute: v }, true)}
                  />
                  <PrismHairlineDivider startIndent={52} />
                </>
              )}
            </>
          )}
          <PrismSwitchRow
            glyph="Search"
            title={strings.sniffLabel}
            checked={settings.sniffEnabled}
            onChange={(v) => void updateSettings({ sniffEnabled: v }, true)}
          />
          <PrismHairlineDivider startIndent={52} />
          {isMacDesktop && (
            <>
              <PrismSwitchRow
                glyph="Speed"
                title={t('低开销模式', '低負擔模式', 'Low overhead mode')}
                checked={!!settings.lowOverheadMode}
                disabled={networkBusy}
                onChange={(v) => void updateSettings({ lowOverheadMode: v }, true)}
              />
              <p className="pl-[52px] pr-4 pb-3 text-[12px] leading-normal" style={{ color: 'var(--hb-text-muted)' }}>
                {t('关闭 TUN 且没有应用分流规则时，跳过应用识别以降低开销。连接列表和流量统计可能缺少应用信息。',
                  '關閉 TUN 且沒有應用程式分流規則時，會略過應用程式辨識以降低負擔。連線清單與流量統計可能缺少應用程式資訊。',
                  'Skips app identification when TUN is off and no app routing rules apply. Connections and traffic statistics may omit app details.')}
              </p>
              <PrismHairlineDivider startIndent={52} />
            </>
          )}
          <PrismSwitchRow
            glyph="Route"
            title={strings.bypassLanLabel}
            checked={settings.bypassLan}
            onChange={(v) => void updateSettings({ bypassLan: v, bypassLanInCore: v }, true)}
          />
          <PrismHairlineDivider startIndent={52} />
          {isMacDesktop && <IntranetRow />}
          <PrismSettingRow
            glyph="Traffic"
            title={strings.ipv6ModeLabel}
            trailing={
              <PrismSegmentedControl
                value={settings.ipv6Mode}
                options={[
                  { value: 'DISABLE', label: strings.ipv6Disable },
                  { value: 'ENABLE', label: strings.ipv6Enable },
                  { value: 'PREFER', label: strings.ipv6Prefer },
                  { value: 'ONLY', label: strings.ipv6Only }
                ]}
                onChange={(v) => void updateSettings({ ipv6Mode: v as AppSettings['ipv6Mode'] }, true)}
              />
            }
          />
          <PrismHairlineDivider startIndent={52} />
          <PrismSettingRow
            glyph="Cloud"
            title={strings.ruleSetSourceLabel}
            trailing={
              <PrismSegmentedControl
                value={settings.ruleSetSource}
                options={[
                  { value: 'JSDELIVR_FIRST', label: strings.ruleSetJsdelivr },
                  { value: 'GITHUB_FIRST', label: strings.ruleSetGithub }
                ]}
                onChange={(v) =>
                  void updateSettings({ ruleSetSource: v as AppSettings['ruleSetSource'] }, false)
                }
              />
            }
          />
        </PrismGroupedCard>
      </section>

      <ExternalControllerRows settings={settings} />

      {/* 5. DNS & Test */}
      <section>
        <PrismGroupLabel text={strings.settingsDns} />
        <PrismGroupedCard>
          <PrismSwitchRow
            glyph="Route"
            title={strings.enableDnsRoutingLabel}
            checked={settings.enableDnsRouting}
            onChange={(v) => void updateSettings({ enableDnsRouting: v }, true)}
          />
          {settings.enableDnsRouting && (
            <>
              <PrismHairlineDivider startIndent={52} />
              <PrismSwitchRow
                glyph="Cloud"
                title={t('未匹配域名直连预查', '未匹配網域直連預查', 'Direct DNS pre-check')}
                checked={!settings.skipDirectDnsProbe}
                disabled={networkBusy}
                onChange={(v) => void updateSettings({ skipDirectDnsProbe: !v }, true)}
              />
              <p className="pl-[52px] pr-4 pb-3 text-[12px] leading-normal" style={{ color: 'var(--hb-text-muted)' }}>
                {t('规则模式下，直连 DNS 可能先查询未匹配的域名，用于判断局域网和地区。关闭后跳过这一步，明确的直连规则仍生效。',
                  '規則模式下，直連 DNS 可能先查詢未匹配的網域，用於判斷區域網路和地區。關閉後跳過這一步，明確的直連規則仍生效。',
                  'In Rule mode, direct DNS may check unmatched names for local or regional routes. Turn off to skip this check. Explicit direct rules will still apply.')}
              </p>
            </>
          )}
          <PrismHairlineDivider startIndent={52} />
          <PrismSwitchRow
            glyph="Bolt"
            title={strings.enableFakeDnsLabel}
            checked={settings.enableFakeDns}
            onChange={(v) => void updateSettings({ enableFakeDns: v }, true)}
          />
          <PrismHairlineDivider startIndent={52} />
          <PrismSettingRow
            glyph="Cloud"
            title={strings.remoteDnsLabel}
            valueText={settings.remoteDns}
            onClick={() =>
              setTextEditor({
                title: strings.remoteDnsLabel,
                value: settings.remoteDns,
                validate: validateDns,
                mono: true,
                placeholder: 'https://1.1.1.1/dns-query',
                onApply: (v) => {
                  if (v.trim()) void updateSettings({ remoteDns: v.trim() }, true)
                }
              })
            }
          />
          <PrismHairlineDivider startIndent={52} />
          <PrismSettingRow
            glyph="LocalProxy"
            title={strings.directDnsLabel}
            valueText={settings.directDns}
            onClick={() =>
              setTextEditor({
                title: strings.directDnsLabel,
                value: settings.directDns,
                validate: validateDns,
                mono: true,
                placeholder: 'https://223.5.5.5/dns-query',
                onApply: (v) => {
                  if (v.trim()) void updateSettings({ directDns: v.trim() }, true)
                }
              })
            }
          />
          <PrismHairlineDivider startIndent={52} />
          {isMacDesktop && (
            <>
              <PrismSwitchRow
                glyph="Cloud"
                title={t('校园网兼容模式', '校園網路相容模式', 'Campus network compatibility')}
                checked={!!settings.campusBootstrapEnabled}
                disabled={networkBusy}
                onChange={(v) => void updateSettings({ campusBootstrapEnabled: v }, true)}
              />
              <p className="pl-[52px] pr-4 pb-3 text-[12px] leading-normal" style={{ color: 'var(--hb-text-muted)' }}>
                {t('仅对使用默认 DNS 的代理节点生效。直连模式、自定义 DNS 或 Hosts 覆写时不启用。默认加密 DNS 失败时，仅通过明文 UDP 向 119.29.29.29 查询代理节点域名。沿途网络可看到节点域名。普通网站不使用此备用解析。',
                  '僅對使用預設 DNS 的代理節點生效。直連模式、自訂 DNS 或 Hosts 覆寫時不啟用。預設加密 DNS 失敗時，僅透過明文 UDP 向 119.29.29.29 查詢代理節點網域名稱。沿途網路可看到節點網域名稱。一般網站不使用此備用解析。',
                  'Only for proxy nodes using default DNS. Direct mode, custom DNS or Hosts overrides disable this fallback. If default encrypted DNS fails, only proxy node names are sent to 119.29.29.29 over unencrypted UDP. Networks on the path can see these names. Websites do not use this fallback.')}
              </p>
              <p className="pl-[52px] pr-4 pb-3 text-[12px] leading-normal" style={{ color: 'var(--hb-text-muted)' }}>
                {t('IPv6 设为「启用」时，启动代理可能会向三个公共 IP 探测 TCP 443 端口。若 IPv6 不通而 IPv4 可用，直连将暂用 IPv4。',
                  'IPv6 設為「啟用」時，啟動代理可能會向三個公用 IP 探測 TCP 443 連接埠。若 IPv6 不通而 IPv4 可用，直連將暫用 IPv4。',
                  'When IPv6 is set to Enable, starting the proxy may test three public IPs on TCP port 443. Direct connections temporarily use IPv4 if only IPv4 works.')}
              </p>
              <PrismHairlineDivider startIndent={52} />
            </>
          )}
          <PrismSettingRow
            glyph="Speed"
            title={strings.urlTestUrlLabel}
            valueText={settings.urlTestUrl}
            onClick={() =>
              setTextEditor({
                title: strings.urlTestUrlLabel,
                value: settings.urlTestUrl,
                mono: true,
                placeholder: 'https://www.gstatic.com/generate_204',
                onApply: (v) => {
                  if (v.trim()) void updateSettings({ urlTestUrl: v.trim() }, false)
                }
              })
            }
          />
          <PrismHairlineDivider startIndent={52} />
          <PrismSettingRow
            glyph="Bolt"
            title={strings.urlTestConcurrencyLabel}
            valueText={String(settings.urlTestConcurrency)}
            onClick={() =>
              setTextEditor({
                title: strings.urlTestConcurrencyLabel,
                value: String(settings.urlTestConcurrency),
                mono: true,
                type: 'number',
                onApply: (v) => {
                  const n = Math.max(1, Math.min(32, Number(v) || 8))
                  void updateSettings({ urlTestConcurrency: n }, false)
                }
              })
            }
          />
        </PrismGroupedCard>
      </section>
    </>
  )

  return (
    <PrismPageShell
      title={strings.navSettings}
      showBack={!embedded}
      onBack={goBack}
      embedded={embedded}
    >
      <PrismMasonryColumns left={leftColumn} right={rightColumn} breakpoint={820} gap={18} />

      {notice && (
        <PrismDialog open={noticeOpen} title={notice.title} closeLabel={notice.close} onClose={() => setNoticeOpen(false)}>
          <div className="space-y-3 text-[13px] leading-relaxed">
            {notice.paragraphs.map((paragraph) => <p key={paragraph}>{paragraph}</p>)}
            <p className="whitespace-pre-line text-[12px]" style={{ color: 'var(--hb-text-muted)' }}>{appName === 'Radium' && 'Radium © 2026 Radium contributors\n'}{MAC_COPYRIGHT}</p>
          </div>
        </PrismDialog>
      )}

      <PrismDialog
        open={Boolean(textEditor)}
        title={textEditor?.title || ''}
        onClose={() => setTextEditor(null)}
        widthClass="max-w-md"
      >
        {textEditor && (
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault()
              if (editorError) return
              textEditor.onApply(textEditor.value)
              setTextEditor(null)
            }}
          >
            <PrismTextField
              value={textEditor.value}
              mono={textEditor.mono}
              type={textEditor.type}
              placeholder={textEditor.placeholder}
              onChange={(v) => setTextEditor({ ...textEditor, value: v })}
            />
            {editorError && (
              <div role="alert" className="text-[12.5px] pl-1" style={{ color: 'var(--hb-red)' }}>
                {editorError}
              </div>
            )}
            <div className="flex justify-end gap-2">
              <PrismPillButton variant="ghost" onClick={() => setTextEditor(null)}>
                {strings.cancel}
              </PrismPillButton>
              <PrismPillButton type="submit" variant="primary" disabled={!!editorError}>
                {strings.save}
              </PrismPillButton>
            </div>
          </form>
        )}
      </PrismDialog>

      {networkReset && <PrismConfirmDialog open title={resetTitle}
        confirmText={resetTitle} cancelText={strings.cancel} onClose={() => setNetworkReset(false)}
        onConfirm={() => void resetCoreNetwork()}>
        <p>{t('清理核心 DNS 缓存和空闲连接，部分连接可能需要重建。macOS 网络设置保持不变。',
          '清理核心 DNS 快取和閒置連線，部分連線可能需要重建。macOS 網路設定保持不變。',
          'Clear core DNS cache and idle connections. Some connections may reconnect. macOS settings are unchanged.')}</p>
      </PrismConfirmDialog>}
      <PrismDialog
        open={Boolean(previewJson)}
        title={strings.previewConfigTitle}
        onClose={() => setPreviewJson(null)}
        widthClass="max-w-2xl"
      >
        <ConfigDisclosure>
          <div className="space-y-3">
            <pre
              className="p-3.5 rounded-[16px] text-[11.5px] hb-mono overflow-auto max-h-[58vh] hb-select-text"
              style={{ backgroundColor: 'var(--hb-block)' }}
            >
              {previewJson}
            </pre>
            <div className="flex justify-end gap-2">
              <PrismPillButton
                size="sm"
                glyph="Copy"
                onClick={async () => {
                  if (previewJson) {
                    await window.hacbox.writeClipboard(previewJson, true)
                    toast(strings.copied, 'success')
                  }
                }}
              >
                JSON
              </PrismPillButton>
              <PrismPillButton size="sm" variant="primary" onClick={() => setPreviewJson(null)}>
                {strings.close}
              </PrismPillButton>
            </div>
          </div>
        </ConfigDisclosure>
      </PrismDialog>

      <PrismDialog open={!isMacDesktop && importOpen} title={strings.importBackupTitle} onClose={() => setImportOpen(false)}>
        <div className="space-y-4">
          <PrismTextField
            multiline
            rows={8}
            mono
            value={importRaw}
            onChange={setImportRaw}
            placeholder={strings.importBackupPlaceholder}
          />
          <div className="flex justify-end gap-2">
            <PrismPillButton variant="ghost" onClick={() => setImportOpen(false)}>
              {strings.cancel}
            </PrismPillButton>
            <PrismPillButton variant="primary" onClick={() => void handleImportBackup()}>
              {strings.restoreBtn}
            </PrismPillButton>
          </div>
        </div>
      </PrismDialog>
      {macEdition !== undefined && portOpen && <MacPortDialog onClose={() => setPortOpen(false)} />}
    </PrismPageShell>
  )
}
