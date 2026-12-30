import { cloudResult } from '@shared/operations'
import { defaultSyncFile, isMacDesktop, isMacLab, syncFolder, isRadium } from '@/utils/identity'
import { macStateError, macText } from '@/utils/macAccess'
import React, { useEffect, useRef, useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import { PrismPageShell } from '@/prism/PrismLayout'
import {
  PrismCard,
  PrismDialog,
  PrismGroupedCard,
  PrismHairlineDivider,
  PrismPillButton,
  PrismSelect,
  PrismSettingRow,
  PrismTextField,
  PrismTopIconButton
} from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { formatRelativeDate } from '@/utils/format'
import { missingRuleFiles, describeRuleFiles } from '@shared/mac-backup'
import type { CloudRemoteMeta, StateSnapshot } from '@shared/types'

type CloudAction = 'push' | 'pull' | 'inspect' | 'test' | 'save'

const WEBDAV_PRESETS = [
  { id: 'jianguoyun', label: '坚果云', url: `https://dav.jianguoyun.com/dav/${syncFolder}/` },
  { id: 'nextcloud', label: 'Nextcloud', url: `https://your-host/remote.php/dav/files/user/${syncFolder}/` },
  { id: 'alist', label: 'Alist', url: `https://your-host/dav/${syncFolder}/` }
]

function secureDirectory(value: string) {
  try {
    if (!/^https:\/\/[^/]+/i.test(value) || /^https:\/\/[^/]*@/i.test(value) || /[?#\\\s]/.test(value)) return false
    const url = new URL(value)
    return !url.username && !url.password && !/\.json\/*$/i.test(decodeURIComponent(url.pathname))
  } catch {
    return false
  }
}

export const CloudSyncPage: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
  const settings = useAppStore((s) => s.settings)
  const encryptionSet = useAppStore(s => s.syncEncryptionPasswordSet)
  const davPasswordSet = useAppStore(s => s.webdavPasswordSet)
  const stopped = useAppStore(s => !s.coreDisconnected && s.status?.state === 'STOPPED' && !s.status.proxyRecoveryPending)
  const offline = useAppStore(s => s.coreDisconnected)
  const running = useAppStore(s => s.status?.state === 'RUNNING' && !s.macNetworkAction && !s.status.proxyRecoveryPending)
  const epoch = useAppStore(s => s.connectionEpoch)
  const updateSettings = useAppStore((s) => s.updateSettings)
  const applySnapshot = useAppStore((s) => s.applySnapshot)
  const goBack = useAppStore((s) => s.goBack)
  const toast = useAppStore((s) => s.toast)

  const [content, setContent] = useState('')
  const [busy, setBusy] = useState<CloudAction | null>(null)
  const pending = useRef(false)
  const [remoteMeta, setRemoteMeta] = useState<CloudRemoteMeta | null>(null)
  type PushPreview = { conflict: true; missing?: boolean; token: string; profileCount: number; ruleCount: number; groupCount: number; localGroups: number; localProfiles: number; localRules: number }
  const [pushPreview, setPushPreview] = useState<PushPreview | null>(null)
  const [confirmPullOpen, setConfirmPullOpen] = useState(false)
  const [passDialogOpen, setPassDialogOpen] = useState(false)
  const [passDraft, setPassDraft] = useState('')
  const [passRepeat, setPassRepeat] = useState('')
  const [clearPass, setClearPass] = useState(false)
  const [clearDav, setClearDav] = useState(false)
  const [fileDialogOpen, setFileDialogOpen] = useState(false)
  const [fileDraft, setFileDraft] = useState('')
  const [webdavDialogOpen, setWebdavDialogOpen] = useState(false)
  const [davUrlDraft, setDavUrlDraft] = useState('')
  const [davUserDraft, setDavUserDraft] = useState('')
  const [davPassDraft, setDavPassDraft] = useState('')

  useEffect(() => {
    // A preview belongs to one file on one account and to the issuing core.
    setPushPreview(null)
    setRemoteMeta(null)
    setConfirmPullOpen(false)
  }, [epoch, content, settings?.webdavUrl, settings?.webdavUsername, settings?.syncFileName])

  if (!settings) return null

  const begin = (action: CloudAction) => {
    // A second click can arrive before React has disabled the controls.
    if (pending.current) return false
    pending.current = true
    setBusy(action)
    return true
  }
  const finish = () => {
    pending.current = false
    setBusy(null)
  }
  const sameTarget = () => {
    const current = useAppStore.getState()
    const next = current.settings
    return current.connectionEpoch === epoch && !current.coreDisconnected && !!next &&
      next.webdavUrl === settings.webdavUrl && next.webdavUsername === settings.webdavUsername &&
      next.syncFileName === settings.syncFileName
  }

  const lang = settings.language || 'ZH_CN'
  const strings = resolveStrings(lang)
  const t = macText(lang)
  const isEn = strings === resolveStrings('EN')
  const webdavReady = Boolean(settings.webdavUrl?.trim()) && (!isMacDesktop || secureDirectory(settings.webdavUrl))
  const encrypted = isMacDesktop ? encryptionSet : Boolean(settings.syncEncryptionPassword?.trim())
  const canSync = webdavReady && !(isMacDesktop && offline)
  const canPush = canSync && (!isMacDesktop || encrypted)
  const canPrepare = canSync && (!isMacDesktop || stopped || (running && encrypted))
  const stopToApply = isMacDesktop && !!remoteMeta?.prepared && running
  const canRestore = canSync && (!isMacDesktop || (!!remoteMeta?.token && (stopped || stopToApply)))
  const stopHint = t('请先手动停止代理，再从云端恢复。', '請先手動停止代理，再從雲端還原。',
    'Stop the proxy manually before restoring from the cloud.')
  const contentInfo = content === 'subscriptions'
    ? t('按订阅地址合并，更新对应分组的节点。保留本地规则、策略、其他分组和设备设置。','按訂閱網址合併並更新對應節點。保留本機規則、策略、其他群組和裝置設定。','Match feeds by URL and refresh their nodes. Other groups, rules, policies and settings stay local.')
    : content === 'routing'
      ? t('同步订阅和路由依赖的分组。替换路由、策略和规则集，保留设备设置。','同步訂閱和路由依賴的群組。取代路由、策略和規則集，保留裝置設定。','Sync feeds and groups used for routing. Replace routes, policies and rule sets. Keep device settings.')
      : ''
  const cloudFile = (settings.syncFileName || defaultSyncFile).replace(/\.json$/, (content ? '.' + content : '') + '.json')
  const clearLabel = t('清除此密码', '清除此密碼', 'Clear this password')
  const keepLabel = t('已设置，留空保留', '已設定，留空保留', 'Set. Leave blank to keep it.')
  const closePass = () => {
    setPassDraft('')
    setPassRepeat('')
    setClearPass(false)
    setPassDialogOpen(false)
  }
  const closeDav = () => {
    setDavUrlDraft('')
    setDavUserDraft('')
    setDavPassDraft('')
    setClearDav(false)
    setWebdavDialogOpen(false)
  }
  const closePull = () => {
    setConfirmPullOpen(false)
    if (isMacDesktop) setRemoteMeta(meta => meta && { ...meta, token: undefined })
  }
  const restoreIdle = () => {
    const current = useAppStore.getState()
    return !current.coreDisconnected && current.status?.state === 'STOPPED' && !current.status.proxyRecoveryPending
  }
  const syncError = (error: unknown) => {
    const message = typeof (error as Error)?.message === 'string' ? (error as Error).message : String(error)
    if (message.includes('operation_outcome_unknown')) {
      setPushPreview(null)
      if (pending.current && confirmPullOpen) return toast(t('请先核对本机恢复结果，再决定是否重新恢复。','請先核對本機還原結果，再決定是否重試。','Check local data before retrying the restore.'), 'error')
      return toast(t('云端写入结果待核对。请先检查云端快照。','雲端寫入結果待核對。請先檢查雲端快照。','Upload not yet confirmed. Inspect the remote snapshot first.'),'error')
    }
    if (message.includes('sync_remote_written_local_pending')) {
      setPushPreview(null)
      return toast(t('云端已写入，本机记录待核对。再次点上传会先读取云端并核对。','雲端已寫入，本機記錄待核對。再次點上傳會先讀取雲端並核對。','Cloud copy saved. Choose Upload again to verify the remote copy and reconcile the local record.'),'error')
    }
    if (message.includes('sync_encryption_required')) return toast(t('已启用加密，无法从明文云备份恢复。请核对备份文件。','已啟用加密，無法從明文雲端備份還原。請核對備份檔案。','Encryption is enabled. Select an encrypted cloud backup.'), 'error')
    if (message.includes('sync_content_conflict')) return toast(t('缺少所选内容、存在同名依赖或跨组引用。请检查分组后重试，或选择完整备份。','缺少所選內容、存在同名依賴或跨群組參照。請檢查群組，或選擇完整備份。','No matching data or ambiguous group dependencies. Review groups or choose a full backup.'), 'error')
    if (message.includes('sync_no_etag')) return toast(t('服务器未提供可靠版本标识，请更换云端文件名另存。', '伺服器未提供可靠版本識別，請更換雲端檔名另存。', 'No strong version tag. Save under a new backup filename.'), 'error')
    if (message.includes('sync_remote_conflict') || message.includes('backup_stale')) {
      setPushPreview(null)
      return toast(t('快照已变化或预览已过期，请重新预览。', '快照已變更或預覽已逾時，請重新預覽。',
        'The snapshot changed or expired. Review the backup again.'), 'error')
    }
    if (message.includes('sync_auth_failed')) {
      return toast(t('WebDAV 拒绝访问，请检查账号、登录密码和目录权限。', 'WebDAV 拒絕存取，請檢查帳號、登入密碼和目錄權限。',
        'WebDAV denied access. Check the account, login password and folder permissions.'), 'error')
    }
    if (!isMacDesktop) return toast(message, 'error')
    const issue = macStateError(message, lang)
    if (issue) return toast(issue, 'error')
    if (message.includes('backup_password')) {
      return toast(t('请检查同步加密口令。', '請檢查同步加密密碼。', 'Check the sync encryption password.'), 'error')
    }
    if (message.includes('backup_too_large')) {
      return toast(t('云端备份超过大小限制。', '雲端備份超過大小限制。', 'Cloud backup exceeds the size limit.'), 'error')
    }
    if (message.includes('backup_requires_stopped')) return toast(stopHint, 'error')
    toast(t('同步失败，请检查 WebDAV 地址、密码和备份。', '同步失敗，請檢查 WebDAV 位址、密碼和備份。',
      'Sync failed. Check the WebDAV address, passwords and backup.'), 'error')
  }

  const saveSettings = async (
    patch: Parameters<typeof updateSettings>[0], close: () => void, clearSecrets?: () => void
  ) => {
    if (!begin('save')) return
    try {
      const saved = await updateSettings(patch, false)
      if (!saved.ok) {
        clearSecrets?.()
        return
      }
      setRemoteMeta(null)
      setConfirmPullOpen(false)
      close()
    } catch (err) {
      clearSecrets?.()
      syncError(err)
    } finally {
      finish()
    }
  }

  const ensureWebDavSaved = async () => {
    if (settings.syncProvider !== 'WEBDAV') {
      const saved = await updateSettings({ syncProvider: 'WEBDAV' }, false)
      if (isMacDesktop && !saved.ok) throw new Error('sync_failed')
    }
    if (!sameTarget()) throw new Error('backup_stale')
  }

  const handleTest = async () => {
    if (!canSync || !begin('test')) return
    try {
      await ensureWebDavSaved()
      const result = await window.hacbox.rpc<{ ok: boolean }>('sync/test')
      if (!sameTarget()) return
      if (!result?.ok) throw new Error('sync_failed')
      toast(t('WebDAV 连接成功', 'WebDAV 連線成功', 'WebDAV connection succeeded'), 'success')
    } catch (err) {
      if (sameTarget()) syncError(err)
    } finally {
      finish()
    }
  }

  const handleInspect = async (restore = false) => {
    if (!canSync || (restore && !canPrepare) || !begin('inspect')) return
    try {
      await ensureWebDavSaved()
      const meta = await window.hacbox.rpc<CloudRemoteMeta>('sync/inspect',
        restore && isMacDesktop && running ? { content, prepare: true } : content ? { content } : undefined)
      if (!sameTarget()) return
      if (meta.conflicts?.length) {
        setRemoteMeta(meta)
        setConfirmPullOpen(true)
        return
      }
      if (restore && isMacDesktop && meta.exists && !meta.token) throw new Error('backup_stale')
      setRemoteMeta(restore ? meta : { ...meta, token: undefined })
      if (restore && meta.exists) {
        setConfirmPullOpen(true)
        return
      }
      toast(
        meta.exists
          ? isEn
            ? `Snapshot ready (${meta.profileCount} nodes)`
            : `已读取云端快照（${meta.profileCount} 个节点）`
          : isEn
            ? 'No cloud backup yet'
            : '云端暂无备份',
        'info'
      )
    } catch (err) {
      if (sameTarget()) syncError(err)
    } finally {
      finish()
    }
  }

  const handlePush = async (token?: string) => {
    if (!canPush || (isMacDesktop && !useAppStore.getState().syncEncryptionPasswordSet) || !begin('push')) return
    try {
      await ensureWebDavSaved()
      const res = await window.hacbox.rpc<{
        ok: boolean
        reconciled?: boolean
        updatedAtMs: number
        groupCount: number
        profileCount: number
        ruleCount: number
        encrypted: boolean
        state: StateSnapshot
      } | PushPreview>('sync/push', content ? { content, token } : token ? { token } : undefined)
      if (!sameTarget()) return
      if ('conflict' in res) {
        setPushPreview(res)
        return
      }
      if (!res.ok) throw new Error('sync_failed')
      setPushPreview(null)
      if (res.state) applySnapshot(res.state)
      setRemoteMeta({
        exists: true,
        encrypted: res.encrypted,
        updatedAtMs: res.updatedAtMs,
        deviceName: res.state?.settings.syncLastDevice || '',
        platform: res.state?.privilege.platform || 'desktop',
        groupCount: res.groupCount,
        profileCount: res.profileCount,
        ruleCount: res.ruleCount,
        sizeBytes: 0
      })
      toast(cloudResult(res, t), res.reconciled ? 'info' : 'success')
    } catch (err) {
      if (sameTarget()) syncError(err)
    } finally {
      finish()
    }
  }

  const handleConfirmPull = async () => {
    if (!confirmPullOpen || !canRestore || !sameTarget() || !begin('pull')) return
    try {
      if (stopToApply) {
        const current = useAppStore.getState()
        if (current.status?.state !== 'RUNNING' || current.macNetworkAction) return
        await current.toggleCore(current)
      }
      if (!sameTarget() || (isMacDesktop && !restoreIdle())) return
      closePull()
      const res = await window.hacbox.rpc<{
        ok: boolean
        groupCount: number
        profileCount: number
        ruleCount: number
        state: StateSnapshot
      }>('sync/pull', isMacDesktop ? { token: remoteMeta?.token, confirm: true, ...(content ? { content } : {}) } : undefined)
      if (!sameTarget()) return
      if (res.state) applySnapshot(res.state)
      toast(isEn ? 'Restored from cloud' : '已从云端恢复', 'success')
    } catch (err) {
      if (sameTarget()) syncError(err)
    } finally {
      finish()
    }
  }

  const openWebdavDialog = () => {
    if (pending.current) return
    setDavUrlDraft(webdavReady ? settings.webdavUrl : '')
    setDavUserDraft(settings.webdavUsername || '')
    setDavPassDraft(isMacDesktop ? '' : settings.webdavPassword || '')
    setWebdavDialogOpen(true)
  }

  const remoteSummary = !remoteMeta
    ? null
    : !remoteMeta.exists
      ? isEn
        ? 'Empty'
        : '暂无备份'
      : `${remoteMeta.groupCount} ${isEn ? 'groups, ' : '分组，'}${remoteMeta.profileCount} ${isEn ? 'nodes' : '节点'}${
          remoteMeta.encrypted ? ' (AES-256)' : ''
        }`

  return (
    <PrismPageShell
      title={isRadium ? macText(settings?.language)('云同步', '雲端同步', 'Cloud Sync') : strings.navCloudSync}
      showBack={!embedded}
      onBack={goBack}
      embedded={embedded}
      actions={
        <PrismTopIconButton
          glyph="Sync"
          active={canSync}
          disabled={!canSync || busy !== null}
          spinning={busy === 'inspect'}
          title={isEn ? 'Check Cloud Snapshot' : '刷新云端快照'}
          onClick={() => void handleInspect()}
        />
      }
    >
      {(busy || pushPreview || confirmPullOpen || passDialogOpen || fileDialogOpen || webdavDialogOpen) && <span hidden data-lightweight-draft="" />}
      <div className="max-w-[560px] mx-auto w-full space-y-4">
        {/* Card 1: WebDAV Server + Primary Sync Actions */}
        <PrismCard padding="p-4" radius={24} className="space-y-4">
          <div className="flex items-center justify-between gap-3 px-1">
            <div className="flex items-center gap-3 min-w-0">
              <div
                className="h-10 w-10 rounded-[13px] flex items-center justify-center shrink-0"
                style={{ backgroundColor: 'rgba(var(--hb-primary-rgb), 0.11)' }}
              >
                <HacIcon glyph="Cloud" size={20} color="var(--hb-primary)" />
              </div>
              <div className="min-w-0">
                <div className="text-[14px] font-semibold truncate">
                  {webdavReady && !isMacDesktop ? settings.webdavUsername || 'WebDAV' : 'WebDAV'}
                </div>
                <div className="text-[12px] truncate hb-mono" style={{ color: 'var(--hb-text-muted)' }}>
                  {webdavReady ? (isMacDesktop ? new URL(settings.webdavUrl).host : settings.webdavUrl)
                    : t('未配置服务器', '未設定伺服器', 'Not configured')}
                </div>
              </div>
            </div>
            <PrismPillButton size="sm" variant={webdavReady ? 'ghost' : 'primary'} disabled={!!busy} onClick={openWebdavDialog}>
              {webdavReady ? (isEn ? 'Edit' : '配置') : isEn ? 'Set Up' : '配置'}
            </PrismPillButton>
          </div>

          {isMacDesktop && webdavReady && (
            <div className="flex items-center justify-between gap-3 px-1">
              <p className="text-[12.5px] leading-relaxed" style={{ color: 'var(--hb-text-muted)' }}>
                {t('测试时会尝试创建不存在的目录。', '測試時會嘗試建立不存在的目錄。',
                  'The test tries to create the directory if it is missing.')}
              </p>
              <PrismPillButton size="sm" variant="ghost" disabled={!canSync || !!busy}
                onClick={() => void handleTest()}>
                {busy === 'test' ? t('测试中…', '測試中…', 'Testing…') : t('测试连接', '測試連線', 'Test connection')}
              </PrismPillButton>
            </div>
          )}

          {isMacDesktop && (
            <div className="text-[12.5px] leading-relaxed space-y-1 px-1" style={{ color: 'var(--hb-text-muted)' }}>
              <p>{t('节点、WebDAV 密码和同步口令使用本地密钥加密。只有迁移旧版加密数据时才需访问登录钥匙串。请勿分享应用数据目录，取得密钥和数据文件后可解密。',
                '節點、WebDAV 密碼和同步密碼使用本機金鑰加密。只有移轉舊版加密資料時才需存取登入鑰匙圈。請勿分享應用程式資料目錄，取得金鑰和資料檔案後可解密。',
                'A local key encrypts your nodes, WebDAV password and sync password. Only migration of old data needs the login keychain. Keep the app data folder private. Anyone with both files can decrypt your data.')}</p>
              {!encrypted && <p>{t('上传前请先设置同步加密口令。', '上傳前請先設定同步加密密碼。',
                'Set a sync encryption password before uploading.')}</p>}
              {!stopped && !canPrepare && <p>{stopHint}</p>}
            </div>
          )}
          {isRadium && <div className="space-y-2">
            <PrismSelect size="field" value={content} options={[
              { value: '', label: t('完整备份','完整備份','Full backup') },
              { value: 'subscriptions', label: t('仅订阅','僅訂閱','Subscriptions only') },
              { value: 'routing', label: t('订阅、路由与依赖','訂閱、路由與依賴','Subscriptions, routes and dependencies') }
            ]} onChange={value => { if (!pending.current) setContent(value) }} />
            {content && <p className="text-xs leading-relaxed break-words" style={{ color: 'var(--hb-text-muted)' }}>
              {contentInfo} {t('独立文件','獨立檔案','Separate file')} · {cloudFile}
            </p>}
          </div>}
          <div className="grid grid-cols-2 gap-2.5 pt-1">
            <PrismPillButton
              size="md"
              variant="primary"
              glyph="Update"
              disabled={!canPush || busy !== null}
              onClick={() => void handlePush()}
            >
              {busy === 'push' ? (isEn ? 'Uploading…' : '上传中…') : isEn ? 'Push' : '上传到云端'}
            </PrismPillButton>
            <PrismPillButton
              size="md"
              variant="secondary"
              glyph="Download"
              disabled={!canPrepare || busy !== null}
              onClick={() => void handleInspect(true)}
            >
              {busy === 'pull' ? (isEn ? 'Restoring…' : '恢复中…') : isEn ? 'Restore' : '从云端恢复'}
            </PrismPillButton>
          </div>
        </PrismCard>

        {/* Card 2: Sync Details & Encryption */}
        <PrismGroupedCard>
          <PrismSettingRow
            glyph="Sync"
            title={isEn ? 'Last Sync' : '上次同步'}
            valueText={
              settings.syncLastAtMs > 0
                ? `${formatRelativeDate(settings.syncLastAtMs)}${settings.syncLastDevice ? ` (${settings.syncLastDevice})` : ''}`
                : isEn
                  ? 'Never'
                  : '尚未同步'
            }
            showChevron={false}
          />
          {remoteSummary && (
            <>
              <PrismHairlineDivider startIndent={52} />
              <PrismSettingRow
                glyph="Cloud"
                title={isEn ? 'Cloud Snapshot' : '云端快照'}
                valueText={remoteSummary}
                showChevron={false}
              />
            </>
          )}
          <PrismHairlineDivider startIndent={52} />
          <PrismSettingRow
            glyph="Key"
            title={isEn ? 'Sync Encryption' : '同步加密'}
            valueText={
              encrypted
                ? 'AES-256'
                : isEn
                  ? 'Off'
                  : '未开启'
            }
            onClick={busy ? undefined : () => {
              if (pending.current) return
              setPassDraft(isMacDesktop ? '' : settings.syncEncryptionPassword || '')
              setPassDialogOpen(true)
            }}
          />
          <PrismHairlineDivider startIndent={52} />
          <PrismSettingRow
            glyph="Folder"
            title={isEn ? 'Backup File' : '云端文件名'}
            valueText={settings.syncFileName || defaultSyncFile}
            onClick={busy ? undefined : () => {
              if (pending.current) return
              setFileDraft(settings.syncFileName || defaultSyncFile)
              setFileDialogOpen(true)
            }}
          />
        </PrismGroupedCard>
      </div>

      {pushPreview && <PrismDialog open title={pushPreview.missing ? t('重新创建云端快照？','重新建立雲端快照？','Recreate the cloud backup?') : t('确认替换云端快照？','確認取代雲端快照？','Replace cloud backup?')} onClose={() => setPushPreview(null)}>
        <p>{pushPreview.missing
          ? t('上次上传尚未核对，云端文件已不存在。确认后将使用当前配置重新创建。','上次上傳尚未核對，雲端檔案已不存在。確認後會使用目前設定重新建立。','The previous upload is unconfirmed and the remote file is missing. Recreate it using the current settings?')
          : t('云端快照尚未同步到本机。取消可保留两份并改名另存。','雲端快照尚未同步到本機。取消可保留兩份並改名另存。','This remote version is new to this Mac. Cancel to keep both and choose another filename.')}</p>
        <p className="my-3">{t('分组 / 节点 / 规则','群組 / 節點 / 規則','Groups / nodes / rules')}</p>
        <p>{t('云端','雲端','Cloud')}　{pushPreview.groupCount} / {pushPreview.profileCount} / {pushPreview.ruleCount}</p>
        <p>{t('本机','本機','Local')}　{pushPreview.localGroups} / {pushPreview.localProfiles} / {pushPreview.localRules}</p>
        <div className="mt-4 flex justify-end gap-2">
          <PrismPillButton variant="ghost" onClick={() => setPushPreview(null)}>{strings.cancel}</PrismPillButton>
          <PrismPillButton disabled={!!busy || !canPush} onClick={() => void handlePush(pushPreview.token)}>{pushPreview.missing ? t('重新创建','重新建立','Recreate') : t('替换云端','取代雲端','Replace remote')}</PrismPillButton>
        </div>
      </PrismDialog>}

      {/* Confirm Restore Dialog */}
      <PrismDialog
        open={confirmPullOpen}
        title={isEn ? 'Restore from Cloud?' : '从云端恢复配置？'}
        onClose={closePull}
        widthClass="max-w-sm"
      >
        <div className="space-y-4">
          <p className="text-[13px] leading-relaxed" style={{ color: 'var(--hb-text-muted)' }}>
            {contentInfo || (isEn
              ? 'Local groups, nodes, and routing rules will be replaced by the cloud snapshot.'
              : '将使用云端快照替换本机订阅分组、节点与分流规则。')}
          </p>
          {isMacDesktop && (
            <p className="text-[13px]">
              {stopToApply ? t('已下载并校验加密快照。确认后将停止代理并恢复这份快照。','已下載並驗證加密快照。確認後將停止代理並還原這份快照。','The encrypted snapshot is ready. Confirm to stop the proxy and apply this copy.')
                : stopped ? t('本机端口、系统代理、TUN 开关、启动和同步设置会保留。', '本機連接埠、系統代理、TUN 開關、啟動和同步設定會保留。',
                'This Mac keeps its ports, system proxy and TUN switches, startup and sync settings.') : stopHint}
            </p>
          )}
          {remoteMeta?.exists && !remoteMeta.conflicts?.length && (
            <div className="text-[12px] hb-mono" style={{ color: 'var(--hb-text-muted)' }}>
              {isMacDesktop ? (remoteMeta.encrypted ? t('已加密', '已加密', 'Encrypted') : t('明文', '明文', 'Unencrypted'))
                : remoteMeta.deviceName || remoteMeta.platform} ({remoteMeta.groupCount}{' '}
              {t('分组，', '分組，', 'groups, ')}{remoteMeta.profileCount} {t('节点，', '節點，', 'nodes, ')}
              {remoteMeta.ruleCount} {t('规则', '規則', 'rules')})
            </div>
          )}
          {!!remoteMeta?.conflicts?.length && (
            <div className="text-xs max-h-32 overflow-auto space-y-1 break-words" role="alert">
              <p>{t('下列引用将失效，请先重新绑定。原配置已保留。','下列參照將失效，請先重新綁定。原設定已保留。','Rebind these references before restoring. Local settings are unchanged.')}</p>
              {remoteMeta.conflicts.join(' · ')}
            </div>
          )}
          <div className="text-xs max-h-32 overflow-auto space-y-1 break-words empty:hidden">
            {([
              [remoteMeta?.localRules, t('将替换本地规则','將取代本機規則','Local rules to replace')],
              [remoteMeta?.localPolicies, t('将替换策略组','將取代策略群組','Policy groups to replace')],
              [remoteMeta?.localRoutes, t('将替换路由配置','將取代路由設定','Routing profiles to replace')]
            ] as const).map(([items,label]) => items?.length ? <p key={label}>{label} ({items.length}) · {items.join('、')}</p> : null)}
          </div>
          {remoteMeta?.ruleSetChanges && (
            <div className="text-xs max-h-32 overflow-auto space-y-1 break-words">
              {([
                ['added', t('新增规则集', '新增規則集', 'Add rule sets')],
                ['replaced', t('替换规则集', '替換規則集', 'Replace rule sets')],
                ['removed', t('移除规则集及本地文件', '移除規則集及本機檔案', 'Remove rule sets and local files')],
                ['retained', t('保留本地规则集', '保留本機規則集', 'Keep local rule sets')]
              ] as const).map(([key, label]) => {
                const tags = remoteMeta.ruleSetChanges?.[key]
                return tags?.length ? <p key={key} className={key === 'removed' ? 'font-semibold' : undefined}>
                  {label} ({tags.length}) · {tags.join(', ')}
                </p> : null
              })}
            </div>
          )}
          {!!remoteMeta?.ruleDependencies?.length && <p className="text-xs max-h-40 overflow-auto whitespace-pre-wrap break-words">
            {describeRuleFiles(remoteMeta.ruleDependencies, t)}
          </p>}
          <div className="flex justify-end gap-2">
            <PrismPillButton size="sm" variant="ghost" onClick={closePull}>
              {strings.cancel}
            </PrismPillButton>
            <PrismPillButton size="sm" variant="primary" disabled={!!busy || !canRestore || !!remoteMeta?.conflicts?.length || missingRuleFiles(remoteMeta?.ruleDependencies)} onClick={() => void handleConfirmPull()}>
              {stopToApply ? t('停止代理并恢复','停止代理並還原','Stop and restore') : isEn ? 'Restore' : '确认恢复'}
            </PrismPillButton>
          </div>
        </div>
      </PrismDialog>

      {/* Encryption Passphrase Dialog */}
      <PrismDialog
        open={passDialogOpen}
        title={isEn ? 'Sync Encryption' : '同步加密口令'}
        onClose={() => { if (!pending.current) closePass() }}
        widthClass="max-w-sm"
      >
        <div className="space-y-4">
          <PrismTextField
            type="password"
            mono
            value={passDraft}
            placeholder={isMacDesktop ? (encrypted ? keepLabel : t('同步加密口令', '同步加密密碼', 'Sync password'))
              : isEn ? 'Leave empty to disable encryption' : '留空关闭加密'}
            disabled={clearPass || !!busy}
            onChange={setPassDraft}
          />
          {isMacDesktop && <>
            <p className="text-[12.5px]">{t('请另行保管同步加密口令。换机或丢失本机密钥后，恢复云端备份需要此口令。',
              '請另外保管同步加密密碼。更換裝置或遺失本機金鑰後，還原雲端備份需要此密碼。',
              'Keep a separate copy of the sync password. You’ll need it to restore a cloud backup on another Mac or if you lose the local key.')}</p>
            <PrismTextField type="password" value={passRepeat} disabled={clearPass || !!busy}
              placeholder={t('再次输入密码', '再次輸入密碼', 'Confirm password')} onChange={setPassRepeat} />
            {passRepeat && passDraft !== passRepeat && (
              <p role="alert" className="text-[12.5px]" style={{ color: 'var(--hb-red)' }}>
                {t('两次密码不一致。', '兩次密碼不一致。', 'Passwords do not match.')}
              </p>
            )}
            {encrypted && <label className="flex items-center gap-2 text-[13px]">
              <input type="checkbox" checked={clearPass} disabled={!!busy} onChange={e => {
                setClearPass(e.target.checked)
                setPassDraft('')
                setPassRepeat('')
              }} />{clearLabel}
            </label>}
          </>}
          <div className="flex justify-end gap-2">
            <PrismPillButton size="sm" variant="ghost" disabled={!!busy} onClick={closePass}>
              {strings.cancel}
            </PrismPillButton>
            <PrismPillButton
              size="sm"
              variant="primary"
              disabled={!!busy || (isMacDesktop && !clearPass && (!passDraft.trim() || passDraft !== passRepeat))}
              onClick={async () => {
                if (isMacDesktop && !clearPass && (!passDraft.trim() || passDraft !== passRepeat)) return
                await saveSettings({ syncEncryptionPassword: clearPass ? '' : passDraft }, closePass, () => {
                  setPassDraft('')
                  setPassRepeat('')
                })
              }}
            >
              {strings.save}
            </PrismPillButton>
          </div>
        </div>
      </PrismDialog>

      {/* Backup Filename Dialog */}
      <PrismDialog
        open={fileDialogOpen}
        title={isEn ? 'Backup File' : '云端文件名'}
        onClose={() => { if (!pending.current) setFileDialogOpen(false) }}
        widthClass="max-w-sm"
      >
        <div className="space-y-4">
          <PrismTextField
            mono
            value={fileDraft}
            disabled={!!busy}
            placeholder={defaultSyncFile}
            onChange={setFileDraft}
          />
          <div className="flex justify-end gap-2">
            <PrismPillButton size="sm" variant="ghost" disabled={!!busy} onClick={() => setFileDialogOpen(false)}>
              {strings.cancel}
            </PrismPillButton>
            <PrismPillButton
              size="sm"
              variant="primary"
              disabled={!!busy}
              onClick={async () => {
                const cleaned = fileDraft.trim() || defaultSyncFile
                const prefix = isMacLab ? 'boreal-lab-' : 'boreal-sync-'
                if (isMacDesktop && (!cleaned.startsWith(prefix) || !cleaned.endsWith('.json') || /[/%\\]/.test(cleaned))) {
                  toast(isEn ? `Use a separate ${prefix}*.json filename.` : `请使用独立的 ${prefix}*.json 文件名。`, 'error')
                  return
                }
                await saveSettings({ syncFileName: cleaned }, () => setFileDialogOpen(false))
              }}
            >
              {strings.save}
            </PrismPillButton>
          </div>
        </div>
      </PrismDialog>

      {/* WebDAV Config Dialog */}
      <PrismDialog
        open={webdavDialogOpen}
        title="WebDAV"
        onClose={() => { if (!pending.current) closeDav() }}
        widthClass="max-w-md"
      >
        <div className="space-y-3.5">
          <div className="flex items-center gap-1.5 flex-wrap">
            {WEBDAV_PRESETS.map((p) => (
              <button
                key={p.id}
                type="button"
                disabled={!!busy}
                onClick={() => setDavUrlDraft(p.url)}
                className="px-2.5 py-1 rounded-full text-[11.5px] font-medium cursor-pointer hb-interactive"
                style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text)' }}
              >
                {p.label}
              </button>
            ))}
          </div>
          <PrismTextField
            label={isEn ? 'Server URL' : '目录地址'}
            sensitive={isMacDesktop}
            mono
            value={davUrlDraft}
            disabled={!!busy}
            placeholder={WEBDAV_PRESETS[0].url}
            onChange={setDavUrlDraft}
          />
          <PrismTextField
            label={isEn ? 'Username' : '账号'}
            sensitive={isMacDesktop}
            value={davUserDraft}
            disabled={!!busy}
            placeholder="user@example.com"
            onChange={setDavUserDraft}
          />
          <PrismTextField
            label={isEn ? 'Password' : '应用密码'}
            type="password"
            mono
            value={davPassDraft}
            keepPlaceholder={isMacDesktop}
            placeholder={isMacDesktop && davPasswordSet ? keepLabel : '••••••••••••'}
            disabled={clearDav || !!busy}
            onChange={setDavPassDraft}
          />
          {isMacDesktop && davPasswordSet && (
            <label className="flex items-center gap-2 text-[13px]">
              <input type="checkbox" checked={clearDav} disabled={!!busy} onChange={e => {
                setClearDav(e.target.checked)
                setDavPassDraft('')
              }} />{clearLabel}
            </label>
          )}
          <div className="flex justify-end gap-2 pt-1">
            <PrismPillButton size="sm" variant="ghost" disabled={!!busy} onClick={closeDav}>
              {strings.cancel}
            </PrismPillButton>
            <PrismPillButton
              size="sm"
              variant="primary"
              disabled={!!busy}
              onClick={async () => {
                const cleanUrl = davUrlDraft.trim()
                const username = davUserDraft.trim()
                if (isMacDesktop && cleanUrl && !secureDirectory(cleanUrl)) {
                  toast(t('请输入 HTTPS 目录地址，不要包含账号、密码、文件名或查询参数。',
                    '請輸入 HTTPS 目錄位址，請勿包含帳號、密碼、檔名或查詢參數。',
                    'Enter an HTTPS directory URL without credentials, a filename or query parameters.'), 'error')
                  return
                }
                const changePassword = !isMacDesktop || clearDav || !!davPassDraft.trim()
                if (isMacDesktop && davPasswordSet && !changePassword &&
                    (cleanUrl !== settings.webdavUrl || username !== settings.webdavUsername)) {
                  toast(t('更改目录或账号时，请重新输入或清除应用密码。', '變更目錄或帳號時，請重新輸入或清除應用程式密碼。',
                    'Re-enter or clear the WebDAV password when changing the server or account.'), 'error')
                  return
                }
                await saveSettings({
                  syncProvider: cleanUrl ? 'WEBDAV' : 'NONE',
                  webdavUrl: cleanUrl,
                  webdavUsername: username,
                  ...(changePassword ? { webdavPassword: clearDav ? '' : davPassDraft } : {})
                }, closeDav, () => setDavPassDraft(''))
              }}
            >
              {strings.save}
            </PrismPillButton>
          </div>
        </div>
      </PrismDialog>
    </PrismPageShell>
  )
}
