import React, { useEffect, useRef, useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { PrismDialog, PrismHairlineDivider, PrismPillButton, PrismSettingRow, PrismTextField } from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { macText } from '@/utils/macAccess'
import {
  missingRuleFiles, describeRuleFiles, missingPolicyNodes, validBackupPassword, type BackupCounts, type BackupIssue, type BackupSelection, type MacBackupBridge
} from '@shared/mac-backup'

type Step = { kind: 'save' } | { kind: 'unlock'; file: BackupSelection } |
  { kind: 'review'; file: BackupSelection; counts: BackupCounts }

export function MacBackupRows() {
  const lang = useAppStore(s => s.settings?.language ?? 'ZH_CN')
  const stopped = useAppStore(s => !s.coreDisconnected && s.status?.state === 'STOPPED' && !s.status.proxyRecoveryPending)
  const offline = useAppStore(s => s.coreDisconnected)
  const toast = useAppStore(s => s.toast)
  const t = macText(lang)
  const strings = resolveStrings(lang)
  const saveTitle = t('导出加密备份', '匯出加密備份', 'Export encrypted backup')
  const importTitle = t('从文件恢复备份', '從檔案還原備份', 'Restore from file')
  const issues: Record<BackupIssue, string> = {
    backup_invalid: t('请选择有效的加密备份或旧版 v1 JSON。', '請選擇有效的加密備份或舊版 v1 JSON。',
      'Choose a valid encrypted backup or legacy v1 JSON file.'),
    backup_password: t('密码错误或备份已损坏。', '密碼錯誤或備份已損毀。', 'Incorrect password or damaged backup.'),
    backup_too_large: t('备份超出大小限制。', '備份超出大小限制。', 'The backup exceeds the size limit.'),
    backup_stale: t('预览已失效，请重新选择文件。', '預覽已失效，請重新選擇檔案。', 'Preview expired. Select the file again.'),
    backup_requires_stopped: t('请先手动停止代理，再恢复备份。', '請先手動停止代理，再還原備份。',
      'Stop the proxy manually before restoring.'),
    backup_missing_node: t('有节点已失效，请先检查策略组、路由和代理链。', '有節點已失效，請先檢查策略組、路由和代理鏈。',
      'Missing nodes. Check policy groups, rules and proxy chains before exporting.'),
    backup_failed: t('备份操作失败，请检查文件或核心连接。', '備份操作失敗，請檢查檔案或核心連線。',
      'Backup failed. Check the file and core connection.')
  }
  const [step, setStep] = useState<Step | null>(null)
  const [password, setPassword] = useState('')
  const [repeat, setRepeat] = useState('')
  const [busy, setBusy] = useState(false)
  const [passwordError, setPasswordError] = useState(false)
  const working = useRef(false)
  const active = useRef(false)
  const selected = useRef<string | null>(null)

  function discard() {
    if (selected.current) void window.hacbox.macBackup?.discard(selected.current).catch(() => {})
    selected.current = null
  }

  useEffect(() => {
    active.current = true
    return () => { active.current = false; discard() }
  }, [])

  function close() {
    discard()
    setPassword('')
    setRepeat('')
    setPasswordError(false)
    setStep(null)
  }

  async function run(task: (bridge: MacBackupBridge) => Promise<void>) {
    if (!active.current || working.current) return
    const state = useAppStore.getState()
    const bridge = window.hacbox.macBackup
    if (!bridge || state.coreDisconnected) return toast(issues.backup_failed, 'error')
    if (step?.kind !== 'save' && (state.status?.state !== 'STOPPED' || state.status.proxyRecoveryPending)) {
      return toast(issues.backup_requires_stopped, 'error')
    }
    working.current = true
    setBusy(true)
    setPasswordError(false)
    setPassword('')
    setRepeat('')
    try {
      await task(bridge)
    } catch {
      if (active.current) {
        close()
        toast(issues.backup_failed, 'error')
      }
    } finally {
      working.current = false
      if (active.current) setBusy(false)
    }
  }

  async function preview(bridge: MacBackupBridge, file: BackupSelection, value: string) {
    const result = await bridge.preview(file.id, value)
    if (!active.current) return
    if (result.ok) setStep({ kind: 'review', file, counts: result.value })
    else if (result.error === 'backup_password' && file.encrypted) setPasswordError(true)
    else {
      close()
      toast(issues[result.error], 'error')
    }
  }

  const choose = () => run(async bridge => {
    const result = await bridge.choose()
    if (!result.ok) {
      if (active.current) toast(issues[result.error], 'error')
      return
    }
    const file = result.value
    if (!file) return
    selected.current = file.id
    if (!active.current) return discard()
    if (file.encrypted) setStep({ kind: 'unlock', file })
    else await preview(bridge, file, '')
  })

  const mismatch = step?.kind === 'save' && repeat !== password
  const submit = () => {
    if (!step || !validBackupPassword(password) || mismatch) return
    void run(async bridge => {
      if (step.kind === 'unlock') return preview(bridge, step.file, password)
      if (step.kind !== 'save') return
      const result = await bridge.save(password)
      if (!active.current) return
      close()
      if (!result.ok && result.error === 'backup_missing_node') {
        const { policyGroups, profiles } = useAppStore.getState()
        const nodes = new Set(profiles.map(p => p.id))
        const group = policyGroups.find(g => missingPolicyNodes(g, nodes).length)
        toast(group ? t(`请编辑策略组「${group.tag}」，解除失效节点引用后重试。`,
          `請編輯策略組「${group.tag}」，解除失效節點引用後再試。`,
          `Edit policy group “${group.tag}” to remove missing node references and retry.`) : issues[result.error], 'error')
      } else if (!result.ok) toast(issues[result.error], 'error')
      else if (result.value) toast(t('已保存加密备份', '已儲存加密備份', 'Encrypted backup saved'), 'success')
    })
  }

  const confirm = () => {
    if (step?.kind !== 'review' || selected.current !== step.file.id) return
    void run(async bridge => {
      const result = await bridge.confirm(step.file.id)
      if (!active.current) return
      close()
      if (result.ok && result.value) toast(strings.backupRestoredMsg, 'success')
      else toast(issues[result.ok ? 'backup_failed' : result.error], 'error')
    })
  }

  const validation = t('至少 12 个字符，不能全为空白，UTF-8 编码不超过 1024 字节。',
    '至少 12 個字元，不能全為空白，UTF-8 編碼不得超過 1024 位元組。',
    'Use at least 12 characters, up to 1,024 UTF-8 bytes. Include a non-space character.')
  return (
    <>
      <PrismSettingRow glyph="Download" title={saveTitle}
        onClick={() => { if (!working.current) setStep({ kind: 'save' }) }} />
      <PrismHairlineDivider startIndent={52} />
      <PrismSettingRow glyph="Folder" title={importTitle}
        subtitle={stopped ? t('加密备份或旧版 v1 JSON', '加密備份或舊版 v1 JSON', 'Encrypted backup or legacy v1 JSON')
          : issues.backup_requires_stopped}
        onClick={() => void choose()} />
      {step && (
        <PrismDialog open title={step.kind === 'save' ? saveTitle : importTitle}
          onClose={() => { if (!working.current) close() }} widthClass="max-w-md">
          {step.kind === 'review' ? (
            <div className="space-y-4 text-[13px] leading-relaxed">
              <p className="font-semibold">
                {step.file.encrypted ? t('加密备份', '加密備份', 'Encrypted backup')
                  : t('旧版 v1 明文备份，请确认文件来源可信。', '舊版 v1 明文備份，請確認檔案來源可信。',
                    'Unencrypted v1 backup. Only restore files you trust.')}
              </p>
              <dl className="grid grid-cols-2 gap-x-5 gap-y-2 rounded-2xl px-4 py-3"
                style={{ backgroundColor: 'var(--hb-block)' }}>
                {[
                  [t('节点', '節點', 'Nodes'), step.counts.profiles],
                  [t('分组', '分組', 'Groups'), step.counts.groups],
                  [t('规则', '規則', 'Rules'), step.counts.rules],
                  [t('策略组', '策略群組', 'Policy groups'), step.counts.policyGroups]
                ].map(([name, count]) => (
                  <div key={name} className="flex items-center justify-between gap-2">
                    <dt style={{ color: 'var(--hb-text-muted)' }}>{name}</dt>
                    <dd className="font-semibold tabular-nums">{count}</dd>
                  </div>
                ))}
              </dl>
              {!!step.counts.ruleDependencies?.length && <p className="text-xs max-h-40 overflow-auto whitespace-pre-wrap break-words">
                {describeRuleFiles(step.counts.ruleDependencies, t)}
              </p>}
              {window.hacbox.macShare && <p className="font-semibold">{t('包含所有分组。不会与本机数据合并，建议先导出当前配置。',
                '包含所有群組。不會與本機資料合併，建議先匯出目前設定。',
                'All groups will be replaced. Export the current configuration first if you need a copy.')}</p>}
              <p>{t('恢复将替换现有配置。本机的端口、系统代理、TUN 开关、启动和同步设置会保留。',
                '還原將取代目前設定。本機的連接埠、系統代理、TUN 開關、啟動和同步設定會保留。',
                'Restoring replaces your configuration. This Mac keeps its ports, system proxy and TUN switches, startup and sync settings.')}</p>
              {!stopped && <p role="alert">{issues.backup_requires_stopped}</p>}
              <div className="flex justify-end gap-2">
                <PrismPillButton variant="ghost" disabled={busy} onClick={close}>{strings.cancel}</PrismPillButton>
                <PrismPillButton variant="danger" disabled={busy || !stopped || missingRuleFiles(step.counts.ruleDependencies)} onClick={confirm}>
                  {t('确认替换并恢复', '確認取代並還原', 'Replace and restore')}
                </PrismPillButton>
              </div>
            </div>
          ) : (
            <form autoComplete="off" className="space-y-4 text-[13px] leading-relaxed"
              onSubmit={event => { event.preventDefault(); submit() }}>
              {step.kind === 'save' && window.hacbox.macShare && (
                <p>{t('导出全部分组、节点凭据、订阅网址和规则。请将密码与加密文件分开传递。',
                  '匯出所有群組、節點憑證、訂閱網址和規則。請將密碼和加密檔案分開傳送。',
                  'Includes every group, node credentials, subscription URLs and rules. Send the password separately.')}</p>
              )}
              {step.kind === 'save' && (
                <p>{t('请妥善保管密码。忘记密码后无法恢复备份。', '請妥善保管密碼。忘記密碼後無法還原備份。',
                  'Keep this password safe. If you forget it, you cannot recover the backup.')}</p>
              )}
              <PrismTextField type="password" label={t('备份密码', '備份密碼', 'Backup password')}
                value={password} onChange={value => { setPassword(value); setPasswordError(false) }} disabled={busy} />
              {passwordError && <p role="alert" style={{ color: 'var(--hb-red)' }}>{issues.backup_password}</p>}
              {step.kind === 'save' && (
                <PrismTextField type="password" label={t('再次输入密码', '再次輸入密碼', 'Confirm password')}
                  value={repeat} onChange={setRepeat} disabled={busy} />
              )}
              <p style={{ color: 'var(--hb-text-muted)' }}>{validation}</p>
              {step.kind === 'unlock' && !stopped && <p role="alert">{issues.backup_requires_stopped}</p>}
              {mismatch && repeat && <p role="alert" style={{ color: 'var(--hb-red)' }}>
                {t('两次密码不一致。', '兩次密碼不一致。', 'Passwords do not match.')}
              </p>}
              <div className="flex justify-end gap-2">
                <PrismPillButton variant="ghost" disabled={busy} onClick={close}>{strings.cancel}</PrismPillButton>
                <PrismPillButton type="submit" variant="primary"
                  disabled={busy || offline || !validBackupPassword(password) || mismatch || (step.kind === 'unlock' && !stopped)}>
                  {step.kind === 'save' ? t('选择保存位置', '選擇儲存位置', 'Save as…') : t('预览', '預覽', 'Preview')}
                </PrismPillButton>
              </div>
            </form>
          )}
        </PrismDialog>
      )}
    </>
  )
}
