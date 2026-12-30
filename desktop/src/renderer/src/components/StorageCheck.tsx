import { useState } from 'react'
import type { StorageReport } from '@shared/mac-backup'
import { PrismDialog, PrismHairlineDivider, PrismPillButton, PrismSettingRow } from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { formatBytes } from '@/utils/format'
import { macText } from '@/utils/macAccess'

export function StorageCheck() {
  const storage = window.hacbox.macBackup?.storage
  const t = macText(useAppStore(s => s.settings?.language))
  const idle = useAppStore(s => !s.coreDisconnected && !s.coreWritePending &&
    s.status?.state === 'STOPPED' && !s.status.proxyRecoveryPending && !s.status.coreCleanupPending)
  const toast = useAppStore(s => s.toast)
  const [report, setReport] = useState<StorageReport | null>(null)
  const [busy, setBusy] = useState(false)
  if (!storage) return null
  const title = t('数据占用与迁移预检', '資料用量與移轉預檢', 'Storage and migration check')
  async function check(select: boolean) {
    if (busy || !storage) return
    setBusy(true)
    try {
      const next = await storage(select)
      if (next) setReport(next)
    } catch {
      toast(t('目录不可读，请检查访问权限。','目錄無法讀取，請檢查權限。','Cannot read the folder. Check access.'), 'error')
    } finally { setBusy(false) }
  }
  const targets = {
    empty: t('目标目录为空，可用空间充足。','目標目錄為空，可用空間充足。','The destination is empty and has enough space.'),
    space: t('目标空间不足。','目標空間不足。','Not enough free space.'),
    occupied: t('目录非空，可能存在同名文件。','目錄非空，可能已有同名檔案。','The folder contains existing files.'),
    overlap: t('来源与目标是同一目录或相互包含。','來源與目標相同或互相包含。','Source and destination overlap.'),
    unavailable: t('无法使用这个目录。请选择其他目录。','無法使用這個目錄。請選其他目錄。','Choose another writable folder.')
  }
  return <>
    <PrismSettingRow title={title} glyph="Folder" onClick={() => void check(false)} />
    <PrismHairlineDivider startIndent={52} />
    {report && <PrismDialog open title={title} onClose={() => { if (!busy) setReport(null) }}>
      <div className="space-y-3 text-[13px] leading-relaxed">
        <dl className="rounded-2xl px-4 py-3" style={{ backgroundColor: 'var(--hb-block)' }}>
          {([
            [t('配置和流量记录','設定與流量記錄','State and traffic'), report.state],
            [t('规则集','規則集','Rule sets'), report.rules],
            [t('仅限本机','僅限本機','Device only'), report.local],
            [t('缓存和临时文件','快取及暫存檔','Cache and temporary files'), report.temporary],
            [t('其他','其他','Other'), report.other],
            [t('数据目录合计','資料目錄合計','Data folder total'), report.total]
          ] as const).map(([name, bytes]) => <div key={name} className="flex justify-between py-1">
            <dt>{name}</dt><dd className="font-medium tabular-nums">{formatBytes(bytes)}</dd>
          </div>)}
        </dl>
        {!!report.updates && <p>{t('更新暂存（不随数据迁移）','更新暫存（不隨資料移轉）','Update cache (excluded from migration)')} · {formatBytes(report.updates)}</p>}
        {!idle && <p>{t('请等写入结束并停止代理，再迁移数据。','請等寫入結束並停止代理，再移轉資料。','Finish pending writes and stop the proxy before migrating.')}</p>}
        {report.tailscale && <p>{t('检测到 Tailscale 设备状态。换机请重新登录。','找到 Tailscale 裝置狀態。換機請重新登入。','Tailscale device state detected. Sign in again on the new Mac.')}</p>}
        {report.skipped > 0 && <p>{t('跳过链接或特殊文件','略過連結或特殊檔案','Skipped links or special files')} · {report.skipped}</p>}
        <p>{t('预检只读取文件属性，不移动文件。跨设备请使用加密备份，不要拷贝本机密钥。','預檢僅讀取檔案屬性，不會移動檔案。跨裝置請使用加密備份，不要複製本機金鑰。','This check reads metadata and moves no files. Use encrypted backups on another Mac. Keep device keys local.')}</p>
        {report.target && <p role="status">{targets[report.target]} {report.available != null && formatBytes(report.available)}</p>}
        <div className="flex justify-end gap-2">
          <PrismPillButton variant="ghost" disabled={busy} onClick={() => setReport(null)}>{t('关闭','關閉','Close')}</PrismPillButton>
          <PrismPillButton disabled={busy} onClick={() => void check(true)}>{t('检查目标目录','檢查目標目錄','Check destination')}</PrismPillButton>
        </div>
      </div>
    </PrismDialog>}
  </>
}
