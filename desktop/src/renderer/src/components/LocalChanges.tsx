import { useState } from 'react'
import { PrismDialog, PrismHairlineDivider, PrismPillButton, PrismSettingRow, PrismTextField } from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { macText } from '@/utils/macAccess'

interface Preview { valid: boolean; fields?: string[]; suffixCount: number; prefixCount: number; mayReload: boolean; undo: boolean }
interface Change { method: string; status: string; when: number }

export function IntranetRow() {
  const current = useAppStore(s => s.settings?.intranetBypass || '')
  const t = macText(useAppStore(s => s.settings?.language))
  const save = useAppStore(s => s.updateSettings)
  const [text, setText] = useState<string>()
  const [review, setReview] = useState<Preview>()
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  const title = t('内网直连例外', '內網直連例外', 'Intranet exceptions')
  const close = () => { if (!busy) { setText(undefined); setReview(undefined); setFailed(false) } }
  async function apply() {
    if (busy || text === undefined) return
    const settings = { intranetBypass: text.trim() }
    setBusy(true)
    setFailed(false)
    try {
      if (!review?.valid) {
        setReview(await window.hacbox.rpc<Preview>('settings/preview', { settings, fields: ['intranetBypass'], reloadIfRunning: true }))
      } else if ((await save(settings, true)).ok) {
        setText(undefined)
        setReview(undefined)
      } else setFailed(true)
    } catch { setFailed(true) }
    finally { setBusy(false) }
  }
  return <>
    <PrismSettingRow glyph="Route" title={title} valueText={current || '—'} onClick={() => setText(current)} />
    <PrismHairlineDivider startIndent={52} />
    <PrismDialog open={text !== undefined} title={title} onClose={close}>
      <div className="space-y-3 text-[13px]">
        <p>{t('仅在规则模式生效。每行填一个内网域名后缀、私有地址或网段，最多 24 个后缀和 8 个网段。域名及其子域名使用本地 DNS，私有网段绕过 TUN。清空后保存可移除。', '只在規則模式生效。每行一個內網網域尾碼、私人位址或網段，最多 24 個尾碼和 8 個網段。網域及其子網域使用本機 DNS，私人網段略過 TUN。清空並儲存即可移除。', 'Rule mode only. Enter up to 24 domain suffixes and 8 private IPs or networks, one per line. Domains and subdomains use local DNS. Networks bypass TUN. Clear to remove.')}</p>
        <fieldset disabled={busy}>
          <PrismTextField multiline mono value={text || ''} onChange={v => {setText(v);setReview(undefined);setFailed(false)}} placeholder={'office.example\n10.60.0.0/16\n192.168.1.8'} />
        </fieldset>
        {review?.valid && <p role="status">
          {t('后缀','尾碼','Suffixes')} {review.suffixCount} · {t('网段','網段','Networks')} {review.prefixCount}
          {' · '}{review.mayReload ? t('可能重载核心','可能重新載入核心','May reload the core') : t('无需重载','不需重新載入','No reload')}
          {' · '}{t('保存后需手动编辑恢复','儲存後須手動編輯復原','Edit again to revert')}
        </p>}
        {(failed || review?.valid === false) && <p role="alert" style={{color:'var(--hb-red)'}}>
          {failed ? t('未能确认保存结果，请重新检查设置。','無法確認儲存結果，請重新檢查設定。','Check settings before retrying.')
            : t('请检查域名和网段。不能使用公共后缀、非私有地址或与隧道冲突的网段。','請檢查網域和網段。無法使用公共尾碼、非私人位址或與通道衝突的網段。','Check suffixes, private CIDRs and reserved tunnel ranges.')}
        </p>}
        <div className="flex justify-end gap-2">
          <PrismPillButton size="sm" variant="ghost" onClick={close}>{t('取消','取消','Cancel')}</PrismPillButton>
          <PrismPillButton size="sm" variant="primary" disabled={busy || text?.trim() === current} onClick={() => void apply()}>
            {review?.valid ? t('保存','儲存','Save') : t('预览变更','預覽變更','Preview changes')}
          </PrismPillButton>
        </div>
      </div>
    </PrismDialog>
  </>
}

export function ChangeHistoryRow() {
  const t = macText(useAppStore(s => s.settings?.language))
  const [rows,setRows] = useState<Change[]>()
  const toast = useAppStore(s => s.toast)
  const title = t('本次运行的变更记录','本次執行的變更紀錄','Changes this session')
  const operations: Record<string, string> = {
    'settings/update': t('更新设置', '更新設定', 'Change settings'),
    'rule/save': t('保存规则', '儲存規則', 'Save rule'),
    'rule/delete': t('删除规则', '刪除規則', 'Delete rule'),
    'rule/resetDefaults': t('恢复默认规则', '還原預設規則', 'Restore default rules'),
    'rule/swapOrder': t('调整规则顺序', '調整規則順序', 'Reorder rules'),
    'config/undo': t('撤销更改', '復原變更', 'Undo change'),
    'policy/select': t('切换策略', '切換策略', 'Switch policy'),
    'subscription/add': t('添加订阅', '新增訂閱', 'Add subscription'),
    'subscription/importRaw': t('导入配置', '匯入設定', 'Import configuration'),
    'subscription/refresh': t('更新订阅', '更新訂閱', 'Refresh subscription'),
    'group/importFile': t('导入分组', '匯入群組', 'Import group'),
    'sync/pull': t('从云端恢复', '從雲端還原', 'Restore from cloud'),
    'sync/push': t('上传到云端', '上傳到雲端', 'Upload to cloud'),
    'backup/import': t('导入备份', '匯入備份', 'Import backup'),
    'core/resetNetwork': t('刷新核心网络', '重新整理核心網路', 'Refresh core network'),
    'core/reclaimSystemProxy': t('重新接管系统代理', '重新接管系統代理', 'Reclaim system proxy')
  }
  const status: Record<string,string> = {
    completed:t('已完成','已完成','Completed'),review:t('待确认或已阻止','待確認或已阻擋','Review or blocked'),
    failed:t('失败','失敗','Failed'),notApplied:t('未执行','未執行','Not applied')
  }
  async function open() {
    try { setRows((await window.hacbox.rpc<Change[]>('config/activity')).reverse()) }
    catch { toast(t('无法读取变更记录','無法讀取變更紀錄','Could not read changes'),'error') }
  }
  return <>
    <PrismSettingRow glyph="Code" title={title} onClick={() => void open()} />
    <PrismHairlineDivider startIndent={52} />
    <PrismDialog open={!!rows} title={title} onClose={() => setRows(undefined)}>
      <p className="text-[12px] mb-3" style={{color:'var(--hb-text-muted)'}}>
        {t('显示最近 32 次设置、路由、手动订阅等操作的结果。退出后清空，未记录参数与内容。','顯示最近 32 次設定、路由、手動訂閱等操作的結果。結束後清空，未記錄參數與內容。','Last 32 settings, routing, manual subscription and related actions. No arguments. Cleared on quit.')}
      </p>
      {rows?.length === 0 && t('暂无记录','暫無紀錄','No changes yet')}
      {rows?.map((r,i) => <div key={i} className="flex items-center gap-2 py-2 text-[12px]">
        <time>{new Date(r.when).toLocaleTimeString()}</time><span className="flex-1">{operations[r.method] ?? r.method}</span><span>{status[r.status]}</span>
      </div>)}
    </PrismDialog>
  </>
}
