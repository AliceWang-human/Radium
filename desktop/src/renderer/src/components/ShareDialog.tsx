import { useEffect, useMemo, useRef, useState } from 'react'
import { PrismDialog, PrismPillButton as Button } from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { macText } from '@/utils/macAccess'
import { members, prepareShare, qrFits, sameSource, type ShareScope, type ShareTarget } from '@/utils/sharing'
import { MacBackupRows } from './MacBackup'

export function ConfigDialog({close}: {close: () => void}) {
  const t = macText(useAppStore(s => s.settings?.language))
  return <PrismDialog open title={t('完整配置','完整設定','Full configuration')} onClose={close}>
    <p className="mb-3 text-[13px] leading-relaxed" style={{color:'var(--hb-text-muted)'}}>
      {t('包含所有分组、节点凭据、订阅地址、策略、路由和可迁移设置。不会替换本机端口、网络授权、登录项或云同步凭据。',
        '包含所有群組、節點憑證、訂閱網址、策略、路由和可移轉設定。保留本機連接埠、網路授權、登入項目和同步憑證。',
        'Includes all groups, node credentials, subscription URLs, policies, routes and portable preferences. Local ports, network permissions, login items and sync credentials stay on this Mac.')}
    </p>
    <MacBackupRows />
  </PrismDialog>
}

type Output = { lines:string[]; skipped:number; fields?:string[] }
export function ShareDialog({target,close}:{target: ShareTarget; close:()=>void}) {
  const t = macText(useAppStore(s => s.settings?.language))
  const [source] = useState(() => {
    const {groups,profiles} = useAppStore.getState()
    const group = groups.find(g => g.id === target.groupId)
    try {
      const rows = members(profiles,target.groupId)
      if (group && (!target.nodeId || rows.some(p => p.id === target.nodeId))) return { group, rows }
    } catch { /* Display the same local message as a deleted selection. */ }
    return { group: undefined, rows: [] }
  })
  const {group,rows} = source
  const sub = group?.type === 'SUBSCRIPTION'
  const [scope,setScope] = useState<ShareScope>(target.nodeId ? 'selection' : 'group')
  const [ids,setIds] = useState(new Set(target.nodeId ? [target.nodeId] : []))
  const [filter,setFilter] = useState('')
  const [output,setOutput] = useState<Output>()
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  const [code,setCode] = useState<{page:number;png:string}>()
  const [message,setMessage] = useState('')
  const active = useRef(true)
  const lock = useRef(false)
  const api = window.hacbox.macShare!
  const visible = useMemo(() => rows.filter(p => (p.name+' '+p.protocol).toLowerCase().includes(filter.trim().toLowerCase())),[rows,filter])
  const current = () => {
    const s = useAppStore.getState()
    return !!group && active.current && !s.coreDisconnected && sameSource(group,rows,s.groups,s.profiles,scope,ids)
  }
  const changed = t('配置已变更，请关闭后重新选择。','設定已變更，請關閉後重新選擇。','Configuration changed. Close and reselect.')
  const failed = t('操作失败，请检查节点格式或保存位置。','操作失敗，請檢查節點格式或儲存位置。','Check the node format or save destination.')
  useEffect(() => {
    active.current=true
    const hide = () => { if(document.hidden) setCode(undefined) }
    document.addEventListener('visibilitychange',hide)
    const unsubscribe = useAppStore.subscribe((s,prev) => {
      if ((s.groups !== prev.groups || s.profiles !== prev.profiles || s.coreDisconnected !== prev.coreDisconnected) && !current()) {
        active.current=false
        setOutput(undefined); setCode(undefined); setError(changed); setBusy(false)
      }
    })
    return () => { active.current=false; unsubscribe(); document.removeEventListener('visibilitychange',hide) }
  },[scope,ids])
  async function run(fn:()=>Promise<void>) {
    if(lock.current) return
    if(!current()) {setError(changed);return}
    lock.current=true; setBusy(true);setError('');setMessage('')
    try { await fn() }
    catch { if(active.current) setError(current()?failed:changed) }
    finally {lock.current=false;if(active.current)setBusy(false)}
  }
  const prepare = () => run(async()=>{
    if (!group) return
    const result: Output = await prepareShare(group,rows,scope,ids,{
      group: id => useAppStore.getState().exportGroupLinks(id),
      one: id => window.hacbox.rpc<{link:string; fields?:string[]}>('profile/exportLink',{profileId:id,explain:true}),
      current
    })
    const state = await window.hacbox.rpc<Pick<import('@shared/types').StateSnapshot,'groups'|'profiles'>>('state/get')
    if (!current() || !sameSource(group, rows, state.groups, state.profiles, scope, ids)) {
      setError(changed)
      return
    }
    if(!result.lines.length) setError(t('没有可无损导出的节点，请使用完整配置。','沒有可無損匯出的節點，請使用完整設定。','No portable nodes. Use full configuration.') + (result.fields?.length ? ' · ' + result.fields.join(', ') : ''))
    else setOutput(result)
  })
  const lines=output?.lines ?? []
  const text=useMemo(()=>lines.join('\n'),[output])
  const pageText=(page:number)=>page===-1?text:lines[page]
  const qr = (page:number) => run(async()=>{
    const payload=pageText(page)
    if (!qrFits(payload)) {setCode({page,png:''});return}
    const png=await api.qr(payload)
    if(current() && !document.hidden) setCode({page,png})
  })
  const save=(format:'txt'|'png')=>run(async()=>{
    if (await api.save(format,format==='txt'?text:pageText(code!.page)))
      setMessage(t('已保存','已儲存','Saved'))
  })
  const copy=()=>run(async()=>{
    await window.hacbox.writeClipboard(text, true)
    setMessage(t('已复制，60 秒后尝试清除。剪贴板管理器可能保留副本。','已複製，60 秒後嘗試清除。剪貼簿管理器可能保留副本。','Copied. Clears after 60 seconds if unchanged. Clipboard managers may keep a copy.'))
  })
  const count=scope==='selection'?ids.size:scope==='group'?rows.length:1
  const modes: [ShareScope,string][]=[
    ['selection', t('选择节点','選擇節點','Select nodes')],
    ['group', t('整个分组','整個群組','Entire group')]
  ]
  if(sub) modes.push(['subscription',t('订阅链接','訂閱連結','Subscription URL')])
  const sourceUrl=scope==='subscription'
  const muted={color:'var(--hb-text-muted)'}
  if (!group) return <PrismDialog open title={t('分享','分享','Share')} onClose={close} widthClass="max-w-lg">
    <p role="alert">{changed}</p>
  </PrismDialog>
  return <PrismDialog open title={t('分享','分享','Share')+' · '+(group?.name??'')} onClose={close} widthClass="max-w-lg">
    <div className="space-y-3 text-[13px] leading-relaxed">
      {!output && <>
        <div className="flex gap-2 flex-wrap">{modes.map(([id,label])=>
          <Button key={id} size="sm" variant={scope===id?'primary':'secondary'} disabled={busy}
            onClick={()=>{setScope(id);setError('')}}>{label}</Button>)}</div>
        {scope==='selection' && <>
          <div className="flex gap-2 items-center">
            <input className="rounded-xl px-3 h-8 flex-1 min-w-0" style={{background:'var(--hb-block)'}} value={filter}
              onChange={e=>setFilter(e.currentTarget.value)} placeholder={t('搜索名称或协议','搜尋名稱或協定','Search names or protocols')}/>
            <Button size="sm" disabled={busy} onClick={()=>setIds(new Set([...ids,...visible.map(p=>p.id)]))}>{t('全选可见','全選可見','Select visible')}</Button>
            <Button size="sm" disabled={busy} onClick={()=>setIds(new Set())}>{t('清空','清空','Clear')}</Button>
          </div>
          <div className="max-h-[32vh] overflow-auto rounded-xl px-3" style={{background:'var(--hb-block)'}}>
            {visible.map(p=><label key={p.id} className="flex items-center gap-3 cursor-pointer py-2">
              <input type="checkbox" disabled={busy} checked={ids.has(p.id)} onChange={()=>{
                const next=new Set(ids); if(next.has(p.id)) next.delete(p.id); else next.add(p.id);setIds(next)
              }} />
              <span className="flex-1 truncate">{p.name}</span><span style={muted}>{p.protocol}</span>
            </label>)}
          </div>
        </>}
        {scope==='group' && <p>{t('包含本组全部节点，不受搜索过滤影响。仅导出可移植链接。','包含本組全部節點，不受搜尋篩選影響。僅匯出可移植連結。','Includes the entire group regardless of search. Only portable links are exported.')}</p>}
      </>}
      {output && <div className="flex justify-between items-center gap-2">
        <span className="font-semibold">{sourceUrl?modes[2]?.[1]:t('可分享节点','可分享節點','Portable nodes')+' · '+lines.length}</span>
        <Button variant="ghost" size="sm" disabled={busy} onClick={()=>{setCode(undefined);setOutput(undefined);setMessage('');setError('')}}>{t('重新选择','重新選擇','Reselect')}</Button>
      </div>}
      {!!output?.skipped && <p role="status">{t('已跳过无法无损导出的节点','已略過無法無損匯出的節點','Non-portable nodes skipped')} · {output.skipped}{output.fields?.length ? ' · ' + output.fields.join(', ') : ''}</p>}
      <p style={{color:sourceUrl?'var(--hb-red)':'var(--hb-text-muted)'}}>{sourceUrl?
        t('原订阅链接可能包含令牌，接收者可以获取后续更新并使用你的额度。请确认有权分享。','原訂閱連結可能包含權杖，收件者可取得後續更新並使用你的額度。請確認有權分享。','This URL may grant ongoing access to updates and your quota. Share only with permission.'):
        t('链接、二维码和文件包含节点凭据。仅分享当前快照，不包含订阅网址和路由。','連結、二維碼和檔案含節點憑證。僅分享目前快照，不含訂閱網址與路由。','Links, codes and files contain credentials. This snapshot excludes subscription URLs and routing.')}</p>
      {code && <div className="flex flex-col gap-2 items-center">
        {code.png ? <img src={'data:image/png;base64,'+code.png} alt={t('分享二维码','分享二維碼','Sharing QR code')} draggable={false}
          style={{width:'min(300px, 40vh)',imageRendering:'pixelated'}}/> :
         <p>{t('此链接过长，请复制或保存 TXT。','此連結過長，請複製或儲存 TXT。','Link too long. Copy or save TXT.')}</p>}
        {lines.length>1 && code.page>=0 && <div className="flex gap-3 items-center">
          <Button size="sm" disabled={busy||!code.page} onClick={()=>qr(code.page-1)}>{t('上一张','上一張','Previous')}</Button>
          {code.page+1} / {lines.length}
          <Button size="sm" disabled={busy||code.page+1>=lines.length} onClick={()=>qr(code.page+1)}>{t('下一张','下一張','Next')}</Button>
        </div>}
        {lines.length>1 && code.page===-1 && <p style={muted}>{t('接收端需支持多行链接。','接收端需支援多行連結。','Requires support for multiple links per code.')}</p>}
      </div>}
      {error && <p role="alert" style={{color:'var(--hb-red)'}}>{error}</p>}
      {message && <p role="status">{message}</p>}
      <div className="flex gap-2 justify-end flex-wrap">
        {!output ? <Button disabled={busy||!count||!active.current} onClick={prepare} variant="primary">
          {sourceUrl?t('确认分享原链接','確認分享原連結','Use original URL'):t('准备分享','準備分享','Prepare')+' · '+count}</Button> :
         code ? <>
           <Button disabled={busy} onClick={()=>{setCode(undefined);setMessage('')}}>{t('返回','返回','Back')}</Button>
           <Button disabled={busy||!code.png} onClick={()=>save('png')} variant="primary">{t('保存 PNG','儲存 PNG','Save PNG')}</Button>
         </> : <>
           <Button size="sm" disabled={busy} onClick={copy}>{t('复制链接','複製連結','Copy links')}</Button>
           <Button size="sm" disabled={busy} onClick={()=>save('txt')}>{t('保存 TXT','儲存 TXT','Save TXT')}</Button>
           {lines.length>1 && qrFits(text) && <Button size="sm" disabled={busy} onClick={()=>qr(-1)}>{t('合并二维码','合併二維碼','Combined QR')}</Button>}
           <Button size="sm" variant="primary" disabled={busy} onClick={()=>qr(0)}>{lines.length>1?t('逐个扫码','逐個掃碼','QR per node'):t('生成二维码','產生二維碼','Show QR')}</Button>
         </>}
      </div>
    </div>
  </PrismDialog>
}
