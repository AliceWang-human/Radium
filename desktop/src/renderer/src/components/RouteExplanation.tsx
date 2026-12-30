import { useState } from 'react'
import type { AppLanguage } from '@shared/types'
import { PrismDialog, PrismPillButton, PrismSelect, PrismTextField } from '@/prism/PrismKit'
import { macText } from '@/utils/macAccess'

interface Prediction {
  source: 'running' | 'preview'
  rule: number
  fields?: string[]
  action: string
  path?: string[]
  node?: string
  earlier?: number
  limitations?: string[]
  observed?: { rule: string; outbound: string }[]
}

export function RouteExplanation({ language, tun, close }: { language?: AppLanguage; tun: boolean; close: () => void }) {
  const t = macText(language)
  const [input, setInput] = useState({ host: '', port: '443', network: 'tcp', process: '', resolvedIP: '', inbound: tun ? 'tun-in' : 'mixed-in' })
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<Prediction>()
  const [error, setError] = useState(false)
  const change = (key: keyof typeof input) => (value: string) => {
    setInput(s => ({ ...s, [key]: value }))
    setResult(undefined)
    setError(false)
  }
  const port = Number(input.port)
  const valid = !!input.host.trim() && Number.isInteger(port) && port > 0 && port <= 65535
  async function explain() {
    if (busy || !valid) return
    setError(false)
    setResult(undefined)
    setBusy(true)
    try {
      setResult(await window.hacbox.rpc<Prediction>('rule/explain', {
        ...input, host: input.host.trim(), port, resolvedIP: input.resolvedIP.trim(), process: input.process.trim()
      }))
    } catch { setError(true) }
    finally { setBusy(false) }
  }
  const limits: Record<string, string> = {
    process: t('缺少进程路径', '缺少程序路徑', 'Process path unknown'),
    preference: t('依赖端点当前的首选路由','依賴端點目前的偏好路由','Depends on live endpoint routes'),
    ruleset: t('规则集不可用', '規則集不可用', 'Rule set unavailable'),
    sniff: t('未模拟内容嗅探', '未模擬內容嗅探', 'No content sniffing'),
    dns: t('依赖 DNS 结果，可填入已知 IP', '依賴 DNS 結果，可填入已知 IP', 'Supply a resolved IP to evaluate DNS-dependent rules'),
    selection: t('自动选择尚未确定', '自動選擇尚未確定', 'Automatic selection is pending'),
    cycle: t('组内存在循环引用', '群組內存在循環參照', 'Circular group reference'),
    outbound: t('未找到出站', '找不到出站', 'Unknown outbound')
  }
  const optional = t('选填', '選填', 'optional')
  return (
    <PrismDialog open onClose={close} title={t('路由解释', '路由解釋', 'Explain route')}>
      <p className="text-[12px] mb-3" style={{ color: 'var(--hb-text-muted)' }}>
        {t('仅在本机推演，不查询 DNS，也不向目标发起连接。', '僅在本機推演，不查詢 DNS，也不向目標發起連線。', 'Local prediction only. No DNS lookup or connection to the target.')}
      </p>
      <form onSubmit={e => { e.preventDefault(); void explain() }}>
        <fieldset disabled={busy} className="space-y-3">
          <div className="grid grid-cols-[1fr_96px] gap-2">
            <PrismTextField label={t('域名或 IP', '網域或 IP', 'Host or IP')} value={input.host} onChange={change('host')} placeholder="example.org" />
            <PrismTextField label={t('端口', '連接埠', 'Port')} type="number" value={input.port} onChange={change('port')} />
          </div>
          <div className="grid grid-cols-2 gap-2">
            <PrismSelect size="field" className="w-full" value={input.network} onChange={change('network')}
              options={[{value:'tcp',label:'TCP'}, {value:'udp',label:'UDP'}]} />
            <PrismSelect size="field" className="w-full" value={input.inbound} onChange={change('inbound')}
              options={[{value:'mixed-in',label:t('本地代理','本機代理','Local proxy')}, {value:'tun-in',label:'TUN'}]} />
          </div>
          <PrismTextField label={t('进程路径', '程序路徑', 'Process path') + ' · ' + optional} value={input.process} onChange={change('process')} />
          <PrismTextField label={t('域名解析结果', '網域解析結果', 'Resolved IP') + ' · ' + optional} value={input.resolvedIP} onChange={change('resolvedIP')} />
        </fieldset>
        <div className="mt-3 flex justify-end">
          <PrismPillButton variant="primary" size="sm" disabled={!valid || busy} onClick={() => void explain()}>
            {t('推演路由', '推演路由', 'Predict')}
          </PrismPillButton>
        </div>
      </form>
      {error && <p role="alert" className="mt-3 text-[13px]">{t('请检查目标、端口和当前配置后重试。','請檢查目標、連接埠和目前設定後重試。','Check the target, port and configuration.')}</p>}
      {result && <div role="status" className="mt-3 space-y-1.5 text-[13px] break-words">
        <p className="font-medium">{result.source === 'running' ? t('运行配置推演','執行設定推演','Prediction from active configuration') : t('保存配置推演','已存設定推演','Prediction from saved configuration')}</p>
        <p>{[result.rule ? 'route.rules #' + result.rule : 'route.final', result.fields?.join(', '), result.action].filter(Boolean).join(' · ')}</p>
        {result.path?.length && <p>{result.path.join(' → ')}{result.node && ' · ' + result.node}</p>}
        {!!result.earlier && <p style={{color:'var(--hb-amber)'}}>{t('尚不能排除更早的规则','尚不能排除較早的規則','An earlier rule could match')} #{result.earlier}</p>}
        {result.limitations?.map(code => <p key={code} style={{color:'var(--hb-text-muted)'}}>{limits[code] || t('依赖运行时条件','依賴執行時條件','Runtime condition required') + ' · ' + code}</p>)}
        <p className="font-medium pt-1.5">{t('同一目标的活跃连接','同一目標的活躍連線','Live connections for this target')}</p>
        {result.observed?.length ? result.observed.map((row,i) => <p key={i}>{row.rule || 'route.final'} → {row.outbound}</p>) : t('暂无实测记录','暫無實測記錄','No matching live connection')}
      </div>}
    </PrismDialog>
  )
}
