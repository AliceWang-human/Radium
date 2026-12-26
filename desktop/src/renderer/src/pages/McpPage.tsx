import React, { useEffect, useState } from 'react'
import { useAppStore } from '@/store/useAppStore'
import { macText } from '@/utils/macAccess'
import { PrismPageShell } from '@/prism/PrismLayout'
import {
  PrismConfirmDialog, PrismGroupedCard, PrismHairlineDivider, PrismPillButton,
  PrismSettingRow, PrismSwitchRow, PrismTopIconButton
} from '@/prism/PrismKit'

export function McpPage({ embedded = false }: { embedded?: boolean }) {
  const goBack = useAppStore(s => s.goBack)
  const t = macText(useAppStore(s => s.settings?.language))
  const endpoint = useAppStore(s => s.mcpEndpoint)
  const offline = useAppStore(s => s.coreDisconnected)
  const busy = useAppStore(s => s.mcpBusy)
  const action = useAppStore(s => s.mcpAction)
  const toast = useAppStore(s => s.toast)
  const [reset, setReset] = useState(false)
  const enabled = !offline && !!endpoint
  const rotate = t('重置令牌', '重設權杖', 'Reset Token')
  const refresh = t('刷新状态', '重新整理狀態', 'Refresh status')
  useEffect(() => {
    if (!offline && !embedded) void action('status')
  }, [action, embedded, offline])
  useEffect(() => { setReset(false) }, [endpoint, offline])
  const copyAddress = async () => {
    if (!enabled || !endpoint) return
    try {
      await window.hacbox.writeClipboard(endpoint)
      toast(t('地址已复制', '位址已複製', 'Address copied'), 'success')
    } catch {
      toast(t('无法复制地址', '無法複製位址', 'Could not copy address'), 'error')
    }
  }
  return (
    <PrismPageShell title={t('MCP 服务', 'MCP 服務', 'MCP Service')}
      showBack={!embedded} embedded={embedded} onBack={goBack}
      actions={<PrismTopIconButton glyph="Sync" title={refresh} spinning={busy}
        disabled={offline || busy} onClick={() => void action('status')} />}>
      <div className="space-y-4">
        <PrismGroupedCard>
          <PrismSwitchRow glyph="Link" checked={enabled} disabled={offline || busy || endpoint === null}
            title={t('本机只读服务', '本機唯讀服務', 'Local read-only service')}
            subtitle={t('让本机的 AI 客户端查询 Radium 的运行状态和流量。', '讓本機的 AI 用戶端查詢 Radium 的執行狀態和流量。', 'Let AI clients on this Mac read connection status and traffic totals.')}
            onChange={on => void action(on ? 'enable' : 'disable')} />
          {enabled && <>
            <PrismHairlineDivider startIndent={52} />
            <PrismSettingRow glyph="LocalProxy" title={t('服务地址', '服務位址', 'Endpoint')}
              subtitle={endpoint || ''} showChevron={false}
              trailing={<PrismPillButton glyph="Copy" size="sm" disabled={busy} onClick={() => void copyAddress()}>
                {t('复制', '複製', 'Copy')}
              </PrismPillButton>} />
          </>}
        </PrismGroupedCard>
        {(offline || (endpoint === null && !busy)) && (
          <p role="status" className="px-3 text-[13px] text-[var(--hb-amber)]">
            {offline ? t('内核离线，服务已停止。', '核心離線，服務已停止。', 'Core offline. The service has stopped.') :
              t('无法获取服务状态，请刷新重试。', '無法取得服務狀態，請重新整理。', 'Status unavailable. Refresh to retry.')}
          </p>
        )}
        {enabled && (
          <PrismGroupedCard className="p-4 space-y-3">
            <h3 className="text-[14px] font-semibold">{t('连接客户端', '連接用戶端', 'Connect a client')}</h3>
            <p className="text-[13px] leading-relaxed text-[var(--hb-text-muted)]">
              {t('在支持 Streamable HTTP 的客户端中粘贴配置，或分别填写服务地址和 Bearer 令牌。配置包含令牌，请勿分享。',
                '在支援 Streamable HTTP 的用戶端貼上設定，或分別填寫服務位址和 Bearer 權杖。設定包含權杖，請勿分享。',
                'Paste the configuration into a Streamable HTTP client, or enter the endpoint and Bearer token separately. Keep the configuration private.')}
            </p>
            <div className="flex flex-wrap gap-2">
              <PrismPillButton size="sm" glyph="Copy" variant="primary" disabled={busy} onClick={() => void action('copy-config')}>
                {t('复制配置', '複製設定', 'Copy Configuration')}
              </PrismPillButton>
              <PrismPillButton size="sm" glyph="Key" disabled={busy} onClick={() => void action('copy-token')}>
                {t('复制令牌', '複製權杖', 'Copy Token')}
              </PrismPillButton>
              <PrismPillButton size="sm" variant="ghost" disabled={busy} onClick={() => setReset(true)}>{rotate}</PrismPillButton>
            </div>
          </PrismGroupedCard>
        )}
        <PrismGroupedCard>
          <PrismSettingRow title="radium_status" glyph="Connections" showChevron={false}
            subtitle={t('系统代理、TUN、网络恢复状态和活跃连接数', '系統代理、TUN、網路復原狀態和活躍連線數', 'System proxy, TUN, recovery state and connection count')} />
          <PrismHairlineDivider startIndent={52} />
          <PrismSettingRow title="radium_traffic" glyph="Speed" showChevron={false}
            subtitle={t('实时上下行速率和本次累计流量', '即時上下載速率及本次累計流量', 'Upload and download speeds and session totals')} />
        </PrismGroupedCard>
        <p className="px-3 text-[12.5px] leading-relaxed text-[var(--hb-text-muted)]">
          {t('仅限本机访问，不提供节点、订阅或连接明细。服务在退出 Radium 时关闭。再次开启会生成新的地址和令牌。',
            '僅限本機存取，不提供節點、訂閱或連線明細。結束 Radium 時服務會關閉。重新開啟後將產生新的位址和權杖。',
            'Local access only. Server, subscription and connection details stay private. Quitting Radium stops the service. Each start creates a new endpoint and token.')}
        </p>
      </div>
      <PrismConfirmDialog open={reset && enabled} title={rotate} confirmText={rotate} cancelText={t('取消', '取消', 'Cancel')}
        onClose={() => setReset(false)} onConfirm={() => { setReset(false); void action('rotate') }}>
        {t('旧令牌会立即失效。请在客户端中替换配置。', '舊權杖會立即失效。請在用戶端更新設定。', 'The old token will stop working immediately. Replace the configuration in your client.')}
      </PrismConfirmDialog>
    </PrismPageShell>
  )
}
