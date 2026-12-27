
import React from 'react'
import { PerAppScopeView } from '@/components/PerAppScopeView'
import { PrismPageShell } from '@/prism/PrismLayout'
import { PrismCard } from '@/prism/PrismKit'
import { isMacDesktop, macCommands, macEdition } from '@/utils/identity'
import { macText } from '@/utils/macAccess'
import { useAppStore } from '@/store/useAppStore'
import { desktopNetwork } from '@shared/types'

// Never mount the process scanner on a stale route. Keep the navigation
// target so a supported core can restore the editor on the next snapshot.
export const AppProxyPage: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
  const offline = useAppStore(s => s.coreDisconnected || !s.status)
  const goBack = useAppStore(s => s.goBack)
  const language = useAppStore(s => s.settings?.language)
  const supported = useAppStore(s => desktopNetwork(macEdition, s.status?.macNetwork).perApp)
  const permanent = macEdition !== 'release' || macCommands?.perApp === false
  const trial = useAppStore(s => s.macTrialPending)
  if (!isMacDesktop || (!permanent && supported && !offline && !trial)) {
    return <PerAppScopeView scope="tun" embedded={embedded} />
  }
  const t = macText(language)
  const reason = permanent
    ? t('此版本不支持分应用代理。', '此版本不支援分應用程式代理。', 'Per-app proxy is unavailable in this edition.')
    : offline
      ? t('内核已断开。重新连接后可继续编辑。', '核心已中斷。重新連線後可繼續編輯。', 'The core is offline. Reconnect to resume editing.')
      : trial
        ? t('正在验证更新，请稍候。', '正在驗證更新，請稍候。', 'Verifying the update. Please wait.')
        : t('当前内核暂不支持分应用代理。', '目前的核心暫不支援分應用程式代理。', 'This core does not currently support per-app proxy.')
  return (
    <PrismPageShell title={t('分应用代理', '分應用程式代理', 'Per-App Proxy')}
      embedded={embedded} showBack={!embedded} onBack={goBack}>
      <PrismCard padding="px-4 py-3.5" radius={22}>
        <p role="status" className="text-[13px] text-[var(--hb-text-muted)]">{reason}</p>
      </PrismCard>
    </PrismPageShell>
  )
}
