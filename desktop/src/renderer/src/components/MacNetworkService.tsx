import React, { useState } from 'react'
import { desktopNetwork, macNetworkAuthorized } from '@shared/types'
import { PrismConfirmDialog, PrismDialog, PrismPillButton, PrismSettingRow } from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { appName, isRustNetworkLab, macEdition } from '@/utils/identity'
import { canInstallMacService, canRevokeMacService, macNetworkError, macServiceRecovering, macText } from '@/utils/macAccess'

export const MacNetworkService: React.FC<{ dialog?: boolean }> = ({ dialog = false }) => {
  const language = useAppStore(s => s.settings?.language)
  const t = macText(language)
  const core = useAppStore(s => s.coreDisconnected ? null : s.status)
  const privilege = useAppStore(s => s.privilege)
  const target = useAppStore(s => s.tunPromptTarget)
  const close = useAppStore(s => s.closeTunPrompt)
  const action = useAppStore(s => s.macServiceAction)
  const networkAction = useAppStore(s => s.macNetworkAction)
  const issue = useAppStore(s => s.macServiceIssue)
  const manage = useAppStore(s => s.manageMacService)
  const epoch = useAppStore(s => s.connectionEpoch)
  const [confirm, setConfirm] = useState<{ instance?: string; epoch: number } | null>(null)
  const caps = desktopNetwork(macEdition, core?.macNetwork)
  if (macEdition !== 'release' || (!caps.systemProxy && !caps.tun)) return null
  if (dialog && ((target !== 'tun' && target !== 'systemProxy') || !caps[target])) return null

  const title = t('系统网络权限', '系統網路權限', 'Network permissions')
  const known = privilege?.platform === 'darwin'
  const recovering = macServiceRecovering(privilege) || Boolean(core?.proxyRecoveryPending)
  const ready = macNetworkAuthorized(privilege)
  const updating = privilege?.message === 'mac_network_update_required'
  const canInstall = canInstallMacService(core, privilege, networkAction)
  const canRevoke = canRevokeMacService(core, privilege, networkAction)
  const busy = Boolean(action)
  const status = recovering ? t('待恢复', '待復原', 'Recovery pending')
    : ready ? t('已授权', '已授權', 'Authorized')
    : !known ? t('状态未知', '狀態未知', 'Unknown')
    : !privilege.serviceInstalled ? t('未授权', '未授權', 'Not authorized')
    : updating ? t('需要更新', '需要更新', 'Update required')
    : t('需重新授权', '需重新授權', 'Reauthorization required')
  const revoke = t('撤销权限', '撤銷權限', 'Revoke access')
  const check = (
    <PrismPillButton size="sm" variant="ghost" disabled={busy} onClick={() => void manage('check')}>
      {action === 'check' ? t('正在检查…', '正在檢查…', 'Checking…') : t('重新检查', '重新檢查', 'Check again')}
    </PrismPillButton>
  )
  const grant = canInstall && (
    <PrismPillButton size="sm" variant="primary" disabled={busy} onClick={() => void manage('install')}>
      {action === 'install' ? t('正在授权…', '正在授權…', 'Authorizing…')
        : privilege?.serviceInstalled ? t('重新授权', '重新授權', 'Reauthorize')
        : t('授予权限', '授予權限', 'Grant access')}
    </PrismPillButton>
  )
  const badge = <span role="status" className="whitespace-nowrap text-[13px]" style={{
    color: recovering ? 'var(--hb-amber)' : ready ? 'var(--hb-green)' : 'var(--hb-text-muted)'
  }}>{status}</span>
  const feedback = issue || (recovering ? macNetworkError('mac_network_recovery_pending', language)
    : updating ? macNetworkError('mac_network_update_required', language) : '')
  const message = feedback && <p role={issue ? 'alert' : 'status'} className="text-[13px] leading-relaxed"
    style={{ color: issue ? 'var(--hb-red)' : 'var(--hb-text-muted)' }}>{feedback}</p>

  // A connection prompt may request a grant, but never offer to remove one.
  if (dialog) {
    const modes = [caps.systemProxy && t('系统代理', '系統代理', 'System Proxy'), target === 'tun' && 'TUN']
      .filter(Boolean).join(' + ')
    return (
      <PrismDialog open title={title} onClose={close} closeLabel={t('关闭', '關閉', 'Close')} widthClass="max-w-md">
        <div className="space-y-3" aria-busy={busy}>
          {badge}
          {canInstall && !updating && <p className="text-[13px] leading-relaxed">
            {t(`首次使用${modes}时，需要管理员授权网络辅助程序。它仅在接管网络时启动，断开并恢复网络设置后退出。授权后请再次点击连接或相应开关。`,
              `首次使用${modes}時，需要管理員授權網路輔助程式。它只在接管網路時啟動，中斷連線並復原網路設定後結束。授權後請再次按下連線或對應開關。`,
              `Approve the macOS administrator prompt the first time you use ${modes}. The helper starts on demand and exits after restoring network settings on disconnect. After approval, press Connect or use the switch again.`)}
          </p>}
          {message}
          <div className="flex items-center justify-end gap-2">{check}{grant}</div>
        </div>
      </PrismDialog>
    )
  }

  const disconnect = t(`请先断开 ${appName}，再撤销权限。`, `請先中斷 ${appName}，再撤銷權限。`, `Disconnect ${appName} before revoking access.`)
  const showConfirm = confirm && canRevoke && !busy && confirm.instance === core?.serverInstanceId && confirm.epoch === epoch
  return (
    <section aria-label={title} aria-busy={busy}>
      <PrismSettingRow glyph="Key" title={title} subtitle={!ready ? isRustNetworkLab
        ? t(`仅授权 ${appName}`, `僅授權 ${appName}`, `${appName} only`) : undefined : privilege?.serviceRunning
        ? t('网络辅助程序运行中', '網路輔助程式執行中', 'Network helper running')
        : t('辅助程序按需启动', '輔助程式按需啟動', 'Helper starts on demand')} trailing={
        <div className="flex items-center gap-3">
          {badge}
          {ready && !recovering ? (
            <span title={canRevoke ? undefined : disconnect}>
              <PrismPillButton size="sm" variant="ghost" disabled={busy || !canRevoke}
                onClick={() => setConfirm({ instance: core?.serverInstanceId, epoch })}>
                {action === 'revoke' ? t('正在撤销…', '正在撤銷…', 'Revoking…') : revoke}
              </PrismPillButton>
            </span>
          ) : grant || check}
        </div>
      } />
      {message && <div className="pl-[51px] pr-[18px] pb-3">{message}</div>}
      {showConfirm && <PrismConfirmDialog open destructive title={t(`撤销 ${appName} 的系统权限？`, `撤銷 ${appName} 的系統權限？`, `Revoke ${appName}’s system access?`)}
        confirmText={revoke} cancelText={t('取消', '取消', 'Cancel')} onClose={() => setConfirm(null)}
        onConfirm={() => { setConfirm(null); void manage('revoke') }}>
        {isRustNetworkLab ? t(`macOS 将请求管理员授权，仅移除 ${appName} 的辅助程序并关闭其系统代理和 TUN 开关。正式版授权和数据保持不变。`,
          `macOS 將要求管理員授權，僅移除 ${appName} 的輔助程式並關閉其系統代理和 TUN 開關。正式版授權和資料保持不變。`,
          `macOS will ask to remove only the ${appName} helper and switch off System Proxy and TUN in ${appName}. The release app keeps its data and authorization.`)
          : t(`macOS 将请求管理员授权，移除 ${appName} 的网络辅助程序并关闭系统代理和 TUN 开关。节点、分应用名单和本地端口设置会保留。`,
          `macOS 將要求管理員授權，移除 ${appName} 的網路輔助程式並關閉系統代理和 TUN 開關。節點、分應用名單和本機連接埠設定會保留。`,
          `macOS will ask for approval to remove the ${appName} helper and turn off System Proxy and TUN in ${appName}. Your nodes, app lists and local port settings will be kept.`)}
      </PrismConfirmDialog>}
    </section>
  )
}
