import React, { useState } from 'react'
import type { ProxyGroup } from '@shared/types'
import { useAppStore, resolveActiveGroupId } from '@/store/useAppStore'
import { PrismDialog, PrismPillButton, PrismSwitch } from '@/prism/PrismKit'
import { macText } from '@/utils/macAccess'

export interface GroupChange {
  base: ProxyGroup
  draft?: ProxyGroup
  revision: number
  nodes: number
  rules: number
  policies: number
  manualRules: number
  manualPolicies: number
}

// Capture counts and the revision together. Do not silently substitute a newer
// snapshot while the user is deciding whether to accept a destructive change.
export function reviewGroupChange(base: ProxyGroup, draft?: ProxyGroup): GroupChange | null {
  const { groups, profiles, policyGroups, rules, configRevision } = useAppStore.getState()
  if (configRevision == null || !base.editRevision ||
    groups.find(g => g.id === base.id)?.editRevision !== base.editRevision) return null
  const owned = rules.filter(r => r.originGroupId === base.id)
  const policies = policyGroups.filter(g => g.originGroupId === base.id)
  return {
    base, draft, revision: configRevision,
    nodes: profiles.filter(p => p.groupId === base.id).length,
    rules: owned.length,
    policies: policies.length,
    manualRules: owned.filter(r => r.userManaged || r.profileId === '__user__').length,
    manualPolicies: policies.filter(g => g.userManaged).length
  }
}

export function GroupChangeDialog({change, busy, onClose, onConfirm}: {
  change: GroupChange
  busy: boolean
  onClose: () => void
  onConfirm: (discard: boolean) => void
}) {
  const t = macText(useAppStore(s => s.settings?.language))
  const stale = useAppStore(s => s.configRevision !== change.revision)
  const [discard, setDiscard] = useState(false)
  const {base, draft, nodes, rules, policies, manualRules, manualPolicies} = change
  // Starting the connection need not change the configuration revision.
  const affectsSession = useAppStore(s =>
    s.status?.state === 'RUNNING' && s.settings?.outboundMode !== 'DIRECT' &&
    resolveActiveGroupId(s.groups, s.profiles, s.settings) === base.id)
  const hasLocal = manualRules + manualPolicies > 0
  const discardLabel = t('同时删除自建分流','同時刪除自訂分流','Also delete custom routing')
  return <PrismDialog open title={draft ? t('切换为仅节点','切換為僅節點','Switch to nodes only') : t('删除分组','刪除分組','Delete group')} onClose={onClose}>
    <div className="space-y-3 text-[13px] leading-relaxed">
      <div className="p-3.5 rounded-[18px]" style={{ background: 'var(--hb-block)' }}>
        <p className="font-semibold break-words">{base.name}</p>
        <p>{t('节点','節點','Nodes')} {nodes}　{t('规则','規則','Rules')} {rules}　{t('策略组','策略組','Policy groups')} {policies}</p>
        {hasLocal && <p>{t('其中自建规则','其中自訂規則','Custom rules')} {manualRules}　{t('自建策略组','自訂策略組','Custom groups')} {manualPolicies}</p>}
      </div>
      {draft ? <>
        <p>{t('保留节点，移除订阅提供的分流和 DNS 映射。','保留節點，移除訂閱提供的分流和 DNS 對應。','Keep the nodes and remove the provider’s routing and DNS mappings.')}</p>
        {hasLocal && <>
          <p aria-live="polite" style={discard ? {color:'var(--hb-red)'} : undefined}>
            {discard
              ? t('将删除自建规则和策略组。切回完整配置无法恢复这些内容。','將刪除自訂規則和策略組。切回完整設定無法復原這些內容。','Your custom rules and policy groups will be deleted. Switching back to full configuration will not restore them.')
              : t('自建规则、策略组及其依赖将暂时停用，切回完整配置后恢复。','自訂規則、策略組及其相依項目將暫時停用，切回完整設定後復原。','Your custom rules, policy groups and their dependencies stay inactive until you switch back to full configuration.')}
          </p>
          <div className="flex items-center justify-between gap-3">
            <span>{discardLabel}</span>
            <PrismSwitch label={discardLabel} checked={discard} disabled={busy || stale} onChange={setDiscard} />
          </div>
        </>}
      </> : <p>{t('将删除整个分组及其节点、规则和策略组。','將刪除整個分組與其中的節點、規則和策略組。','This removes the group and all of its nodes, rules and policy groups.')}</p>}
      {affectsSession && <p>{t('当前正在使用此分组，连接可能中断或改用其他节点。','目前正在使用此分組，連線可能中斷或改用其他節點。','The active connection may stop or change nodes.')}</p>}
      {(!draft || discard) && <p style={{color:'var(--hb-text-muted)'}}>{t('可在 5 分钟内撤销。再次修改配置或退出应用后失效。','可在 5 分鐘內復原。再次修改設定或離開應用程式後失效。','Undo is available for five minutes, until the next edit or app exit.')}</p>}
      {stale && <p role="alert">{t('配置已变化，请取消后重新确认。','設定已變更，請取消後重新確認。','Settings changed. Cancel and review again.')}</p>}
    </div>
    <div className="flex flex-wrap justify-end gap-2 mt-5">
      <PrismPillButton variant="ghost" disabled={busy} onClick={onClose}>{t('取消','取消','Cancel')}</PrismPillButton>
      <PrismPillButton variant={!draft || discard ? 'danger' : 'primary'} disabled={busy || stale} onClick={() => onConfirm(discard)}>
        {!draft ? t('删除分组','刪除分組','Delete group') : discard ? t('清除并切换','清除並切換','Delete and switch') : hasLocal ? t('保留并切换','保留並切換','Keep and switch') : t('切换为仅节点','切換為僅節點','Switch to nodes only')}
      </PrismPillButton>
    </div>
  </PrismDialog>
}
