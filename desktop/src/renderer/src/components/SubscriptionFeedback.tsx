import { useState } from 'react'
import type { AppLanguage } from '@shared/types'
import { resolveStrings } from '@/i18n/strings'
import { PrismDialog, PrismPillButton } from '@/prism/PrismKit'
import type { SubscriptionRefreshReport, SubscriptionReview } from '@/store/useAppStore'
import { macStateError, macText, problemText } from '@/utils/macAccess'

// Network and parser errors may embed the URL, credentials or raw source.
export function subscriptionFailure(err: unknown, action: 'import' | 'refresh', language?: AppLanguage) {
  const t = macText(language)
  const message = String(err)
  const known = problemText(message, language)
  if (known) return known
  const stateError = macStateError(message, language)
  if (stateError) return stateError
  if (message.includes('subscription_policy_conflict')) return t('策略组与本地组重名，请重命名本地组后重试。', '策略群組與本機群組同名，請重新命名後重試。', 'Rename the conflicting local policy group and retry.')
  if (message.includes('subscription_proxy_unavailable')) return t('仅经代理更新需要可用节点，请先连接后重试。', '僅經代理更新需要可用節點，請先連線後重試。', 'Connect to a working proxy before updating this subscription.')
  if (message.includes('subscription_download_failed')) return t('订阅下载失败，请检查网络或订阅服务。', '訂閱下載失敗，請檢查網路或訂閱服務。', 'Download failed. Check the network or subscription service.')
  if (message.includes('subscription_busy')) return t('该订阅正在更新。', '該訂閱正在更新。', 'This subscription is busy.')
  if (message.includes('subscription_preserved') || message.includes('existing configuration preserved') || message.includes('existing nodes preserved')) {
    return t('无法应用新订阅，已保留原配置。', '無法套用新訂閱，已保留原設定。', 'Cannot apply this subscription. The previous configuration was kept.')
  }
  if (message.includes('subscription_reload_failed') || message.includes('failed to reload running core')) {
    return t('订阅已保存，运行中的内核重载失败。', '訂閱已儲存，執行中的核心重新載入失敗。', 'Subscription saved. The running core could not reload it.')
  }
  if (/subscription_timeout|context deadline exceeded|timed? ?out/i.test(message)) {
    return t('订阅请求超时，请检查链接或网络。', '訂閱請求逾時，請檢查連結或網路。', 'Request timed out. Check your subscription URL or network.')
  }
  if (message.includes('subscription_empty') || message.includes('no valid proxy nodes')) {
    return t('未找到有效节点，请检查订阅内容。', '未找到有效節點，請檢查訂閱內容。', 'No valid nodes found. Check the subscription content.')
  }
  return action === 'refresh'
    ? t('订阅更新失败，请检查链接或配置。', '訂閱更新失敗，請檢查連結或設定。', 'Update failed. Check your subscription URL or configuration.')
    : t('导入失败，请检查订阅链接或配置内容后重试。', '匯入失敗，請檢查訂閱連結或設定內容後再試。', 'Import failed. Check the subscription URL or configuration and try again.')
}

export function summarizeRefresh(report: SubscriptionRefreshReport, language: AppLanguage = 'ZH_CN') {
  const { updatedGroups, totalNodes, results } = report
  const t = macText(language)
  const failed = results?.filter((r) => r.status === 'failed').length ?? 0
  const skipped = results?.filter((r) => r.status === 'skipped').length ?? 0
  if (updatedGroups > 0 && !failed && !skipped) {
    return { tone: 'success', message: resolveStrings(language).subRefreshedAllMsg(updatedGroups, totalNodes) } as const
  }
  if (!updatedGroups && !failed) {
    // The original daemon reported only totals, so zero updates can also mean failure.
    const message = results
      ? t('没有可更新的订阅', '沒有可更新的訂閱', 'No subscriptions to update')
      : t('未更新任何订阅，请逐个检查。', '未更新任何訂閱，請逐一檢查。', 'No subscriptions updated. Check each subscription.')
    return { tone: 'info', message } as const
  }
  const title = updatedGroups
    ? t('部分更新', '部分更新', 'Partially updated')
    : t('更新失败', '更新失敗', 'Update failed')
  const counts = t(
    `成功 ${updatedGroups}，失败 ${failed}，跳过 ${skipped}`,
    `成功 ${updatedGroups}，失敗 ${failed}，跳過 ${skipped}`,
    `${updatedGroups} updated, ${failed} failed, ${skipped} skipped`
  )
  return { tone: updatedGroups ? 'info' : 'error', message: `${title} · ${counts}` } as const
}

const warningsPerPage = 20

function WarningList({ warnings, language }: { warnings: string[]; language: AppLanguage }) {
  const [requested, setPage] = useState(0)
  const t = macText(language)
  const displayWarning = (warning: string) => {
    const change = /^静态 DNS 映射发生变化，涉及 (\d+) 个域名。/.exec(warning)
    return change
      ? t(warning, `靜態 DNS 對應有變更，涉及 ${change[1]} 個網域。確認後將使用訂閱指定的位址。`,
          `Static DNS mappings changed (${change[1]} names). Approving applies addresses supplied by the subscription.`)
      : warning
  }
  const count = warnings.length
  const page = Math.min(requested, Math.max(0, Math.ceil(count / warningsPerPage) - 1))
  const start = page * warningsPerPage
  const end = Math.min(start + warningsPerPage, count)
  return (
    <div className="mt-2">
      {count > warningsPerPage && (
        <div className="flex items-center gap-2 flex-wrap mb-2">
          <span className="mr-auto text-[12px]" aria-live="polite">
            {t(`共 ${count} 项`, `共 ${count} 項`, `${count} warnings`)} · {start + 1}–{end}
          </span>
          <PrismPillButton size="sm" disabled={page === 0} onClick={() => setPage(page - 1)}>
            {t('上一页', '上一頁', 'Previous')}
          </PrismPillButton>
          <PrismPillButton size="sm" disabled={end === count} onClick={() => setPage(page + 1)}>
            {t('下一页', '下一頁', 'Next')}
          </PrismPillButton>
        </div>
      )}
      <ul className="pl-5 list-disc space-y-1 text-[13px] leading-relaxed break-words">
        {warnings.slice(start, end).map((warning, i) => <li key={start + i}>{displayWarning(warning)}</li>)}
      </ul>
    </div>
  )
}

export function SubscriptionReviewDialog({
  review, language = 'ZH_CN', onClose, onConfirm
}: {
  review: SubscriptionReview & { groupId?: number }
  language?: AppLanguage
  onClose: () => void
  onConfirm: () => void
}) {
  const { blocked, groupId, warnings } = review
  const strings = resolveStrings(language)
  const t = macText(language)
  const title = blocked
    ? t('配置不兼容，未保存', '設定不相容，未儲存', 'Incompatible configuration. Changes not saved.')
    : t('请确认配置差异', '請確認設定差異', 'Review configuration changes')
  return (
    <PrismDialog open title={title} onClose={onClose} closeLabel={strings.close}>
      {groupId !== undefined && <div className="text-[13px] font-medium">{strings.subscriptionTag} #{groupId}</div>}
      {review.changed && (
        <p role="alert" className="mt-2 text-[13px]" style={{ color: 'var(--hb-amber)' }}>
          {t('源配置已更改，上次确认已失效。请重新检查以下内容。',
            '來源設定已變更，上次確認已失效。請重新檢查以下內容。',
            'The source changed since your last review. Check the updated preview below.')}
        </p>
      )}
      {review.firstBlock && (
        <p className="text-[13px] mt-3 break-words" role="alert">
          {t('仅可导入节点，首个阻断项', '僅可匯入節點，首個阻擋項', 'Nodes only · First blocking item')} · {review.firstBlock}
        </p>
      )}
      <WarningList key={review.previewId ?? groupId} warnings={review.firstBlock ? warnings.filter(w => w !== review.firstBlock) : warnings} language={language} />
      <p className="text-[12px] mt-3" style={{ color: 'var(--hb-text-muted)' }}>
        {blocked
          ? t('请修正源配置，或新建配置并选择「仅节点」。', '請修正來源設定，或新增設定並選擇「僅節點」。',
            'Fix the source configuration or import a new profile using Nodes Only.')
          : t('继续将按以上差异保存，取消则不做更改。', '繼續將依照以上差異儲存，取消則不做變更。',
            'Continue to save these changes, or cancel to leave the configuration unchanged.')}
      </p>
      <div className="flex justify-end gap-2 mt-4">
        <PrismPillButton variant="ghost" onClick={onClose}>{blocked ? strings.close : strings.cancel}</PrismPillButton>
        {!blocked && (
          <PrismPillButton variant="primary" onClick={onConfirm}>
            {t('确认并保存', '確認並儲存', 'Confirm and save')}
          </PrismPillButton>
        )}
      </div>
    </PrismDialog>
  )
}

type RefreshRow = NonNullable<SubscriptionRefreshReport['results']>[number]

// A targeted retry must not make other unresolved groups disappear.
export function updateRefreshRows(report: SubscriptionRefreshReport, changes: RefreshRow[]): SubscriptionRefreshReport {
  const byGroup = new Map(changes.map((r) => [r.groupId, r]))
  const results = (report.results ?? []).map((r) => byGroup.get(r.groupId) ?? r)
  const updated = results.filter((r) => r.status === 'success')
  return { results, updatedGroups: updated.length, totalNodes: updated.reduce((n, r) => n + (r.count ?? 0), 0) }
}

function rowMessage(row: RefreshRow, language: AppLanguage) {
  const t = macText(language)
  if (row.status === 'success') return resolveStrings(language).subUpdatedMsg(row.count ?? 0)
  switch (row.reasonCode) {
    case 'missingURL': return t('已跳过，缺少订阅链接', '已跳過，缺少訂閱連結', 'Skipped, missing subscription URL')
    case 'cancelled': return t('已停止，未刷新', '已停止，未更新', 'Stopped before refresh')
    case 'unavailable': return t('已跳过，订阅已移除', '已跳過，訂閱已移除', 'Skipped, subscription removed')
    case 'busy': return t('繁忙，正在更新', '忙碌中，正在更新', 'Busy, update already in progress')
    case 'blocked': return t('配置不兼容，已阻止更新', '設定不相容，已阻止更新', 'Blocked, incompatible configuration')
    case 'confirmation': return t('需单独确认配置差异', '需單獨確認設定差異', 'Review required before updating')
    default: return row.status === 'skipped'
      ? t('已跳过', '已跳過', 'Skipped')
      : t('下载、解析或应用订阅失败', '下載、解析或套用訂閱失敗', 'Failed to download, parse, or apply this subscription')
  }
}

export function SubscriptionReportDialog({
  report, language = 'ZH_CN', busy, onRetry, onReview, onClose
}: {
  report: SubscriptionRefreshReport
  language?: AppLanguage
  busy: boolean
  onRetry: (ids: number[]) => void
  onReview: (id: number) => void
  onClose: () => void
}) {
  const t = macText(language)
  const strings = resolveStrings(language)
  const rows = report.results ?? []
  const retryIds = rows.filter((r) =>
    r.status === 'failed' && r.reasonCode !== 'blocked' && r.reasonCode !== 'confirmation'
  ).map((r) => r.groupId)
  return (
    <PrismDialog open title={summarizeRefresh(report, language).message} onClose={onClose} closeLabel={strings.close}>
      <ul className="space-y-2">
        {rows.map((row) => (
          <li key={row.groupId} className="rounded-xl p-3 text-[13px]" style={{ backgroundColor: 'var(--hb-block)' }}>
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-semibold">{strings.subscriptionTag} #{row.groupId}</span>
              <span style={{ color: row.status === 'failed' ? 'var(--hb-amber)' : 'var(--hb-text-muted)' }}>
                {rowMessage(row, language)}
              </span>
              {row.reasonCode === 'confirmation' && (
                <PrismPillButton size="sm" disabled={busy} onClick={() => onReview(row.groupId)}>
                  {t('单独更新', '單獨更新', 'Review update')}
                </PrismPillButton>
              )}
            </div>
            {!!row.warnings?.length && <WarningList warnings={row.warnings} language={language} />}
          </li>
        ))}
      </ul>
      <div className="flex justify-end gap-2 mt-4">
        <PrismPillButton variant="ghost" onClick={onClose}>{strings.close}</PrismPillButton>
        {!!retryIds.length && (
          <PrismPillButton variant="primary" disabled={busy} onClick={() => onRetry(retryIds)}>
            {t('仅重试失败项', '僅重試失敗項目', 'Retry failed updates')} ({retryIds.length})
          </PrismPillButton>
        )}
      </div>
    </PrismDialog>
  )
}
