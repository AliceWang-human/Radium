import type { PolicyGroup } from './types'

// Old stores can contain a pinned node or a remembered selection which
// disappeared before reference checks were introduced.
export function missingPolicyNodes(group: PolicyGroup, nodes: Set<number>): string[] {
  return [...new Set([...(group.memberRefs ?? []), group.selected].filter(ref => {
    const match = /^node[:_](\d+)$/.exec(ref?.trim())
    return match && !nodes.has(Number(match[1]))
  }))]
}

// Count Unicode code points as the core does. Never trim a valid passphrase.
export function validBackupPassword(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 1024 && Array.from(value).length >= 12 &&
    /[^\p{White_Space}\uFEFF]/u.test(value) && !/[\uD800-\uDFFF]/u.test(value) &&
    new TextEncoder().encode(value).byteLength <= 1024
}

export interface BackupSelection {
  id: string
  encrypted: boolean
}

export interface RuleDependency {
  tag: string
  digest: string
  source: string
  rules: string[]
  included: boolean
}

export function missingRuleFiles(items?: RuleDependency[]) {
  return !!items?.some(item => !item.included && item.rules.length)
}

export function describeRuleFiles(items: RuleDependency[], t: (cn: string, tw: string, en: string) => string) {
  return items.map(item => [
    item.tag,
    item.included ? t('确认后恢复离线副本', '確認後還原離線副本', 'Restore offline copy upon confirmation')
      : t('缺失，请先在规则集页补齐', '缺少，請先在規則集頁補齊', 'Missing. Install in Rule Sets first'),
    item.source || t('来源未知', '來源未知', 'Unknown source'),
    item.digest ? 'SHA-256 ' + item.digest : '',
    item.rules.join(', ')
  ].filter(Boolean).join(' · ')).join('\n')
}

export interface GroupPlan {
  token: string
  profiles: number
  policyGroups: number
  skippedPolicies?: string[] | null
  skippedRules?: string[] | null
}

export interface BackupCounts {
  appendGroup?: boolean
  ruleDependencies?: RuleDependency[]
  profiles: number
  groups: number
  rules: number
  policyGroups: number
}

export type BackupIssue = 'backup_invalid' | 'backup_password' | 'backup_too_large' |
  'backup_stale' | 'backup_repreview' | 'backup_requires_stopped' | 'backup_missing_node' | 'backup_failed' | 'backup_unconfirmed'

export type BackupResult<T> = { ok: true; value: T } | { ok: false; error: BackupIssue }

export interface StorageReport {
  state: number
  temporary: number
  updates?: number
  local: number
  other: number
  rules: number
  total: number
  files: number
  skipped: number
  tailscale: boolean
  target: 'empty' | 'occupied' | 'overlap' | 'space' | 'unavailable' | null
  available: number | null
}

export interface MacBackupBridge {
  storage?(select: boolean): Promise<StorageReport | null>
  planGroup?(id: number): Promise<BackupResult<GroupPlan>>
  saveGroup?(id: number, token: string, password: string): Promise<BackupResult<boolean>>
  save(password: string): Promise<BackupResult<boolean>>
  choose(): Promise<BackupResult<BackupSelection | null>>
  preview(id: string, password: string): Promise<BackupResult<BackupCounts>>
  confirm(id: string): Promise<BackupResult<boolean>>
  discard(id: string): Promise<void>
}
