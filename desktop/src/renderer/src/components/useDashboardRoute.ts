import { resolvedLanguage } from '@/i18n/locale'
import { useMemo } from 'react'
import { resolveActiveGroupId, useAppStore } from '@/store/useAppStore'
import { buildDesktopPolicyModels } from '@/components/PolicyGroupsPanel'
import { scopedPolicies, type AppSettings, type CoreStatus } from '@shared/types'

// The sidebar follows the same selected policy group and final member as the
// dashboard. In particular, never display a selector's internal node_42 tag.
export function useDashboardRoute(settings: AppSettings | null, status: CoreStatus | null) {
  const isRunning = status?.state === 'RUNNING'
  const isDirectMode = settings?.outboundMode === 'DIRECT'
  const groups = useAppStore((s) => s.groups)
  const profiles = useAppStore((s) => s.profiles)
  const policyGroups = useAppStore((s) => s.policyGroups)
  const runtimeGroups = useAppStore((s) => s.runtimeGroups)
  const egressTargetGroupTag = useAppStore((s) => s.egressTargetGroupTag)
  const selectedProfile = status?.selectionRecoveryPending ? null : profiles.find((p) => p.id === settings?.selectedProfileId) || null
  const activeGroupId = resolveActiveGroupId(groups, profiles, settings)
  const isEnglish = resolvedLanguage(settings?.language) === 'EN'
  const isPolicyMode = Boolean(settings?.policyGroupsEnabled)
  const activeGroup = groups.find((g) => g.id === activeGroupId) || null
  const scopedPolicyGroups = useMemo(() => {
    if (!isPolicyMode) return []
    return scopedPolicies(activeGroup, policyGroups)
  }, [isPolicyMode, policyGroups, activeGroup])
  const policyModels = useMemo(() => {
    if (!isPolicyMode) return []
    return buildDesktopPolicyModels(
      scopedPolicyGroups,
      runtimeGroups,
      profiles,
      settings?.stripGroupEmojis ?? true,
      isEnglish,
      activeGroupId,
      { summaryOnly: true, selectionPending: status?.selectionRecoveryPending }
    )
  }, [isPolicyMode, settings?.stripGroupEmojis, scopedPolicyGroups, runtimeGroups, profiles, isEnglish, activeGroupId, status?.selectionRecoveryPending])
  const primaryPolicy = policyModels[0] || null
  const activeEgressGroup = useMemo(() => {
    if (!isPolicyMode || !isRunning || isDirectMode || policyModels.length === 0) return null
    return policyModels.find((m) => m.tag === egressTargetGroupTag) || policyModels[0]
  }, [isPolicyMode, isRunning, isDirectMode, policyModels, egressTargetGroupTag])
  return { selectedProfile, activeGroupId, isEnglish, isPolicyMode, policyModels, primaryPolicy, activeEgressGroup }
}
