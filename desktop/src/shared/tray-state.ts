import type { ProxyProfile, StateSnapshot, SystemProxyCheck } from './types'

type TrayProfile = Pick<ProxyProfile, 'id' | 'name' | 'latencyMs'>

export interface TrayUpdateNotice {
  version: string
  ready: boolean
}

// Both menus use the same selector scope. Keep credentials, rules and full
// subscriptions out of the popup renderer, including while it is hidden.
export function buildTrayState(
  snapshot: StateSnapshot,
  updateAvailable?: TrayUpdateNotice | null,
  systemProxyCheck?: SystemProxyCheck
) {
  const { settings, status } = snapshot
  const nodes = snapshot.profiles || []
  // The compiled primary group comes first even when hidden.
  const primary = settings.policyGroupsEnabled && status.state === 'RUNNING'
    ? snapshot.runtimeGroups?.[0]
    : undefined
  const selected = nodes.find((p) => p.id === settings.selectedProfileId)
  const activeSubId = selected?.groupId ?? settings.selectedGroupId ?? 0
  let members: Set<number> | undefined
  let tracksActiveSub = false
  if (primary?.selectable && primary.type === 'selector') {
    const groups = snapshot.policyGroups || []
    const config =
      groups.find((g) => g.tag === primary.tag && (g.originGroupId || 0) === activeSubId) ||
      groups.find((g) => g.tag === primary.tag && (g.originGroupId || 0) === 0)
    tracksActiveSub = Boolean(config?.sourceGroupIds?.includes(-1))
    members = new Set()
    for (const tag of primary.all || []) {
      const match = /^node_(\d+)$/.exec(tag)
      if (match) members.add(Number(match[1]))
    }
  }

  const profiles: TrayProfile[] = []
  for (const node of nodes) {
    if (members && (!tracksActiveSub || node.groupId === activeSubId) && !members.has(node.id)) continue
    profiles.push({ id: node.id, name: node.name, latencyMs: node.latencyMs })
    if (profiles.length === 12) break
  }

  // A nested selector can resolve to direct/block or to a node outside the quick picker.
  const match = /^node_(\d+)$/.exec(primary?.resolved || primary?.selected || '')
  const active = status.selectionRecoveryPending ? undefined : primary ? (match ? nodes.find((p) => p.id === Number(match[1])) : undefined) : selected
  return {
    settings: {
      language: settings.language,
      themeMode: settings.themeMode,
      pureBlackDark: settings.pureBlackDark,
      seedColorIndex: settings.seedColorIndex,
      outboundMode: settings.outboundMode,
      systemProxyEnabled: settings.systemProxyEnabled,
      tunEnabled: settings.tunEnabled,
      winBridgeEnabled: settings.winBridgeEnabled
    },
    status: {
      state: status.state,
      systemProxyCheck,
      systemProxyWaiting: status.systemProxyWaiting,
      winBridgeActive: status.winBridgeActive,
      winBridgeState: status.winBridgeState
    },
    profiles: status.selectionRecoveryPending ? [] : profiles,
    activeProfile: active && { id: active.id, name: active.name },
    updateAvailable: updateAvailable?.version ? { version: updateAvailable.version, ready: Boolean(updateAvailable.ready) } : null
  }
}

export type TrayMenuState = ReturnType<typeof buildTrayState>
