import React from 'react'
import { PerAppScopeView } from '@/components/PerAppScopeView'
import { LocalDeveloperTools } from '@/components/LocalDeveloperTools'
import { isMacDesktop, macEdition } from '@/utils/identity'
import { useAppStore } from '@/store/useAppStore'
import { desktopNetwork } from '@shared/types'

// Stale navigation from Lab or an older daemon must not mount the scanner.
export const AppProxyPage: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
  const canEdit = useAppStore((s) => !isMacDesktop || (macEdition === 'release' && !s.coreDisconnected &&
    desktopNetwork(macEdition, s.status?.macNetwork).perApp))
  return canEdit ? <PerAppScopeView scope="tun" embedded={embedded} /> : <LocalDeveloperTools embedded={embedded} />
}
