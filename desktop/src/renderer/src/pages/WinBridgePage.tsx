import React from 'react'
import { PerAppScopeView } from '@/components/PerAppScopeView'

// Dedicated Non-TUN Transparent Proxy Page (Windows WinDivert — strictly Allowlist + CLI Local Sync)
export const WinBridgePage: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => (
  <PerAppScopeView scope="winbridge" embedded={embedded} />
)
