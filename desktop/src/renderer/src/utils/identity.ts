// Read the host edition before the first render, even when the core is offline.
import * as build from '@shared/mac-lab.json'

const host = window.hacbox
export const isMacDesktop = host.macEdition !== undefined || host.isMacLab || build.edition === 'release'
// A stale preload cannot turn a Lab renderer into the release edition, even
// if a different daemon advertises support for both system-wide modes.
export const isMacLab = isMacDesktop && build.edition === 'lab'
const declared = host.macCapabilities
const product = build as typeof build & { version?: string }
const matchesHost = !declared || (declared.contract === 1 && declared.product === build.productName &&
  declared.platform === 'darwin' && build.edition === 'release')
export const macEdition = !isMacDesktop ? undefined
  : matchesHost && host.macEdition === build.edition && host.isMacLab === isMacLab ? build.edition
  : isMacLab ? 'lab' : 'unavailable'

// Older bridges have no capability record. Identity and command support
// are independent, and the core still has to report its runtime capabilities.
export const isRadium = macEdition === 'release' && product.productName === 'Radium'
export const isRustNetworkLab = isRadium
export const macCommands = Object.freeze({
  handoff: isRadium && (declared?.handoff ?? true) && typeof host.macHandoff === 'function',
  mcp: isRadium && (declared?.mcp ?? true) && typeof host.macMcp === 'function',
  idleIp: isRadium && (declared?.idleIp ?? true),
  ruleSets: isRadium && (declared?.ruleSets ?? true),
  perApp: macEdition === 'release' && (declared?.perApp ?? true),
  loginItem: (macEdition === 'release' || macEdition === 'lab') &&
    (declared?.loginItem ?? true) && typeof host.macLoginItem === 'function'
})
export const macFallbackVersion = isRadium ? product.version || '' : '1.0.8'
export const appName = isMacDesktop ? build.productName : 'HacBox'
export const defaultMixedPort = isMacDesktop ? build.defaultMixedPort : 2080
export const syncFolder = isMacDesktop ? build.syncFolder : 'HacBox'
export const defaultSyncFile = isMacDesktop ? build.syncFileName : 'hacbox-sync-v1.json'
