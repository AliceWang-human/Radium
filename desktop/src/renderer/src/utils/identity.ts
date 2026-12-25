// Read the host edition before the first render, even when the core is offline.
import * as build from '@shared/mac-lab.json'

const host = window.hacbox
export const isMacDesktop = host.macEdition !== undefined || host.isMacLab || build.edition === 'release'
// A stale preload cannot turn a Lab renderer into the release edition, even
// if a different daemon advertises support for both system-wide modes.
export const isMacLab = isMacDesktop && build.edition === 'lab'
export const macEdition = !isMacDesktop ? undefined
  : host.macEdition === build.edition && host.isMacLab === isMacLab ? build.edition
  : isMacLab ? 'lab' : 'unavailable'
export const isRustNetworkLab = macEdition === 'release' && typeof host.macHandoff === 'function'
export const macFallbackVersion = isRustNetworkLab ? '1.0.2' : '1.0.8'
export const appName = isMacDesktop ? build.productName : 'HacBox'
export const defaultMixedPort = isMacDesktop ? build.defaultMixedPort : 2080
export const syncFolder = isMacDesktop ? build.syncFolder : 'HacBox'
export const defaultSyncFile = isMacDesktop ? build.syncFileName : 'hacbox-sync-v1.json'
