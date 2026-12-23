// The network Lab speaks the release driver's protocol. Its application
// directory, service and data root are independently selected by native code.
import * as release from '@shared/mac-release.json'

export const { edition, defaultMixedPort, syncFolder, syncFileName } = release
export const productName = 'Radium'
