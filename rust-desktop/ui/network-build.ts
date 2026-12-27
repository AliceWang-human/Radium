// Use the release compatibility keys for existing settings and sync data.
import * as release from '@shared/mac-release.json'
import product from '../tauri.network.conf.json'

export const { edition, defaultMixedPort, syncFolder, syncFileName } = release
export const { productName, version } = product
