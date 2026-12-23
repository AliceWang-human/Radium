import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { app } from 'electron'

let cachedVersion: string | null = null

/**
 * Returns the full release version string (including 4-part hotfix versions such as "0.2.5.1")
 * while keeping package.json's `version` strictly 3-part semver for electron-builder compatibility.
 */
export function getAppVersion(): string {
  if (cachedVersion) return cachedVersion
  try {
    const pkgPath = join(app.getAppPath(), 'package.json')
    const raw = JSON.parse(readFileSync(pkgPath, 'utf-8')) as { displayVersion?: unknown }
    if (typeof raw.displayVersion === 'string' && raw.displayVersion.trim()) {
      cachedVersion = raw.displayVersion.trim()
      return cachedVersion
    }
  } catch {
    // fall back to Electron's built-in package.json version
  }
  cachedVersion = app.getVersion()
  return cachedVersion
}
