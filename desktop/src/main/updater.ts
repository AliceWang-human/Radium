import { spawn, execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  copyFileSync,
  createReadStream,
  createWriteStream,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync
} from 'node:fs'
import { dirname, join } from 'node:path'
import { promisify } from 'node:util'
import { app, type BrowserWindow } from 'electron'
import { getAppVersion } from './app-version'
import type { CoreClient } from './core-client'
import { fetchUpdateMetadata, fetchUpdateResource, withUpdateDeadline } from './update-network'
import type {
  DesktopReleaseInfo,
  DesktopUpdateState,
  ReleaseAssetInfo,
  StateSnapshot
} from '../shared/types'

const execFileAsync = promisify(execFile)

export const GITHUB_OWNER = 'hacrubin'
export const GITHUB_REPO = 'HacBox'
export const GITHUB_RELEASES_URL = `https://github.com/${GITHUB_OWNER}/${GITHUB_REPO}/releases`
const GITHUB_RELEASES_API_URL = `https://api.github.com/repos/${GITHUB_OWNER}/${GITHUB_REPO}/releases?per_page=8`
export const STATIC_UPDATE_FEED_URL = `https://${GITHUB_OWNER}.github.io/${GITHUB_REPO}/updates/latest.json`

const STATIC_FEED_SCHEMA_VERSION = 1
export const AUTO_CHECK_SUCCESS_COOLDOWN_MS = 12 * 60 * 60 * 1000
export const AUTO_CHECK_FAILURE_RETRY_MS = 10 * 60 * 1000
export const PROXY_RETRY_MIN_INTERVAL_MS = 60 * 1000

export type AutoCheckTrigger = 'startup' | 'foreground' | 'resume' | 'periodic' | 'proxy_connected'

interface StaticFeedAsset {
  assetId?: string
  name?: string
  size?: number
  downloadUrl?: string
  sha256?: string
}

interface StaticDesktopRelease {
  tag?: string
  version?: string
  singBoxVersion?: string
  publishedAt?: string
  prerelease?: boolean
  releaseNotes?: string
  htmlUrl?: string
  assets?: Record<string, StaticFeedAsset>
}

interface StaticUpdateFeed {
  schemaVersion?: number
  generatedAt?: string
  repository?: string
  desktop?: Record<string, StaticDesktopRelease>
}

export function isTrustedReleaseDownloadUrl(rawUrl: string, allowLoopbackFeedUrl?: string | null): boolean {
  let parsed: URL
  try {
    parsed = new URL(String(rawUrl || '').trim())
  } catch {
    return false
  }
  const rawPath = parsed.pathname || ''
  if (
    !rawPath ||
    rawPath.includes('\\') ||
    rawPath.includes('..') ||
    /%2e|%2f|%5c/i.test(rawPath)
  ) {
    return false
  }
  if (
    parsed.protocol === 'https:' &&
    parsed.hostname.toLowerCase() === 'github.com' &&
    !parsed.port &&
    !parsed.username &&
    !parsed.password
  ) {
    const prefix = `/${GITHUB_OWNER}/${GITHUB_REPO}/releases/download/`.toLowerCase()
    return rawPath.toLowerCase().startsWith(prefix) && rawPath.length > prefix.length
  }
  if (allowLoopbackFeedUrl) {
    try {
      const origin = new URL(allowLoopbackFeedUrl)
      if (origin.protocol === 'http:' && origin.hostname === '127.0.0.1' && origin.port) {
        return (
          parsed.protocol === 'http:' &&
          parsed.hostname === '127.0.0.1' &&
          parsed.port === origin.port &&
          !parsed.username &&
          !parsed.password
        )
      }
    } catch {
      return false
    }
  }
  return false
}

export function isTrustedReleaseHtmlUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(String(rawUrl || '').trim())
    if (
      parsed.protocol !== 'https:' ||
      parsed.hostname.toLowerCase() !== 'github.com' ||
      parsed.port ||
      parsed.username ||
      parsed.password
    ) {
      return false
    }
    const prefix = `/${GITHUB_OWNER}/${GITHUB_REPO}/releases`.toLowerCase()
    const path = parsed.pathname.toLowerCase()
    return path === prefix || path.startsWith(`${prefix}/`)
  } catch {
    return false
  }
}

interface RawGitHubAsset {
  id?: number | string
  name?: string
  size?: number
  browser_download_url?: string
  digest?: string
}

interface RawGitHubRelease {
  tag_name?: string
  name?: string
  body?: string
  draft?: boolean
  prerelease?: boolean
  published_at?: string
  html_url?: string
  assets?: RawGitHubAsset[]
}

interface DesktopReleaseMetaJson {
  version?: string
  singBoxVersion?: string
  assets?: Record<string, { name?: string; size?: number; sha256?: string }>
}

function decodeReleases(text: string): RawGitHubRelease[] {
  let releases: RawGitHubRelease[]
  try {
    releases = JSON.parse(text)
  } catch {
    // A proxy or captive portal can return HTML with a successful HTTP status.
    throw new Error('GitHub Releases 响应格式无效')
  }
  if (!Array.isArray(releases)) throw new Error('GitHub Releases 响应格式无效')
  for (const release of releases) {
    if (release?.draft === true) continue
    if (typeof release?.tag_name !== 'string' || !release.tag_name.trim()) {
      throw new Error('GitHub Releases 缺少版本号')
    }
    const assets = release.assets ?? []
    if (!Array.isArray(assets)) throw new Error('GitHub Releases 资源信息不完整')
    for (const asset of assets) {
      if (
        typeof asset?.name !== 'string' ||
        !asset.name.trim() ||
        typeof asset.browser_download_url !== 'string' ||
        !asset.browser_download_url.trim()
      ) {
        throw new Error('GitHub Releases 资源信息不完整')
      }
    }
  }
  return releases
}

export function isPrereleaseTag(raw?: string): boolean {
  const clean = String(raw || '').trim().replace(/^v/i, '').split('+')[0]
  return clean.includes('-')
}

function classifyDesktopAssetKey(name: string): string {
  const lower = String(name || '').trim().toLowerCase()
  if (!lower) return ''
  if (lower.endsWith('-win-x64.msi') || (lower.endsWith('.msi') && !lower.includes('arm64'))) return 'win32-x64-msi'
  if (lower.endsWith('-win-x64.zip')) return 'win32-x64-zip'
  if (lower.endsWith('-macos-arm64.dmg') || lower.endsWith('-darwin-arm64.dmg')) return 'darwin-arm64-dmg'
  if (lower.endsWith('-macos-arm64.zip') || lower.endsWith('-darwin-arm64.zip')) return 'darwin-arm64-zip'
  if (lower.endsWith('-macos-x64.dmg') || lower.endsWith('-darwin-x64.dmg')) return 'darwin-x64-dmg'
  if (lower.endsWith('-macos-x64.zip') || lower.endsWith('-darwin-x64.zip')) return 'darwin-x64-zip'
  return ''
}

function normalizeSha256(raw?: string): string {
  const clean = String(raw || '')
    .trim()
    .replace(/^sha256:/i, '')
    .toLowerCase()
  return /^[0-9a-f]{64}$/.test(clean) ? clean : ''
}

function parseSha256ForAsset(text: string, targetName: string): string {
  if (!text) return ''
  for (const line of text.split(/\r?\n/)) {
    const m = line.trim().match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/)
    if (!m) continue
    const file = m[2].trim().split(/[\\/]/).pop()
    if (!targetName || file?.toLowerCase() === targetName.toLowerCase()) {
      return m[1].toLowerCase()
    }
  }
  return ''
}

export function compareSemver(a: string, b: string): number {
  const parse = (raw: string) => {
    const clean = raw.trim().replace(/^v/i, '').split('+')[0]
    const dashIdx = clean.indexOf('-')
    const core = dashIdx >= 0 ? clean.slice(0, dashIdx) : clean
    const pre = dashIdx >= 0 ? clean.slice(dashIdx + 1) : ''
    const nums = core.split('.').map((p) => Number.parseInt(p, 10) || 0)
    const preIds = pre ? pre.split('.').filter(Boolean) : []
    return { nums, preIds }
  }
  const pa = parse(a)
  const pb = parse(b)
  const n = Math.max(pa.nums.length, pb.nums.length)
  for (let i = 0; i < n; i++) {
    const da = pa.nums[i] ?? 0
    const db = pb.nums[i] ?? 0
    if (da !== db) return da > db ? 1 : -1
  }
  if (pa.preIds.length === 0 && pb.preIds.length === 0) return 0
  if (pa.preIds.length === 0) return 1 // stable > pre-release
  if (pb.preIds.length === 0) return -1
  const m = Math.max(pa.preIds.length, pb.preIds.length)
  for (let i = 0; i < m; i++) {
    const ia = pa.preIds[i]
    const ib = pb.preIds[i]
    if (ia === undefined) return -1
    if (ib === undefined) return 1
    const na = /^\d+$/.test(ia) ? Number.parseInt(ia, 10) : NaN
    const nb = /^\d+$/.test(ib) ? Number.parseInt(ib, 10) : NaN
    if (!Number.isNaN(na) && !Number.isNaN(nb)) {
      if (na !== nb) return na > nb ? 1 : -1
    } else if (!Number.isNaN(na)) {
      return -1
    } else if (!Number.isNaN(nb)) {
      return 1
    } else {
      const cmp = ia.toLowerCase().localeCompare(ib.toLowerCase())
      if (cmp !== 0) return cmp > 0 ? 1 : -1
    }
  }
  return 0
}

function sha256File(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256')
    const stream = createReadStream(filePath)
    stream.on('data', (chunk) => hash.update(chunk))
    stream.on('end', () => resolve(hash.digest('hex').toLowerCase()))
    stream.on('error', reject)
  })
}

export interface WindowsUpdatePlan {
  pidToWait: number
  sourceDir?: string
  installDir: string
  stageDir?: string
  pkgPath?: string
  msiPath?: string
  exePath: string
  logPath: string
  endpointPath?: string
  relaunchArgs: string[]
}

export function buildWindowsUpdatePlan(
  opts: Omit<WindowsUpdatePlan, 'relaunchArgs'> & { relaunchArgs?: string[] }
): WindowsUpdatePlan {
  return {
    ...opts,
    relaunchArgs: opts.relaunchArgs && opts.relaunchArgs.length > 0 ? opts.relaunchArgs : ['--show']
  }
}

export class DesktopUpdater {
  private readonly updatesDir: string
  private readonly statePath: string
  private readonly feedUrl: string | null
  private readonly apiUrl: string
  private readonly now: () => number
  private state: DesktopUpdateState
  private abortController: AbortController | null = null
  private checkAbortController: AbortController | null = null
  private checking: Promise<DesktopUpdateState> | null = null
  private downloading: Promise<DesktopUpdateState> | null = null
  private downloadSeq = 0
  private downloadCancelled = false
  private checkSilentOnly = false
  private checkSeq = 0
  private activeCheckUsedProxy = false
  private lastAutoAttemptAtMs = 0
  private lastProxyRetryAtMs = 0
  private proxyRetryUsedSinceLastSuccess = false
  private pendingProxyRetry: { canAutoCheck?: () => boolean } | null = null

  constructor(
    private readonly core: CoreClient,
    private readonly getWindow: () => BrowserWindow | null,
    private readonly onQuitForUpdate: () => void,
    private readonly onStateChange?: (state: DesktopUpdateState) => void,
    opts?: { feedUrl?: string | null; apiUrl?: string; now?: () => number }
  ) {
    this.updatesDir = join(app.getPath('userData'), 'updates')
    mkdirSync(this.updatesDir, { recursive: true })
    this.statePath = join(this.updatesDir, 'state.json')
    this.feedUrl = opts && 'feedUrl' in opts ? (opts.feedUrl ?? null) : STATIC_UPDATE_FEED_URL
    this.apiUrl = opts?.apiUrl || GITHUB_RELEASES_API_URL
    this.now = opts?.now || (() => Date.now())
    this.state = this.loadPersistedState()
  }

  public clearPendingAutoRetries(): void {
    this.pendingProxyRetry = null
  }

  public getState(): DesktopUpdateState {
    return { ...this.state }
  }

  public isPackageBusy(): boolean {
    // Checking a cached package can start before the first progress event.
    return this.downloading !== null || ['DOWNLOADING', 'VERIFYING', 'INSTALLING'].includes(this.state.phase)
  }

  private emit(): void {
    const snap = this.getState()
    this.onStateChange?.(snap)
    const win = this.getWindow()
    if (win && !win.isDestroyed()) {
      win.webContents.send('hacbox:updateState', snap)
    }
  }

  private setState(patch: Partial<DesktopUpdateState>, persist = true): DesktopUpdateState {
    this.state = { ...this.state, ...patch }
    if (persist) {
      try {
        writeFileSync(this.statePath, JSON.stringify(this.state, null, 2), 'utf-8')
      } catch {
        // ignore disk write warning
      }
    }
    this.emit()
    return this.getState()
  }

  private loadPersistedState(): DesktopUpdateState {
    const currentVersion = getAppVersion()
    const base: DesktopUpdateState = {
      phase: 'IDLE',
      currentVersion,
      checkedAtMs: 0,
      hasUpdate: false,
      release: null,
      downloadedBytes: 0,
      totalBytes: 0,
      speedBytesPerSec: 0,
      readyFilePath: '',
      targetVersion: '',
      error: null
    }
    try {
      if (!existsSync(this.statePath)) return base
      const parsed = JSON.parse(readFileSync(this.statePath, 'utf-8')) as Partial<DesktopUpdateState>
      const merged: DesktopUpdateState = {
        ...base,
        ...parsed,
        currentVersion,
        speedBytesPerSec: 0
      }
      // Clear stale READY/DOWNLOADING states if user already upgraded to target version
      if (merged.targetVersion && compareSemver(merged.targetVersion, currentVersion) <= 0) {
        this.cleanupUpdateFiles()
        merged.phase = 'IDLE'
        merged.readyFilePath = ''
        merged.downloadedBytes = 0
        merged.totalBytes = 0
        merged.targetVersion = ''
      } else if (merged.phase === 'READY' && (!merged.readyFilePath || !existsSync(merged.readyFilePath))) {
        merged.phase = 'IDLE'
        merged.readyFilePath = ''
      } else if (merged.phase === 'DOWNLOADING' || merged.phase === 'VERIFYING' || merged.phase === 'INSTALLING' || merged.phase === 'CHECKING') {
        const partFile = this.partialPath(merged.targetVersion || merged.release?.latestVersion || 'latest')
        merged.phase = existsSync(partFile) ? 'PAUSED' : 'IDLE'
        merged.downloadedBytes = existsSync(partFile) ? statSync(partFile).size : 0
      }
      merged.hasUpdate = Boolean(
        merged.release?.latestVersion && compareSemver(merged.release.latestVersion, currentVersion) > 0
      )
      return merged
    } catch {
      return base
    }
  }

  private partialPath(version: string): string {
    const safe = version.replace(/[^a-zA-Z0-9._-]/g, '_')
    return join(this.updatesDir, `pending-${safe}.part`)
  }

  private readyPath(version: string, fileName: string): string {
    const safeVer = version.replace(/[^a-zA-Z0-9._-]/g, '_')
    const ext = fileName.toLowerCase().endsWith('.msi')
      ? '.msi'
      : fileName.toLowerCase().endsWith('.dmg')
        ? '.dmg'
        : '.zip'
    return join(this.updatesDir, `HacBox-${safeVer}-${process.platform}-${process.arch}${ext}`)
  }

  private cleanupUpdateFiles(keepPath?: string): void {
    try {
      for (const name of readdirSync(this.updatesDir)) {
        if (name === 'state.json') continue
        const full = join(this.updatesDir, name)
        if (keepPath && full === keepPath) continue
        rmSync(full, { recursive: true, force: true })
      }
    } catch {
      // ignore
    }
  }

  private async getProxyPort(): Promise<number> {
    const snap = await this.core.call<StateSnapshot>('state/get')
    return snap.status.state === 'RUNNING' && snap.settings.outboundMode !== 'DIRECT'
      ? snap.settings.mixedPort || 2080
      : 0
  }

  private async fetchWithFallback(
    url: string,
    init: RequestInit,
    proxyPort: number
  ): Promise<{ res: Response; viaProxy: boolean }> {
    if (proxyPort > 0) {
      try {
        const res = await fetchUpdateResource(url, init, proxyPort)
        if (res.ok || res.status === 416) return { res, viaProxy: true }
        void res.body?.cancel().catch(() => undefined)
      } catch (error) {
        if (init.signal?.aborted) throw error
      }
    }
    return { res: await fetchUpdateResource(url, init, 0), viaProxy: false }
  }

  private selectAssets(assets?: Record<string, ReleaseAssetInfo>): {
    updateAsset: ReleaseAssetInfo | null
    installerAsset: ReleaseAssetInfo | null
  } {
    if (!assets) return { updateAsset: null, installerAsset: null }
    const arch = process.arch === 'arm64' ? 'arm64' : 'x64'
    if (process.platform === 'win32') {
      const zip = assets['win32-x64-zip'] || null
      const msi = assets['win32-x64-msi'] || null
      return {
        updateAsset: zip || msi,
        installerAsset: msi || zip
      }
    }
    if (process.platform === 'darwin') {
      const zip = assets[`darwin-${arch}-zip`] || null
      const dmg = assets[`darwin-${arch}-dmg`] || null
      return {
        updateAsset: zip || dmg,
        installerAsset: dmg || zip
      }
    }
    return { updateAsset: null, installerAsset: null }
  }

  private currentDesktopTarget(): string {
    const arch = process.arch === 'arm64' ? 'arm64' : 'x64'
    if (process.platform === 'win32') return 'win32-x64'
    if (process.platform === 'darwin') return `darwin-${arch}`
    return ''
  }

  private decodeStaticFeed(text: string, allowLoopbackFeedUrl: string | null): DesktopReleaseInfo {
    let feed: StaticUpdateFeed
    try {
      feed = JSON.parse(text) as StaticUpdateFeed
    } catch {
      throw new Error('更新清单格式无效')
    }
    if (!feed || typeof feed !== 'object' || feed.schemaVersion !== STATIC_FEED_SCHEMA_VERSION) {
      throw new Error('不支持的更新清单版本')
    }
    const target = this.currentDesktopTarget()
    const entry = target ? feed.desktop?.[target] : undefined
    if (!entry || typeof entry !== 'object') {
      throw new Error('更新清单缺少当前平台信息')
    }
    const tag = String(entry.tag || '').trim()
    const version = String(entry.version || '').trim() || tag.replace(/^v/i, '')
    if (!tag || !version) {
      throw new Error('更新清单缺少版本号')
    }
    if (entry.prerelease || isPrereleaseTag(tag) || isPrereleaseTag(version)) {
      throw new Error('稳定更新通道不接受预发布版本')
    }
    const classified: Record<string, ReleaseAssetInfo> = {}
    const rawAssets = entry.assets && typeof entry.assets === 'object' ? entry.assets : {}
    for (const [rawKey, item] of Object.entries(rawAssets)) {
      if (!item || typeof item !== 'object') continue
      const name = String(item.name || '').trim()
      const key = classifyDesktopAssetKey(name)
      const downloadUrl = String(item.downloadUrl || '').trim()
      const sha256 = normalizeSha256(item.sha256)
      if (!name || !key || key !== rawKey) {
        throw new Error('更新清单资产类型无效')
      }
      if (!sha256 || !isTrustedReleaseDownloadUrl(downloadUrl, allowLoopbackFeedUrl)) {
        throw new Error('更新清单资产校验失败')
      }
      if (!classified[key]) {
        classified[key] = {
          assetId: String(item.assetId || ''),
          name,
          size: Math.max(0, Number(item.size || 0)),
          downloadUrl,
          sha256
        }
      }
    }
    const { updateAsset, installerAsset } = this.selectAssets(classified)
    if (!updateAsset || !updateAsset.sha256) {
      throw new Error('更新清单缺少可验证的安装包')
    }
    const htmlUrl = isTrustedReleaseHtmlUrl(String(entry.htmlUrl || ''))
      ? String(entry.htmlUrl).trim()
      : GITHUB_RELEASES_URL
    return {
      latestTag: tag,
      latestVersion: version,
      singBoxVersion: String(entry.singBoxVersion || ''),
      publishedAt: String(entry.publishedAt || ''),
      prerelease: false,
      releaseNotes: String(entry.releaseNotes || ''),
      htmlUrl,
      updateAsset,
      installerAsset
    }
  }

  private isStaticFeedStaleOrConflicting(candidate: DesktopReleaseInfo): boolean {
    const knownVersion = this.state.release?.latestVersion || ''
    if (knownVersion && compareSemver(candidate.latestVersion, knownVersion) < 0) {
      return true
    }
    if ((this.state.phase === 'READY' || this.state.phase === 'PAUSED') && this.state.targetVersion) {
      const cmp = compareSemver(candidate.latestVersion, this.state.targetVersion)
      if (cmp < 0) return true
      const prevAsset = this.state.release?.updateAsset
      const nextAsset = candidate.updateAsset
      if (cmp === 0 && prevAsset && nextAsset) {
        const sameAsset =
          prevAsset.name === nextAsset.name &&
          (!prevAsset.assetId || !nextAsset.assetId || prevAsset.assetId === nextAsset.assetId) &&
          prevAsset.sha256 === nextAsset.sha256
        if (!sameAsset) return true
      }
    }
    return false
  }

  private async fetchFromGitHubApi(
    headers: Record<string, string>,
    proxyPort: number,
    signal: AbortSignal
  ): Promise<DesktopReleaseInfo | null> {
    const rawList = await fetchUpdateMetadata(
      this.apiUrl,
      { ...headers, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' },
      proxyPort,
      signal,
      decodeReleases
    )

    const published = rawList.filter((r) => !r.draft && !r.prerelease && !isPrereleaseTag(r.tag_name))
    const currentArch = process.arch === 'arm64' ? 'arm64' : 'x64'
    const currentPlatformPrefix =
      process.platform === 'win32'
        ? 'win32-x64-'
        : process.platform === 'darwin'
          ? `darwin-${currentArch}-`
          : ''
    const withCurrentPlatform = currentPlatformPrefix
      ? published.filter((r) =>
          (r.assets || []).some((a) => classifyDesktopAssetKey(a.name || '').startsWith(currentPlatformPrefix))
        )
      : []
    const withDesktop = published.filter((r) =>
      (r.assets || []).some((a) => Boolean(classifyDesktopAssetKey(a.name || '')))
    )
    const chosen = withCurrentPlatform[0] || withDesktop[0] || published[0] || null

    if (!chosen?.tag_name) return null

    const assets = chosen.assets || []
    const metaAsset = assets.find((a) => a.name?.toLowerCase() === 'desktop-release-meta.json')
    const shaAsset = assets.find((a) => a.name?.toLowerCase() === 'sha256sums-desktop.txt')
    const readAsset = async <T>(asset: RawGitHubAsset, decode: (text: string) => T): Promise<T> => {
      if (!asset.browser_download_url) throw new Error(`${asset.name} 缺少下载地址`)
      try {
        return await fetchUpdateMetadata(asset.browser_download_url, headers, proxyPort, signal, decode)
      } catch (error) {
        signal.throwIfAborted()
        throw new Error(`无法读取 ${asset.name}，请重新检查更新`, { cause: error })
      }
    }

    const classified: Record<string, ReleaseAssetInfo> = {}
    for (const a of assets) {
      const name = String(a.name || '')
      const key = classifyDesktopAssetKey(name)
      const downloadUrl = String(a.browser_download_url || '')
      if (!key || !downloadUrl || classified[key]) continue
      classified[key] = {
        assetId: String(a.id || ''),
        name,
        size: Number(a.size || 0),
        downloadUrl,
        sha256: normalizeSha256(a.digest)
      }
    }

    const { updateAsset, installerAsset } = this.selectAssets(classified)
    // Older releases may only have a tag. Validate advertised metadata before
    // accepting it so a partial proxy response can still fall back to direct.
    const manifestSha = (meta: DesktopReleaseMetaJson, asset: ReleaseAssetInfo): string => {
      const entry = meta.assets?.[classifyDesktopAssetKey(asset.name)]
      return !entry?.name || entry.name === asset.name ? normalizeSha256(entry?.sha256) : ''
    }
    const deskMeta = metaAsset
      ? await readAsset(metaAsset, (text) => {
          const meta = JSON.parse(text) as DesktopReleaseMetaJson
          if (typeof meta?.version !== 'string' || !meta.version.trim()) throw new Error('更新版本信息不完整')
          if (updateAsset && !updateAsset.sha256 && !shaAsset && !manifestSha(meta, updateAsset)) {
            throw new Error('未找到对应更新包的 SHA-256')
          }
          return meta
        })
      : null
    if (deskMeta) {
      for (const asset of Object.values(classified)) {
        if (!asset.sha256) asset.sha256 = manifestSha(deskMeta, asset)
      }
    }

    if (updateAsset && !updateAsset.sha256) {
      if (shaAsset) {
        const sums = await readAsset(shaAsset, (text) => {
          if (!parseSha256ForAsset(text, updateAsset.name)) throw new Error('未找到对应更新包的 SHA-256')
          return text
        })
        for (const asset of Object.values(classified)) {
          if (!asset.sha256) asset.sha256 = parseSha256ForAsset(sums, asset.name)
        }
      } else if (metaAsset || assets.some((a) => a.name === updateAsset.name && a.digest)) {
        throw new Error('更新包 SHA-256 校验信息无效，请重新检查更新')
      }
    }

    const tag = chosen.tag_name.trim()
    return {
      latestTag: tag,
      latestVersion: deskMeta?.version?.trim() || tag.replace(/^v/i, ''),
      singBoxVersion: String(deskMeta?.singBoxVersion || ''),
      publishedAt: String(chosen.published_at || ''),
      prerelease: false,
      releaseNotes: String(chosen.body || ''),
      htmlUrl: String(chosen.html_url || GITHUB_RELEASES_URL),
      updateAsset,
      installerAsset
    }
  }

  private async fetchRelease(
    signal: AbortSignal,
    proxyPort: number,
    verifyAuthoritativeOnNoUpdate: boolean
  ): Promise<DesktopReleaseInfo | null> {
    const headers = { 'User-Agent': `HacBox-Desktop-Updater/${getAppVersion()}` }
    if (this.feedUrl) {
      const loopbackHint = this.feedUrl !== STATIC_UPDATE_FEED_URL ? this.feedUrl : null
      let feedRelease: DesktopReleaseInfo | null = null
      try {
        feedRelease = await fetchUpdateMetadata(
          this.feedUrl,
          { ...headers, Accept: 'application/json' },
          proxyPort,
          signal,
          (text) => this.decodeStaticFeed(text, loopbackHint)
        )
      } catch {
        signal.throwIfAborted()
        feedRelease = null
      }
      if (feedRelease) {
        if (this.isStaticFeedStaleOrConflicting(feedRelease)) {
          // Verify suspected rollback/stale CDN manifest against GitHub Releases API;
          // if the authoritative check fails, abort to protect existing READY/PAUSED downloads.
          return this.fetchFromGitHubApi(headers, proxyPort, signal)
        }
        const feedHasUpdate =
          Boolean(feedRelease.updateAsset) && compareSemver(feedRelease.latestVersion, getAppVersion()) > 0
        if (verifyAuthoritativeOnNoUpdate && !feedHasUpdate) {
          try {
            return await this.fetchFromGitHubApi(headers, proxyPort, signal)
          } catch {
            signal.throwIfAborted()
            return feedRelease
          }
        }
        return feedRelease
      }
    }
    return this.fetchFromGitHubApi(headers, proxyPort, signal)
  }

  public check(opts?: {
    silent?: boolean
    trigger?: AutoCheckTrigger
    canAutoCheck?: () => boolean
  }): Promise<DesktopUpdateState> {
    const silent = Boolean(opts?.silent)
    const trigger: AutoCheckTrigger = opts?.trigger || 'startup'
    const now = this.now()
    if (this.isPackageBusy()) {
      return Promise.resolve(this.getState())
    }
    const prevProxyRetryState = {
      used: this.proxyRetryUsedSinceLastSuccess,
      lastAt: this.lastProxyRetryAtMs,
      lastAttemptAt: this.lastAutoAttemptAtMs
    }
    if (silent) {
      const checkedAt = this.state.checkedAtMs
      if (checkedAt > 0 && now >= checkedAt && now - checkedAt < AUTO_CHECK_SUCCESS_COOLDOWN_MS) {
        return Promise.resolve(this.getState())
      }
      const proxyCooling =
        this.lastProxyRetryAtMs > 0 &&
        now >= this.lastProxyRetryAtMs &&
        now - this.lastProxyRetryAtMs < PROXY_RETRY_MIN_INTERVAL_MS
      if (this.checking) {
        if (
          trigger === 'proxy_connected' &&
          !this.activeCheckUsedProxy &&
          !this.proxyRetryUsedSinceLastSuccess &&
          !proxyCooling
        ) {
          this.pendingProxyRetry = { canAutoCheck: opts?.canAutoCheck }
        }
        return this.checking
      }
      if (trigger === 'proxy_connected') {
        if (this.proxyRetryUsedSinceLastSuccess || proxyCooling) {
          return Promise.resolve(this.getState())
        }
        this.proxyRetryUsedSinceLastSuccess = true
        this.lastProxyRetryAtMs = now
        this.lastAutoAttemptAtMs = now
      } else {
        const attemptCooling =
          this.lastAutoAttemptAtMs > 0 &&
          now >= this.lastAutoAttemptAtMs &&
          now - this.lastAutoAttemptAtMs < AUTO_CHECK_FAILURE_RETRY_MS
        if (attemptCooling) {
          return Promise.resolve(this.getState())
        }
        this.lastAutoAttemptAtMs = now
      }
      this.pendingProxyRetry = null
    } else if (this.checking) {
      if (this.checkSilentOnly) {
        this.checkSilentOnly = false
        this.setState({ phase: 'CHECKING', error: null }, false)
      }
      return this.checking
    }

    const seq = ++this.checkSeq
    this.checkSilentOnly = silent
    this.activeCheckUsedProxy = false
    const checkController = new AbortController()
    this.checkAbortController = checkController
    const promise = this.runCheck(seq, trigger, checkController.signal, prevProxyRetryState).finally(() => {
      const isCurrent = this.checking === promise
      const usedProxy = this.activeCheckUsedProxy
      const queued = isCurrent ? this.pendingProxyRetry : null
      if (isCurrent) {
        this.checking = null
        this.checkAbortController = null
        this.checkSilentOnly = false
        this.activeCheckUsedProxy = false
        this.pendingProxyRetry = null
      }
      const checkedAt = this.state.checkedAtMs
      const nowAfter = this.now()
      const withinCooldown =
        checkedAt > 0 && nowAfter >= checkedAt && nowAfter - checkedAt < AUTO_CHECK_SUCCESS_COOLDOWN_MS
      if (queued && !usedProxy && !this.isPackageBusy() && !withinCooldown) {
        if (!queued.canAutoCheck || queued.canAutoCheck()) {
          void this.check({ silent: true, trigger: 'proxy_connected', canAutoCheck: queued.canAutoCheck }).catch(
            () => undefined
          )
        }
      }
    })
    this.checking = promise
    return promise
  }

  private async runCheck(
    seq: number,
    trigger: AutoCheckTrigger,
    cancelSignal: AbortSignal,
    prevProxyRetryState: { used: boolean; lastAt: number; lastAttemptAt: number }
  ): Promise<DesktopUpdateState> {
    const prevPhase = this.state.phase
    const prevError = this.state.error
    const prevAsset = this.state.release?.updateAsset || null
    if (!this.checkSilentOnly) {
      this.setState({ phase: 'CHECKING', error: null }, false)
    }

    try {
      const release = await withUpdateDeadline(async (signal) => {
        const proxyPort = await this.getProxyPort()
        signal.throwIfAborted()
        if (seq !== this.checkSeq || this.isPackageBusy()) {
          return undefined
        }
        // A proxy_connected retry must not fall back to an extra direct request if the
        // core disconnected or switched to DIRECT before the check actually launched.
        if (trigger === 'proxy_connected' && this.checkSilentOnly && proxyPort <= 0) {
          this.proxyRetryUsedSinceLastSuccess = prevProxyRetryState.used
          this.lastProxyRetryAtMs = prevProxyRetryState.lastAt
          this.lastAutoAttemptAtMs = prevProxyRetryState.lastAttemptAt
          return undefined
        }
        this.activeCheckUsedProxy = proxyPort > 0
        return this.fetchRelease(signal, proxyPort, !this.checkSilentOnly)
      }, cancelSignal)
      if (release === undefined || seq !== this.checkSeq || this.isPackageBusy()) {
        return this.getState()
      }
      this.proxyRetryUsedSinceLastSuccess = false
      this.pendingProxyRetry = null
      if (!release) {
        return this.setState(
          {
            phase: 'IDLE',
            checkedAtMs: this.now(),
            hasUpdate: false,
            release: null,
            error: null
          },
          true
        )
      }

      const { updateAsset } = release
      const hasUpdate = Boolean(updateAsset) && compareSemver(release.latestVersion, getAppVersion()) > 0
      const sameAsset = Boolean(
        updateAsset &&
          prevAsset &&
          prevAsset.name === updateAsset.name &&
          (!prevAsset.assetId || !updateAsset.assetId || prevAsset.assetId === updateAsset.assetId) &&
          prevAsset.sha256 === updateAsset.sha256
      )
      const sameTarget = hasUpdate && sameAsset && this.state.targetVersion === release.latestVersion
      const keepReady = sameTarget && prevPhase === 'READY' && existsSync(this.state.readyFilePath)
      const keepPaused = sameTarget && prevPhase === 'PAUSED' && existsSync(this.partialPath(release.latestVersion))

      return this.setState(
        {
          phase: keepReady ? 'READY' : keepPaused ? 'PAUSED' : 'IDLE',
          checkedAtMs: this.now(),
          hasUpdate,
          release,
          error: !this.checkSilentOnly && hasUpdate && updateAsset && !updateAsset.sha256 ? '此版本未提供 SHA-256 校验信息' : null,
          sha256Verified: keepReady && Boolean(this.state.sha256Verified),
          ...(keepReady || keepPaused
            ? {}
            : { readyFilePath: '', downloadedBytes: 0, totalBytes: updateAsset?.size || 0 })
        },
        true
      )
    } catch (err) {
      if (seq !== this.checkSeq || this.isPackageBusy()) {
        return this.getState()
      }
      if (this.activeCheckUsedProxy) {
        this.lastProxyRetryAtMs = this.now()
      } else {
        this.proxyRetryUsedSinceLastSuccess = false
      }
      if (this.checkSilentOnly) {
        return this.setState(
          {
            phase: prevPhase === 'CHECKING' ? 'IDLE' : prevPhase,
            error: prevError
          },
          false
        )
      }
      return this.setState(
        {
          phase: prevPhase === 'READY' || prevPhase === 'PAUSED' ? prevPhase : 'FAILED',
          error: (err as Error).message || '检查更新失败'
        },
        false
      )
    }
  }

  public download(): Promise<DesktopUpdateState> {
    if (this.downloading) return this.downloading
    if (this.isPackageBusy()) {
      return Promise.resolve(this.getState())
    }
    if (this.checking) {
      if (!this.checkSilentOnly) {
        return Promise.resolve(this.getState())
      }
      // Manual download preempts an in-flight silent background check so the UI button always responds.
      this.checkSeq++
      this.checkAbortController?.abort(new Error('download_preempted'))
      this.checkAbortController = null
      this.checking = null
      this.checkSilentOnly = false
      this.activeCheckUsedProxy = false
      this.pendingProxyRetry = null
    }

    // The core snapshot and a cached package check can both yield before DOWNLOADING.
    const dlSeq = ++this.downloadSeq
    this.downloadCancelled = false
    this.downloading = this.runDownload(dlSeq)
      .catch((error) => {
        if (this.isDownloadStale(dlSeq)) {
          return this.getState()
        }
        return this.setState({ phase: 'FAILED', error: error?.message || '无法准备下载' }, false)
      })
      .finally(() => {
        this.downloading = null
      })
    return this.downloading
  }

  private isDownloadStale(dlSeq: number): boolean {
    return dlSeq !== this.downloadSeq || this.downloadCancelled
  }

  private async runDownload(dlSeq: number): Promise<DesktopUpdateState> {
    const release = this.state.release
    const asset = release?.updateAsset
    if (!release || !asset || !asset.downloadUrl) {
      return this.setState({ phase: 'FAILED', error: '当前平台暂无可用的更新包' }, false)
    }

    const proxyPort = await this.getProxyPort()
    if (this.isDownloadStale(dlSeq)) {
      return this.getState()
    }

    const partFile = this.partialPath(release.latestVersion)
    const destFile = this.readyPath(release.latestVersion, asset.name)
    if (existsSync(destFile)) {
      if (!asset.sha256 || (await sha256File(destFile)) === asset.sha256.toLowerCase()) {
        if (this.isDownloadStale(dlSeq)) {
          return this.getState()
        }
        return this.setState({
          phase: 'READY',
          readyFilePath: destFile,
          targetVersion: release.latestVersion,
          downloadedBytes: statSync(destFile).size,
          totalBytes: statSync(destFile).size,
          speedBytesPerSec: 0,
          sha256Verified: Boolean(asset.sha256),
          error: null
        })
      }
      rmSync(destFile, { force: true })
    }

    if (this.isDownloadStale(dlSeq)) {
      return this.getState()
    }

    let resumeFrom = existsSync(partFile) ? statSync(partFile).size : 0
    if (asset.size > 0 && resumeFrom >= asset.size) {
      resumeFrom = 0
      rmSync(partFile, { force: true })
    }

    const controller = new AbortController()
    this.abortController = controller
    this.setState(
      {
        phase: 'DOWNLOADING',
        targetVersion: release.latestVersion,
        downloadedBytes: resumeFrom,
        totalBytes: asset.size || 0,
        speedBytesPerSec: 0,
        error: null
      },
      true
    )

    try {
      const headers: Record<string, string> = {
        'User-Agent': `HacBox-Desktop-Updater/${getAppVersion()}`
      }
      if (resumeFrom > 0) {
        headers['Range'] = `bytes=${resumeFrom}-`
      }

      const { res, viaProxy } = await this.fetchWithFallback(
        asset.downloadUrl,
        {
          method: 'GET',
          headers,
          signal: controller.signal
        },
        proxyPort
      )
      if (this.isDownloadStale(dlSeq)) {
        try {
          await res.body?.cancel()
        } catch {
          // ignore
        }
        return this.getState()
      }
      this.setState({ viaProxy }, false)

      if (!res.ok && res.status !== 206) {
        throw new Error(`下载失败（HTTP ${res.status}）`)
      }

      const isPartial = res.status === 206 && resumeFrom > 0
      if (!isPartial && resumeFrom > 0) {
        resumeFrom = 0
        rmSync(partFile, { force: true })
      }
      const contentLen = Number(res.headers.get('content-length') || 0)
      const totalBytes = isPartial ? resumeFrom + contentLen : contentLen || asset.size || 0

      if (!res.body) {
        throw new Error('下载响应体为空')
      }

      const ws = createWriteStream(partFile, { flags: isPartial ? 'a' : 'w' })
      const reader = res.body.getReader()
      let downloaded = resumeFrom
      let lastTickMs = Date.now()
      let lastTickBytes = downloaded

      try {
        while (true) {
          const { done, value } = await reader.read()
          if (done) break
          if (value && value.byteLength > 0) {
            if (!ws.write(Buffer.from(value))) {
              await new Promise<void>((resolve) => ws.once('drain', resolve))
            }
            downloaded += value.byteLength
            const now = Date.now()
            if (now - lastTickMs >= 220) {
              const dt = (now - lastTickMs) / 1000
              const speed = dt > 0 ? Math.round((downloaded - lastTickBytes) / dt) : 0
              lastTickMs = now
              lastTickBytes = downloaded
              this.setState(
                {
                  downloadedBytes: downloaded,
                  totalBytes: totalBytes || downloaded,
                  speedBytesPerSec: speed
                },
                false
              )
            }
          }
        }
      } finally {
        await new Promise<void>((resolve) => ws.end(() => resolve()))
      }

      if (this.isDownloadStale(dlSeq)) {
        rmSync(partFile, { force: true })
        return this.getState()
      }

      this.setState(
        {
          phase: 'VERIFYING',
          downloadedBytes: downloaded,
          totalBytes: totalBytes || downloaded,
          speedBytesPerSec: 0
        },
        false
      )

      if (asset.sha256) {
        const actual = await sha256File(partFile)
        if (this.isDownloadStale(dlSeq)) {
          rmSync(partFile, { force: true })
          return this.getState()
        }
        if (actual !== asset.sha256.toLowerCase()) {
          rmSync(partFile, { force: true })
          throw new Error('更新包 SHA-256 校验失败，已清理损坏文件，请重新下载')
        }
      }

      if (this.isDownloadStale(dlSeq)) {
        rmSync(partFile, { force: true })
        return this.getState()
      }

      this.cleanupUpdateFiles(partFile)
      renameSync(partFile, destFile)
      return this.setState(
        {
          phase: 'READY',
          readyFilePath: destFile,
          targetVersion: release.latestVersion,
          downloadedBytes: statSync(destFile).size,
          totalBytes: statSync(destFile).size,
          speedBytesPerSec: 0,
          sha256Verified: Boolean(asset.sha256),
          error: null
        },
        true
      )
    } catch (err) {
      if (this.isDownloadStale(dlSeq)) {
        if (this.downloadCancelled) {
          rmSync(partFile, { force: true })
        }
        return this.getState()
      }
      const msg = (err as Error)?.name === 'AbortError' ? null : (err as Error)?.message || '下载中断'
      const curBytes = existsSync(partFile) ? statSync(partFile).size : 0
      return this.setState(
        {
          phase: msg === null ? 'PAUSED' : 'FAILED',
          downloadedBytes: curBytes,
          speedBytesPerSec: 0,
          error: msg
        },
        true
      )
    } finally {
      if (this.abortController === controller) {
        this.abortController = null
      }
    }
  }

  public pause(): DesktopUpdateState {
    this.downloadCancelled = false
    if (this.abortController) {
      this.abortController.abort()
    }
    return this.getState()
  }

  public cancel(): DesktopUpdateState {
    this.checkSeq++
    this.downloadSeq++
    this.downloadCancelled = true
    this.checking = null
    this.checkSilentOnly = false
    if (this.abortController) {
      this.abortController.abort()
    }
    this.cleanupUpdateFiles()
    return this.setState(
      {
        phase: 'IDLE',
        readyFilePath: '',
        downloadedBytes: 0,
        totalBytes: this.state.release?.updateAsset?.size || 0,
        speedBytesPerSec: 0,
        error: null
      },
      true
    )
  }

  public async installAndRestart(): Promise<void> {
    if (this.state.phase !== 'READY' || !this.state.readyFilePath || !existsSync(this.state.readyFilePath)) {
      throw new Error('更新包尚未就绪，请先下载完成')
    }
    if (!app.isPackaged) {
      throw new Error('开发模式无法执行原地重启更新，请在打包安装版本中使用')
    }

    const pkgPath = this.state.readyFilePath
    const expectedSha = this.state.release?.updateAsset?.sha256?.trim().toLowerCase()

    // Claim INSTALLING synchronously before any async I/O so concurrent clicks or an in-flight
    // silent check cannot race with pre-install integrity verification or launch.
    this.checkSeq++
    this.checking = null
    this.checkSilentOnly = false
    this.setState({ phase: 'INSTALLING', error: null }, false)

    let corruptedPackage = false
    try {
      if (expectedSha) {
        const actualSha = await sha256File(pkgPath)
        if (actualSha !== expectedSha) {
          corruptedPackage = true
          // Invalidate installable state BEFORE removing the file so an EBUSY/locked-file error
          // can never leave the updater stuck in INSTALLING or allow reinstalling a damaged archive.
          let errMsg = '安装包 SHA-256 复核失败，已清理损坏文件，请重新下载'
          try {
            rmSync(pkgPath, { force: true })
          } catch (rmErr) {
            errMsg = `安装包 SHA-256 复核失败，且清理损坏文件受阻（${(rmErr as Error)?.message || 'file busy'}），请重新下载`
          }
          this.setState(
            {
              phase: 'FAILED',
              readyFilePath: '',
              downloadedBytes: 0,
              sha256Verified: false,
              error: errMsg
            },
            true
          )
          throw new Error(errMsg)
        }
      }
      if (process.platform === 'win32') {
        await this.applyWindowsUpdate(pkgPath)
      } else if (process.platform === 'darwin') {
        await this.applyMacUpdate(pkgPath)
      } else {
        throw new Error('当前平台暂不支持自动重启更新')
      }
      this.onQuitForUpdate()
    } catch (err) {
      if (!corruptedPackage) {
        this.setState({ phase: 'READY', error: (err as Error).message || '应用更新失败' }, false)
      }
      throw err
    }
  }

  private async spawnNativeWindowsUpdater(coreSourceExe: string, plan: WindowsUpdatePlan): Promise<void> {
    const updaterExe = join(this.updatesDir, 'hacbox-updater.exe')
    const planPath = join(this.updatesDir, 'update-plan.json')
    try {
      rmSync(updaterExe, { force: true })
    } catch {
      // ignore if prior updater binary was already cleaned
    }
    copyFileSync(coreSourceExe, updaterExe)
    writeFileSync(planPath, JSON.stringify(plan, null, 2), 'utf-8')

    await new Promise<void>((resolve, reject) => {
      const child = spawn(updaterExe, ['--apply-update', planPath], {
        detached: true,
        windowsHide: true,
        stdio: 'ignore'
      })
      child.once('error', (err) => reject(new Error(`启动原生更新组件失败: ${err.message}`)))
      child.once('spawn', () => {
        child.unref()
        resolve()
      })
    })
  }

  private async applyWindowsUpdate(pkgPath: string): Promise<void> {
    const installDir = dirname(app.getPath('exe'))
    const exeName = 'HacBox.exe'
    const exePath = join(installDir, exeName)
    const installedCoreExe = join(installDir, 'resources', 'bin', 'hacbox-core.exe')
    const logPath = join(this.updatesDir, 'apply-update.log')

    // If downloaded package is an MSI directly, delegate to native hacbox-core.exe (zero PowerShell/VBS)
    if (pkgPath.toLowerCase().endsWith('.msi')) {
      if (!existsSync(installedCoreExe)) {
        throw new Error('未找到本地更新组件 hacbox-core.exe')
      }
      const plan = buildWindowsUpdatePlan({
        pidToWait: process.pid,
        installDir,
        msiPath: pkgPath,
        exePath,
        logPath
      })
      await this.spawnNativeWindowsUpdater(installedCoreExe, plan)
      return
    }

    // Clean any leftover staged-* directories from previous interrupted attempts
    try {
      for (const entry of readdirSync(this.updatesDir, { withFileTypes: true })) {
        if (entry.isDirectory() && entry.name.startsWith('staged-')) {
          rmSync(join(this.updatesDir, entry.name), { recursive: true, force: true })
        }
      }
    } catch {
      // ignore cleanup failure
    }

    // ZIP in-place Restart & Update: prefer our Zip-Slip-guarded Go extractor first;
    // only fall back to tar.exe into a clean directory if installedCoreExe is missing or predates --extract-zip.
    const stageDir = join(this.updatesDir, `staged-${Date.now()}`)
    mkdirSync(stageDir, { recursive: true })
    if (existsSync(installedCoreExe)) {
      try {
        await execFileAsync(installedCoreExe, ['--extract-zip', pkgPath, '--extract-dest', stageDir], {
          windowsHide: true
        })
      } catch (err) {
        const e = err as NodeJS.ErrnoException & { stderr?: string }
        const stderr = String(e?.stderr || e?.message || '')
        const legacyFlagUnsupported =
          e?.code === 'ENOENT' || /flag provided but not defined:\s*-extract-zip/i.test(stderr)
        rmSync(stageDir, { recursive: true, force: true })
        if (!legacyFlagUnsupported) {
          throw err
        }
        mkdirSync(stageDir, { recursive: true })
        await execFileAsync('tar.exe', ['-xf', pkgPath, '-C', stageDir], { windowsHide: true })
      }
    } else {
      await execFileAsync('tar.exe', ['-xf', pkgPath, '-C', stageDir], { windowsHide: true })
    }

    // Find folder containing HacBox.exe
    let sourceDir = stageDir
    if (!existsSync(join(sourceDir, exeName))) {
      const entries = readdirSync(stageDir, { withFileTypes: true })
      const nested = entries.find((e) => e.isDirectory() && existsSync(join(stageDir, e.name, exeName)))
      if (nested) {
        sourceDir = join(stageDir, nested.name)
      }
    }
    if (!existsSync(join(sourceDir, exeName))) {
      rmSync(stageDir, { recursive: true, force: true })
      throw new Error('更新包中未找到 HacBox.exe')
    }

    // Prefer the brand-new PE-stamped hacbox-core.exe from the verified staged package so UAC (if needed)
    // shows "HacBox Core" with HacBox's icon and runs the latest transactional applier logic.
    const stagedCoreExe = join(sourceDir, 'resources', 'bin', 'hacbox-core.exe')
    const helperSource = existsSync(stagedCoreExe) ? stagedCoreExe : installedCoreExe
    if (!existsSync(helperSource)) {
      rmSync(stageDir, { recursive: true, force: true })
      throw new Error('更新包中未找到 hacbox-core.exe')
    }

    const plan = buildWindowsUpdatePlan({
      pidToWait: process.pid,
      sourceDir,
      installDir,
      stageDir,
      pkgPath,
      exePath,
      logPath,
      endpointPath: join(this.core.dataDir, 'service-endpoint.json')
    })
    await this.spawnNativeWindowsUpdater(helperSource, plan)
  }

  private async applyMacUpdate(pkgPath: string): Promise<void> {
    if (pkgPath.toLowerCase().endsWith('.dmg')) {
      const child = spawn('open', [pkgPath], { detached: true, stdio: 'ignore' })
      child.unref()
      return
    }

    const exePath = app.getPath('exe')
    const appBundleMatch = exePath.match(/^(.*\.app)\/Contents\/MacOS\/.+$/)
    if (!appBundleMatch) {
      throw new Error('无法识别当前 macOS .app 安装路径')
    }
    const currentAppPath = appBundleMatch[1]

    const stageDir = join(this.updatesDir, `staged-${Date.now()}`)
    mkdirSync(stageDir, { recursive: true })
    await execFileAsync('ditto', ['-xk', pkgPath, stageDir])

    const entries = readdirSync(stageDir)
    const appEntry = entries.find((e) => e.endsWith('.app'))
    if (!appEntry) {
      rmSync(stageDir, { recursive: true, force: true })
      throw new Error('更新包中未找到 HacBox.app')
    }
    const stagedApp = join(stageDir, appEntry)
    await execFileAsync('xattr', ['-rd', 'com.apple.quarantine', stagedApp]).catch(() => undefined)

    const scriptPath = join(this.updatesDir, 'apply-update.sh')
    const shEsc = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`
    const sh = `#!/bin/sh
PID=${process.pid}
CUR=${shEsc(currentAppPath)}
STAGED=${shEsc(stagedApp)}
STAGE_DIR=${shEsc(stageDir)}
BAK="${currentAppPath}.hacbox-bak"

i=0
while kill -0 "$PID" 2>/dev/null && [ $i -lt 60 ]; do
  sleep 0.25
  i=$((i + 1))
done

rm -rf "$BAK"
if mv "$CUR" "$BAK"; then
  if mv "$STAGED" "$CUR"; then
    rm -rf "$BAK" "$STAGE_DIR"
    xattr -rd com.apple.quarantine "$CUR" 2>/dev/null || true
    open -a "$CUR" --args --show
  else
    mv "$BAK" "$CUR"
  fi
fi
`
    writeFileSync(scriptPath, sh, { mode: 0o755 })
    const child = spawn('/bin/sh', [scriptPath], { detached: true, stdio: 'ignore' })
    child.unref()
  }
}
