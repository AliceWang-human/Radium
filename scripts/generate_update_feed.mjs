#!/usr/bin/env node
/**
 * Generates the static update manifest (`updates/latest.json`) deployed to GitHub Pages.
 *
 * Reads published GitHub Releases for `hacrubin/HacBox` and resolves verified SHA-256
 * checksums from GitHub asset digests, `release-meta.json` / `desktop-release-meta.json`,
 * or `SHA256SUMS*.txt` so clients can check updates in one fast CDN request without
 * hitting the unauthenticated GitHub REST API rate limit.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const DEFAULT_REPOSITORY = 'hacrubin/HacBox'
export const SCHEMA_VERSION = 1
const SHA256_RE = /^[0-9a-f]{64}$/

export function normalizeSha256(raw) {
  const clean = String(raw || '')
    .trim()
    .replace(/^sha256:/i, '')
    .toLowerCase()
  return SHA256_RE.test(clean) ? clean : ''
}

export function parseSha256ForAsset(text, targetName) {
  if (!text) return ''
  for (const line of String(text).split(/\r?\n/)) {
    const match = line.trim().match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/)
    if (!match) continue
    const file = match[2].trim().split(/[\\/]/).pop()
    if (!targetName || file?.toLowerCase() === targetName.toLowerCase()) {
      return match[1].toLowerCase()
    }
  }
  const single = String(text).trim()
  return SHA256_RE.test(single) ? single.toLowerCase() : ''
}

export function compareSemver(a, b) {
  const parse = (raw) => {
    const clean = String(raw || '').trim().replace(/^v/i, '').split('+')[0]
    const dash = clean.indexOf('-')
    const core = dash >= 0 ? clean.slice(0, dash) : clean
    const pre = dash >= 0 ? clean.slice(dash + 1) : ''
    const nums = core.split('.').map((part) => Number.parseInt(part, 10) || 0)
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
  if (pa.preIds.length === 0) return 1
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

export function isPrereleaseTag(tag) {
  const clean = String(tag || '').trim().replace(/^v/i, '').split('+')[0]
  return clean.includes('-')
}

export function classifyDesktopAssetKey(name) {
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

export function desktopTargetForAssetKey(key) {
  if (key.startsWith('win32-x64-')) return 'win32-x64'
  if (key.startsWith('darwin-arm64-')) return 'darwin-arm64'
  if (key.startsWith('darwin-x64-')) return 'darwin-x64'
  return ''
}

export function isTrustedReleaseDownloadUrl(rawUrl, repository = DEFAULT_REPOSITORY) {
  try {
    const parsed = new URL(String(rawUrl || ''))
    if (parsed.protocol !== 'https:') return false
    if (parsed.username || parsed.password || parsed.port) return false
    if (parsed.hostname.toLowerCase() !== 'github.com') return false
    const expectedPrefix = `/${repository.toLowerCase()}/releases/download/`
    const lowerPath = parsed.pathname.toLowerCase()
    if (!lowerPath.startsWith(expectedPrefix)) return false
    const segments = parsed.pathname.split('/')
    if (segments.some((seg) => seg === '..' || seg === '.')) return false
    return lowerPath.length > expectedPrefix.length
  } catch {
    return false
  }
}

export function isTrustedReleaseHtmlUrl(rawUrl, repository = DEFAULT_REPOSITORY) {
  try {
    const parsed = new URL(String(rawUrl || ''))
    if (parsed.protocol !== 'https:') return false
    if (parsed.username || parsed.password || parsed.port) return false
    if (parsed.hostname.toLowerCase() !== 'github.com') return false
    const expectedPrefix = `/${repository.toLowerCase()}/releases`
    const lowerPath = parsed.pathname.toLowerCase()
    return lowerPath === expectedPrefix || lowerPath.startsWith(`${expectedPrefix}/`)
  } catch {
    return false
  }
}

export function isTrustedReleaseAssetApiUrl(rawUrl, repository = DEFAULT_REPOSITORY) {
  try {
    const parsed = new URL(String(rawUrl || ''))
    if (parsed.protocol !== 'https:') return false
    if (parsed.username || parsed.password || parsed.port) return false
    if (parsed.hostname.toLowerCase() !== 'api.github.com') return false
    const expectedPrefix = `/repos/${repository.toLowerCase()}/releases/assets/`
    const lowerPath = parsed.pathname.toLowerCase()
    return lowerPath.startsWith(expectedPrefix) && /^\/\d+$/.test(lowerPath.slice(expectedPrefix.length - 1))
  } catch {
    return false
  }
}

function isUploadedAsset(asset) {
  if (!asset || typeof asset !== 'object') return false
  if (typeof asset.name !== 'string' || !asset.name.trim()) return false
  if (typeof asset.browser_download_url !== 'string' || !asset.browser_download_url.trim()) return false
  if (asset.state && asset.state !== 'uploaded') return false
  return true
}

function isStableRelease(release) {
  if (!release || release.draft || release.prerelease) return false
  if (typeof release.tag_name !== 'string' || !release.tag_name.trim()) return false
  if (isPrereleaseTag(release.tag_name)) return false
  return true
}

function sortCandidatesNewestFirst(releases) {
  return [...releases].sort((a, b) => {
    const semverDiff = compareSemver(b.tag_name, a.tag_name)
    if (semverDiff !== 0) return semverDiff
    return String(b.published_at || '').localeCompare(String(a.published_at || ''))
  })
}

async function readAssetTextStrict(asset, fetchText, repository) {
  const candidates = []
  if (isTrustedReleaseAssetApiUrl(asset.url, repository)) {
    candidates.push({ url: asset.url, isApi: true })
  }
  if (isTrustedReleaseDownloadUrl(asset.browser_download_url, repository)) {
    candidates.push({ url: asset.browser_download_url, isApi: false })
  }
  if (candidates.length === 0) {
    throw new Error(`Untrusted metadata asset URL for ${asset.name}`)
  }
  let lastError = null
  for (const candidate of candidates) {
    try {
      return await fetchText(candidate.url, { isApi: candidate.isApi, asset })
    } catch (error) {
      lastError = error
    }
  }
  throw new Error(`Failed to fetch advertised asset ${asset.name}: ${lastError?.message || lastError}`)
}

async function resolveAndroidRelease(releases, fetchText, repository) {
  const candidates = sortCandidatesNewestFirst(
    releases.filter(
      (r) =>
        isStableRelease(r) &&
        Array.isArray(r.assets) &&
        r.assets.some(
          (a) =>
            isUploadedAsset(a) &&
            a.name.toLowerCase().endsWith('.apk') &&
            isTrustedReleaseDownloadUrl(a.browser_download_url, repository)
        )
    )
  )

  const release = candidates[0]
  if (!release) return null

  const assets = release.assets.filter(isUploadedAsset)
  const apkAssets = assets.filter(
    (a) => a.name.toLowerCase().endsWith('.apk') && isTrustedReleaseDownloadUrl(a.browser_download_url, repository)
  )
  if (apkAssets.length === 0) return null

  const metaAsset = assets.find((a) => a.name.toLowerCase() === 'release-meta.json')
  const shaAsset =
    assets.find((a) => a.name.toLowerCase() === 'sha256sums.txt') ||
    assets.find((a) => {
      const lower = a.name.toLowerCase()
      return lower.includes('sha256') && !lower.includes('desktop')
    })

  // Never silently drop advertised metadata or fall back to an older release on transient failure.
  let meta = null
  if (metaAsset) {
    const raw = await readAssetTextStrict(metaAsset, fetchText, repository)
    let parsed
    try {
      parsed = JSON.parse(raw)
    } catch {
      throw new Error(`Invalid JSON in ${metaAsset.name} for ${release.tag_name}`)
    }
    if (!parsed || typeof parsed !== 'object' || !Number.isInteger(parsed.versionCode) || parsed.versionCode <= 0 || typeof parsed.version !== 'string' || !parsed.version.trim()) {
      throw new Error(`Incomplete ${metaAsset.name} for ${release.tag_name}`)
    }
    meta = parsed
  }

  let sumsText = ''
  const needSums = apkAssets.some((a) => {
    const digestSha = normalizeSha256(a.digest)
    if (digestSha) return false
    const metaSha =
      meta && (!meta.apkName || String(meta.apkName).toLowerCase() === a.name.toLowerCase())
        ? normalizeSha256(meta.sha256)
        : ''
    return !metaSha
  })
  if (needSums && shaAsset) {
    sumsText = await readAssetTextStrict(shaAsset, fetchText, repository)
  }

  const verifiedApks = []
  for (const apk of apkAssets) {
    const digestSha = normalizeSha256(apk.digest)
    const metaSha =
      meta && (!meta.apkName || String(meta.apkName).toLowerCase() === apk.name.toLowerCase())
        ? normalizeSha256(meta.sha256)
        : ''
    const sumSha = sumsText ? parseSha256ForAsset(sumsText, apk.name) : ''
    const sha256 = digestSha || metaSha || sumSha
    if (!sha256) {
      throw new Error(`Missing verified SHA-256 for Android asset ${apk.name} in ${release.tag_name}`)
    }
    verifiedApks.push({
      assetId: String(apk.id || ''),
      name: apk.name,
      size: Number(apk.size || 0),
      downloadUrl: apk.browser_download_url,
      sha256
    })
  }

  const tag = release.tag_name.trim()
  const version =
    typeof meta?.version === 'string' && meta.version.trim()
      ? meta.version.trim()
      : tag.replace(/^v/i, '')
  const versionCode = Number.isInteger(meta?.versionCode) && meta.versionCode > 0 ? meta.versionCode : 0
  const htmlUrl = isTrustedReleaseHtmlUrl(release.html_url, repository)
    ? release.html_url
    : `https://github.com/${repository}/releases/tag/${tag}`

  return {
    tag,
    version,
    versionCode,
    name: String(release.name || '').trim() || tag,
    publishedAt: String(release.published_at || ''),
    prerelease: false,
    releaseNotes: String(release.body || ''),
    htmlUrl,
    assets: verifiedApks
  }
}

async function resolveDesktopTargetRelease(releases, target, fetchText, repository) {
  const prefix = `${target}-`
  const candidates = sortCandidatesNewestFirst(
    releases.filter(
      (r) =>
        isStableRelease(r) &&
        Array.isArray(r.assets) &&
        r.assets.some((a) => {
          if (!isUploadedAsset(a)) return false
          const key = classifyDesktopAssetKey(a.name)
          return key.startsWith(prefix) && isTrustedReleaseDownloadUrl(a.browser_download_url, repository)
        })
    )
  )

  const release = candidates[0]
  if (!release) return null

  const assets = release.assets.filter(isUploadedAsset)
  const matched = {}
  for (const asset of assets) {
    const key = classifyDesktopAssetKey(asset.name)
    if (!key.startsWith(prefix) || matched[key]) continue
    if (!isTrustedReleaseDownloadUrl(asset.browser_download_url, repository)) continue
    matched[key] = {
      assetId: String(asset.id || ''),
      name: asset.name,
      size: Number(asset.size || 0),
      downloadUrl: asset.browser_download_url,
      sha256: normalizeSha256(asset.digest)
    }
  }
  if (Object.keys(matched).length === 0) return null

  const metaAsset = assets.find((a) => a.name.toLowerCase() === 'desktop-release-meta.json')
  const shaAsset = assets.find((a) => a.name.toLowerCase() === 'sha256sums-desktop.txt')

  let deskMeta = null
  if (metaAsset) {
    const raw = await readAssetTextStrict(metaAsset, fetchText, repository)
    let parsed
    try {
      parsed = JSON.parse(raw)
    } catch {
      throw new Error(`Invalid JSON in ${metaAsset.name} for ${release.tag_name}`)
    }
    if (!parsed || typeof parsed !== 'object' || typeof parsed.version !== 'string' || !parsed.version.trim()) {
      throw new Error(`Incomplete ${metaAsset.name} for ${release.tag_name}`)
    }
    deskMeta = parsed
  }

  if (deskMeta?.assets && typeof deskMeta.assets === 'object') {
    for (const [key, item] of Object.entries(matched)) {
      if (item.sha256) continue
      const entry = deskMeta.assets[key]
      if (entry && (!entry.name || entry.name === item.name)) {
        item.sha256 = normalizeSha256(entry.sha256)
      }
    }
  }

  const missingSha = Object.values(matched).some((item) => !item.sha256)
  if (missingSha && shaAsset) {
    const sums = await readAssetTextStrict(shaAsset, fetchText, repository)
    for (const item of Object.values(matched)) {
      if (!item.sha256) {
        item.sha256 = parseSha256ForAsset(sums, item.name)
      }
    }
  }

  for (const item of Object.values(matched)) {
    if (!item.sha256) {
      throw new Error(`Missing verified SHA-256 for desktop asset ${item.name} in ${release.tag_name}`)
    }
  }

  const tag = release.tag_name.trim()
  const version =
    typeof deskMeta?.version === 'string' && deskMeta.version.trim()
      ? deskMeta.version.trim()
      : tag.replace(/^v/i, '')
  const htmlUrl = isTrustedReleaseHtmlUrl(release.html_url, repository)
    ? release.html_url
    : `https://github.com/${repository}/releases/tag/${tag}`

  return {
    tag,
    version,
    singBoxVersion: String(deskMeta?.singBoxVersion || ''),
    publishedAt: String(release.published_at || ''),
    prerelease: false,
    releaseNotes: String(release.body || ''),
    htmlUrl,
    assets: matched
  }
}

/**
 * Builds the platform-separated update feed from a GitHub Releases API payload.
 * Currently maintains Android and Windows x64 as primary targets; historical targets
 * remain ignored unless explicitly passed via `desktopTargets`.
 */
export async function buildUpdateFeed(
  releases,
  {
    fetchText,
    repository = DEFAULT_REPOSITORY,
    generatedAt = new Date().toISOString(),
    desktopTargets = ['win32-x64']
  }
) {
  if (!Array.isArray(releases)) {
    throw new Error('Expected an array of GitHub releases')
  }
  const android = await resolveAndroidRelease(releases, fetchText, repository)
  const desktop = {}
  for (const target of desktopTargets) {
    const entry = await resolveDesktopTargetRelease(releases, target, fetchText, repository)
    if (entry) desktop[target] = entry
  }
  return {
    schemaVersion: SCHEMA_VERSION,
    generatedAt,
    repository,
    android,
    desktop
  }
}

const FETCH_TIMEOUT_MS = 15_000

async function fetchWithHeaders(url, token, accept = 'application/vnd.github+json') {
  const headers = {
    'User-Agent': 'HacBox-Pages-Feed-Generator',
    Accept: accept,
    'X-GitHub-Api-Version': '2022-11-28'
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }
  const res = await fetch(url, {
    headers,
    redirect: 'follow',
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS)
  })
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`)
  }
  return res
}

async function main() {
  const outArg = process.argv[2] || 'site/updates/latest.json'
  const outPath = resolve(process.cwd(), outArg)
  const repository = process.env.GITHUB_REPOSITORY || DEFAULT_REPOSITORY
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || ''

  const apiUrl = `https://api.github.com/repos/${repository}/releases?per_page=20`
  const releasesRes = await fetchWithHeaders(apiUrl, token)
  const releases = await releasesRes.json()

  const feed = await buildUpdateFeed(releases, {
    repository,
    fetchText: async (url, meta) => {
      const accept = meta?.isApi ? 'application/octet-stream' : '*/*'
      const res = await fetchWithHeaders(url, token, accept)
      return res.text()
    }
  })

  if (!feed.android && Object.keys(feed.desktop).length === 0) {
    throw new Error('Refusing to write an empty update feed: no verified Android or Desktop release assets found')
  }

  mkdirSync(dirname(outPath), { recursive: true })
  writeFileSync(outPath, `${JSON.stringify(feed, null, 2)}\n`, 'utf8')
  console.log(
    `Generated ${outPath}: android=${feed.android?.tag || 'none'}, desktop=[${Object.entries(feed.desktop)
      .map(([k, v]) => `${k}:${v.tag}`)
      .join(', ')}]`
  )
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])
if (isMain) {
  main().catch((err) => {
    console.error(err)
    process.exit(1)
  })
}
