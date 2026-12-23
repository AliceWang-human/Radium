import { session } from 'electron'
import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import { open } from 'node:fs/promises'
import type { ReleaseAssetInfo } from '../shared/types'

const maxPackageBytes = 512 * 1024 * 1024

// Match the exact name produced by mac-release-config.cjs. Metadata, URLs and
// digests come exclusively from the configured repository's releases/latest.
export function macInstaller(repo: string, tag: string, assets: unknown): ReleaseAssetInfo | null {
  if (process.arch !== 'arm64' || !Array.isArray(assets)) return null
  const name = 'Barium-' + tag + '-macos-arm64.dmg'
  const matches = assets.filter(asset => asset?.name === name)
  if (matches.length !== 1) return null
  const asset = matches[0]
  const downloadUrl = 'https://github.com/' + repo + '/releases/download/' + tag + '/' + name
  if (asset.state !== 'uploaded' || asset.browser_download_url !== downloadUrl ||
      !Number.isSafeInteger(asset.id) || asset.id <= 0 ||
      !Number.isSafeInteger(asset.size) || asset.size <= 0 || asset.size > maxPackageBytes ||
      typeof asset.digest !== 'string' || !/^sha256:[a-fA-F0-9]{64}$/.test(asset.digest)) return null
  return { name, downloadUrl, size: asset.size, assetId: String(asset.id), sha256: asset.digest.slice(7).toLowerCase() }
}

function githubAsset(url: string): boolean {
  try {
    const target = new URL(url)
    return target.protocol === 'https:' && !target.port && !target.username && !target.password && !target.hash &&
      (target.hostname === 'release-assets.githubusercontent.com' || target.hostname === 'objects.githubusercontent.com') &&
      target.pathname.startsWith('/github-production-release-asset/')
  } catch {
    return false
  }
}

export class InvalidPackage extends Error {}

export async function downloadInstaller(
  file: string,
  asset: ReleaseAssetInfo,
  controller: AbortController,
  progress: (bytes: number, speed: number) => void
): Promise<void> {
  const { signal } = controller
  signal.throwIfAborted()
  // Only the main process uses this in-memory session. Gate each redirect
  // before it is sent, including intermediate hops; never change proxy settings.
  const client = session.fromPartition('barium-release-packages', { cache: false })
  let requests = 0
  client.webRequest.onBeforeRequest(({ method, url }, respond) => {
    const allowed = requests === 0 ? url === asset.downloadUrl : githubAsset(url)
    respond({ cancel: signal.aborted || method !== 'GET' || !allowed || ++requests > 4 })
  })
  const timeout = () => controller.abort()
  const deadline = setTimeout(timeout, 20 * 60_000)
  let idle = setTimeout(timeout, 45_000)
  try {
    // Bound the wait for headers even if the network process is slow to
    // acknowledge an abort. A late response must never open a staging file.
    const aborted = new Promise<never>((_, reject) => {
      signal.addEventListener('abort', () => reject(signal.reason), { once: true })
    })
    const request = client.fetch(asset.downloadUrl, {
      method: 'GET', credentials: 'omit', cache: 'no-store', redirect: 'follow', signal,
      headers: { Accept: 'application/octet-stream', 'User-Agent': 'Barium' }
    })
    const response = await Promise.race([request, aborted])
    const length = response.headers.get('content-length')
    if (signal.aborted || response.status !== 200 || !response.body ||
        (response.url && response.url !== asset.downloadUrl && !githubAsset(response.url)) ||
        (length !== null && Number(length) !== asset.size)) {
      void response.body?.cancel().catch(() => undefined)
      throw new Error('download unavailable')
    }
    const reader = response.body.getReader()
    const cancel = () => void reader.cancel().catch(() => undefined)
    signal.addEventListener('abort', cancel, { once: true })
    try {
      const handle = await open(file, 'wx', 0o600)
      try {
        let bytes = 0, previous = 0, sample = Date.now()
        const hash = createHash('sha256')
        for (;;) {
          signal.throwIfAborted()
          const { done, value } = await reader.read()
          signal.throwIfAborted()
          if (done) break
          if ((bytes += value.byteLength) > asset.size) throw new InvalidPackage()
          if (value.byteLength) {
            clearTimeout(idle)
            idle = setTimeout(timeout, 45_000)
          }
          await handle.writeFile(value)
          hash.update(value)
          const now = Date.now()
          if (now - sample >= 250) {
            progress(bytes, Math.round((bytes - previous) * 1000 / (now - sample)))
            sample = now
            previous = bytes
          }
        }
        if (bytes !== asset.size || hash.digest('hex') !== asset.sha256) throw new InvalidPackage()
      } finally {
        await handle.close()
      }
    } finally {
      signal.removeEventListener('abort', cancel)
      cancel()
      reader.releaseLock()
    }
  } finally {
    clearTimeout(deadline)
    clearTimeout(idle)
  }
}

// Check the bytes on disk again immediately before handing the DMG to the
// installer. Never follow symlinks, read a FIFO, or trust a ready-state flag.
export async function verifyInstaller(file: string, asset: ReleaseAssetInfo, signal: AbortSignal): Promise<void> {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const stat = await handle.stat()
    if (!stat.isFile() || stat.nlink !== 1 || stat.size !== asset.size || (stat.mode & 0o077) !== 0) {
      throw new InvalidPackage()
    }
    const hash = createHash('sha256')
    const chunk = Buffer.alloc(128 * 1024)
    for (let offset = 0; offset < asset.size;) {
      signal.throwIfAborted()
      const { bytesRead } = await handle.read(chunk, 0, Math.min(chunk.length, asset.size - offset), offset)
      if (!bytesRead) throw new InvalidPackage()
      hash.update(chunk.subarray(0, bytesRead))
      offset += bytesRead
    }
    if (hash.digest('hex') !== asset.sha256 || (await handle.stat()).size !== asset.size) throw new InvalidPackage()
  } finally {
    await handle.close()
  }
}
