import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildUpdateFeed,
  classifyDesktopAssetKey,
  isTrustedReleaseDownloadUrl,
  isTrustedReleaseHtmlUrl
} from './generate_update_feed.mjs'

const REPO = 'hacrubin/HacBox'
const BASE = `https://github.com/${REPO}/releases/download`
const HASH_A = 'a'.repeat(64)
const HASH_B = 'b'.repeat(64)
const HASH_C = 'c'.repeat(64)

test('trusted release URL validation rejects foreign hosts, http, userinfo and path traversal', () => {
  assert.equal(isTrustedReleaseDownloadUrl(`${BASE}/v0.2.8/HacBox-v0.2.8-arm64-v8a.apk`, REPO), true)
  assert.equal(isTrustedReleaseDownloadUrl(`http://github.com/${REPO}/releases/download/v0.2.8/a.apk`, REPO), false)
  assert.equal(isTrustedReleaseDownloadUrl('https://evil.example/hacrubin/HacBox/releases/download/v0.2.8/a.apk', REPO), false)
  assert.equal(isTrustedReleaseDownloadUrl(`https://user@github.com/${REPO}/releases/download/v0.2.8/a.apk`, REPO), false)
  assert.equal(isTrustedReleaseDownloadUrl(`https://github.com/${REPO}/releases/download/v0.2.8/../../other/a.apk`, REPO), false)
  assert.equal(isTrustedReleaseHtmlUrl(`https://github.com/${REPO}/releases/tag/v0.2.8`, REPO), true)
  assert.equal(isTrustedReleaseHtmlUrl('https://evil.example/releases', REPO), false)
})

test('Windows-only hotfix keeps latest Android APK separate and resolves checksums from metadata/sums', async () => {
  const releases = [
    {
      tag_name: 'v0.2.9.1',
      name: 'HacBox v0.2.9.1',
      body: 'Windows hotfix',
      draft: false,
      prerelease: false,
      published_at: '2026-12-18T10:00:00Z',
      html_url: `https://github.com/${REPO}/releases/tag/v0.2.9.1`,
      assets: [
        {
          id: 201,
          name: 'HacBox-v0.2.9.1-win-x64.zip',
          size: 90000000,
          browser_download_url: `${BASE}/v0.2.9.1/HacBox-v0.2.9.1-win-x64.zip`,
          digest: ''
        },
        {
          id: 202,
          name: 'desktop-release-meta.json',
          size: 512,
          browser_download_url: `${BASE}/v0.2.9.1/desktop-release-meta.json`
        }
      ]
    },
    {
      tag_name: 'v0.2.9',
      name: 'HacBox v0.2.9',
      body: 'Full release',
      draft: false,
      prerelease: false,
      published_at: '2026-12-17T10:00:00Z',
      html_url: `https://github.com/${REPO}/releases/tag/v0.2.9`,
      assets: [
        {
          id: 101,
          name: 'HacBox-v0.2.9-arm64-v8a.apk',
          size: 65000000,
          browser_download_url: `${BASE}/v0.2.9/HacBox-v0.2.9-arm64-v8a.apk`,
          digest: ''
        },
        {
          id: 102,
          name: 'release-meta.json',
          size: 400,
          browser_download_url: `${BASE}/v0.2.9/release-meta.json`
        },
        {
          id: 103,
          name: 'SHA256SUMS.txt',
          size: 100,
          browser_download_url: `${BASE}/v0.2.9/SHA256SUMS.txt`
        },
        {
          id: 104,
          name: 'HacBox-v0.2.9-win-x64.msi',
          size: 95000000,
          browser_download_url: `${BASE}/v0.2.9/HacBox-v0.2.9-win-x64.msi`,
          digest: `sha256:${HASH_C}`
        }
      ]
    }
  ]

  const remoteFiles = {
    [`${BASE}/v0.2.9.1/desktop-release-meta.json`]: JSON.stringify({
      version: '0.2.9.1',
      singBoxVersion: '1.14.6',
      assets: {
        'win32-x64-zip': { name: 'HacBox-v0.2.9.1-win-x64.zip', sha256: HASH_B }
      }
    }),
    [`${BASE}/v0.2.9/release-meta.json`]: JSON.stringify({
      version: '0.2.9',
      versionCode: 20999,
      apkName: 'HacBox-v0.2.9-arm64-v8a.apk'
    }),
    [`${BASE}/v0.2.9/SHA256SUMS.txt`]: `${HASH_A}  HacBox-v0.2.9-arm64-v8a.apk\n`
  }

  const feed = await buildUpdateFeed(releases, {
    repository: REPO,
    generatedAt: '2026-12-18T12:00:00Z',
    fetchText: async (url) => {
      if (!(url in remoteFiles)) throw new Error(`unexpected fetch ${url}`)
      return remoteFiles[url]
    }
  })

  assert.equal(feed.schemaVersion, 1)
  assert.equal(feed.android.tag, 'v0.2.9')
  assert.equal(feed.android.versionCode, 20999)
  assert.equal(feed.android.assets[0].sha256, HASH_A)
  assert.equal(feed.desktop['win32-x64'].tag, 'v0.2.9.1')
  assert.equal(feed.desktop['win32-x64'].assets['win32-x64-zip'].sha256, HASH_B)
  assert.equal(feed.desktop['darwin-arm64'], undefined)
})

test('skips prereleases and rejects missing checksums or failed advertised metadata instead of downgrading', async () => {
  // Exact extension matching must reject checksum sidecars like .zip.sha256.
  assert.equal(classifyDesktopAssetKey('HacBox-v0.2.8-win-x64.zip'), 'win32-x64-zip')
  assert.equal(classifyDesktopAssetKey('HacBox-v0.2.8-win-x64.zip.sha256'), '')
  assert.equal(classifyDesktopAssetKey('HacBox-v0.2.8-win-x64.msi.sig'), '')

  // Prerelease-only repository must not emit an update on the stable channel.
  const preOnly = await buildUpdateFeed(
    [
      {
        tag_name: 'v0.3.0-beta.1',
        draft: false,
        prerelease: true,
        assets: [
          {
            id: 1,
            name: 'HacBox-v0.3.0-beta.1-arm64-v8a.apk',
            browser_download_url: `${BASE}/v0.3.0-beta.1/HacBox-v0.3.0-beta.1-arm64-v8a.apk`,
            digest: `sha256:${HASH_A}`
          }
        ]
      },
      {
        tag_name: 'v0.3.0-rc.1',
        draft: false,
        prerelease: false,
        assets: [
          {
            id: 2,
            name: 'HacBox-v0.3.0-rc.1-win-x64.zip',
            browser_download_url: `${BASE}/v0.3.0-rc.1/HacBox-v0.3.0-rc.1-win-x64.zip`,
            digest: `sha256:${HASH_B}`
          }
        ]
      }
    ],
    { repository: REPO, fetchText: async () => '' }
  )
  assert.equal(preOnly.android, null)
  assert.equal(preOnly.desktop['win32-x64'], undefined)

  // Latest stable release with unreachable advertised release-meta.json must fail rather than emitting versionCode=0 or downgrading.
  await assert.rejects(
    buildUpdateFeed(
      [
        {
          tag_name: 'v0.2.10',
          draft: false,
          prerelease: false,
          assets: [
            {
              id: 10,
              name: 'HacBox-v0.2.10-arm64-v8a.apk',
              browser_download_url: `${BASE}/v0.2.10/HacBox-v0.2.10-arm64-v8a.apk`,
              digest: `sha256:${HASH_A}`
            },
            {
              id: 11,
              name: 'release-meta.json',
              url: `https://api.github.com/repos/${REPO}/releases/assets/11`,
              browser_download_url: `${BASE}/v0.2.10/release-meta.json`
            }
          ]
        },
        {
          tag_name: 'v0.2.8',
          draft: false,
          prerelease: false,
          assets: [
            {
              id: 12,
              name: 'HacBox-v0.2.8-arm64-v8a.apk',
              browser_download_url: `${BASE}/v0.2.8/HacBox-v0.2.8-arm64-v8a.apk`,
              digest: `sha256:${HASH_B}`
            }
          ]
        }
      ],
      {
        repository: REPO,
        fetchText: async () => {
          throw new Error('timeout')
        }
      }
    ),
    /release-meta\.json/
  )

  // Latest stable release with missing SHA-256 must fail rather than silently falling back to an older version.
  await assert.rejects(
    buildUpdateFeed(
      [
        {
          tag_name: 'v0.2.10',
          draft: false,
          prerelease: false,
          assets: [
            {
              id: 20,
              name: 'HacBox-v0.2.10-arm64-v8a.apk',
              browser_download_url: `${BASE}/v0.2.10/HacBox-v0.2.10-arm64-v8a.apk`,
              digest: ''
            }
          ]
        },
        {
          tag_name: 'v0.2.8',
          draft: false,
          prerelease: false,
          assets: [
            {
              id: 21,
              name: 'HacBox-v0.2.8-arm64-v8a.apk',
              browser_download_url: `${BASE}/v0.2.8/HacBox-v0.2.8-arm64-v8a.apk`,
              digest: `sha256:${HASH_B}`
            }
          ]
        }
      ],
      { repository: REPO, fetchText: async () => '' }
    ),
    /SHA-256/
  )

  // Asset API URL falls back to browser_download_url when the API call fails.
  const fetched = []
  const recovered = await buildUpdateFeed(
    [
      {
        tag_name: 'v0.2.8',
        draft: false,
        prerelease: false,
        assets: [
          {
            id: 30,
            name: 'HacBox-v0.2.8-arm64-v8a.apk',
            browser_download_url: `${BASE}/v0.2.8/HacBox-v0.2.8-arm64-v8a.apk`,
            digest: `sha256:${HASH_B}`
          },
          {
            id: 31,
            name: 'release-meta.json',
            url: `https://api.github.com/repos/${REPO}/releases/assets/31`,
            browser_download_url: `${BASE}/v0.2.8/release-meta.json`
          },
          {
            id: 32,
            name: 'HacBox-v0.2.8-win-x64.zip',
            browser_download_url: 'https://evil.example/HacBox-v0.2.8-win-x64.zip',
            digest: `sha256:${HASH_C}`
          }
        ]
      }
    ],
    {
      repository: REPO,
      fetchText: async (url) => {
        fetched.push(url)
        if (url.includes('api.github.com')) throw new Error('503')
        return JSON.stringify({ version: '0.2.8', versionCode: 20899 })
      }
    }
  )
  assert.equal(recovered.android.tag, 'v0.2.8')
  assert.equal(recovered.android.versionCode, 20899)
  assert.equal(recovered.desktop['win32-x64'], undefined)
  assert.equal(fetched.length, 2)
})
