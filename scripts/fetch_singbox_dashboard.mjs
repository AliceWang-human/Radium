#!/usr/bin/env node
/**
 * Fetches the official SagerNet/sing-box-dashboard gh-pages build for offline bundling
 * into Android assets (app/src/main/assets/sb-dashboard) and/or Desktop resources
 * (desktop/resources/sb-dashboard).
 *
 * Mirrors Throne's offline dashboard pipeline:
 *  - Strips dotfiles (.nojekyll, .etag) so sing-box treats the unpacked directory as
 *    user-provided and never attempts background GitHub downloads at runtime.
 *  - Verifies Android aapt constraints (index.html present, no _* directories).
 *  - Lowers CSS Media Queries Level 4 range syntax (e.g. width<=720px -> max-width:720px)
 *    so older Android System WebViews (< Chromium 104) keep responsive layouts.
 *  - Optionally subsets noto-color-emoji-*.woff2 to flag glyphs via pyftsubset when
 *    --subset-fonts is passed and fonttools is installed.
 */
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, extname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = dirname(fileURLToPath(import.meta.url))
const repoRoot = resolve(__dirname, '..')
// Pin upstream SagerNet/sing-box-dashboard gh-pages to a reviewed immutable commit SHA
// for reproducible CI/release builds. Override explicitly via --ref when intentionally bumping.
const DEFAULT_SHA256 = 'b50036e014f84e590146e1e85187952e13c98d6007329bf9dfb26078be32d58c'
const DEFAULT_REF = 'bec64e5eed3044d9e651babe8314c72b160f73b9'
const ALLOWED_DESTS = [
  resolve(repoRoot, 'app', 'src', 'main', 'assets', 'sb-dashboard'),
  resolve(repoRoot, 'desktop', 'resources', 'sb-dashboard')
]
const FLAG_UNICODES =
  'U+1F1E6-1F1FF,U+1F3F3,U+1F3F4,U+1F3C1,U+1F6A9,U+1F38C,U+E0020-E007F,U+200D,U+FE0F,U+2620,U+26A7,U+1F308'

function normalizePathKey(p) {
  const abs = resolve(p)
  return process.platform === 'win32' ? abs.toLowerCase() : abs
}

function assertAllowedDest(destPath) {
  const key = normalizePathKey(destPath)
  const allowed = ALLOWED_DESTS.some((entry) => normalizePathKey(entry) === key)
  if (!allowed) {
    throw new Error(
      `Refusing unsafe --dest outside allowed dashboard targets: ${destPath}\nAllowed:\n  - ${ALLOWED_DESTS.join('\n  - ')}`
    )
  }
  return resolve(destPath)
}

function tarballUrlForRef(ref) {
  if (!/^[a-zA-Z0-9._/-]{4,128}$/.test(ref) || ref.includes('..')) {
    throw new Error(`Invalid --ref value: ${ref}`)
  }
  return `https://codeload.github.com/SagerNet/sing-box-dashboard/tar.gz/${ref}`
}

const EPSILON = {
  px: 0.02,
  em: 0.001,
  rem: 0.001,
  dppx: 0.001,
  x: 0.001,
  dpi: 0.01,
  dpcm: 0.01
}
const FLIP = { '<': '>', '<=': '>=', '>': '<', '>=': '<=', '=': '=' }

const NUM = '[+-]?(?:\\d+\\.?\\d*|\\.\\d+)(?:[a-zA-Z%]+)?'
const VALUE = `(?:\\d+\\s*/\\s*\\d+|${NUM})`
const FEATURE = '[a-zA-Z][a-zA-Z-]*'
const ONE_SIDED = new RegExp(`^\\s*(${FEATURE})\\s*(<=|>=|<|>|=)\\s*(${VALUE})\\s*$`)
const REVERSED = new RegExp(`^\\s*(${VALUE})\\s*(<=|>=|<|>|=)\\s*(${FEATURE})\\s*$`)
const TWO_SIDED = new RegExp(`^\\s*(${VALUE})\\s*(<=|<|>=|>)\\s*(${FEATURE})\\s*(<=|<|>=|>)\\s*(${VALUE})\\s*$`)

function shiftBound(value, op) {
  if (op === '<=' || op === '>=') return value
  const m = value.trim().match(/^([+-]?(?:\d+\.?\d*|\.\d+))([a-zA-Z%]*)$/)
  if (!m || !(m[2].toLowerCase() in EPSILON)) {
    throw new Error(`Unsupported strict media bound: ${op} ${value}`)
  }
  const num = Number.parseFloat(m[1])
  const unit = m[2]
  const delta = EPSILON[unit.toLowerCase()]
  const shifted = op === '<' ? num - delta : num + delta
  return `${shifted.toFixed(4).replace(/\.?0+$/, '')}${unit}`
}

function toLevel3Bound(feature, op, value) {
  const trimmed = value.trim()
  if (op === '=') return `(${feature}:${trimmed})`
  const prefix = op === '<' || op === '<=' ? 'max' : 'min'
  return `(${prefix}-${feature}:${shiftBound(trimmed, op)})`
}

function lowerRangeGroup(content) {
  const two = content.match(TWO_SIDED)
  if (two) {
    const [, low, op1, feature, op2, high] = two
    if ((op1[0] === '<') !== (op2[0] === '<')) {
      throw new Error(`Mixed range directions in (${content})`)
    }
    return `${toLevel3Bound(feature, FLIP[op1], low)} and ${toLevel3Bound(feature, op2, high)}`
  }
  const one = content.match(ONE_SIDED)
  if (one) return toLevel3Bound(one[1], one[2], one[3])
  const rev = content.match(REVERSED)
  if (rev) return toLevel3Bound(rev[3], FLIP[rev[2]], rev[1])
  throw new Error(`Unsupported @media range group: (${content})`)
}

function topLevelGroups(text) {
  const spans = []
  let depth = 0
  let start = 0
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '(') {
      if (depth === 0) start = i
      depth++
    } else if (text[i] === ')' && depth > 0) {
      depth--
      if (depth === 0) spans.push([start, i + 1])
    }
  }
  return spans
}

function lowerMediaPrelude(prelude) {
  const groups = topLevelGroups(prelude)
  let changed = false
  let last = 0
  const parts = []
  for (const [start, end] of groups) {
    const inner = prelude.slice(start + 1, end - 1)
    if (!/[<>=]/.test(inner)) continue
    if (inner.includes('(')) {
      throw new Error(`Nested parentheses inside @media range: @media${prelude}`)
    }
    parts.push(prelude.slice(last, start), lowerRangeGroup(inner))
    last = end
    changed = true
  }
  if (!changed) return { text: prelude, count: 0 }
  parts.push(prelude.slice(last))
  return { text: parts.join(''), count: 1 }
}

function lowerMediaRangesInDir(rootDir) {
  let loweredTotal = 0
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isDirectory()) {
        walk(full)
        continue
      }
      const ext = extname(entry.name).toLowerCase()
      if (!['.css', '.html', '.htm'].includes(ext)) continue
      const orig = readFileSync(full, 'utf8')
      let count = 0
      const updated = orig.replace(/@media([^{};]*)\{/g, (_full, prelude) => {
        const res = lowerMediaPrelude(prelude)
        count += res.count
        return `@media${res.text}{`
      })
      if (count > 0) {
        writeFileSync(full, updated, 'utf8')
        loweredTotal += count
      }
    }
  }
  walk(rootDir)
  return loweredTotal
}

function sanitizeDashboardDir(rootDir) {
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.name.startsWith('.')) {
        rmSync(full, { recursive: true, force: true })
        continue
      }
      if (entry.isDirectory()) {
        if (entry.name.startsWith('_')) {
          throw new Error(`Dashboard contains underscore directory unsupported by Android aapt: ${full}`)
        }
        walk(full)
      }
    }
  }
  walk(rootDir)
  const indexPath = join(rootDir, 'index.html')
  if (!existsSync(indexPath) || statSync(indexPath).size === 0) {
    throw new Error(`Fetched sing-box dashboard is missing index.html in ${rootDir}`)
  }
}

function subsetEmojiFonts(rootDir) {
  const assetsDir = join(rootDir, 'assets')
  if (!existsSync(assetsDir)) return
  const fonts = readdirSync(assetsDir).filter((f) => /^noto-color-emoji-.*\.woff2$/i.test(f))
  for (const font of fonts) {
    const full = join(assetsDir, font)
    const out = `${full}.flags`
    let done = false
    for (const [cmd, args] of [
      ['pyftsubset', [full, `--output-file=${out}`, '--flavor=woff2', '--layout-features=*', `--unicodes=${FLAG_UNICODES}`]],
      [
        'pipx',
        [
          'run',
          '--spec',
          'fonttools[woff,lxml]==4.68.0',
          'pyftsubset',
          full,
          `--output-file=${out}`,
          '--flavor=woff2',
          '--layout-features=*',
          `--unicodes=${FLAG_UNICODES}`
        ]
      ]
    ]) {
      try {
        execFileSync(cmd, args, { stdio: 'inherit' })
        rmSync(full, { force: true })
        cpSync(out, full)
        rmSync(out, { force: true })
        done = true
        break
      } catch {
        rmSync(out, { force: true })
      }
    }
    if (!done) {
      console.warn(`[fetch-dashboard] pyftsubset unavailable; keeping full ${font}`)
    }
  }
}

async function downloadTarball(url, destFile) {
  let lastErr
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const res = await fetch(url, {
        headers: { 'User-Agent': 'Barium-Build/1.0' },
        redirect: 'follow'
      })
      if (!res.ok) throw new Error(`HTTP ${res.status} ${res.statusText}`)
      const buf = Buffer.from(await res.arrayBuffer())
      writeFileSync(destFile, buf)
      return buf.length
    } catch (err) {
      lastErr = err
      if (attempt < 3) await new Promise((r) => setTimeout(r, attempt * 1500))
    }
  }
  throw lastErr
}

async function main() {
  const args = process.argv.slice(2)
  const dests = []
  let ref = DEFAULT_REF
  let subsetFonts = false
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--dest') {
      if (!args[i + 1] || args[i + 1].startsWith('--')) {
        throw new Error('--dest requires a target directory path')
      }
      dests.push(assertAllowedDest(resolve(process.cwd(), args[++i])))
    } else if (args[i] === '--ref') {
      if (!args[i + 1] || args[i + 1].startsWith('--')) {
        throw new Error('--ref requires a commit SHA or ref name')
      }
      ref = args[++i]
    } else if (args[i] === '--subset-fonts') {
      subsetFonts = true
    } else {
      throw new Error(`Unknown argument: ${args[i]}`)
    }
  }
  if (dests.length === 0) {
    dests.push(...ALLOWED_DESTS)
  }

  const tarballUrl = tarballUrlForRef(ref)
  const work = mkdtempSync(join(tmpdir(), 'hacbox-sbdash-'))
  try {
    const tgz = join(work, 'dashboard.tar.gz')
    const stage = join(work, 'stage')
    mkdirSync(stage, { recursive: true })
    console.log(`[fetch-dashboard] Downloading ${tarballUrl} ...`)
    const bytes = await downloadTarball(tarballUrl, tgz)
    // Authenticate the pinned build before extraction or replacement of existing files.
    if (ref === DEFAULT_REF && createHash('sha256').update(readFileSync(tgz)).digest('hex') !== DEFAULT_SHA256) {
      throw new Error('Dashboard checksum mismatch')
    }
    console.log(`[fetch-dashboard] Downloaded ${(bytes / 1024 / 1024).toFixed(2)} MiB, extracting...`)
    execFileSync('tar', ['-xzf', 'dashboard.tar.gz', '--strip-components=1', '-C', 'stage'], {
      cwd: work,
      stdio: 'inherit'
    })
    sanitizeDashboardDir(stage)
    const lowered = lowerMediaRangesInDir(stage)
    console.log(`[fetch-dashboard] Lowered ${lowered} @media range queries for legacy WebView compatibility`)
    if (subsetFonts) {
      subsetEmojiFonts(stage)
    }
    for (const dest of dests) {
      rmSync(dest, { recursive: true, force: true })
      mkdirSync(dest, { recursive: true })
      cpSync(stage, dest, { recursive: true })
      console.log(`[fetch-dashboard] Installed -> ${dest}`)
    }
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}

main().catch((err) => {
  console.error('[fetch-dashboard] Failed:', err)
  process.exit(1)
})
