// Install only into a new bundle. Never fetch assets from a running application.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DEFAULT_REF, DEFAULT_SHA256 } from '../../dashboard-pin.mjs'

const dest = join(process.argv[2], 'sb-dashboard')
const url = 'https://codeload.github.com/SagerNet/sing-box-dashboard/tar.gz/' + DEFAULT_REF
const archive = process.env.RADIUM_DASHBOARD_ARCHIVE
const input = archive ? readFileSync(archive) : execFileSync('/usr/bin/curl',
  ['-qfsSL', '--proto', '=https', '--max-time', '120', url], { maxBuffer: 12 * 1024 * 1024 })
if (createHash('sha256').update(input).digest('hex') !== DEFAULT_SHA256) {
  throw new Error('sing-box-dashboard archive checksum mismatch')
}
mkdirSync(dest)
execFileSync('/usr/bin/tar', ['-xzf', '-', '--strip-components', '1', '-C', dest,
  '--exclude', '.*', '--exclude', 'registerSW.js', '--exclude', 'workbox-*.js',
  '--exclude', 'sw.js', '--exclude', 'manifest.webmanifest'], { input })
const entry = join(dest, 'index.html')
const original = readFileSync(entry, 'utf8')
const main = original.match(/<script type="module" crossorigin src="(\.\/assets\/index-[\w-]+\.js)"><\/script>/)
if (!main || !original.includes('registerSW.js')) throw new Error('Unrecognized dashboard entry point')
const page = original
  .replace(/<script>[\s\S]*?<\/script>/, '')
  .replace(/<link rel="manifest"[^\n]*/, '')
  .replace(main[0], [
    '<meta name="referrer" content="no-referrer">',
    '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; connect-src \'self\' http://127.0.0.1:*; style-src \'self\' \'unsafe-inline\'; img-src \'self\' data: blob:; worker-src \'none\'; object-src \'none\'; base-uri \'none\'">',
    '<script type="module" src="./radium.js" data-main="' + main[1] + '"></script>'
  ].join('\n    '))
copyFileSync(new URL('./radium.js', import.meta.url), join(dest, 'radium.js'))
writeFileSync(entry, page)
