// Inspect a finished macOS bundle without opening the app or touching a profile.
import assert from 'node:assert/strict'
import { extractFile, listPackage } from '@electron/asar'
import { execFileSync } from 'node:child_process'
import { readFileSync, readdirSync } from 'node:fs'
import { resolve, join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const json = file => JSON.parse(readFileSync(join(root, file), 'utf8'))
const pkg = json('desktop/package.json')
const source = json('desktop/src/shared/release-source.json')
const app = resolve(process.argv[2])
const id = json('desktop/src/shared/mac-release.json')
const resources = join(app, 'Contents/Resources')
execFileSync('/usr/bin/codesign', ['--verify', '--strict', join(app, 'Contents/Helpers/BariumSwap')])
const archive = join(resources, 'app.asar')
const read = p => extractFile(archive, p).toString('utf8')
const meta = JSON.parse(read('package.json'))
const main = read('out/main/index.js')

assert.match(pkg.version, /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/)
assert.equal(meta.productName, id.productName)
assert.equal(meta.version, pkg.version)
assert.equal(meta.displayVersion, pkg.version)
assert.equal(pkg.homepage, 'https://github.com/' + source.owner + '/' + source.repo)
for (const str of [source.owner, source.repo, 'barium-release-checks', '/releases/latest', '免责声明', '同意并继续']) {
  assert(main.includes(str), 'Missing in main process: ' + str)
}
assert(!main.includes('boreal-lab-core'))
assert(!listPackage(archive).some(p => /\.(map|log)$|\/node_modules\//.test(p)))
assert.deepEqual(readdirSync(join(resources, 'bin')).sort(), [id.coreName, 'boreal-network'].sort())
for (const [key, expected] of Object.entries({
  CFBundleShortVersionString: pkg.version, CFBundleVersion: pkg.version, CFBundleIdentifier: id.appId
})) {
  assert.equal(execFileSync('/usr/bin/plutil', ['-extract', key, 'raw', '-o', '-', join(app, 'Contents/Info.plist')], { encoding: 'utf8' }).trim(), expected)
}
for (const file of ['NOTICE', 'LICENSE', 'COPYRIGHT.md', 'THIRD_PARTY_NOTICES.txt']) {
  const target = file === 'THIRD_PARTY_NOTICES.txt' ? 'licenses/' + file : file
  assert(readFileSync(join(root, file)).equals(readFileSync(join(resources, target))), file)
}
execFileSync('/usr/bin/codesign', ['--verify', '--strict', '--deep', app])
console.log(meta.productName, meta.version, pkg.homepage, 'package checks passed')
