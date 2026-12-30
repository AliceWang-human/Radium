// Run after npm ci and the macOS release build. This reads Go build metadata
// and cached sources locally. Neither executable is launched.
//   node scripts/third_party.mjs [--bin-dir desktop/resources/bin] [--check]
import { execFileSync } from 'node:child_process'
import { readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DEFAULT_REF } from './dashboard-pin.mjs'
import { parseArgs } from 'node:util'

const root = fileURLToPath(new URL('../', import.meta.url))
const desktop = join(root, 'desktop')
const output = join(root, 'THIRD_PARTY_NOTICES.txt')
const { values } = parseArgs({ options: { 'bin-dir': { type: 'string' }, check: { type: 'boolean' } } })
const bin = resolve(values['bin-dir'] ?? join(desktop, 'resources/bin'))
const read = path => readFileSync(path, 'utf8')
const json = path => JSON.parse(read(path))
const documents = new Map()
const components = new Map()
const visited = new Set()

// Keep the original text, including copyright lines and additional terms.
// One document can apply to many modules or package subdirectories.
function add(component, base, file) {
  const text = read(file)
  const name = relative(base, file).split(sep).join('/')
  if (!text.trim() || /[\0\uFFFD]/.test(text)) throw new Error(`Invalid text in ${component} / ${name}`)
  if (!documents.has(text)) documents.set(text, [])
  documents.get(text).push(`${component} / ${name}`)
  if (!components.has(component)) components.set(component, new Set())
  components.get(component).add(text)
}

function collect(component, base, dir = base) {
  if (dir !== base && !dir.startsWith(base + sep)) throw new Error(`Unexpected directory for ${component}`)
  // Some packages ship a separate license for bundled code below the module root.
  for (; !visited.has(dir); dir = dirname(dir)) {
    visited.add(dir)
    for (const item of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, item.name)
      if (item.isFile() && /^(?:licen[cs]es?|copying|copyright|notices?|patents|authors)(?:[-_.][\w.-]+)?(?:\.(?:txt|md|rst))?$/i.test(item.name)) {
        add(component, base, path)
      } else if (item.isDirectory() && item.name === 'LICENSES') {
        for (const doc of readdirSync(path, { withFileTypes: true })) {
          if (doc.isFile() && doc.name.endsWith('.txt')) add(component, base, join(path, doc.name))
        }
      }
    }
    if (dir === base) break
  }
}

// The renderer bundles its dependencies even though package.json lists them
// as development dependencies. Include Tailwind's CSS and Vite's preload code.
const lock = json(join(desktop, 'package-lock.json')).packages
for (const name of ['jsqr', 'react', 'react-dom', 'scheduler', 'tailwindcss', 'vite', 'zod', 'zustand']) {
  const key = `node_modules/${name}`
  const base = join(desktop, key)
  const pkg = json(join(base, 'package.json'))
  if (pkg.name !== name || pkg.version !== lock[key]?.version) throw new Error(`Check npm install for ${name}`)
  const component = `${name} ${pkg.version}`
  collect(component, base)
  if (!components.has(component)) throw new Error(`No notice for ${component}`)
}

function go(args, env = {}) {
  return execFileSync('go', args, {
    cwd: join(root, 'core-daemon'), encoding: 'utf8', maxBuffer: 8 * 1024 * 1024,
    env: {
      ...process.env, ...env, GOENV: 'off', GOWORK: 'off', GOFLAGS: '', GOTOOLCHAIN: 'local',
      GOPROXY: 'off', GONOPROXY: 'none', GOSUMDB: 'off', GOVCS: '*:off', GOTELEMETRY: 'off'
    }
  }).trimEnd()
}

const goroot = go(['env', 'GOROOT'])
const version = go(['env', 'GOVERSION'])
const { coreName } = json(join(desktop, 'src/shared/mac-release.json'))
const local = 'github.com/hacrubin/hacbox'
const adapters = new Map([
  ['github.com/metacubex/restls-client-go', '../restls-client-go'],
  ['github.com/sagernet/sing-box', '../sing-box'],
  ['github.com/sagernet/sing-tun', '../sing-tun'],
  ['github.com/sagernet/sing-quic', '../sing-quic']
])
const goModules = new Set()
collect(version, goroot)
for (const [file, cmd] of [[coreName, 'hacbox-core'], ['boreal-network', 'boreal-network']]) {
  const build = JSON.parse(go(['version', '-m', '-json', join(bin, file)]))
  const cfg = Object.fromEntries(build.Settings.map(s => [s.Key, s.Value]))
  const tags = cfg['-tags']
  if (build.GoVersion !== version || build.Path !== `${local}/core-daemon/cmd/${cmd}` ||
      cfg.GOOS !== 'darwin' || cfg.CGO_ENABLED !== '0' || !tags?.split(',').includes('mac_release')) {
    throw new Error(`Expected ${file} from a macOS release build using ${version}`)
  }
  const deps = new Map()
  for (const dep of build.Deps) {
    if (dep.Path === `${local}/core-shared`) continue // Covered by LICENSE and NOTICE.
    // The release core must include all reviewed build-time adapters.
    if (dep.Replace && (!adapters.has(dep.Path) || dep.Replace.Path !== adapters.get(dep.Path))) {
      throw new Error(`Review module replacement for ${dep.Path}`)
    }
    if (file === coreName && adapters.has(dep.Path) && !dep.Replace) {
      throw new Error(`Missing macOS build adapter for ${dep.Path}`)
    }
    deps.set(dep.Path, dep.Version)
    goModules.add(`${dep.Path} ${dep.Version}`)
  }
  if (file === coreName) {
    for (const module of adapters.keys()) {
      if (!deps.has(module)) throw new Error(`Missing reviewed module in ${file}: ${module}`)
    }
  }

  // The binaries select modules and versions. The package lists locate their
  // source trees, including any vendored subpackages of the Go runtime.
  const format = '{{.Dir}}\t{{if .Standard}}go{{else if .Module}}{{.Module.Path}}\t{{.Module.Version}}\t{{.Module.Dir}}{{end}}'
  const paths = go(['list', '-mod=readonly', '-deps', '-tags', tags, '-f', format, `./cmd/${cmd}`],
    { GOOS: cfg.GOOS, GOARCH: cfg.GOARCH, CGO_ENABLED: cfg.CGO_ENABLED })
  for (const row of paths.split('\n')) {
    const [dir, name, ver, base] = row.split('\t')
    if (name === 'go') collect(version, goroot, dir)
    else if (deps.has(name)) {
      if (deps.get(name) !== ver) throw new Error(`Rebuild ${file} for ${name} ${ver}`)
      collect(`${name} ${ver}`, base, dir)
    }
  }
}
for (const component of [version, ...goModules]) {
  if (!components.has(component)) throw new Error(`No notice for ${component}`)
}

const metadata = JSON.parse(execFileSync('cargo', ['metadata', '--locked', '--offline',
  '--features', 'updater', '--filter-platform', 'aarch64-apple-darwin', '--format-version', '1'],
  {cwd: join(root, 'rust-desktop'), encoding: 'utf8', maxBuffer: 32 * 1024 * 1024}))
const missing = []
for (const p of metadata.packages) {
  if (!p.source && p.id === metadata.resolve.root) continue
  const component = 'Rust ' + p.name + ' ' + p.version + ' (' + (p.license ?? 'see text') + ')'
  const base = dirname(p.manifest_path)
  collect(component, base)
  // Some crates omit the workspace's license from the published package.
  const fallback = p.name === 'alloc-stdlib' && p.version === '0.2.4' ? 'alloc'
    : p.name === 'selectors' && p.version === '0.36.1' ? 'mpl'
    : p.repository === 'https://github.com/madsmtm/objc2' && p.license.includes('MIT') ? 'objc'
    : p.repository === 'https://github.com/open-i18n/rust-unic/' && p.version === '0.9.0' ? 'unic' : ''
  if (fallback && !components.has(component)) add(component, root, join(root, 'licenses/rust', fallback))
  if (!components.has(component)) missing.push(component)
}
if (missing.length) throw new Error(missing.join('; '))

// Stable ordering across machines and installations. Only module-relative
// paths are included in the published copy.
const entries = [...documents].map(([text, names]) => ({ text, label: names.sort().join('\n') }))
  .sort((a, b) => a.label < b.label ? -1 : a.label > b.label ? 1 : 0)
const numbers = new Map(entries.map(({ text }, i) => [text, i + 1]))
const index = [...components.keys()].sort().map(name => {
  const ids = [...components.get(name)].map(text => numbers.get(text)).sort((a, b) => a - b)
  return `${name}  [${ids.join(', ')}]`
})
const result = [
  'Radium for macOS — Third-party notices',
  'See LICENSE and NOTICE for Barium and its HacBox base. The bundled sing-box\n' +
  'includes changes to the Clash API, macOS process lookup, URL tests, rule set\n' +
  'decoding and TCP stream lifecycle. The bundled sing-tun has a Darwin dispatcher\n' +
  'cleanup fix, and sing-quic preserves Hysteria2 replies after TCP half-close.\n' +
  'The macOS restls-client-go adapter removes debug reads of shared counters.\n' +
  'Rust entries include target-specific build dependencies. See icon-source.md for the artwork.',
  'sing-box-dashboard — https://github.com/SagerNet/sing-box-dashboard/tree/' + DEFAULT_REF + '\n' +
  'Radium adapts the entry page for temporary local sign-in and disables the service worker.\n' +
  'See sing-box-dashboard.txt and sb-dashboard/licenses/NotoColorEmoji-OFL.txt.',
  'Prebuilt rule sets inherited from Barium v1.0.8 (app/src/main/assets/rulesets).\n' +
  'Update projects: https://github.com/SagerNet/sing-geoip and https://github.com/SagerNet/sing-geosite',
  'Components and document numbers\n\n' + index.join('\n'),
  ...entries.map(({ text, label }, i) => `${'='.repeat(72)}\n[${i + 1}]\n${label}\n\n${text}`)
].join('\n\n')
const content = result.endsWith('\n') ? result : result + '\n'
if (values.check) {
  if (read(output) !== content) throw new Error('THIRD_PARTY_NOTICES.txt does not match this build')
} else {
  writeFileSync(output, content)
}
console.log(`THIRD_PARTY_NOTICES.txt — ${components.size} components, ${entries.length} distinct documents`)
