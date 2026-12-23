import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { copyFileSync, cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, chmodSync } from 'node:fs'
import { createRequire } from 'node:module'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const require = createRequire(import.meta.url)

const __dirname = dirname(fileURLToPath(import.meta.url))
const desktopDir = resolve(__dirname, '..')
const repoRoot = resolve(desktopDir, '..')
const coreDir = resolve(repoRoot, 'core-daemon')
const binOutDir = resolve(desktopDir, 'resources', 'bin')
const rulesetSrcDir = resolve(repoRoot, 'app', 'src', 'main', 'assets', 'rulesets')
const rulesetOutDir = resolve(desktopDir, 'resources', 'rulesets')
const dashboardSrcDir = resolve(repoRoot, 'app', 'src', 'main', 'assets', 'sb-dashboard')
const dashboardOutDir = resolve(desktopDir, 'resources', 'sb-dashboard')

mkdirSync(binOutDir, { recursive: true })
mkdirSync(rulesetOutDir, { recursive: true })
mkdirSync(dashboardOutDir, { recursive: true })

const targetOS = process.env.HACBOX_TARGET_OS || (process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'darwin' : 'linux')
const targetArch = process.env.HACBOX_TARGET_ARCH || (process.arch === 'arm64' ? 'arm64' : 'amd64')
const release = process.argv.includes('--mac-release')
if (release && process.env.BOREAL_PHASE11_CORE) throw new Error('Barium requires a matching native core')
if (release && targetOS !== 'darwin') throw new Error('Barium requires a macOS target')
const coreName = targetOS === 'darwin'
  ? require(release ? '../src/shared/mac-release.json' : '../src/shared/mac-lab.json').coreName
  : targetOS === 'windows' ? 'hacbox-core.exe' : 'hacbox-core'
const outFile = resolve(binOutDir, coreName)

const goModText = readFileSync(resolve(coreDir, 'go.mod'), 'utf-8')
const sbMatch = goModText.match(/github\.com\/sagernet\/sing-box\s+v([^\s]+)/)
const singBoxVersion = sbMatch ? sbMatch[1] : '1.14.6'

console.log(`[build-core] Building ${coreName} (sing-box v${singBoxVersion}) for ${targetOS}/${targetArch} -> ${outFile}`)

const env = {
  ...process.env,
  HACBOX_TARGET_OS: targetOS,
  HACBOX_TARGET_ARCH: targetArch,
  CGO_ENABLED: '0'
}
// Keep `go run ../scripts/with_clash_names.go` compiled for the host machine;
// the helper itself forwards HACBOX_TARGET_OS/ARCH to the inner `go build`.
delete env.GOOS
delete env.GOARCH

const ldflagsParts = [
  '-s',
  '-w',
  `-X github.com/sagernet/sing-box/constant.Version=${singBoxVersion}`
]

if (release) {
  if (process.platform !== 'darwin') throw new Error('Build the signed macOS helper on a Mac')
  const helper = resolve(binOutDir, 'boreal-network')
  execFileSync('go', [
    'build', '-trimpath', '-ldflags', '-s -w', '-tags', 'mac_release,mac_network_helper', '-o', helper, './cmd/boreal-network'
  ], { cwd: coreDir, env: { ...env, GOOS: targetOS, GOARCH: targetArch }, stdio: 'inherit' })
  chmodSync(helper, 0o755)
  execFileSync('/usr/bin/codesign', ['--force', '--sign', '-', '--options', 'runtime', helper])
  const digest = createHash('sha256').update(readFileSync(helper)).digest('hex')
  const binding = `-X github.com/hacrubin/hacbox/core-daemon/internal/elevate.helperSHA256=${digest}`
  ldflagsParts.push(binding)
}

execFileSync(
  'go',
  [
    'run',
    '../scripts/with_clash_names.go',
    'go',
    'build',
    '-trimpath',
    '-ldflags',
    ldflagsParts.join(' '),
    '-tags',
    'with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_openvpn,with_openconnect,with_tailscale' + (release ? ',mac_release' : ''),
    '-o',
    outFile,
    './cmd/hacbox-core'
  ],
  { cwd: coreDir, env, stdio: 'inherit' }
)

if (targetOS !== 'windows' && existsSync(outFile)) {
  chmodSync(outFile, 0o755)
}

if (targetOS === 'windows') {
  const { readDesktopMeta, stampWindowsExecutable } = require('./stamp-win-pe.cjs')
  const meta = readDesktopMeta(desktopDir)
  const iconPath = resolve(desktopDir, 'build', 'icon.ico')
  if (!existsSync(iconPath)) {
    console.warn(`[build-core] Warning: ${iconPath} missing; run npm run build:icons to embed icon in hacbox-core.exe`)
  }
  stampWindowsExecutable({
    exePath: outFile,
    iconPath: existsSync(iconPath) ? iconPath : undefined,
    version: meta.version,
    fileDescription: `${meta.productName} Core`,
    productName: meta.productName,
    companyName: meta.companyName,
    legalCopyright: meta.copyright,
    originalFilename: 'hacbox-core.exe',
    internalName: 'hacbox-core'
  })
  console.log(`[build-core] Stamped Windows PE metadata${existsSync(iconPath) ? ' & icon' : ''} -> ${outFile} (v${meta.version})`)

  const wdDir = resolve(desktopDir, 'resources', 'windivert')
  for (const f of ['WinDivert.dll', 'WinDivert64.sys', 'WinDivert-LICENSE.txt']) {
    const src = resolve(wdDir, f)
    if (!existsSync(src)) {
      throw new Error(`[build-core] Missing required WinDivert asset: ${src}`)
    }
    copyFileSync(src, resolve(binOutDir, f))
  }
  console.log(`[build-core] Synced WinDivert signed driver & DLL -> ${binOutDir}`)
}

if (existsSync(rulesetSrcDir)) {
  let count = 0
  for (const name of readdirSync(rulesetSrcDir)) {
    if (name.endsWith('.srs')) {
      copyFileSync(resolve(rulesetSrcDir, name), resolve(rulesetOutDir, name))
      count++
    }
  }
  console.log(`[build-core] Synced ${count} offline .srs rule-sets -> ${rulesetOutDir}`)
} else {
  console.warn(`[build-core] Warning: rulesets directory not found at ${rulesetSrcDir}`)
}

if (existsSync(resolve(dashboardSrcDir, 'index.html'))) {
  rmSync(dashboardOutDir, { recursive: true, force: true })
  mkdirSync(dashboardOutDir, { recursive: true })
  cpSync(dashboardSrcDir, dashboardOutDir, { recursive: true })
  console.log(`[build-core] Synced bundled sing-box dashboard -> ${dashboardOutDir}`)
} else if (!existsSync(resolve(dashboardOutDir, 'index.html'))) {
  console.warn(`[build-core] Notice: bundled sing-box dashboard not found (run: node ../scripts/fetch_singbox_dashboard.mjs)`)
}
