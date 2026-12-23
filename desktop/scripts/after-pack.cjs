const { execFileSync } = require('node:child_process')
const { createHash } = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')

// Only the originally signed phase 11 release can use the standalone updater.
const phase11CoreSHA = 'afdd13f3e8a1dfa805d8a98f8df4a158f33e8b2490437ee61b04612db0c42a41'
const phase11CoreCDHash = '483d66f36efec989771093b914afbf18f9d1d3a3'
const phase11HelperSHA = 'cec12c9caed56431759731467ca5594af3acc1d81e1a205d6a2811f33c3afe5f'

function verifyPhase11Core(file) {
  if (!path.isAbsolute(file)) throw new Error('BOREAL_PHASE11_CORE requires an absolute path')
  const stat = fs.lstatSync(file)
  if (!stat.isFile() || stat.size !== 66989504) throw new Error('Expected the original phase 11 core')
  const bytes = fs.readFileSync(file)
  if (createHash('sha256').update(bytes).digest('hex') !== phase11CoreSHA || !bytes.includes(phase11HelperSHA)) {
    throw new Error('Wrong phase 11 core or embedded helper hash')
  }
  execFileSync('/usr/bin/codesign', ['--verify', '--strict', file])
}

function isMachO(filePath) {
  let fd
  try {
    fd = fs.openSync(filePath, 'r')
    const buf = Buffer.alloc(8)
    const n = fs.readSync(fd, buf, 0, 8, 0)
    if (n < 4) return false
    const magic = buf.readUInt32BE(0)
    if (
      magic === 0xfeedface ||
      magic === 0xcefaedfe ||
      magic === 0xfeedfacf ||
      magic === 0xcffaedfe ||
      magic === 0xcafebabf ||
      magic === 0xbfbafeca
    ) {
      return true
    }
    if (magic === 0xcafebabe || magic === 0xbebafeca) {
      // Distinguish Universal/Fat Mach-O from Java .class files via nfat_arch.
      if (n < 8) return false
      const nfat = magic === 0xcafebabe ? buf.readUInt32BE(4) : buf.readUInt32LE(4)
      return nfat >= 1 && nfat <= 20
    }
    return false
  } catch {
    return false
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd) } catch {}
    }
  }
}

function readBundleExecutable(plistPath, fallbackName) {
  try {
    const xml = fs.readFileSync(plistPath, 'utf8')
    const m = xml.match(/<key>\s*CFBundleExecutable\s*<\/key>\s*<string>\s*([^<]+?)\s*<\/string>/)
    if (m && m[1]) return m[1]
  } catch {}
  return fallbackName
}

// Collect nested Mach-O binaries and sub-bundles in post-order (inside-out) so
// codesign seals every subcomponent before signing its enclosing bundle.
function collectAdHocSignTargets(bundlePath) {
  const targets = []
  const isFramework = bundlePath.endsWith('.framework')
  const fallbackName = path.basename(bundlePath, path.extname(bundlePath))
  const mainExecutables = new Set()

  if (isFramework) {
    const versionsDir = path.join(bundlePath, 'Versions')
    if (fs.existsSync(versionsDir)) {
      for (const ver of fs.readdirSync(versionsDir)) {
        const verDir = path.join(versionsDir, ver)
        const vst = fs.lstatSync(verDir)
        if (vst.isSymbolicLink() || !vst.isDirectory()) continue
        const exeName = readBundleExecutable(path.join(verDir, 'Resources', 'Info.plist'), fallbackName)
        mainExecutables.add(path.join(verDir, exeName))
      }
    } else {
      const exeName = readBundleExecutable(path.join(bundlePath, 'Resources', 'Info.plist'), fallbackName)
      mainExecutables.add(path.join(bundlePath, exeName))
    }
  } else {
    const exeName = readBundleExecutable(path.join(bundlePath, 'Contents', 'Info.plist'), fallbackName)
    mainExecutables.add(path.join(bundlePath, 'Contents', 'MacOS', exeName))
  }

  function walk(dir) {
    for (const name of fs.readdirSync(dir).sort()) {
      const full = path.join(dir, name)
      const st = fs.lstatSync(full)
      if (st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        if (name.endsWith('.framework') || name.endsWith('.app') || name.endsWith('.xpc')) {
          targets.push(...collectAdHocSignTargets(full))
        } else if (name !== '_CodeSignature') {
          walk(full)
        }
      } else if (st.isFile() && !mainExecutables.has(full) && isMachO(full)) {
        targets.push(full)
      }
    }
  }

  walk(bundlePath)
  targets.push(bundlePath)
  return targets
}

/**
 * electron-builder afterPack hook:
 * Stamps Windows PE VersionInfo and multi-DPI app icon onto both HacBox.exe
 * and resources/bin/hacbox-core.exe using pure-JS `resedit`.
 *
 * Keeping FileDescription = "HacBox" ensures Windows Task Manager displays
 * "HacBox (N)" instead of "Electron (N)" or a long npm package description,
 * and ensures Windows Explorer & Startup Apps show the HacBox icon and publisher.
 */
module.exports = async function afterPack(context) {
  if (context.electronPlatformName === 'darwin') {
    const builds = [require('../src/shared/mac-lab.json'), require('../src/shared/mac-release.json')]
    const { productFilename, id } = context.packager.appInfo
    const build = builds.find(b => productFilename === b.productName && id === b.appId)
    if (!build) throw new Error('Mismatched macOS product name and bundle identifier')
    const bundle = path.join(context.appOutDir, productFilename + '.app')
    // A missing extraResources input only warns in electron-builder. Public
    // packages must contain the same notices as the corresponding sources.
    const resources = path.join(bundle, 'Contents', 'Resources')
    const repo = path.resolve(__dirname, '../..')
    for (const [src, dest = src] of [
      ['NOTICE'], ['LICENSE'], ['COPYRIGHT.md'],
      ['THIRD_PARTY_NOTICES.txt', 'licenses/THIRD_PARTY_NOTICES.txt'],
      ['licenses/sing-box-dashboard.txt'],
      ['app/src/main/assets/licenses/ss-plugins.txt', 'licenses/ss-plugins.txt']
    ]) {
      const content = fs.readFileSync(path.join(repo, src))
      if (!content.length || !content.equals(fs.readFileSync(path.join(resources, dest)))) {
        throw new Error('Invalid distribution notice: ' + dest)
      }
    }
    for (const file of ['LICENSES.chromium.html', 'LICENSE.electron.txt']) {
      const dest = path.join(resources, file)
      if (!fs.existsSync(dest)) {
        const src = file === 'LICENSE.electron.txt' ? 'LICENSE' : file
        fs.copyFileSync(path.join(repo, 'desktop/node_modules/electron/dist', src), dest)
      }
      if (!fs.statSync(dest).size) throw new Error('Missing runtime notice: ' + file)
    }
    for (const file of ['index.html', 'licenses/NotoColorEmoji-OFL.txt']) {
      if (!fs.statSync(path.join(resources, 'sb-dashboard', file)).size) throw new Error('Incomplete dashboard')
    }
    const bin = path.join(resources, 'bin')
    const entries = fs.readdirSync(bin)
    const core = path.join(bin, build.coreName)
    const helper = path.join(bin, 'boreal-network')
    const setup = path.join(bin, 'boreal-network-setup')
    const phase11 = build.edition === 'release' && Boolean(process.env.BOREAL_PHASE11_CORE)
    const expected = build.edition === 'release' ? [build.coreName, 'boreal-network'] : [build.coreName]
    if (phase11) expected.push('boreal-network-setup')
    if (entries.length !== expected.length || !expected.every(name => entries.includes(name) && fs.lstatSync(path.join(bin, name)).isFile())) {
      throw new Error('Unexpected native components for this macOS edition')
    }
    if (build.edition === 'release') {
      // The swap utility runs only during a confirmed update, as the current
      // user. Include it in the usual nested signing pass below.
      const helpers = path.join(bundle, 'Contents', 'Helpers')
      fs.mkdirSync(helpers, { recursive: true })
      execFileSync('/usr/bin/clang', ['-Os', '-Wall', '-Werror', '-arch', 'arm64',
        '-mmacosx-version-min=12.0', path.join(__dirname, 'mac-swap.c'), '-o', path.join(helpers, 'BariumSwap')])
      execFileSync('/usr/bin/codesign', ['--verify', '--strict', helper])
      const metadata = execFileSync('go', ['version', '-m', helper], { encoding: 'utf8' })
      if (!metadata.includes('/cmd/boreal-network') || !metadata.includes('mac_network_helper') ||
          metadata.includes('github.com/sagernet/sing-box')) throw new Error('Unexpected privileged helper dependencies')
      const digest = createHash('sha256').update(fs.readFileSync(helper)).digest('hex')
      if (phase11) {
        if (!path.isAbsolute(process.env.BOREAL_PHASE11_CORE) || context.packager.platformSpecificBuildOptions.identity !== null) {
          throw new Error('Phase 11 requires an absolute core path and ad-hoc packaging to preserve the original signature')
        }
        verifyPhase11Core(path.resolve(core))
        execFileSync('/usr/bin/codesign', ['--verify', '--strict', setup])
        const setupMetadata = execFileSync('go', ['version', '-m', setup], { encoding: 'utf8' })
        const setupTags = setupMetadata.match(/-tags=(\S+)/)?.[1]?.split(',') || []
        if (!/^\s*path\s+github\.com\/hacrubin\/hacbox\/core-daemon\/cmd\/boreal-network-setup\s*$/m.test(setupMetadata) ||
            !setupTags.includes('mac_release') || setupTags.includes('mac_network_helper')) {
          throw new Error('Unexpected phase 11 installer')
        }
        const bytes = fs.readFileSync(setup)
        if (![digest, phase11CoreSHA, phase11CoreCDHash].every(pin => bytes.includes(pin))) {
          throw new Error('Installer is not bound to the signed helper and original phase 11 core')
        }
      } else if (!fs.readFileSync(core).includes(Buffer.from(digest))) {
        throw new Error('Wrong helper for this core')
      }
    }
    const tags = execFileSync('go', ['version', '-m', core], { encoding: 'utf8' }).match(/-tags=(\S+)/)?.[1]
    const main = require('@electron/asar').extractFile(path.join(bundle, 'Contents/Resources/app.asar'), 'out/main/index.js').toString()
    if (!tags || tags.split(',').includes('mac_release') !== (build.edition === 'release') || !main.includes(build.coreName)) {
      throw new Error('Desktop, native core and package must belong to the same edition')
    }
    // electron-builder filters Contents/Resources, but Chromium's language
    // packs also live inside the framework. Finish pruning before signing.
    const { pruneMacLocales } = require('./mac-locales.cjs')
    const removed = pruneMacLocales(bundle, context.packager.platformSpecificBuildOptions.electronLanguages, productFilename)
    console.log(`[afterPack] Removed ${removed} unused Chromium language packs`)
    // Leave Developer ID builds to electron-builder's signing phase.
    if (context.packager.platformSpecificBuildOptions.identity === null) {
      const sign = (file) => execFileSync('/usr/bin/codesign', [
        '--force', '--sign', '-', ...(file === core && build.edition === 'release' ? ['--options', 'runtime'] : []), file
      ])
      const targets = collectAdHocSignTargets(bundle)
      const preSigned = new Set(phase11 ? [helper, setup, core] : [helper])
      for (const target of targets) if (!preSigned.has(target)) sign(target)
      execFileSync('/usr/bin/codesign', ['--verify', '--deep', '--strict', bundle])
      if (phase11) verifyPhase11Core(path.resolve(core))
      console.log(`[afterPack] Ad-hoc signed ${targets.length} Mach-O/bundle targets -> ${bundle}`)
    }
    return
  }
  if (context.electronPlatformName !== 'win32') return

  const { readDesktopMeta, stampWindowsExecutable } = require('./stamp-win-pe.cjs')
  const desktopDir = context.packager.projectDir
  const iconPath = path.join(desktopDir, 'build', 'icon.ico')
  if (!fs.existsSync(iconPath)) {
    throw new Error(`[afterPack] Missing Windows icon at ${iconPath} (run npm run build:icons first)`)
  }

  const meta = readDesktopMeta(desktopDir)
  const productFilename = `${context.packager.appInfo.productFilename}.exe`
  const mainExePath = path.join(context.appOutDir, productFilename)

  stampWindowsExecutable({
    exePath: mainExePath,
    iconPath,
    version: meta.version,
    fileDescription: meta.productName,
    productName: meta.productName,
    companyName: meta.companyName,
    legalCopyright: meta.copyright,
    originalFilename: productFilename,
    internalName: context.packager.appInfo.productFilename
  })
  console.log(`[afterPack] Stamped PE metadata & icon -> ${mainExePath} (v${meta.version})`)

  const coreExePath = path.join(context.appOutDir, 'resources', 'bin', 'hacbox-core.exe')
  if (fs.existsSync(coreExePath)) {
    stampWindowsExecutable({
      exePath: coreExePath,
      iconPath,
      version: meta.version,
      fileDescription: `${meta.productName} Core`,
      productName: meta.productName,
      companyName: meta.companyName,
      legalCopyright: meta.copyright,
      originalFilename: 'hacbox-core.exe',
      internalName: 'hacbox-core'
    })
    console.log(`[afterPack] Stamped PE metadata & icon -> ${coreExePath} (v${meta.version})`)
  }
}

module.exports.verifyPhase11Core = verifyPhase11Core
