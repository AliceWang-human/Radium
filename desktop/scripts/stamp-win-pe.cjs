const fs = require('node:fs')
const path = require('node:path')
const { Data, NtExecutable, NtExecutableResource, Resource } = require('resedit')

const LANG_EN_US = 1033
const CODEPAGE_UNICODE = 1200

function parseWinVersionTuple(versionStr) {
  const core = String(versionStr || '0.0.0')
    .trim()
    .replace(/^v/i, '')
    .split('-')[0]
  const parts = core.split('.').map((p) => {
    const n = Number.parseInt(p, 10)
    return Number.isFinite(n) && n >= 0 ? Math.min(65535, n) : 0
  })
  return [parts[0] || 0, parts[1] || 0, parts[2] || 0, parts[3] || 0]
}

function readDesktopMeta(desktopDir) {
  const pkgPath = path.join(desktopDir, 'package.json')
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8'))
  const authorName =
    typeof pkg.author === 'string'
      ? pkg.author.trim()
      : pkg.author && typeof pkg.author.name === 'string'
        ? pkg.author.name.trim()
        : 'hacrubin'
  const productName = (pkg.productName || 'HacBox').trim()
  const version = String(pkg.displayVersion || pkg.version || '0.0.0').trim()

  let copyright = `Copyright © ${new Date().getFullYear()} ${authorName || productName}`
  const builderCfgPath = path.join(desktopDir, 'electron-builder.yml')
  if (fs.existsSync(builderCfgPath)) {
    const m = fs.readFileSync(builderCfgPath, 'utf-8').match(/^copyright:\s*(.+)$/m)
    if (m && m[1].trim()) {
      copyright = m[1].trim().replace(/^['"]|['"]$/g, '')
    }
  }

  return {
    productName,
    version,
    companyName: authorName || productName,
    copyright
  }
}

/**
 * Stamps Windows PE VersionInfo + embedded multi-DPI icon directly via pure-JS `resedit`
 * (no winCodeSign download, no 7za/symlink privilege required, preserves ELECTRONASAR integrity).
 */
function stampWindowsExecutable(opts) {
  const {
    exePath,
    iconPath,
    version,
    fileDescription,
    productName,
    companyName,
    legalCopyright,
    originalFilename,
    internalName
  } = opts

  if (!fs.existsSync(exePath)) {
    throw new Error(`[stamp-win-pe] Executable not found: ${exePath}`)
  }

  const rawBuf = fs.readFileSync(exePath)
  const exe = NtExecutable.from(rawBuf, { ignoreCert: true })
  const res = NtExecutableResource.from(exe)

  const hadAsarIntegrity = res.entries.some(
    (e) => e.type === 'INTEGRITY' && e.id === 'ELECTRONASAR'
  )

  // 1. Replace or embed RT_GROUP_ICON + RT_ICON entries
  if (iconPath && fs.existsSync(iconPath)) {
    const iconFile = Data.IconFile.from(fs.readFileSync(iconPath))
    const iconItems = iconFile.icons.map((item) => item.data)
    if (iconItems.length === 0) {
      throw new Error(`[stamp-win-pe] No icon frames found in ${iconPath}`)
    }
    const existingGroups = Resource.IconGroupEntry.fromEntries(res.entries)
    const targetGroupId = existingGroups.length > 0 ? existingGroups[0].id : 1
    const targetLang = existingGroups.length > 0 ? existingGroups[0].lang : LANG_EN_US
    Resource.IconGroupEntry.replaceIconsForResource(
      res.entries,
      targetGroupId,
      targetLang,
      iconItems
    )
  }

  // 2. Replace or create VS_VERSIONINFO resource
  const [major, minor, patch, revision] = parseWinVersionTuple(version)
  const existingVis = Resource.VersionInfo.fromEntries(res.entries)
  let vi
  let langObj
  if (existingVis.length > 0) {
    vi = existingVis[0]
    const langs = vi.getAllLanguagesForStringValues()
    langObj = langs.length > 0 ? langs[0] : { lang: LANG_EN_US, codepage: CODEPAGE_UNICODE }
  } else {
    vi = Resource.VersionInfo.createEmpty()
    vi.lang = LANG_EN_US
    vi.fixedInfo.fileOS = Resource.VersionFileOS.NT_Windows32
    vi.fixedInfo.fileType = Resource.VersionFileType.App
    langObj = { lang: LANG_EN_US, codepage: CODEPAGE_UNICODE }
  }

  // Update numeric VS_FIXEDFILEINFO first, then write exact semantic version strings
  vi.setFileVersion(major, minor, patch, revision, langObj.lang)
  vi.setProductVersion(major, minor, patch, revision, langObj.lang)
  vi.setStringValues(langObj, {
    CompanyName: companyName,
    FileDescription: fileDescription,
    FileVersion: version,
    InternalName: internalName,
    LegalCopyright: legalCopyright,
    OriginalFilename: originalFilename,
    ProductName: productName,
    ProductVersion: version
  })
  vi.outputToResourceEntries(res.entries)

  if (
    hadAsarIntegrity &&
    !res.entries.some((e) => e.type === 'INTEGRITY' && e.id === 'ELECTRONASAR')
  ) {
    throw new Error(`[stamp-win-pe] ELECTRONASAR integrity resource lost while stamping ${exePath}`)
  }

  res.outputResource(exe)
  const outBuf = Buffer.from(exe.generate())
  const tmpPath = `${exePath}.stamp.tmp`
  fs.writeFileSync(tmpPath, outBuf)
  fs.renameSync(tmpPath, exePath)
}

module.exports = {
  parseWinVersionTuple,
  readDesktopMeta,
  stampWindowsExecutable
}
