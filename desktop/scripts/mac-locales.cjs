const fs = require('node:fs')
const path = require('node:path')
const lab = require('../src/shared/mac-lab.json')
const release = require('../src/shared/mac-release.json')

// Only touch the selected product's unpacked resource tree.
// The framework's Resources and Versions/Current aliases are symlinks.
function pruneMacLocales(bundle, languages, product = lab.productName) {
  if (![lab.productName, release.productName].includes(product) || path.basename(bundle) !== product + '.app') {
    throw new Error('Unexpected macOS product for locale pruning')
  }
  if (!Array.isArray(languages) || !languages.includes('en') ||
      !languages.every(lang => typeof lang === 'string' && /^[a-z]{2,3}(?:_[A-Z0-9]{2,3})?$/.test(lang))) {
    throw new Error('Invalid mac.electronLanguages or missing English fallback')
  }
  let dir = bundle
  for (const part of ['', 'Contents', 'Frameworks', 'Electron Framework.framework', 'Versions', 'A', 'Resources']) {
    dir = path.join(dir, part)
    if (!fs.lstatSync(dir).isDirectory()) throw new Error('Unexpected Electron framework layout: ' + dir)
  }

  // Validate every requested pack before deleting anything. Keep unfamiliar
  // folders and any localizations with additional resources intact.
  const keep = new Set(languages.map(lang => lang + '.lproj'))
  const remove = []
  for (const name of fs.readdirSync(dir)) {
    if (!/^[a-z]{2,3}(?:_[A-Z0-9]{2,3})?\.lproj$/.test(name)) continue
    const folder = path.join(dir, name)
    if (!fs.lstatSync(folder).isDirectory()) continue
    const files = fs.readdirSync(folder)
    if (!files.includes('locale.pak')) continue
    const pack = fs.lstatSync(path.join(folder, 'locale.pak'))
    if (!pack.isFile() || !pack.size) continue
    if (!keep.delete(name) && files.length === 1) remove.push(folder)
  }
  if (keep.size) throw new Error('Missing Chromium language packs: ' + [...keep].join(', '))
  for (const folder of remove) {
    fs.unlinkSync(path.join(folder, 'locale.pak'))
    fs.rmdirSync(folder)
  }
  return remove.length
}

module.exports = { pruneMacLocales }
