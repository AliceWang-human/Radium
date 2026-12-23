// Use a separate entry point. The default Mac build always packages Lab.
const fs = require('node:fs')
const path = require('node:path')
const release = require('../src/shared/mac-release.json')
const config = require('js-yaml').load(fs.readFileSync(path.join(__dirname, '../electron-builder.yml'), 'utf8'))
delete config.extends
config.productName = release.productName
config.appId = release.appId
config.buildVersion = require('../package.json').displayVersion
config.extraMetadata = { name: release.iconName, productName: release.productName }
config.directories.output = 'dist/release'
const binaries = [release.coreName, 'boreal-network']
if (process.env.BOREAL_PHASE11_CORE) throw new Error('Barium requires a matching native core')
config.mac.icon = 'build/' + release.iconName + '.png'
config.mac.extraResources.find(rule => rule.to === 'icons').filter = [
  release.iconName + '.png', release.iconName + '-active*.png', release.iconName + '-idle*.png'
]
config.mac.extraResources.find(rule => rule.to === 'bin').filter = binaries
config.mac.artifactName = 'Barium-v${version}-macos-${arch}.${ext}'
config.dmg.title = 'Barium ${version}'
module.exports = config
