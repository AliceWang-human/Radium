// Electron Builder uses the top-level productName for both the app and its helpers.
// Keep Windows branding even when cross-building it on a Mac.
const lab = require('../src/shared/mac-lab.json')
const explicitMac = process.argv.some((flag) => ['--mac', '-m', '--macos'].includes(flag))
const explicitWin = process.argv.some((flag) => ['--win', '-w', '--windows'].includes(flag))
if (explicitMac && explicitWin) throw new Error('Build Barium Lab and the Windows app separately.')
const mac = explicitMac || (process.platform === 'darwin' && !explicitWin)
module.exports = mac
  ? {
      appId: lab.appId,
      productName: lab.productName,
      extraMetadata: { name: lab.iconName, productName: lab.productName },
      buildVersion: require('../package.json').displayVersion || require('../package.json').version
    }
  : { appId: 'com.hacrubin.hacbox', productName: 'HacBox' }
