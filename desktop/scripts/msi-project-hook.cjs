const fs = require('node:fs')

/**
 * electron-builder msiProjectCreated hook:
 * Ensures the WiX MSI wizard ALWAYS shows InstallDirDlg (custom local install path selector)
 * for both Per-User and Per-Machine installations, and wires Back on VerifyReadyDlg cleanly
 * back to InstallDirDlg.
 */
module.exports = async function msiProjectCreated(wxsPath) {
  let xml = fs.readFileSync(wxsPath, 'utf-8')

  const before = xml
  // Default electron-builder template skips InstallDirDlg when WixPerUserFolder is chosen;
  // route BOTH scopes to InstallDirDlg so users can pick any custom directory.
  xml = xml.replace(
    /<Publish Dialog="InstallScopeDlg" Control="Next" Event="NewDialog" Value="VerifyReadyDlg" Order="6">WixAppFolder = "WixPerUserFolder"<\/Publish>/g,
    '<Publish Dialog="InstallScopeDlg" Control="Next" Event="NewDialog" Value="InstallDirDlg" Order="6">WixAppFolder = "WixPerUserFolder"</Publish>'
  )

  // WixUI_InstallDir already defines VerifyReadyDlg Back -> InstallDirDlg (Order="1").
  // Removing electron-builder's Order="2" override back to InstallScopeDlg lets Back return
  // cleanly to InstallDirDlg without colliding with WixUI_InstallDir's ControlEvent symbol.
  xml = xml.replace(
    /[ \t]*<Publish Dialog="VerifyReadyDlg" Control="Back" Event="NewDialog" Value="InstallScopeDlg" Order="2">NOT Installed<\/Publish>\r?\n?/g,
    ''
  )

  if (xml === before) {
    throw new Error('msi-project-hook: expected InstallScopeDlg/VerifyReadyDlg entries were not found in project.wxs')
  }

  fs.writeFileSync(wxsPath, xml, 'utf-8')
  console.log('[HacBox MSI] Enabled custom install path (InstallDirDlg) for both Per-User and Per-Machine.')
}
