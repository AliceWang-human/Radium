import { closeSync, constants, fstatSync, openSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { app, dialog } from 'electron'
import { MAC_NOTICE_REVISION, macNotice } from '../shared/mac-disclaimer'

function hasConsent(file: string, expected: string): boolean {
  try {
    // Never follow links or block on a non-regular file during startup.
    const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
    try {
      const stat = fstatSync(fd)
      return stat.isFile() && stat.size === expected.length && readFileSync(fd, 'utf8') === expected
    } finally {
      closeSync(fd)
    }
  } catch {
    return false
  }
}

export async function confirmMacNotice(lab: boolean): Promise<boolean> {
  const edition = lab ? 'lab' : 'release'
  const marker = `barium-${edition}-notice-v${MAC_NOTICE_REVISION}`
  const file = join(app.getPath('userData'), marker)
  if (hasConsent(file, marker)) return true
  const notice = macNotice(app.getLocale(), lab)
  const message = `${app.getName()} · ${notice.title}`
  const { response } = await dialog.showMessageBox({
    type: 'info',
    message,
    detail: notice.paragraphs.join('\n\n'),
    buttons: [notice.agree, notice.exit],
    defaultId: 1,
    cancelId: 1
  })
  if (response !== 0) return false
  try {
    // This marker contains no user information and stays outside synced settings.
    writeFileSync(file, marker, { mode: 0o600, flag: 'wx' })
  } catch {
    // A read-only or malformed profile cannot be silently treated as accepted.
    await dialog.showMessageBox({
      type: 'warning', message, detail: notice.temporary, buttons: [notice.close]
    })
  }
  return true
}
