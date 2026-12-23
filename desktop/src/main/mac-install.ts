import { execFile, execFileSync } from 'node:child_process'
import { constants } from 'node:fs'
import { access, lstat, mkdtemp, realpath, rm, rmdir } from 'node:fs/promises'
import { basename, dirname, join } from 'node:path'
import { promisify } from 'node:util'
import { app, dialog } from 'electron'
import * as product from '../shared/mac-lab.json'
import type { ReleaseAssetInfo } from '../shared/types'
import type { CoreClient } from './core-client'
import { verifyInstaller } from './mac-update-download'

const run = promisify(execFile)
const tools = { timeout: 90_000, env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin' } }
const target = '/Applications/Barium.app'
const executable = 'Contents/MacOS/Barium'
const swap = 'Contents/Helpers/BariumSwap'

async function bundleInode(path: string): Promise<string> {
  const info = await lstat(path, { bigint: true })
  if (!info.isDirectory() || await realpath(path) !== path) throw new Error('mac_update_invalid')
  return String(info.ino)
}

async function verifyBundle(path: string, version: string): Promise<string> {
  try {
    const inode = await bundleInode(path)
    for (const item of [executable, 'Contents/Info.plist', 'Contents/Resources/bin/boreal-core',
      'Contents/Resources/bin/boreal-network', swap]) {
      const file = join(path, item)
      if (await realpath(file) !== file || !(await lstat(file)).isFile()) throw new Error()
      if (item !== 'Contents/Info.plist') await access(file, constants.X_OK)
    }
    const plist = join(path, 'Contents/Info.plist')
    const info = JSON.parse((await run('/usr/bin/plutil', ['-convert', 'json', '-o', '-', plist], tools)).stdout)
    if (info.CFBundleIdentifier !== product.appId || info.CFBundleExecutable !== 'Barium' ||
        info.CFBundleShortVersionString !== version || info.CFBundleVersion !== version) throw new Error()
    if (info.LSMinimumSystemVersion && process.getSystemVersion().localeCompare(
      info.LSMinimumSystemVersion, 'en', { numeric: true }
    ) < 0) throw new Error()
    const arch = await run('/usr/bin/file', ['-b', join(path, executable)], tools)
    if (!/\barm64\b/.test(arch.stdout)) throw new Error()
    // The GitHub asset digest pins the published bytes. Ad hoc signatures alone
    // only verify integrity. Never drop a Developer ID team on a signed install.
    const signing = await run('/usr/bin/codesign', ['-dv', '--verbose=4', target], tools)
    const team = signing.stderr.match(/^TeamIdentifier=([A-Z0-9]{10})$/m)?.[1]
    const requirement = team ? ['-R=anchor apple generic and certificate leaf[subject.OU] = "' + team + '"'] : []
    await run('/usr/bin/codesign', ['--verify', '--strict', '--deep', ...requirement, path], tools)
    return inode
  } catch {
    throw new Error('mac_update_invalid')
  }
}

async function stageImage(file: string, staged: string, version: string): Promise<string> {
  const mount = await mkdtemp(join(dirname(file), 'mount-'))
  let attached = false
  try {
    await run('/usr/bin/hdiutil', [
      'attach', '-readonly', '-nobrowse', '-noautoopen', '-mountpoint', mount, '-plist', file
    ], tools)
    attached = true
    const source = join(mount, 'Barium.app')
    await verifyBundle(source, version)
    await run('/usr/bin/ditto', [source, staged], tools)
    return await verifyBundle(staged, version)
  } finally {
    // Never recursively clean a mount point, even on timeout or a failed detach.
    try {
      if (attached || (await lstat(mount)).dev !== (await lstat(dirname(mount))).dev) {
        await run('/usr/bin/hdiutil', ['detach', mount], tools)
      }
    } finally {
      await rmdir(mount).catch(() => undefined)
    }
  }
}

async function confirmInstall(version: string): Promise<void> {
  const locale = app.getLocale()
  const zh = /^zh/i.test(locale)
  const tw = /^zh-(TW|HK|Hant)/i.test(locale)
  const result = await dialog.showMessageBox({
    type: 'question', defaultId: 1, cancelId: 1, noLink: true,
    message: tw ? '安裝 Barium v' + version + ' 並重新啟動？'
      : zh ? '安装 Barium v' + version + ' 并重启应用？' : 'Install Barium v' + version + ' and restart the app?',
    detail: tw ? '只會替換「應用程式」中的 Barium，保留你的設定。'
      : zh ? '只会替换「应用程序」里的 Barium，保留你的设置。'
        : 'Only Barium in Applications will be replaced. Your settings will be kept.',
    buttons: tw ? ['安裝並重新啟動', '取消'] : zh ? ['安装并重启', '取消'] : ['Install and restart', 'Cancel']
  })
  if (result.response !== 0) throw new Error('mac_update_cancelled')
}

// The relaunch request alone is not evidence that the new app could start.
// Keep the previous bundle until the new main process has talked to its core.
export async function finishMacUpdate(): Promise<void> {
  if (!app.isPackaged || product.edition !== 'release' || process.execPath !== join(target, executable)) return
  const flag = process.argv.find(arg => arg.startsWith('--barium-previous='))
  const ids = flag?.match(/^--barium-previous=([A-Za-z0-9]{6}):(\d+):(\d+)$/)
  if (!ids || ids[3] !== await bundleInode(target)) return
  const stage = join(dirname(target), '.Barium-update-' + ids[1])
  const previous = join(stage, 'Barium.app')
  const dir = await lstat(stage)
  if (!dir.isDirectory() || dir.uid !== process.getuid?.() || (dir.mode & 0o777) !== 0o700 ||
      ids[2] !== await bundleInode(previous)) return
  await rm(previous, { recursive: true })
  await rmdir(stage)
}

export async function installMacUpdate(
  core: CoreClient, file: string, asset: ReleaseAssetInfo, version: string, quitting: () => boolean
): Promise<void> {
  if (!app.isPackaged || product.edition !== 'release' || process.platform !== 'darwin' ||
      process.arch !== 'arm64' || process.execPath !== join(target, executable)) throw new Error('mac_update_location')
  if (!/^\d+\.\d+\.\d+$/.test(version) || asset.name !== 'Barium-v' + version + '-macos-arm64.dmg' ||
      basename(file) !== asset.name) throw new Error('mac_update_invalid')
  await core.assertMacUpdateIdle()
  const original = await bundleInode(target).catch(() => { throw new Error('mac_update_location') })
  await access(dirname(target), constants.W_OK).catch(() => { throw new Error('mac_update_location') })
  await confirmInstall(version)
  if (quitting()) throw new Error('mac_update_cancelled')
  await verifyInstaller(file, asset, new AbortController().signal).catch(() => { throw new Error('mac_update_invalid') })
  const stage = await mkdtemp(join(dirname(target), '.Barium-update-')).catch(() => {
    throw new Error('mac_update_location')
  })
  const staged = join(stage, 'Barium.app')
  let preserveBackup = false
  try {
    const replacement = await stageImage(file, staged, version)
    if (original !== await bundleInode(target)) throw new Error('mac_update_location')
    if (quitting()) throw new Error('mac_update_cancelled')
    await core.commitMacUpdate(() => {
      // The existing app supplies the non-privileged swap tool in both directions.
      const exchange = (dir: string, from: string, to: string) =>
        execFileSync(join(dir, swap), [from, to], { ...tools, cwd: stage, stdio: 'ignore' })
      exchange(target, original, replacement)
      preserveBackup = true
      try {
        const receipt = basename(stage).slice(-6) + ':' + original + ':' + replacement
        app.relaunch({ execPath: join(target, executable),
          args: ['--show', '--after-update', '--barium-previous=' + receipt] })
      } catch (error) {
        exchange(staged, replacement, original)
        preserveBackup = false
        throw error
      }
    })
  } finally {
    if (!preserveBackup) await rm(stage, { recursive: true, force: true }).catch(() => undefined)
  }
}
