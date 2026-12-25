import { dialog, ipcMain, type BrowserWindow, type IpcMainInvokeEvent, type WebFrameMain } from 'electron'
import { randomUUID } from 'node:crypto'
import { constants } from 'node:fs'
import { lstat, open, rename, unlink } from 'node:fs/promises'
import { dirname, extname, join } from 'node:path'
import { isMacAppFrame } from './mac-window'
import { validBackupPassword, type BackupCounts, type BackupIssue, type BackupResult } from '../shared/mac-backup'
import type { CoreClient } from './core-client'

const maxBytes = 32 * 1024 * 1024
const filters = [{ name: 'JSON', extensions: ['json'] }]

function isBase64(value: unknown, min: number, max: number) {
  if (typeof value !== 'string' || value.length > Math.ceil(max / 3) * 4) return false
  const bytes = Buffer.from(value, 'base64')
  return bytes.length >= min && bytes.length <= max && bytes.toString('base64') === value
}

function isEnvelope(value: Record<string, unknown>) {
  // Ciphertext contains a 12-byte nonce, a non-empty payload and a 16-byte tag.
  return Object.keys(value).length === 4 && value.format === 'boreal-backup' && value.version === 1 &&
    isBase64(value.salt, 16, 16) && isBase64(value.data, 29, 20 * 1024 * 1024 + 28)
}

function parseBackup(json: string): Record<string, unknown> {
  if (typeof json !== 'string') throw new Error('backup_invalid')
  if (Buffer.byteLength(json) > maxBytes) throw new Error('backup_too_large')
  try {
    const value = JSON.parse(json)
    if (value && typeof value === 'object' && !Array.isArray(value)) return value
  } catch { /* Never pass a JSON excerpt to Electron. */ }
  throw new Error('backup_invalid')
}

async function readSelection(file: string) {
  if (extname(file).toLowerCase() !== '.json') throw new Error('backup_invalid')
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const stat = await handle.stat()
    if (!stat.isFile() || !stat.size) throw new Error('backup_invalid')
    if (stat.size > maxBytes) throw new Error('backup_too_large')
    // Read no more than the checked size, even if the file grows between reads.
    const bytes = Buffer.alloc(stat.size)
    let offset = 0
    while (offset < bytes.length) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset)
      if (!bytesRead) throw new Error('backup_invalid')
      offset += bytesRead
    }
    if ((await handle.stat()).size !== offset) throw new Error('backup_invalid')
    const json = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    const value = parseBackup(json)
    const encrypted = isEnvelope(value)
    // Only classify the old format here. The core validates the original bytes.
    if (!encrypted && ('format' in value || value.version !== 1 || !value.settings ||
      !['profiles', 'groups', 'rules'].every(key => key in value))) throw new Error('backup_invalid')
    return { json, encrypted }
  } finally {
    await handle.close()
  }
}

async function saveSelection(file: string, json: string) {
  if (extname(file).toLowerCase() !== '.json') throw new Error('backup_invalid')
  const previous = await lstat(file).catch(err => {
    if (err.code !== 'ENOENT') throw err
  })
  if (previous && !previous.isFile()) throw new Error('backup_invalid')
  // Replace only after the encrypted file is complete. Never truncate a symlink
  // or modify another hard link to the original file.
  const tmp = join(dirname(file), '.boreal-' + randomUUID() + '.tmp')
  const handle = await open(tmp, 'wx', 0o600)
  try {
    try {
      await handle.writeFile(json, 'utf8')
      await handle.sync()
    } finally {
      await handle.close()
    }
    await rename(tmp, file)
  } catch (error) {
    await unlink(tmp).catch(() => {})
    throw error
  }
}

function trustedWindow(event: IpcMainInvokeEvent, window: BrowserWindow | null) {
  if (!isMacAppFrame(event, window) || !window.isVisible()) throw new Error('backup_stale')
  return window
}

interface Selection {
  id: string
  frame: WebFrameMain
  json: string
  encrypted: boolean
  confirmation?: { password: string; token: string }
  dispose: () => void
}

function issue(error: unknown): BackupIssue {
  switch ((error as Error | null)?.message) {
    case 'backup_invalid': return 'backup_invalid'
    case 'backup_missing_node': return 'backup_missing_node'
    case 'backup_password': return 'backup_password'
    case 'backup_too_large': return 'backup_too_large'
    case 'backup_stale': return 'backup_stale'
    case 'backup_requires_stopped': return 'backup_requires_stopped'
    default: return 'backup_failed'
  }
}

// The renderer can request a native picker and see counts. It cannot supply
// paths, write arbitrary bytes, read file text, or receive a core preview token.
export function registerMacBackupHandlers(core: CoreClient, getWindow: () => BrowserWindow | null) {
  let selection: Selection | undefined
  let busy = false

  function request<T>(method: string, params: Record<string, unknown>) {
    // Account for JSON string escaping before writing a line to the daemon.
    if (Buffer.byteLength(JSON.stringify(params)) > 64 * 1024 * 1024) throw new Error('backup_too_large')
    return core.call<T>(method, params)
  }

  function handle<T>(name: string, run: (window: BrowserWindow, ...args: unknown[]) => Promise<T>) {
    ipcMain.handle('hacbox:backup:' + name, async (event, ...args): Promise<BackupResult<T>> => {
      if (busy) return { ok: false, error: 'backup_failed' }
      busy = true
      try {
        return { ok: true, value: await run(trustedWindow(event, getWindow()), ...args) }
      } catch (error) {
        return { ok: false, error: issue(error) }
      } finally {
        busy = false
      }
    })
  }

  handle('save', async (window, password) => {
    if (!validBackupPassword(password)) throw new Error('backup_password')
    const result = await request<{ json: string }>('backup/export', { password })
    const envelope = parseBackup(result.json)
    if (!isEnvelope(envelope)) throw new Error('backup_invalid')
    const choice = await dialog.showSaveDialog(window, {
      defaultPath: 'barium-backup.json', filters, properties: ['createDirectory', 'dontAddToRecent']
    })
    if (choice.canceled || !choice.filePath) return false
    // Re-serialize the checked envelope to remove whitespace and duplicate keys.
    await saveSelection(choice.filePath, JSON.stringify(envelope))
    return true
  })

  handle('choose', async window => {
    selection?.dispose()
    const contents = window.webContents
    const frame = contents.mainFrame
    const choice = await dialog.showOpenDialog(window, {
      properties: ['openFile', 'noResolveAliases', 'dontAddToRecent'], filters
    })
    if (choice.canceled || choice.filePaths.length !== 1) return null
    const file = await readSelection(choice.filePaths[0])
    if (window.isDestroyed() || !window.isVisible() || frame !== contents.mainFrame) throw new Error('backup_stale')
    const id = randomUUID()
    function dispose() {
      if (selection?.id === id) selection = undefined
      clearTimeout(timer)
      contents.removeListener('did-start-navigation', dispose)
      contents.removeListener('destroyed', dispose)
      contents.removeListener('render-process-gone', dispose)
      window.removeListener('hide', dispose)
    }
    const timer = setTimeout(dispose, 5 * 60_000)
    contents.once('did-start-navigation', dispose)
    contents.once('destroyed', dispose)
    contents.once('render-process-gone', dispose)
    window.once('hide', dispose)
    selection = { ...file, id, frame, dispose }
    return { id, encrypted: file.encrypted }
  })

  handle('preview', async (window, id, password) => {
    const current = selection
    if (!current || current.frame !== window.webContents.mainFrame || current.id !== id || current.confirmation) {
      throw new Error('backup_stale')
    }
    if (typeof password !== 'string' || (current.encrypted ? !validBackupPassword(password) : password !== '')) {
      throw new Error('backup_password')
    }
    const preview = await request<BackupCounts & { token: string; encrypted: boolean }>(
      'backup/preview', { json: current.json, password }
    )
    if (selection !== current) throw new Error('backup_stale')
    const { profiles, groups, rules, policyGroups, token, encrypted } = preview
    if (encrypted !== current.encrypted || typeof token !== 'string' || !token ||
      ![profiles, groups, rules, policyGroups].every(n => Number.isSafeInteger(n) && n >= 0)) {
      throw new Error('backup_invalid')
    }
    current.confirmation = { password, token }
    return { profiles, groups, rules, policyGroups, ...(preview.ruleDependencies?.length ? {ruleDependencies:preview.ruleDependencies} : {}) }
  })

  handle('confirm', async (window, id) => {
    const current = selection
    if (!current?.confirmation || current.frame !== window.webContents.mainFrame || current.id !== id) {
      throw new Error('backup_stale')
    }
    current.dispose()
    // The daemon checks the stopped state, consumes the preview and broadcasts
    // event/stateSync to both the main process and renderer after committing.
    await request('backup/import', { json: current.json, ...current.confirmation, confirm: true })
    return true
  })

  ipcMain.handle('hacbox:backup:discard', (event, id: unknown) => {
    if (!isMacAppFrame(event, getWindow())) return
    if (selection && selection.id === id && selection.frame === event.senderFrame) selection.dispose()
  })
}
