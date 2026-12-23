import { app, type BrowserWindow, type IpcMainInvokeEvent } from 'electron'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

// The native Mac menu needs no renderer IPC. Accept only the current window's
// top frame, never an embedded dashboard, a child frame or a retired window.
export function isMacAppFrame(
  event: IpcMainInvokeEvent,
  window: BrowserWindow | null
): window is BrowserWindow {
  if (!window || window.isDestroyed() || !event || event.sender !== window.webContents) return false
  try {
    const frame = event.senderFrame
    if (!frame || frame !== window.webContents.mainFrame) return false
    const dev = !app.isPackaged && process.env.ELECTRON_RENDERER_URL
    const entry = dev ? new URL(dev) : pathToFileURL(join(__dirname, '../renderer/index.html'))
    const actual = new URL(frame.url)
    actual.hash = entry.hash = ''
    return actual.href === entry.href
  } catch {
    // A frame may detach between delivery and invocation.
    return false
  }
}
