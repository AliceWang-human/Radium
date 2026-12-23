import { useLayoutEffect } from 'react'
import { createRoot } from 'react-dom/client'
import { Dashboard } from './Dashboard'
import { afterPaint, monitor, withInitialRead, type Invoke, type Snapshot } from './monitor'
import './style.css'

declare global {
  interface Window {
    __TAURI__: { core: { invoke: Invoke } }
    __labInitial?: Promise<unknown>
  }
}

const invoke: Invoke = command => window.__TAURI__.core.invoke(command)

function Lab({ snapshot }: { snapshot: Snapshot }) {
  useLayoutEffect(() => {
    if (snapshot.phase === 'ready') return afterPaint(invoke)
  }, [snapshot.phase])
  return <Dashboard snapshot={snapshot} />
}

// Keep the static starting label until the first validated snapshot or safe error.
// Subsequent renders reuse the root, including the user's log filter selection.
const root = createRoot(document.getElementById('root')!)
const read = withInitialRead(invoke, window.__labInitial)
delete window.__labInitial
const stop = monitor(read, snapshot => root.render(<Lab snapshot={snapshot} />))
window.addEventListener('pagehide', event => {
  if (event.persisted) return
  stop()
  root.unmount()
})
