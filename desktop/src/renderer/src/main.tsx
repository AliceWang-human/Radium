import { appName } from '@/utils/identity'
import React, { Suspense } from 'react'
import ReactDOM from 'react-dom/client'
import './theme/tokens.css'

document.title = appName
const root = document.getElementById('root')!

if (window.location.hash === '#tray') {
  document.documentElement.classList.add('hb-tray-mode')

  // Load the tray chunk before mounting. A blank Suspense fallback would leave
  // the transparent popup without content until React commits the menu.
  const reportFailure = () => {
    void window.hacbox?.trayFailed().catch(() => undefined)
  }
  void import('./components/TrayMenuView')
    .then(({ TrayMenuView }) => {
      ReactDOM.createRoot(root, { onUncaughtError: reportFailure }).render(
        <React.StrictMode>
          <TrayMenuView />
        </React.StrictMode>
      )
    })
    .catch(reportFailure)
} else {
  // Keep the host's startup message visible while WebKit loads the main
  // chunk. A null fallback would erase it before the first page can paint.
  const label = root.querySelector('.startup')?.textContent
  const App = React.lazy(() => import('./App'))
  ReactDOM.createRoot(root).render(
    <React.StrictMode>
      <Suspense fallback={label ? <div className="startup" role="status">{label}</div> : null}>
        <App />
      </Suspense>
    </React.StrictMode>
  )
}
