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
  const App = React.lazy(() => import('./App'))
  ReactDOM.createRoot(root).render(
    <React.StrictMode>
      <Suspense fallback={null}>
        <App />
      </Suspense>
    </React.StrictMode>
  )
}
