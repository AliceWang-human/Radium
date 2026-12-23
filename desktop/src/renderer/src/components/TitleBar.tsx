import React, { useEffect, useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import { PrismTopIconButton } from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { isMacDesktop, isRustNetworkLab } from '@/utils/identity'

// Borderless Prism Header aligned with PrismPageShell maxWidth, plus Sidebar reveal control when hidden
export const TitleBar: React.FC<{
  title: string
  subtitle?: string
  showBack?: boolean
  onBack?: () => void
  actions?: React.ReactNode
  gutterX?: number
  compactWindow?: boolean
  maxWidth?: number
}> = ({ title, subtitle, showBack = false, onBack, actions, gutterX = 24, compactWindow, maxWidth = 1600 }) => {
  const platform = useAppStore((s) => s.meta?.platform)
  const sidebarMode = useAppStore((s) => s.sidebarMode)
  const setSidebarMode = useAppStore((s) => s.setSidebarMode)
  const language = useAppStore((s) => s.settings?.language || 'ZH_CN')
  const [maximized, setMaximized] = useState(false)

  useEffect(() => {
    void window.hacbox.isMaximized().then(setMaximized).catch(() => undefined)
    return window.hacbox.onWindowStateChange(setMaximized)
  }, [])

  const isMac = isMacDesktop || platform === 'darwin'
  const sidebarHidden = sidebarMode === 'hidden' || (isMac && sidebarMode === 'collapsed')
  const strings = resolveStrings(language)

  return (
    <header
      data-tauri-drag-region={isRustNetworkLab ? 'deep' : undefined}
      className={`hb-drag h-[58px] shrink-0 flex items-center relative ${isMac ? 'pb-[6px]' : 'pt-1'}`}
      style={{
        // Keep the title and actions on the native traffic lights' 26px centreline.
        // Leave the fixed sidebar toggle outside this title bar's drag region.
        marginLeft: isMac && compactWindow ? 84 : isMac && sidebarHidden ? 'var(--hb-mac-toggle-end)' : 0,
        paddingLeft: isMac && (sidebarHidden || compactWindow) ? 0 : gutterX,
        paddingRight: isMac ? gutterX : 12,
        transition: isMac && !compactWindow ? 'margin-left var(--hb-dur-base) var(--hb-ease), padding-left var(--hb-dur-base) var(--hb-ease)' : undefined
      }}
    >
      <div
        className="mx-auto w-full flex items-center justify-between gap-3 min-w-0"
        style={{ maxWidth, paddingRight: isMac ? 0 : 124 }}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          {!isMac && sidebarHidden && (
            <div className="hb-no-drag">
              <PrismTopIconButton
                glyph="Sidebar"
                title={strings.sidebarShowTip}
                onClick={() => setSidebarMode('auto')}
              />
            </div>
          )}
          {showBack && onBack && (
            <div className="hb-no-drag">
              <PrismTopIconButton glyph="Back" onClick={onBack} />
            </div>
          )}
          <div className="flex items-baseline gap-2.5 min-w-0">
            <h1 className="text-[20px] font-bold tracking-tight truncate">{title}</h1>
            {subtitle && (
              <span className="text-[12px] truncate hidden sm:inline" style={{ color: 'var(--hb-text-muted)' }}>
                {subtitle}
              </span>
            )}
          </div>
        </div>

        {actions && <div data-tauri-drag-region={isRustNetworkLab ? 'false' : undefined} className="hb-title-actions hb-no-drag flex items-center gap-2 shrink-0">{actions}</div>}
      </div>

      {!isMac && (
        <div className="hb-no-drag absolute right-3 top-1/2 -translate-y-1/2 flex items-center gap-0.5">
          <button
            type="button"
            onClick={() => void window.hacbox.windowAction('minimize')}
            className="h-8 w-9 rounded-xl flex items-center justify-center transition-colors hover:bg-black/[0.06] dark:hover:bg-white/[0.08] cursor-pointer"
            style={{ color: 'var(--hb-text-muted)' }}
            aria-label="Minimize"
          >
            <svg width="11" height="11" viewBox="0 0 12 12" fill="none">
              <line x1="2" y1="6" x2="10" y2="6" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
            </svg>
          </button>
          <button
            type="button"
            onClick={() => void window.hacbox.windowAction('maximize')}
            className="h-8 w-9 rounded-xl flex items-center justify-center transition-colors hover:bg-black/[0.06] dark:hover:bg-white/[0.08] cursor-pointer"
            style={{ color: 'var(--hb-text-muted)' }}
            aria-label="Maximize"
          >
            {maximized ? (
              <svg width="11" height="11" viewBox="0 0 12 12" fill="none">
                <rect x="2.2" y="3.8" width="6" height="6" rx="1.4" stroke="currentColor" strokeWidth="1.3" />
                <path d="M4.2 3.8V2.8C4.2 2.2 4.6 1.8 5.2 1.8H9.2C9.8 1.8 10.2 2.2 10.2 2.8V6.8C10.2 7.4 9.8 7.8 9.2 7.8H8.2" stroke="currentColor" strokeWidth="1.3" />
              </svg>
            ) : (
              <svg width="11" height="11" viewBox="0 0 12 12" fill="none">
                <rect x="2" y="2" width="8" height="8" rx="1.8" stroke="currentColor" strokeWidth="1.4" />
              </svg>
            )}
          </button>
          <button
            type="button"
            onClick={() => void window.hacbox.windowAction('close')}
            className="h-8 w-9 rounded-xl flex items-center justify-center transition-colors hover:bg-[#FF3B30] hover:text-white cursor-pointer"
            style={{ color: 'var(--hb-text-muted)' }}
            aria-label="Close"
          >
            <HacIcon glyph="Close" size={13} />
          </button>
        </div>
      )}
    </header>
  )
}
