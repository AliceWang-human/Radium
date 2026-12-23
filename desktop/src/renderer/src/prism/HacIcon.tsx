import React from 'react'

// 1:1 SVG recreation of Android HacIcons.kt (24x24 normalized canvas, 2.15u round-capped strokes,
// soft translucent background fills, and plush active filled state).
export type HacGlyph =
  | 'Dashboard'
  | 'Proxies'
  | 'Profiles'
  | 'Tools'
  | 'Settings'
  | 'Sync'
  | 'Add'
  | 'Search'
  | 'Bolt'
  | 'Grid'
  | 'Cols2'
  | 'Cols3'
  | 'List'
  | 'More'
  | 'Play'
  | 'Pause'
  | 'Stop'
  | 'Speed'
  | 'Tune'
  | 'Traffic'
  | 'Connections'
  | 'Memory'
  | 'LocalProxy'
  | 'Logs'
  | 'Route'
  | 'Apps'
  | 'Link'
  | 'Clipboard'
  | 'Folder'
  | 'Cloud'
  | 'Edit'
  | 'Copy'
  | 'Delete'
  | 'Back'
  | 'ChevronRight'
  | 'ChevronDown'
  | 'Close'
  | 'Check'
  | 'Sort'
  | 'Code'
  | 'ArrowUp'
  | 'ArrowDown'
  | 'Info'
  | 'Help'
  | 'Brand'
  | 'Update'
  | 'Download'
  | 'Key'
  | 'QrCode'
  | 'Gallery'
  | 'Sidebar'
  | 'Monitor'
  | 'Eye'
  | 'EyeOff'
  | 'Layout'
  | 'RuleSets'
  | 'Filter'
  | 'Reset'
  | 'BarChart'
  | 'Export'
  | 'Deduplicate'
  | 'Tailscale'
  | 'Logout'

export const HacIcon: React.FC<{
  glyph: HacGlyph
  size?: number
  color?: string
  filled?: boolean
  className?: string
  style?: React.CSSProperties
}> = ({ glyph, size = 19, color = 'currentColor', filled = false, className = '', style }) => {
  const sw = 2.15
  const softOpacity = filled ? 0.22 : 0.11

  const RRect = (x: number, y: number, w: number, h: number, r: number, active = filled) =>
    active ? (
      <rect x={x} y={y} width={w} height={h} rx={r} fill={color} />
    ) : (
      <>
        <rect x={x} y={y} width={w} height={h} rx={r} fill={color} fillOpacity={softOpacity} />
        <rect x={x} y={y} width={w} height={h} rx={r} fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
      </>
    )

  const renderBody = () => {
    switch (glyph) {
      case 'Dashboard':
        return (
          <>
            {RRect(3.2, 3.2, 7.6, 9.2, 2.8)}
            {RRect(13.2, 3.2, 7.6, 6.2, 2.8)}
            {RRect(3.2, 14.6, 7.6, 6.2, 2.8)}
            {RRect(13.2, 11.6, 7.6, 9.2, 2.8)}
          </>
        )
      case 'Proxies':
        return (
          <>
            <circle cx="12" cy="12" r="8.6" fill={color} fillOpacity={filled ? 0.2 : 0.1} />
            <circle cx="12" cy="12" r="8.6" fill="none" stroke={color} strokeWidth={sw} />
            <ellipse cx="12" cy="12" rx="3.8" ry="8.6" fill="none" stroke={color} strokeWidth="1.9" />
            <line x1="4.1" y1="12" x2="19.9" y2="12" stroke={color} strokeWidth="1.9" strokeLinecap="round" />
            {filled && <circle cx="12" cy="12" r="2.2" fill={color} />}
          </>
        )
      case 'Profiles':
        return (
          <>
            <rect x="5.6" y="3.2" width="12.8" height="5" rx="2.4" fill={color} fillOpacity={filled ? 0.35 : 0.14} />
            {filled ? (
              <>
                <rect x="3.5" y="6.6" width="17" height="14.2" rx="4.2" fill={color} />
                <line x1="7.8" y1="11.8" x2="16.2" y2="11.8" stroke="#FFFFFF" strokeOpacity="0.92" strokeWidth="2.1" strokeLinecap="round" />
                <line x1="7.8" y1="15.8" x2="13.5" y2="15.8" stroke="#FFFFFF" strokeOpacity="0.72" strokeWidth="2.1" strokeLinecap="round" />
              </>
            ) : (
              <>
                <rect x="3.5" y="6.6" width="17" height="14.2" rx="4.2" fill={color} fillOpacity={softOpacity} />
                <rect x="3.5" y="6.6" width="17" height="14.2" rx="4.2" fill="none" stroke={color} strokeWidth={sw} />
                <line x1="7.8" y1="11.8" x2="16.2" y2="11.8" stroke={color} strokeWidth="1.9" strokeLinecap="round" />
                <line x1="7.8" y1="15.6" x2="13.2" y2="15.6" stroke={color} strokeWidth="1.9" strokeLinecap="round" />
              </>
            )}
          </>
        )
      case 'Tools':
        return (
          <>
            <path d="M8.5 7.6V5.6C8.5 4.3 9.4 3.6 10.6 3.6H13.4C14.6 3.6 15.5 4.3 15.5 5.6V7.6" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
            {RRect(3.2, 7.6, 17.6, 12.6, 3.8)}
            {filled ? (
              <line x1="9.2" y1="13" x2="14.8" y2="13" stroke="#FFFFFF" strokeOpacity="0.88" strokeWidth="2.0" strokeLinecap="round" />
            ) : (
              <>
                <line x1="3.8" y1="12.6" x2="20.2" y2="12.6" stroke={color} strokeWidth="1.8" strokeLinecap="round" />
                <line x1="10.2" y1="12.6" x2="13.8" y2="12.6" stroke={color} strokeWidth="2.8" strokeLinecap="round" />
              </>
            )}
          </>
        )
      case 'Settings':
        return (
          <>
            <circle cx="12" cy="12" r="6.8" fill={color} fillOpacity={softOpacity} />
            <circle cx="12" cy="12" r="6.8" fill="none" stroke={color} strokeWidth={sw} />
            <circle cx="12" cy="12" r="2.6" fill={filled ? color : 'none'} stroke={filled ? 'none' : color} strokeWidth={sw} />
            {[
              [12, 2.8, 12, 4.8],
              [12, 19.2, 12, 21.2],
              [2.8, 12, 4.8, 12],
              [19.2, 12, 21.2, 12],
              [5.5, 5.5, 6.9, 6.9],
              [17.1, 17.1, 18.5, 18.5],
              [18.5, 5.5, 17.1, 6.9],
              [6.9, 17.1, 5.5, 18.5]
            ].map(([x1, y1, x2, y2], i) => (
              <line key={i} x1={x1} y1={y1} x2={x2} y2={y2} stroke={color} strokeWidth="2.3" strokeLinecap="round" />
            ))}
          </>
        )
      case 'Sync':
        return (
          <>
            <path d="M5.6 8.3A7.4 7.4 0 0 1 18.7 8.9" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" />
            <path d="M18.4 15.7A7.4 7.4 0 0 1 5.3 15.1" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" />
            <path d="M19.1 5.2L18.7 8.9L15.2 8.4" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
            <path d="M4.9 18.8L5.3 15.1L8.8 15.6" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
          </>
        )
      case 'Add':
        return (
          <>
            <line x1="12" y1="5.2" x2="12" y2="18.8" stroke={color} strokeWidth="2.45" strokeLinecap="round" />
            <line x1="5.2" y1="12" x2="18.8" y2="12" stroke={color} strokeWidth="2.45" strokeLinecap="round" />
          </>
        )
      case 'Search':
        return (
          <>
            <circle cx="10.6" cy="10.6" r="6.6" fill={color} fillOpacity={softOpacity} />
            <circle cx="10.6" cy="10.6" r="6.6" fill="none" stroke={color} strokeWidth={sw} />
            <line x1="15.7" y1="15.7" x2="20" y2="20" stroke={color} strokeWidth="2.45" strokeLinecap="round" />
          </>
        )
      case 'Bolt':
        return (
          <>
            <path d="M13.6 3L6 13H11.6L10.4 21L18 11H12.4Z" fill={color} fillOpacity="0.2" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
          </>
        )
      case 'Grid':
        return (
          <>
            {RRect(3.6, 3.6, 7, 7, 2.4, false)}
            {RRect(13.4, 3.6, 7, 7, 2.4, false)}
            {RRect(3.6, 13.4, 7, 7, 2.4, false)}
            {RRect(13.4, 13.4, 7, 7, 2.4, false)}
          </>
        )
      case 'Cols2':
        return (
          <>
            {RRect(3.6, 4.0, 7.0, 16.0, 2.6, false)}
            {RRect(13.4, 4.0, 7.0, 16.0, 2.6, false)}
          </>
        )
      case 'Cols3':
        return (
          <>
            {RRect(3.0, 4.0, 4.4, 16.0, 2.0, false)}
            {RRect(9.8, 4.0, 4.4, 16.0, 2.0, false)}
            {RRect(16.6, 4.0, 4.4, 16.0, 2.0, false)}
          </>
        )
      case 'List':
        return (
          <>
            {RRect(3.6, 4.4, 16.8, 6.2, 2.6, false)}
            {RRect(3.6, 13.4, 16.8, 6.2, 2.6, false)}
          </>
        )
      case 'More':
        return (
          <>
            <circle cx="6.2" cy="12" r="1.9" fill={color} />
            <circle cx="12" cy="12" r="1.9" fill={color} />
            <circle cx="17.8" cy="12" r="1.9" fill={color} />
          </>
        )
      case 'Play':
        return (
          <path d="M7.4 5.4L18.8 12L7.4 18.6Z" fill={color} stroke={color} strokeWidth="2.4" strokeLinejoin="round" strokeLinecap="round" />
        )
      case 'Pause':
        return (
          <>
            <rect x="6.5" y="5.4" width="3.8" height="13.2" rx="1.9" fill={color} />
            <rect x="13.7" y="5.4" width="3.8" height="13.2" rx="1.9" fill={color} />
          </>
        )
      case 'Stop':
        return <rect x="6" y="6" width="12" height="12" rx="3.8" fill={color} />
      case 'Sidebar':
        return (
          <>
            <rect x="3.5" y="4.5" width="17" height="15" rx="3.6" fill="none" stroke={color} strokeWidth={sw} />
            <rect x="4.6" y="5.6" width="4.6" height="12.8" rx="2.1" fill={color} fillOpacity={softOpacity} />
            <line x1="9.6" y1="4.8" x2="9.6" y2="19.2" stroke={color} strokeWidth={sw} strokeLinecap="round" />
          </>
        )
      case 'Speed':
        return (
          <path
            d="M3.2 14.8C6 14.8 6.8 7 9.8 7C12.6 7 13.2 16.8 16 16.8C18.2 16.8 18.8 11.4 20.8 11.4"
            fill="none"
            stroke={color}
            strokeWidth={sw}
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )
      case 'Tune':
        return (
          <>
            <line x1="4" y1="8.2" x2="20" y2="8.2" stroke={color} strokeWidth="2.1" strokeLinecap="round" />
            <line x1="4" y1="15.8" x2="20" y2="15.8" stroke={color} strokeWidth="2.1" strokeLinecap="round" />
            <circle cx="9.2" cy="8.2" r="2.7" fill={color} />
            <circle cx="14.8" cy="15.8" r="2.7" fill={color} />
          </>
        )
      case 'Traffic':
        return (
          <>
            <line x1="8.2" y1="18.2" x2="8.2" y2="6.2" stroke={color} strokeWidth="2.1" strokeLinecap="round" />
            <path d="M5 9.2L8.2 5.8L11.4 9.2" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
            <line x1="15.8" y1="5.8" x2="15.8" y2="17.8" stroke={color} strokeWidth="2.1" strokeLinecap="round" />
            <path d="M12.6 14.8L15.8 18.2L19 14.8" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
          </>
        )
      case 'Connections':
        return (
          <>
            <line x1="12" y1="5.8" x2="6.2" y2="17.2" stroke={color} strokeWidth="2" strokeLinecap="round" />
            <line x1="12" y1="5.8" x2="17.8" y2="17.2" stroke={color} strokeWidth="2" strokeLinecap="round" />
            <line x1="6.2" y1="17.2" x2="17.8" y2="17.2" stroke={color} strokeWidth="2" strokeLinecap="round" />
            <circle cx="12" cy="5.8" r="2.7" fill={color} />
            <circle cx="6.2" cy="17.2" r="2.7" fill={color} />
            <circle cx="17.8" cy="17.2" r="2.7" fill={color} />
          </>
        )
      case 'Memory':
        return (
          <>
            {RRect(5.6, 5.6, 12.8, 12.8, 3.4, false)}
            {RRect(9.2, 9.2, 5.6, 5.6, 1.8, true)}
            {[9.5, 14.5].map((v) => (
              <React.Fragment key={v}>
                <line x1={v} y1="3" x2={v} y2="5.2" stroke={color} strokeWidth="2" strokeLinecap="round" />
                <line x1={v} y1="18.8" x2={v} y2="21" stroke={color} strokeWidth="2" strokeLinecap="round" />
                <line x1="3" y1={v} x2="5.2" y2={v} stroke={color} strokeWidth="2" strokeLinecap="round" />
                <line x1="18.8" y1={v} x2="21" y2={v} stroke={color} strokeWidth="2" strokeLinecap="round" />
              </React.Fragment>
            ))}
          </>
        )
      case 'LocalProxy':
        return (
          <>
            {RRect(3.6, 4.4, 16.8, 6.2, 2.8, false)}
            {RRect(3.6, 13.4, 16.8, 6.2, 2.8, false)}
            <circle cx="7.2" cy="7.5" r="1.3" fill={color} />
            <circle cx="7.2" cy="16.5" r="1.3" fill={color} />
          </>
        )
      case 'Logs':
        return (
          <>
            {RRect(3.4, 4.2, 17.2, 15.6, 4.2, false)}
            <path d="M7.4 9.6L10.6 12.2L7.4 14.8" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
            <line x1="12.6" y1="14.8" x2="16.6" y2="14.8" stroke={color} strokeWidth="2.1" strokeLinecap="round" />
          </>
        )
      case 'Route':
        return (
          <>
            <circle cx="6.5" cy="6.5" r="2.3" fill={color} />
            <circle cx="17.5" cy="17.5" r="2.3" fill={color} />
            <path d="M6.5 9C6.5 14.5 17.5 9.5 17.5 15" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" />
          </>
        )
      case 'Apps':
        return (
          <>
            {RRect(3.8, 3.8, 6.8, 6.8, 2.6, false)}
            {RRect(13.4, 3.8, 6.8, 6.8, 2.6, false)}
            {RRect(3.8, 13.4, 6.8, 6.8, 2.6, false)}
            {RRect(13.4, 13.4, 6.8, 6.8, 2.6, false)}
          </>
        )
      case 'Link':
        return (
          <>
            <rect x="3.4" y="8.2" width="9.4" height="7.6" rx="3.8" fill="none" stroke={color} strokeWidth={sw} />
            <rect x="11.2" y="8.2" width="9.4" height="7.6" rx="3.8" fill="none" stroke={color} strokeWidth={sw} />
          </>
        )
      case 'Clipboard':
        return (
          <>
            {RRect(5.2, 5.2, 13.6, 15.6, 3.6, false)}
            {RRect(8.6, 3.2, 6.8, 3.8, 1.8, true)}
            <line x1="8.6" y1="11.8" x2="15.4" y2="11.8" stroke={color} strokeWidth="2" strokeLinecap="round" />
            <line x1="8.6" y1="15.6" x2="13.4" y2="15.6" stroke={color} strokeWidth="2" strokeLinecap="round" />
          </>
        )
      case 'Folder':
        return (
          <path
            d="M3.6 7.2Q3.6 4.8 6 4.8H9.4L11.4 7.2H18Q20.4 7.2 20.4 9.6V16.8Q20.4 19.2 18 19.2H6Q3.6 19.2 3.6 16.8Z"
            fill={color}
            fillOpacity={softOpacity}
            stroke={color}
            strokeWidth={sw}
            strokeLinejoin="round"
          />
        )
      case 'Cloud':
        return (
          <path
            d="M7.4 17.6H17.2C20 17.6 20.8 13.6 18.2 12.2C18.4 8.2 14 5.8 10.6 7.8C7.2 7.4 4.4 10.4 5.2 13.4C3.4 14.6 4.4 17.6 7.4 17.6Z"
            fill={color}
            fillOpacity={softOpacity}
            stroke={color}
            strokeWidth={sw}
            strokeLinejoin="round"
          />
        )
      case 'Edit':
        return (
          <path
            d="M4.8 19.2L9 18.2L18.8 8.4Q20.2 7 18.8 5.6L18.4 5.2Q17 3.8 15.6 5.2L5.8 15Z"
            fill={color}
            fillOpacity={softOpacity}
            stroke={color}
            strokeWidth={sw}
            strokeLinejoin="round"
          />
        )
      case 'Copy':
        return (
          <>
            {RRect(8.4, 8.4, 11.4, 11.4, 3, false)}
            <rect x="4.2" y="4.2" width="11.4" height="11.4" rx="3" fill="none" stroke={color} strokeWidth={sw} />
          </>
        )
      case 'Delete':
        return (
          <>
            <line x1="4.5" y1="7" x2="19.5" y2="7" stroke={color} strokeWidth="2.1" strokeLinecap="round" />
            <rect x="9.2" y="3.8" width="5.6" height="3" rx="1.5" fill="none" stroke={color} strokeWidth={sw} />
            {RRect(6.4, 7.4, 11.2, 12.8, 3, false)}
            <line x1="10" y1="11.2" x2="10" y2="16.4" stroke={color} strokeWidth="1.9" strokeLinecap="round" />
            <line x1="14" y1="11.2" x2="14" y2="16.4" stroke={color} strokeWidth="1.9" strokeLinecap="round" />
          </>
        )
      case 'Back':
        return <path d="M14.8 6L8.8 12L14.8 18" fill="none" stroke={color} strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
      case 'ChevronRight':
        return <path d="M9.4 6.4L15 12L9.4 17.6" fill="none" stroke={color} strokeWidth="2.3" strokeLinecap="round" strokeLinejoin="round" />
      case 'ChevronDown':
        return <path d="M6.4 9.4L12 15L17.6 9.4" fill="none" stroke={color} strokeWidth="2.3" strokeLinecap="round" strokeLinejoin="round" />
      case 'Close':
        return (
          <>
            <line x1="6.5" y1="6.5" x2="17.5" y2="17.5" stroke={color} strokeWidth="2.4" strokeLinecap="round" />
            <line x1="17.5" y1="6.5" x2="6.5" y2="17.5" stroke={color} strokeWidth="2.4" strokeLinecap="round" />
          </>
        )
      case 'Check':
        return <path d="M5.6 12.4L10.2 17L18.6 7.6" fill="none" stroke={color} strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      case 'Sort':
        return (
          <>
            <line x1="8.2" y1="18.2" x2="8.2" y2="5.8" stroke={color} strokeWidth={sw} strokeLinecap="round" />
            <path d="M5 9L8.2 5.8L11.4 9" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
            <line x1="15.8" y1="5.8" x2="15.8" y2="18.2" stroke={color} strokeWidth={sw} strokeLinecap="round" />
            <path d="M12.6 15L15.8 18.2L19 15" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
          </>
        )
      case 'Code':
        return (
          <>
            <path d="M8.8 7.2L4.2 12L8.8 16.8" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
            <path d="M15.2 7.2L19.8 12L15.2 16.8" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
          </>
        )
      case 'ArrowUp':
        return (
          <>
            <line x1="12" y1="18.2" x2="12" y2="6.2" stroke={color} strokeWidth="2.3" strokeLinecap="round" />
            <path d="M7.4 10.6L12 5.8L16.6 10.6" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
          </>
        )
      case 'ArrowDown':
        return (
          <>
            <line x1="12" y1="5.8" x2="12" y2="17.8" stroke={color} strokeWidth="2.3" strokeLinecap="round" />
            <path d="M7.4 13.4L12 18.2L16.6 13.4" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
          </>
        )
      case 'Info':
        return (
          <>
            <circle cx="12" cy="12" r="8.4" fill={filled ? color : 'none'} fillOpacity={filled ? 0.16 : 0} stroke={filled ? 'none' : color} strokeWidth={sw} />
            <circle cx="12" cy="8.2" r="1.25" fill={color} />
            <line x1="12" y1="11.4" x2="12" y2="16" stroke={color} strokeWidth="2.1" strokeLinecap="round" />
          </>
        )
      case 'Help':
        return (
          <>
            <circle cx="12" cy="12" r="8.4" fill={color} fillOpacity={softOpacity} />
            <circle cx="12" cy="12" r="8.4" fill="none" stroke={color} strokeWidth={sw} />
            <path
              d="M9.6 9.5C9.6 8.1 10.7 7.1 12.1 7.1C13.5 7.1 14.6 8 14.6 9.3C14.6 10.4 13.8 11 12.9 11.5C12.2 11.9 12 12.3 12 13.1"
              fill="none"
              stroke={color}
              strokeWidth="2.05"
              strokeLinecap="round"
            />
            <circle cx="12" cy="16.4" r="1.15" fill={color} />
          </>
        )
      case 'Brand':
        return (
          <>
            <path d="M12 3.6L19.2 7.8V16.2L12 20.4L4.8 16.2V7.8Z" fill={filled ? color : 'none'} fillOpacity="0.16" stroke={color} strokeWidth="2" strokeLinejoin="round" />
            <line x1="12" y1="12" x2="12" y2="20" stroke={color} strokeWidth="1.9" strokeLinecap="round" />
            <line x1="12" y1="12" x2="18.8" y2="8.1" stroke={color} strokeWidth="1.9" strokeLinecap="round" />
            <line x1="12" y1="12" x2="5.2" y2="8.1" stroke={color} strokeWidth="1.9" strokeLinecap="round" />
          </>
        )
      case 'Update':
        return (
          <>
            <circle cx="12" cy="12" r="8.6" fill={filled ? color : 'none'} fillOpacity="0.18" stroke={filled ? 'none' : color} strokeWidth={sw} />
            <line x1="12" y1="15.8" x2="12" y2="8.4" stroke={color} strokeWidth="2.2" strokeLinecap="round" />
            <path d="M8.6 11.4L12 8L15.4 11.4" fill="none" stroke={color} strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
          </>
        )
      case 'Download':
        return (
          <>
            <line x1="12" y1="4.8" x2="12" y2="15.2" stroke={color} strokeWidth="2.2" strokeLinecap="round" />
            <path d="M8 11.6L12 15.6L16 11.6" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
            <path d="M5.4 17.6V18.4Q5.4 19.6 6.8 19.6H17.2Q18.6 19.6 18.6 18.4V17.6" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" />
          </>
        )
      case 'Key':
        return (
          <>
            <circle cx="8.4" cy="12" r="4" fill="none" stroke={color} strokeWidth={sw} />
            <line x1="12.4" y1="12" x2="19.6" y2="12" stroke={color} strokeWidth="2.2" strokeLinecap="round" />
            <line x1="16.6" y1="12" x2="16.6" y2="15.2" stroke={color} strokeWidth="2.1" strokeLinecap="round" />
            <line x1="19.2" y1="12" x2="19.2" y2="14.5" stroke={color} strokeWidth="2.1" strokeLinecap="round" />
          </>
        )
      case 'QrCode':
        return (
          <>
            {RRect(3.6, 3.6, 6.4, 6.4, 1.8, false)}
            {RRect(14, 3.6, 6.4, 6.4, 1.8, false)}
            {RRect(3.6, 14, 6.4, 6.4, 1.8, false)}
            <circle cx="6.8" cy="6.8" r="1.15" fill={color} />
            <circle cx="17.2" cy="6.8" r="1.15" fill={color} />
            <circle cx="6.8" cy="17.2" r="1.15" fill={color} />
            {RRect(14, 14, 2.5, 2.5, 0.8, true)}
            {RRect(18, 14, 2.4, 2.4, 0.8, true)}
            {RRect(14, 18, 2.4, 2.4, 0.8, true)}
            {RRect(17.6, 17.6, 2.8, 2.8, 0.9, true)}
          </>
        )
      case 'Gallery':
        return (
          <>
            {RRect(3.6, 4.6, 16.8, 14.8, 3.2, false)}
            <circle cx="8.6" cy="9.4" r="1.55" fill={color} />
            <path d="M4.6 17L9.4 12.6L12.6 15.4L15.6 11.8L19.6 16.6" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
          </>
        )
      case 'Monitor':
        return (
          <>
            {RRect(2.8, 3.8, 18.4, 12.6, 3.2)}
            <path
              d="M6.6 10.6H9.1L10.6 7.8L12.7 13.0L14.3 9.8H17.4"
              fill="none"
              stroke={filled ? 'var(--hb-card)' : color}
              strokeWidth={1.85}
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <line x1="9.2" y1="20.0" x2="14.8" y2="20.0" stroke={color} strokeWidth={sw} strokeLinecap="round" />
            <line x1="12.0" y1="16.4" x2="12.0" y2="20.0" stroke={color} strokeWidth={sw} strokeLinecap="round" />
          </>
        )
      case 'Eye':
        return (
          <>
            <path
              d="M2.8 12C4.9 7.8 8.2 6 12 6C15.8 6 19.1 7.8 21.2 12C19.1 16.2 15.8 18 12 18C8.2 18 4.9 16.2 2.8 12Z"
              fill={color}
              fillOpacity={softOpacity}
              stroke={color}
              strokeWidth={sw}
              strokeLinejoin="round"
            />
            <circle cx="12" cy="12" r="2.8" fill="none" stroke={color} strokeWidth={sw} />
          </>
        )
      case 'EyeOff':
        return (
          <>
            <path
              d="M9.9 6.3C10.6 6.1 11.3 6 12 6C15.8 6 19.1 7.8 21.2 12C20.4 13.6 19.4 14.9 18.2 15.9M14.3 17.7C13.5 17.9 12.8 18 12 18C8.2 18 4.9 16.2 2.8 12C3.9 9.8 5.4 8.2 7.1 7.2"
              fill="none"
              stroke={color}
              strokeWidth={sw}
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <line x1="4.2" y1="4.2" x2="19.8" y2="19.8" stroke={color} strokeWidth={sw} strokeLinecap="round" />
          </>
        )
      case 'Layout':
        return (
          <>
            {RRect(3.2, 3.4, 17.6, 7.0, 2.8)}
            {RRect(3.2, 12.8, 7.6, 7.8, 2.6)}
            {RRect(13.2, 12.8, 7.6, 7.8, 2.6, false)}
          </>
        )
      case 'RuleSets':
        return (
          <>
            <path
              d="M12 3.6L20.2 8.1L12 12.6L3.8 8.1Z"
              fill={color}
              fillOpacity={filled ? 1 : softOpacity}
              stroke={color}
              strokeWidth={sw}
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <path
              d="M4 12.4L12 16.7L20 12.4"
              fill="none"
              stroke={color}
              strokeWidth={sw}
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <path
              d="M4 16.4L12 20.6L20 16.4"
              fill="none"
              stroke={color}
              strokeWidth={sw}
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </>
        )
      case 'Filter':
        return (
          <path
            d="M3.8 5.2H20.2L14.1 12.2V17.6L9.9 19.6V12.2Z"
            fill={color}
            fillOpacity={filled ? 1 : softOpacity}
            stroke={color}
            strokeWidth={sw}
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )
      case 'Reset':
        return (
          <>
            <path
              d="M6.1 7.9A7.2 7.2 0 1 1 5.6 15.4"
              fill="none"
              stroke={color}
              strokeWidth={sw}
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <path
              d="M4.6 4.6V9.2H9.2"
              fill="none"
              stroke={color}
              strokeWidth={sw}
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </>
        )
      case 'BarChart':
        return (
          <>
            {RRect(4.2, 12.6, 3.8, 7.6, 1.9)}
            {RRect(10.1, 4.2, 3.8, 16.0, 1.9)}
            {RRect(16.0, 8.8, 3.8, 11.4, 1.9)}
          </>
        )
      case 'Export':
        return (
          <>
            <line x1="12" y1="14.5" x2="12" y2="4.6" stroke={color} strokeWidth={sw} strokeLinecap="round" />
            <path d="M8.2 8.4L12 4.6L15.8 8.4" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
            <path
              d="M5 13.8V16.8C5 18.4 6.1 19.5 7.7 19.5H16.3C17.9 19.5 19 18.4 19 16.8V13.8"
              fill="none"
              stroke={color}
              strokeWidth={sw}
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </>
        )
      case 'Deduplicate':
        return (
          <>
            <path
              d="M8.5 7.4V5.9C8.5 4.7 9.4 3.8 10.6 3.8H18.1C19.3 3.8 20.2 4.7 20.2 5.9V13.4C20.2 14.6 19.3 15.5 18.1 15.5H16.6"
              fill="none"
              stroke={color}
              strokeWidth={sw}
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeOpacity="0.65"
            />
            {RRect(3.8, 8.5, 11.7, 11.7, 2.8)}
            <line x1="7.2" y1="14.35" x2="12.1" y2="14.35" stroke={filled ? '#FFFFFF' : color} strokeWidth={sw} strokeLinecap="round" />
          </>
        )
      case 'Tailscale':
        return (
          <>
            {/* Iconic 3x3 Tailscale dot grid: top row subtle, middle row + bottom-center solid */}
            <circle cx="6.2" cy="6.2" r="2.0" fill={color} fillOpacity="0.28" />
            <circle cx="12" cy="6.2" r="2.0" fill={color} fillOpacity="0.28" />
            <circle cx="17.8" cy="6.2" r="2.0" fill={color} fillOpacity="0.28" />
            <circle cx="6.2" cy="12" r="2.1" fill={color} />
            <circle cx="12" cy="12" r="2.1" fill={color} />
            <circle cx="17.8" cy="12" r="2.1" fill={color} />
            <circle cx="6.2" cy="17.8" r="2.0" fill={color} fillOpacity="0.28" />
            <circle cx="12" cy="17.8" r="2.1" fill={color} />
            <circle cx="17.8" cy="17.8" r="2.0" fill={color} fillOpacity="0.28" />
          </>
        )
      case 'Logout':
        return (
          <>
            <path
              d="M10.2 4.6H6.8C5.4 4.6 4.4 5.6 4.4 7V17C4.4 18.4 5.4 19.4 6.8 19.4H10.2"
              fill="none"
              stroke={color}
              strokeWidth={sw}
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <line x1="10.4" y1="12" x2="19.6" y2="12" stroke={color} strokeWidth={sw} strokeLinecap="round" />
            <path d="M16 8.4L19.6 12L16 15.6" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" />
          </>
        )
    }
  }

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      className={className}
      style={{
        flexShrink: 0,
        transition: 'transform 220ms cubic-bezier(0.34, 1.56, 0.64, 1)',
        transform: filled ? 'scale(1.05)' : 'scale(1)',
        ...style
      }}
    >
      {renderBody()}
    </svg>
  )
}

export const HacBoxAppIcon: React.FC<{ size?: number; className?: string }> = ({
  size = 28,
  className = ''
}) => {
  const uid = React.useId().replace(/:/g, '')
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 72 72"
      fill="none"
      className={className}
      style={{ borderRadius: Math.round(size * 0.28), flexShrink: 0 }}
    >
      <defs>
        <linearGradient id={`bg-${uid}`} x1="0" y1="0" x2="72" y2="72" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="var(--hb-card)" />
          <stop offset="100%" stopColor="var(--hb-block)" />
        </linearGradient>
        <linearGradient id={`cube-${uid}`} x1="16" y1="12" x2="60" y2="57" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="var(--hb-primary)" stopOpacity="0.72" />
          <stop offset="55%" stopColor="var(--hb-primary)" stopOpacity="1" />
          <stop offset="100%" stopColor="var(--hb-primary)" stopOpacity="0.86" />
        </linearGradient>
      </defs>
      <rect x="0" y="0" width="72" height="72" rx="18" fill={`url(#bg-${uid})`} />
      <rect x="15" y="12" width="45" height="45" rx="11" fill={`url(#cube-${uid})`} />
      <rect x="9" y="24" width="39" height="39" rx="10" fill="white" fillOpacity="0.80" />
      <rect x="9.8" y="24.8" width="37.4" height="37.4" rx="9.5" stroke="white" strokeOpacity="0.92" strokeWidth="1.6" />
      <rect x="19" y="31" width="25" height="25" rx="6" fill="var(--hb-primary)" fillOpacity="0.28" />
      <rect x="0.5" y="0.5" width="71" height="71" rx="17.5" stroke="var(--hb-divider)" strokeWidth="1" />
    </svg>
  )
}
