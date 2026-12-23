import React from 'react'

// Crisp, 100% offline-ready vector brand marks for all 23 curated App Bundles.
// Automatically falls back to these HiDPI squircle emblems whenever a local .exe/.app icon
// cannot be extracted (CLI tools like Git/npm/pip/Cargo, or apps not yet installed).
export const AppBundleIcon: React.FC<{
  id: string
  iconData?: string
  size?: number
}> = ({ id, iconData, size = 36 }) => {
  if (iconData) {
    return (
      <img
        src={iconData}
        alt=""
        style={{ width: size, height: size }}
        className="rounded-[11px] object-contain shrink-0"
      />
    )
  }

  const badge = renderBrandSvg(id)
  return (
    <div
      className="rounded-[11px] flex items-center justify-center shrink-0 overflow-hidden select-none"
      style={{
        width: size,
        height: size,
        background: badge.bg
      }}
    >
      <svg width={size * 0.62} height={size * 0.62} viewBox="0 0 24 24" fill="none">
        {badge.body}
      </svg>
    </div>
  )
}

function renderBrandSvg(id: string): { bg: string; body: React.ReactNode } {
  switch (id) {
    case 'antigravity':
      return {
        bg: 'linear-gradient(135deg, #2563EB 0%, #6366F1 100%)',
        body: (
          <>
            <path d="M12 3.2L19.4 18.8H15.6L12 10.9L8.4 18.8H4.6L12 3.2Z" fill="#FFFFFF" />
            <ellipse
              cx="12"
              cy="14.4"
              rx="8.5"
              ry="2.6"
              transform="rotate(-14 12 14.4)"
              stroke="#93C5FD"
              strokeWidth="1.7"
            />
          </>
        )
      }

    case 'cursor':
      return {
        bg: 'linear-gradient(135deg, #18181B 0%, #27272A 100%)',
        body: (
          <>
            <polygon points="12,2.8 20.2,7.5 20.2,16.5 12,21.2 3.8,16.5 3.8,7.5" fill="#3F3F46" />
            <polygon points="12,2.8 20.2,7.5 12,12.2 3.8,7.5" fill="#F4F4F5" />
            <polygon points="12,12.2 20.2,7.5 20.2,16.5 12,21.2" fill="#A1A1AA" />
          </>
        )
      }

    case 'vscode':
      return {
        bg: 'linear-gradient(135deg, #007ACC 0%, #1F9CF0 100%)',
        body: (
          <>
            <path
              d="M17.6 3.4L20.8 5V19L17.6 20.6L8.8 13.7L4.7 16.8L3.2 15.9V8.1L4.7 7.2L8.8 10.3L17.6 3.4Z"
              fill="#FFFFFF"
            />
            <polygon points="17.2,7.8 11.7,12 17.2,16.2" fill="#007ACC" />
          </>
        )
      }

    case 'windsurf':
      return {
        bg: 'linear-gradient(135deg, #0891B2 0%, #10B981 100%)',
        body: (
          <path
            d="M3.5 15.5C5.8 15.5 7.2 8.5 10.2 8.5C12.8 8.5 13.2 14.2 15.8 14.2C17.8 14.2 19 10.4 20.8 7.5"
            stroke="#FFFFFF"
            strokeWidth="2.8"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )
      }

    case 'trae':
      return {
        bg: 'linear-gradient(135deg, #111827 0%, #1F2937 100%)',
        body: (
          <>
            <rect x="4" y="4.5" width="16" height="4.2" rx="1.6" fill="#FF3B5C" />
            <rect x="9.6" y="8.7" width="4.8" height="11.2" rx="1.6" fill="#FFFFFF" />
          </>
        )
      }

    case 'codex_claude':
      return {
        bg: 'linear-gradient(135deg, #D97757 0%, #C25E3E 100%)',
        body: (
          <path
            d="M12 3V21M3 12H21M5.6 5.6L18.4 18.4M18.4 5.6L5.6 18.4"
            stroke="#FFFFFF"
            strokeWidth="2.3"
            strokeLinecap="round"
          />
        )
      }

    case 'jetbrains':
      return {
        bg: 'linear-gradient(135deg, #FE315D 0%, #F97A12 52%, #6B57FF 100%)',
        body: (
          <>
            <rect x="3.5" y="3.5" width="17" height="17" rx="3.2" fill="#111827" />
            <path d="M6.8 16.6H14.2" stroke="#FFFFFF" strokeWidth="2.2" strokeLinecap="round" />
            <path d="M7 9.5H10.6M8.8 7.6V12.2" stroke="#FFFFFF" strokeWidth="1.9" strokeLinecap="round" />
            <path d="M13.5 7.6H16.2C17.1 7.6 17.6 8.1 17.6 8.9C17.6 9.6 17.1 10 16.4 10.1C17.3 10.2 17.8 10.7 17.8 11.4C17.8 12.2 17.2 12.7 16.2 12.7H13.5V7.6Z" stroke="#FFFFFF" strokeWidth="1.5" strokeLinejoin="round" />
          </>
        )
      }

    case 'git':
      return {
        bg: 'linear-gradient(135deg, #F05032 0%, #DE3B1D 100%)',
        body: (
          <>
            <path d="M8.5 6.5V17.5M8.5 9.5L15.5 14.5" stroke="#FFFFFF" strokeWidth="2.2" strokeLinecap="round" />
            <circle cx="8.5" cy="6.5" r="2.3" fill="#FFFFFF" />
            <circle cx="8.5" cy="17.5" r="2.3" fill="#FFFFFF" />
            <circle cx="15.5" cy="14.5" r="2.3" fill="#FFFFFF" />
          </>
        )
      }

    case 'npm_pnpm':
      return {
        bg: 'linear-gradient(135deg, #CB3837 0%, #E04F3E 100%)',
        body: (
          <>
            <rect x="3.5" y="6" width="17" height="12" rx="2.4" fill="#FFFFFF" />
            <path d="M6.5 15V9H10.5V15M8.5 10.8V15M12.5 9H17.5V15M15 10.8V15" stroke="#CB3837" strokeWidth="1.8" strokeLinecap="square" />
          </>
        )
      }

    case 'python_uv':
      return {
        bg: 'linear-gradient(135deg, #3776AB 0%, #2B5B84 100%)',
        body: (
          <>
            <path
              d="M11.8 3.5H14.5C16.2 3.5 17 4.4 17 6V9.2C17 10.6 15.9 11.6 14.5 11.6H9.5C7.9 11.6 6.8 12.6 6.8 14.1V15.5H5.4C4.2 15.5 3.5 14.5 3.5 12.8V10.6C3.5 8.9 4.5 7.9 6.2 7.9H11.5V6.6H7.2V5.8C7.2 4.3 8.5 3.5 11.8 3.5Z"
              fill="#FFFFFF"
            />
            <path
              d="M12.2 20.5H9.5C7.8 20.5 7 19.6 7 18V14.8C7 13.4 8.1 12.4 9.5 12.4H14.5C16.1 12.4 17.2 11.4 17.2 9.9V8.5H18.6C19.8 8.5 20.5 9.5 20.5 11.2V13.4C20.5 15.1 19.5 16.1 17.8 16.1H12.5V17.4H16.8V18.2C16.8 19.7 15.5 20.5 12.2 20.5Z"
              fill="#FFD43B"
            />
            <circle cx="9.2" cy="5.7" r="1" fill="#3776AB" />
            <circle cx="14.8" cy="18.3" r="1" fill="#3776AB" />
          </>
        )
      }

    case 'docker':
      return {
        bg: 'linear-gradient(135deg, #2496ED 0%, #0D74D1 100%)',
        body: (
          <>
            <rect x="6" y="9.2" width="2.7" height="2.4" rx="0.5" fill="#FFFFFF" />
            <rect x="9.4" y="9.2" width="2.7" height="2.4" rx="0.5" fill="#FFFFFF" />
            <rect x="12.8" y="9.2" width="2.7" height="2.4" rx="0.5" fill="#FFFFFF" />
            <rect x="9.4" y="6.1" width="2.7" height="2.4" rx="0.5" fill="#FFFFFF" />
            <rect x="12.8" y="6.1" width="2.7" height="2.4" rx="0.5" fill="#FFFFFF" />
            <path
              d="M3.5 12.8H18.5C19.6 12.8 20.5 12 20.8 11.1C21.3 12 21.2 13.4 20.3 14.3C19.2 17.5 16.2 19.2 11.6 19.2C6.8 19.2 3.8 16.8 3.5 12.8Z"
              fill="#FFFFFF"
            />
          </>
        )
      }

    case 'cargo_go':
      return {
        bg: 'linear-gradient(135deg, #00ADD8 0%, #007D9C 100%)',
        body: (
          <>
            <circle cx="12" cy="12" r="5.2" stroke="#FFFFFF" strokeWidth="2.3" />
            <path
              d="M12 3.5V6.2M12 17.8V20.5M3.5 12H6.2M17.8 12H20.5M6 6L7.9 7.9M16.1 16.1L18 18M18 6L16.1 7.9M7.9 16.1L6 18"
              stroke="#FFFFFF"
              strokeWidth="2.1"
              strokeLinecap="round"
            />
          </>
        )
      }

    case 'telegram':
      return {
        bg: 'linear-gradient(135deg, #2AABEE 0%, #229ED9 100%)',
        body: (
          <path
            d="M20.2 4.6L3.4 11.1C2.6 11.4 2.6 12.5 3.4 12.8L7.6 14.1L16.8 8.3L10.3 14.9L10.1 18.8C10.1 19.4 10.8 19.7 11.2 19.3L13.5 17.1L17.4 19.9C18 20.3 18.8 20 19 19.3L21.3 5.8C21.4 5 20.9 4.3 20.2 4.6Z"
            fill="#FFFFFF"
          />
        )
      }

    case 'discord':
      return {
        bg: 'linear-gradient(135deg, #5865F2 0%, #4752C4 100%)',
        body: (
          <>
            <path
              d="M18.4 6.6C17.1 6 15.8 5.6 14.4 5.4L13.9 6.4C12.6 6.2 11.4 6.2 10.1 6.4L9.6 5.4C8.2 5.6 6.9 6 5.6 6.6C3.4 9.9 2.8 13.1 3.1 16.3C4.6 17.4 6.1 18.1 7.7 18.6L8.7 17.1C8.1 16.9 7.6 16.6 7.1 16.3L7.5 16C10.4 17.3 13.6 17.3 16.5 16L16.9 16.3C16.4 16.6 15.9 16.9 15.3 17.1L16.3 18.6C17.9 18.1 19.4 17.4 20.9 16.3C21.3 12.6 20.2 9.4 18.4 6.6Z"
              fill="#FFFFFF"
            />
            <circle cx="9.1" cy="12.7" r="1.4" fill="#5865F2" />
            <circle cx="14.9" cy="12.7" r="1.4" fill="#5865F2" />
          </>
        )
      }

    case 'slack':
      return {
        bg: 'linear-gradient(135deg, #4A154B 0%, #611F69 100%)',
        body: (
          <>
            <rect x="9.3" y="3.5" width="2.7" height="7.5" rx="1.35" fill="#36C5F0" />
            <rect x="13" y="9.3" width="7.5" height="2.7" rx="1.35" fill="#2EB67D" />
            <rect x="12" y="13" width="2.7" height="7.5" rx="1.35" fill="#ECB22E" />
            <rect x="3.5" y="12" width="7.5" height="2.7" rx="1.35" fill="#E01E5A" />
          </>
        )
      }

    case 'notion':
      return {
        bg: 'linear-gradient(135deg, #222222 0%, #3F3F46 100%)',
        body: (
          <>
            <rect x="4.2" y="4.2" width="15.6" height="15.6" rx="2.6" stroke="#FFFFFF" strokeWidth="1.9" />
            <path d="M8.6 16.2V7.8L15.4 16.2V7.8" stroke="#FFFFFF" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" />
          </>
        )
      }

    case 'chrome':
      return {
        bg: 'linear-gradient(135deg, #FFFFFF 0%, #F1F5F9 100%)',
        body: (
          <>
            <circle cx="12" cy="12" r="8.8" fill="#FBBC05" />
            <path d="M12 3.2A8.8 8.8 0 0 1 19.6 7.6H12V3.2Z" fill="#EA4335" />
            <path d="M4.4 7.6A8.8 8.8 0 0 1 19.6 7.6H12A4.4 4.4 0 0 0 8.2 9.8L4.4 7.6Z" fill="#EA4335" />
            <path d="M4.4 7.6A8.8 8.8 0 0 0 12 20.8L15.8 14.2A4.4 4.4 0 0 1 8.2 9.8L4.4 7.6Z" fill="#34A853" />
            <circle cx="12" cy="12" r="4.6" fill="#FFFFFF" />
            <circle cx="12" cy="12" r="3.4" fill="#4285F4" />
          </>
        )
      }

    case 'edge':
      return {
        bg: 'linear-gradient(135deg, #0078D4 0%, #00C6B2 100%)',
        body: (
          <path
            d="M18.8 15.2C17.4 18 14.4 19.8 11 19.6C6.4 19.3 3.4 15.2 4.2 10.6C5 6.4 8.8 3.6 13.1 4.1C17.2 4.6 19.8 7.8 19.8 11.4C19.8 12.1 19.2 12.6 18.5 12.6H9.6C9.8 14.4 11.4 15.6 13.4 15.6C15.1 15.6 16.7 15 17.9 14.1"
            stroke="#FFFFFF"
            strokeWidth="2.4"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )
      }

    case 'firefox':
      return {
        bg: 'linear-gradient(135deg, #FF7139 0%, #E6396F 55%, #7B3FE4 100%)',
        body: (
          <>
            <circle cx="12" cy="12.4" r="7.4" stroke="#FFFFFF" strokeWidth="2.3" />
            <path
              d="M17.5 7.4C16.2 5.4 13.4 4.4 11.2 5.4C9.4 6.2 8.7 8.4 9.9 10.1C11 11.7 13.6 11.5 14.6 10.2"
              stroke="#FFE066"
              strokeWidth="2.1"
              strokeLinecap="round"
            />
          </>
        )
      }

    case 'brave_arc':
      return {
        bg: 'linear-gradient(135deg, #FB542B 0%, #F59E0B 100%)',
        body: (
          <path
            d="M12 3.4L19 6.6L17.4 15.6L12 20.6L6.6 15.6L5 6.6L12 3.4Z"
            stroke="#FFFFFF"
            strokeWidth="2.1"
            strokeLinejoin="round"
            fill="rgba(255,255,255,0.16)"
          />
        )
      }

    case 'steam':
      return {
        bg: 'linear-gradient(135deg, #171A21 0%, #1B2838 55%, #2A475E 100%)',
        body: (
          <>
            <circle cx="15.3" cy="8.7" r="3.4" stroke="#FFFFFF" strokeWidth="2" />
            <circle cx="15.3" cy="8.7" r="1.3" fill="#FFFFFF" />
            <circle cx="8.2" cy="15.6" r="2.7" stroke="#FFFFFF" strokeWidth="2" />
            <path d="M12.7 10.6L10.3 13.6M4 13.8L7.4 15.1" stroke="#FFFFFF" strokeWidth="2.2" strokeLinecap="round" />
          </>
        )
      }

    case 'epic':
      return {
        bg: 'linear-gradient(135deg, #1F2937 0%, #111827 100%)',
        body: (
          <>
            <path
              d="M5.5 4.2H18.5V15.5L12 19.8L5.5 15.5V4.2Z"
              stroke="#FFFFFF"
              strokeWidth="1.9"
              strokeLinejoin="round"
            />
            <path d="M9.4 8.2H14.6M9.4 11.4H13.6M9.4 14.6H14.6M9.4 8.2V14.6" stroke="#FFFFFF" strokeWidth="1.9" strokeLinecap="round" />
          </>
        )
      }

    case 'battlenet':
      return {
        bg: 'linear-gradient(135deg, #009AE4 0%, #0066CC 100%)',
        body: (
          <>
            <ellipse cx="12" cy="12" rx="8.4" ry="3.4" transform="rotate(30 12 12)" stroke="#FFFFFF" strokeWidth="1.8" />
            <ellipse cx="12" cy="12" rx="8.4" ry="3.4" transform="rotate(-30 12 12)" stroke="#FFFFFF" strokeWidth="1.8" />
            <ellipse cx="12" cy="12" rx="8.4" ry="3.4" transform="rotate(90 12 12)" stroke="#FFFFFF" strokeWidth="1.8" />
            <circle cx="12" cy="12" r="2" fill="#FFFFFF" />
          </>
        )
      }

    default:
      return {
        bg: 'linear-gradient(135deg, #3B82F6 0%, #2563EB 100%)',
        body: <rect x="5" y="5" width="14" height="14" rx="4" stroke="#FFFFFF" strokeWidth="2.1" />
      }
  }
}
