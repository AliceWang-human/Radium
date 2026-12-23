import React from 'react'

// Crisp 36x24 rounded-rectangle vector flags matching Android CountryFlagIcon.kt
// (Avoids Windows Chromium rendering flag emojis as ugly monochrome two-letter text!)
export const CountryFlagSvg: React.FC<{
  countryCode?: string
  width?: number
  height?: number
}> = ({ countryCode = '', width = 36, height = 24 }) => {
  const code = countryCode.trim().toUpperCase()

  const renderGraphic = () => {
    switch (code) {
      case 'CN':
        return (
          <>
            <rect width="36" height="24" fill="#DE2910" />
            <polygon points="6.5,3.2 7.5,6.2 10.6,6.2 8.1,8 9,11 6.5,9.2 4,11 4.9,8 2.4,6.2 5.5,6.2" fill="#FFDE00" />
            <circle cx="12.5" cy="3.8" r="1" fill="#FFDE00" />
            <circle cx="14.2" cy="5.8" r="1" fill="#FFDE00" />
            <circle cx="14.2" cy="8.4" r="1" fill="#FFDE00" />
            <circle cx="12.5" cy="10.4" r="1" fill="#FFDE00" />
          </>
        )
      case 'HK':
        return (
          <>
            <rect width="36" height="24" fill="#DE2910" />
            <g transform="translate(18,12)" fill="#FFFFFF">
              {[0, 72, 144, 216, 288].map((deg) => (
                <ellipse key={deg} cx="0" cy="-4.2" rx="2.1" ry="4.1" transform={`rotate(${deg})`} />
              ))}
              <circle r="1.4" fill="#DE2910" />
            </g>
          </>
        )
      case 'TW':
        return (
          <>
            <rect width="36" height="24" fill="#FE0000" />
            <rect width="18" height="12" fill="#000095" />
            <circle cx="9" cy="6" r="3.2" fill="#FFFFFF" />
            <circle cx="9" cy="6" r="2.2" fill="#000095" />
            <circle cx="9" cy="6" r="1.7" fill="#FFFFFF" />
          </>
        )
      case 'JP':
        return (
          <>
            <rect width="36" height="24" fill="#FFFFFF" />
            <circle cx="18" cy="12" r="6.5" fill="#BC002D" />
          </>
        )
      case 'KR':
        return (
          <>
            <rect width="36" height="24" fill="#FFFFFF" />
            <circle cx="18" cy="12" r="5.6" fill="#0047A0" />
            <path d="M12.4,12 A5.6,5.6 0 0,1 23.6,12 A2.8,2.8 0 0,1 18,12 A2.8,2.8 0 0,0 12.4,12 Z" fill="#CD2E3A" />
            <g stroke="#111111" strokeWidth="1.2">
              <line x1="6.5" y1="6.5" x2="10.5" y2="3.5" />
              <line x1="7.8" y1="8.2" x2="11.8" y2="5.2" />
              <line x1="25.5" y1="3.5" x2="29.5" y2="6.5" />
              <line x1="24.2" y1="5.2" x2="28.2" y2="8.2" />
              <line x1="6.5" y1="17.5" x2="10.5" y2="20.5" />
              <line x1="25.5" y1="20.5" x2="29.5" y2="17.5" />
            </g>
          </>
        )
      case 'SG':
        return (
          <>
            <rect width="36" height="12" fill="#EF3340" />
            <rect y="12" width="36" height="12" fill="#FFFFFF" />
            <circle cx="8.5" cy="6" r="3.8" fill="#FFFFFF" />
            <circle cx="9.9" cy="6" r="3.4" fill="#EF3340" />
            <circle cx="11.5" cy="4.2" r="0.8" fill="#FFFFFF" />
            <circle cx="13.5" cy="5.5" r="0.8" fill="#FFFFFF" />
            <circle cx="12.8" cy="7.7" r="0.8" fill="#FFFFFF" />
            <circle cx="10.4" cy="7.7" r="0.8" fill="#FFFFFF" />
            <circle cx="9.8" cy="5.5" r="0.8" fill="#FFFFFF" />
          </>
        )
      case 'US':
        return (
          <>
            <rect width="36" height="24" fill="#FFFFFF" />
            {[0, 2, 4, 6, 8, 10, 12].map((i) => (
              <rect key={i} y={i * (24 / 13)} width="36" height={24 / 13} fill="#B22234" />
            ))}
            <rect width="15.5" height={24 * (7 / 13)} fill="#3C3B6E" />
            {[2.5, 5.5, 8.5, 11.5].map((y) =>
              [2.6, 5.8, 9, 12.2].map((x) => (
                <circle key={`${x}-${y}`} cx={x} cy={y} r="0.6" fill="#FFFFFF" />
              ))
            )}
          </>
        )
      case 'GB':
      case 'UK':
        return (
          <>
            <rect width="36" height="24" fill="#012169" />
            <path d="M0,0 L36,24 M36,0 L0,24" stroke="#FFFFFF" strokeWidth="4.6" />
            <path d="M0,0 L36,24 M36,0 L0,24" stroke="#C8102E" strokeWidth="2.2" />
            <path d="M18,0 V24 M0,12 H36" stroke="#FFFFFF" strokeWidth="6.8" />
            <path d="M18,0 V24 M0,12 H36" stroke="#C8102E" strokeWidth="3.8" />
          </>
        )
      case 'DE':
        return (
          <>
            <rect width="36" height="8" fill="#111111" />
            <rect y="8" width="36" height="8" fill="#DD0000" />
            <rect y="16" width="36" height="8" fill="#FFCE00" />
          </>
        )
      case 'FR':
        return (
          <>
            <rect width="12" height="24" fill="#002395" />
            <rect x="12" width="12" height="24" fill="#FFFFFF" />
            <rect x="24" width="12" height="24" fill="#ED2939" />
          </>
        )
      case 'NL':
        return (
          <>
            <rect width="36" height="8" fill="#AE1C28" />
            <rect y="8" width="36" height="8" fill="#FFFFFF" />
            <rect y="16" width="36" height="8" fill="#21468B" />
          </>
        )
      case 'IT':
        return (
          <>
            <rect width="12" height="24" fill="#009246" />
            <rect x="12" width="12" height="24" fill="#FFFFFF" />
            <rect x="24" width="12" height="24" fill="#CE2B37" />
          </>
        )
      case 'RU':
        return (
          <>
            <rect width="36" height="8" fill="#FFFFFF" />
            <rect y="8" width="36" height="8" fill="#0039A6" />
            <rect y="16" width="36" height="8" fill="#D52B1E" />
          </>
        )
      case 'UA':
        return (
          <>
            <rect width="36" height="12" fill="#005BBB" />
            <rect y="12" width="36" height="12" fill="#FFD500" />
          </>
        )
      case 'CA':
        return (
          <>
            <rect width="9" height="24" fill="#FF0000" />
            <rect x="9" width="18" height="24" fill="#FFFFFF" />
            <rect x="27" width="9" height="24" fill="#FF0000" />
            <polygon points="18,5 19.6,9 23,8.5 20.5,11.5 22,14.5 18.8,14 18.8,18.5 17.2,18.5 17.2,14 14,14.5 15.5,11.5 13,8.5 16.4,9" fill="#FF0000" />
          </>
        )
      case 'AU':
        return (
          <>
            <rect width="36" height="24" fill="#00008B" />
            <rect width="16" height="11" fill="#012169" />
            <path d="M0,0 L16,11 M16,0 L0,11" stroke="#FFFFFF" strokeWidth="2" />
            <path d="M8,0 V11 M0,5.5 H16" stroke="#FFFFFF" strokeWidth="3.2" />
            <path d="M8,0 V11 M0,5.5 H16" stroke="#FF0000" strokeWidth="1.8" />
            <circle cx="8" cy="17.5" r="2.2" fill="#FFFFFF" />
            <circle cx="26" cy="7" r="1.2" fill="#FFFFFF" />
            <circle cx="29" cy="12" r="1.2" fill="#FFFFFF" />
            <circle cx="24" cy="13" r="1.2" fill="#FFFFFF" />
            <circle cx="27" cy="18" r="1.4" fill="#FFFFFF" />
          </>
        )
      case 'CH':
        return (
          <>
            <rect width="36" height="24" fill="#D52B1E" />
            <rect x="15.5" y="5" width="5" height="14" fill="#FFFFFF" />
            <rect x="11" y="9.5" width="14" height="5" fill="#FFFFFF" />
          </>
        )
      case 'SE':
        return (
          <>
            <rect width="36" height="24" fill="#006AA7" />
            <rect x="11" width="4.2" height="24" fill="#FECC00" />
            <rect y="9.9" width="36" height="4.2" fill="#FECC00" />
          </>
        )
      case 'FI':
        return (
          <>
            <rect width="36" height="24" fill="#FFFFFF" />
            <rect x="11" width="4.5" height="24" fill="#003580" />
            <rect y="9.75" width="36" height="4.5" fill="#003580" />
          </>
        )
      case 'NO':
        return (
          <>
            <rect width="36" height="24" fill="#BA0C2F" />
            <rect x="10" width="6" height="24" fill="#FFFFFF" />
            <rect y="9" width="36" height="6" fill="#FFFFFF" />
            <rect x="11.5" width="3" height="24" fill="#00205B" />
            <rect y="10.5" width="36" height="3" fill="#00205B" />
          </>
        )
      case 'TR':
        return (
          <>
            <rect width="36" height="24" fill="#E30A17" />
            <circle cx="14.5" cy="12" r="5.5" fill="#FFFFFF" />
            <circle cx="16" cy="12" r="4.4" fill="#E30A17" />
            <polygon points="21.5,9.5 22.3,11.6 24.5,11.6 22.7,12.9 23.4,15 21.5,13.7 19.6,15 20.3,12.9 18.5,11.6 20.7,11.6" fill="#FFFFFF" />
          </>
        )
      case 'IN':
        return (
          <>
            <rect width="36" height="8" fill="#FF9933" />
            <rect y="8" width="36" height="8" fill="#FFFFFF" />
            <rect y="16" width="36" height="8" fill="#138808" />
            <circle cx="18" cy="12" r="2.7" fill="none" stroke="#000080" strokeWidth="0.9" />
          </>
        )
      case 'PL':
        return (
          <>
            <rect width="36" height="12" fill="#FFFFFF" />
            <rect y="12" width="36" height="12" fill="#DC143C" />
          </>
        )
      case 'ID':
        return (
          <>
            <rect width="36" height="12" fill="#CE1126" />
            <rect y="12" width="36" height="12" fill="#FFFFFF" />
          </>
        )
      case 'VN':
        return (
          <>
            <rect width="36" height="24" fill="#DA251D" />
            <polygon points="18,5.5 19.6,10.5 24.8,10.5 20.6,13.5 22.2,18.5 18,15.4 13.8,18.5 15.4,13.5 11.2,10.5 16.4,10.5" fill="#FFFF00" />
          </>
        )
      case 'TH':
        return (
          <>
            <rect width="36" height="4" fill="#A51931" />
            <rect y="4" width="36" height="4" fill="#F4F5F8" />
            <rect y="8" width="36" height="8" fill="#2D2A4A" />
            <rect y="16" width="36" height="4" fill="#F4F5F8" />
            <rect y="20" width="36" height="4" fill="#A51931" />
          </>
        )
      case 'BR':
        return (
          <>
            <rect width="36" height="24" fill="#009C3B" />
            <polygon points="18,3 32,12 18,21 4,12" fill="#FFDF00" />
            <circle cx="18" cy="12" r="4.8" fill="#002776" />
          </>
        )
      case 'ES':
        return (
          <>
            <rect width="36" height="6" fill="#AA151B" />
            <rect y="6" width="36" height="12" fill="#F1BF00" />
            <rect y="18" width="36" height="6" fill="#AA151B" />
          </>
        )
      case 'MY':
        return (
          <>
            <rect width="36" height="24" fill="#FFFFFF" />
            {[0, 2, 4, 6, 8, 10, 12].map((i) => (
              <rect key={i} y={i * (24 / 14)} width="36" height={24 / 14} fill="#CC0001" />
            ))}
            <rect width="17" height="13.5" fill="#010066" />
            <circle cx="7.5" cy="6.8" r="3.6" fill="#FFCC00" />
            <circle cx="9" cy="6.8" r="3.1" fill="#010066" />
          </>
        )
      case 'AE':
        return (
          <>
            <rect width="36" height="8" fill="#00732F" />
            <rect y="8" width="36" height="8" fill="#FFFFFF" />
            <rect y="16" width="36" height="8" fill="#000000" />
            <rect width="9" height="24" fill="#FF0000" />
          </>
        )
      case 'PH':
        return (
          <>
            <rect width="36" height="12" fill="#0038A8" />
            <rect y="12" width="36" height="12" fill="#CE1126" />
            <polygon points="0,0 16,12 0,24" fill="#FFFFFF" />
            <circle cx="5.5" cy="12" r="2.6" fill="#FCD116" />
          </>
        )
      case 'IL':
        return (
          <>
            <rect width="36" height="24" fill="#FFFFFF" />
            <rect y="2.5" width="36" height="3" fill="#0038B8" />
            <rect y="18.5" width="36" height="3" fill="#0038B8" />
            <polygon points="18,7 22,14.5 14,14.5" fill="none" stroke="#0038B8" strokeWidth="1.2" />
            <polygon points="18,17 22,9.5 14,9.5" fill="none" stroke="#0038B8" strokeWidth="1.2" />
          </>
        )
      default:
        return (
          <>
            <rect width="36" height="24" fill="var(--hb-block)" />
            <text
              x="18"
              y="15.5"
              textAnchor="middle"
              fill="var(--hb-text-muted)"
              fontSize="10"
              fontWeight="700"
              fontFamily="ui-monospace, monospace"
            >
              {code || 'IP'}
            </text>
          </>
        )
    }
  }

  return (
    <svg
      width={width}
      height={height}
      viewBox="0 0 36 24"
      className="shrink-0"
      style={{
        borderRadius: 6,
        overflow: 'hidden',
        boxShadow: '0 0 0 1px var(--hb-divider)'
      }}
    >
      {renderGraphic()}
    </svg>
  )
}
