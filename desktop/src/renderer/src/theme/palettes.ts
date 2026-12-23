export interface SeedPalette {
  name: string
  primaryLight: string
  primaryDark: string
  tertiaryLight: string
  tertiaryDark: string
}

// 1:1 exact match with app/src/main/java/com/hacrubin/hacbox/ui/theme/Theme.kt (HacBoxPalettes)
export const HACBOX_PALETTES: SeedPalette[] = [
  { name: 'Blue', primaryLight: '#007AFF', primaryDark: '#2B90FF', tertiaryLight: '#28B84E', tertiaryDark: '#30C754' },
  { name: 'Purple', primaryLight: '#CB30E0', primaryDark: '#D65EEB', tertiaryLight: '#007AFF', tertiaryDark: '#2B90FF' },
  { name: 'Pink', primaryLight: '#FF2D55', primaryDark: '#FF4F72', tertiaryLight: '#007AFF', tertiaryDark: '#2B90FF' },
  { name: 'Red', primaryLight: '#FF383C', primaryDark: '#FF5458', tertiaryLight: '#007AFF', tertiaryDark: '#2B90FF' },
  { name: 'Orange', primaryLight: '#EB7C16', primaryDark: '#FF9B3D', tertiaryLight: '#007AFF', tertiaryDark: '#2B90FF' },
  { name: 'Yellow', primaryLight: '#D9A300', primaryDark: '#E5B31A', tertiaryLight: '#007AFF', tertiaryDark: '#2B90FF' },
  { name: 'Green', primaryLight: '#28B84E', primaryDark: '#30C754', tertiaryLight: '#007AFF', tertiaryDark: '#2B90FF' },
  { name: 'Graphite', primaryLight: '#636366', primaryDark: '#B4B4BA', tertiaryLight: '#007AFF', tertiaryDark: '#2B90FF' }
]

export function hexToRgb(hex: string): [number, number, number] {
  const clean = hex.replace('#', '')
  const n = parseInt(clean, 16)
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255]
}

export function applyPrismTheme(isDark: boolean, pureBlackDark: boolean, seedColorIndex: number): string {
  const root = document.documentElement
  const safeIdx = Math.max(0, Math.min(HACBOX_PALETTES.length - 1, seedColorIndex || 0))
  const palette = HACBOX_PALETTES[safeIdx]
  const primary = isDark ? palette.primaryDark : palette.primaryLight
  const tertiary = isDark ? palette.tertiaryDark : palette.tertiaryLight
  const [pr, pg, pb] = hexToRgb(primary)
  const [tr, tg, tb] = hexToRgb(tertiary)

  const pageBg = isDark ? (pureBlackDark ? '#000000' : '#0A0A0B') : '#F3F4F8'

  root.dataset.theme = isDark ? (pureBlackDark ? 'oled' : 'dark') : 'light'
  root.style.setProperty('--hb-primary', primary)
  root.style.setProperty('--hb-primary-rgb', `${pr}, ${pg}, ${pb}`)
  root.style.setProperty('--hb-tertiary', tertiary)
  root.style.setProperty('--hb-tertiary-rgb', `${tr}, ${tg}, ${tb}`)

  const luminance = (0.2126 * pr + 0.7152 * pg + 0.0722 * pb) / 255
  root.style.setProperty('--hb-on-primary', luminance > 0.56 ? '#141416' : '#FFFFFF')

  return pageBg
}
