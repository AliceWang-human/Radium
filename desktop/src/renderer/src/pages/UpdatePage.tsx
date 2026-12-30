import { resolvedLanguage } from '@/i18n/locale'
import { RadiumAnimatedIcon } from '@/components/RadiumAnimatedIcon'
import { radiumNotes } from '@/utils/radiumNotes'
import { macText, macUpdateActions, canPrepareMacUpdate, macUpdateResult } from '@/utils/macAccess'
import { ReleaseNotesMarkdown } from '@/components/ReleaseNotesMarkdown'
import { appName, isMacDesktop, isMacLab, isRadium, macEdition, macFallbackVersion } from '@/utils/identity'
import type { AppLanguage } from '@shared/types'
import React, { useEffect, useId, useMemo, useRef, useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import { PrismPageShell } from '@/prism/PrismLayout'
import {
  PrismPillButton,
  PrismSegmentedControl,
  PrismTopIconButton
} from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { HACBOX_PALETTES, hexToRgb } from '@/theme/palettes'
import { formatBytes, formatRelativeDate, formatSpeed } from '@/utils/format'

/* ============================================================================
 * 1:1 Port of Android UpdateScreen.kt Color / Spring Physics / Plush Glass UI
 * - deriveAnalogousColor (+20deg bright / -18deg deep)
 * - FullScreenPlushGlassBackdrop (3 sculptural frosted squircle volumes + RAF GPU motion)
 * - HacBoxBouncyAssemblyEmblem (dual overlapping rounded squares + Q-elastic spring snap + sheen sweep)
 * - HacBoxArtWordmark (two-tone gradient lettering + frosted glass version squircle)
 * ========================================================================== */

type RGB = [number, number, number]

function rgbToHsl([r8, g8, b8]: RGB): [number, number, number] {
  const r = r8 / 255
  const g = g8 / 255
  const b = b8 / 255
  const max = Math.max(r, g, b)
  const min = Math.min(r, g, b)
  const l = (max + min) / 2
  const d = max - min
  if (d === 0) return [0, 0, l]
  const s = l > 0.5 ? d / (2 - max - min) : d / (max + min)
  let h = 0
  if (max === r) h = ((g - b) / d + (g < b ? 6 : 0)) * 60
  else if (max === g) h = ((b - r) / d + 2) * 60
  else h = ((r - g) / d + 4) * 60
  return [h, s, l]
}

function hslToRgb(h: number, s: number, l: number): RGB {
  const c = (1 - Math.abs(2 * l - 1)) * s
  const x = c * (1 - Math.abs(((h / 60) % 2) - 1))
  const m = l - c / 2
  let r = 0
  let g = 0
  let b = 0
  if (h < 60) [r, g, b] = [c, x, 0]
  else if (h < 120) [r, g, b] = [x, c, 0]
  else if (h < 180) [r, g, b] = [0, c, x]
  else if (h < 240) [r, g, b] = [0, x, c]
  else if (h < 300) [r, g, b] = [x, 0, c]
  else [r, g, b] = [c, 0, x]
  return [Math.round((r + m) * 255), Math.round((g + m) * 255), Math.round((b + m) * 255)]
}

function clamp(v: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, v))
}

function lerpRgb(a: RGB, b: RGB, t: number): RGB {
  return [
    Math.round(a[0] + (b[0] - a[0]) * t),
    Math.round(a[1] + (b[1] - a[1]) * t),
    Math.round(a[2] + (b[2] - a[2]) * t)
  ]
}

function rgba(c: RGB, alpha: number): string {
  return `rgba(${c[0]}, ${c[1]}, ${c[2]}, ${alpha})`
}

function deriveAnalogousColor(base: RGB, hueShiftDeg: number, lightnessDelta: number, saturationScale: number): RGB {
  const [h, s, l] = rgbToHsl(base)
  if (s < 0.08) {
    return hslToRgb(h, s, clamp(l + lightnessDelta, 0.08, 0.94))
  }
  const nh = (((h + hueShiftDeg) % 360) + 360) % 360
  const ns = clamp(s * saturationScale, 0.18, 0.96)
  const nl = clamp(l + lightnessDelta, 0.16, 0.88)
  return hslToRgb(nh, ns, nl)
}

interface GlassPalette {
  primary: RGB
  analogBright: RGB
  analogDeep: RGB
  isDark: boolean
}

function useUpdateGlassPalette(seedColorIndex: number, themeMode: string): GlassPalette {
  const [sysDark, setSysDark] = useState(
    () => window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false
  )
  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const onChange = (e: MediaQueryListEvent) => setSysDark(e.matches)
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [])

  const isDark = themeMode === 'DARK' || (themeMode !== 'LIGHT' && sysDark)
  return useMemo(() => {
    const idx = clamp(seedColorIndex || 0, 0, HACBOX_PALETTES.length - 1)
    const pal = HACBOX_PALETTES[idx]
    const primary = hexToRgb(isDark ? pal.primaryDark : pal.primaryLight)
    return {
      primary,
      analogBright: deriveAnalogousColor(primary, 20, isDark ? 0.11 : 0.07, 1.04),
      analogDeep: deriveAnalogousColor(primary, -18, isDark ? -0.06 : -0.08, 0.96),
      isDark
    }
  }, [seedColorIndex, isDark])
}

// Semi-implicit Euler damped harmonic oscillator matching Jetpack Compose spring(dampingRatio, stiffness)
interface SpringState {
  value: number
  velocity: number
  target: number
  dampingRatio: number
  stiffness: number
}

function stepSpring(s: SpringState, dtSec: number): void {
  const dt = Math.min(dtSec, 0.032)
  const omega = Math.sqrt(s.stiffness)
  const c = 2 * s.dampingRatio * omega
  const disp = s.value - s.target
  const acc = -s.stiffness * disp - c * s.velocity
  s.velocity += acc * dt
  s.value += s.velocity * dt
  if (Math.abs(s.value - s.target) < 0.0004 && Math.abs(s.velocity) < 0.0004) {
    s.value = s.target
    s.velocity = 0
  }
}

// Exact 3-layer SVG recreation of Android PlushGlassVolumeBlock (body + innerGloss + 1.25px directional rim)
const PlushGlassVolumeBlock: React.FC<{
  size: number
  cornerRadius: number
  bodyTopLeft: string
  bodyBottomRight: string
  rimColor: string
  rimAlpha: number
  blockRef: React.RefObject<HTMLDivElement | null>
}> = ({ size, cornerRadius, bodyTopLeft, bodyBottomRight, rimColor, rimAlpha, blockRef }) => {
  const uid = useId().replace(/:/g, '')
  return (
    <div
      ref={blockRef}
      style={{
        position: 'absolute',
        top: 0,
        left: 0,
        width: size,
        height: size,
        willChange: 'transform'
      }}
    >
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} fill="none">
        <defs>
          <linearGradient id={`body-${uid}`} x1="0" y1="0" x2={size} y2={size} gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor={bodyTopLeft} />
            <stop offset="100%" stopColor={bodyBottomRight} />
          </linearGradient>
          <linearGradient id={`gloss-${uid}`} x1="0" y1="0" x2={size} y2={size} gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor={rimColor} stopOpacity={rimAlpha * 0.42} />
            <stop offset="42%" stopColor={rimColor} stopOpacity="0" />
            <stop offset="100%" stopColor={rimColor} stopOpacity="0" />
          </linearGradient>
          <linearGradient id={`rim-${uid}`} x1="0" y1="0" x2={size} y2={size} gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor={rimColor} stopOpacity={rimAlpha} />
            <stop offset="48%" stopColor={rimColor} stopOpacity={rimAlpha * 0.16} />
            <stop offset="100%" stopColor={rimColor} stopOpacity="0" />
          </linearGradient>
        </defs>
        <rect x="0.75" y="0.75" width={size - 1.5} height={size - 1.5} rx={cornerRadius} fill={`url(#body-${uid})`} />
        <rect x="0.75" y="0.75" width={size - 1.5} height={size - 1.5} rx={cornerRadius} fill={`url(#gloss-${uid})`} />
        <rect
          x="0.75"
          y="0.75"
          width={size - 1.5}
          height={size - 1.5}
          rx={cornerRadius}
          stroke={`url(#rim-${uid})`}
          strokeWidth="1.25"
        />
      </svg>
    </div>
  )
}

// 1:1 port of Android FullScreenPlushGlassBackdrop (pure GPU RAF loop, zero React re-renders per frame)
const FullScreenPlushGlassBackdrop: React.FC<{
  palette: GlassPalette
  checking: boolean
  bounceSeq: number
  tabIndex: number
  scrollTopRef: React.MutableRefObject<number>
}> = ({ palette, checking, bounceSeq, tabIndex, scrollTopRef }) => {
  const containerRef = useRef<HTMLDivElement>(null)
  const b1Ref = useRef<HTMLDivElement>(null)
  const b2Ref = useRef<HTMLDivElement>(null)
  const b3Ref = useRef<HTMLDivElement>(null)

  const checkingRef = useRef(checking)
  checkingRef.current = checking
  const tabTargetRef = useRef(tabIndex)
  tabTargetRef.current = tabIndex

  const recoilSpring = useRef<SpringState>({
    value: 0,
    velocity: 0,
    target: 0,
    dampingRatio: 0.36,
    stiffness: 210
  })
  const recoilPhaseTimer = useRef<number | null>(null)
  const pagerSpring = useRef<SpringState>({
    value: tabIndex,
    velocity: 0,
    target: tabIndex,
    dampingRatio: 0.88,
    stiffness: 280
  })

  useEffect(() => {
    if (appName === 'Radium' || bounceSeq <= 0) return
    if (recoilPhaseTimer.current !== null) window.clearTimeout(recoilPhaseTimer.current)
    recoilSpring.current.target = 1
    recoilSpring.current.velocity = 9.5
    recoilPhaseTimer.current = window.setTimeout(() => {
      recoilSpring.current.target = 0
      recoilPhaseTimer.current = null
    }, 115)
    return () => {
      if (recoilPhaseTimer.current !== null) window.clearTimeout(recoilPhaseTimer.current)
    }
  }, [bounceSeq])

  useEffect(() => {
    // Radium positions the same volumes in CSS. No per-frame layout reads
    // or idle animation loop in the WebKit desktop shell.
    if (appName === 'Radium') return
    let raf = 0
    let lastTs = performance.now()
    let phase = 0

    const tick = (now: number) => {
      const dt = Math.min(0.05, (now - lastTs) / 1000)
      lastTs = now
      const periodSec = checkingRef.current ? 3.6 : 8.6
      phase = (phase + (dt * Math.PI * 2) / periodSec) % (Math.PI * 2)

      stepSpring(recoilSpring.current, dt)
      pagerSpring.current.target = tabTargetRef.current
      stepSpring(pagerSpring.current, dt)

      const container = containerRef.current
      if (container) {
        const w = container.clientWidth || 720
        const h = container.clientHeight || 580
        const p = phase
        const b = recoilSpring.current.value
        const pager = clamp(pagerSpring.current.value, 0, 1)
        const rawScroll = scrollTopRef.current

        if (b1Ref.current) {
          const breath = Math.sin(p)
          const scroll = clamp(rawScroll * 0.18, 0, 180)
          const tx = -w * 0.12 + Math.cos(p) * 10 - pager * w * 0.14
          const ty = h * 0.03 + breath * 12 - scroll - b * 10
          const rot = -14 + Math.sin(p + 0.6) * 2.8 - b * 3.5
          const sx = 1 + breath * 0.032 + b * 0.075
          const sy = 1 - breath * 0.025 - b * 0.055
          b1Ref.current.style.transform = `translate3d(${tx}px, ${ty}px, 0) rotate(${rot}deg) scale(${sx}, ${sy})`
        }

        if (b2Ref.current) {
          const breath = Math.cos(p + 0.8)
          const scroll = clamp(rawScroll * 0.22, 0, 220)
          const tx = w * 0.62 + Math.sin(p) * 11 - pager * w * 0.22
          const ty = h * 0.26 + breath * 14 - scroll + b * 12
          const rot = 18 + Math.cos(p) * 3.2 + b * 4.2
          const sx = 1 - breath * 0.03 - b * 0.05
          const sy = 1 + breath * 0.036 + b * 0.078
          b2Ref.current.style.transform = `translate3d(${tx}px, ${ty}px, 0) rotate(${rot}deg) scale(${sx}, ${sy})`
        }

        if (b3Ref.current) {
          const breath = Math.sin(p + 2.1)
          const scroll = clamp(rawScroll * 0.14, 0, 150)
          const tx = -w * 0.08 + Math.sin(p + 1.2) * 9 + pager * w * 0.16
          const ty = h * 0.62 + breath * 11 - scroll - b * 8
          const rot = 24 + Math.sin(p + 1.5) * 2.5 - b * 3.0
          const sx = 1 + breath * 0.028 + b * 0.062
          const sy = 1 - breath * 0.022 - b * 0.044
          b3Ref.current.style.transform = `translate3d(${tx}px, ${ty}px, 0) rotate(${rot}deg) scale(${sx}, ${sy})`
        }
      }

      raf = window.requestAnimationFrame(tick)
    }

    raf = window.requestAnimationFrame(tick)
    return () => window.cancelAnimationFrame(raf)
  }, [scrollTopRef])

  const { primary, analogBright, analogDeep, isDark } = palette
  const washBg = `linear-gradient(to bottom, ${rgba(primary, isDark ? 0.18 : 0.11)} 0%, ${rgba(
    analogBright,
    isDark ? 0.08 : 0.05
  )} 42%, ${rgba(analogDeep, isDark ? 0.05 : 0.03)} 82%, transparent 100%)`

  return (
    <div
      ref={containerRef}
      data-radium-glass={appName === 'Radium' ? tabIndex : undefined}
      className="absolute inset-0 overflow-hidden pointer-events-none"
      style={{ background: washBg }}
      aria-hidden="true"
    >
      <PlushGlassVolumeBlock
        blockRef={b1Ref}
        size={264}
        cornerRadius={74}
        bodyTopLeft={rgba(analogBright, isDark ? 0.30 : 0.24)}
        bodyBottomRight={rgba(primary, isDark ? 0.10 : 0.08)}
        rimColor="#FFFFFF"
        rimAlpha={isDark ? 0.24 : 0.82}
      />
      <PlushGlassVolumeBlock
        blockRef={b2Ref}
        size={296}
        cornerRadius={88}
        bodyTopLeft={rgba(primary, isDark ? 0.34 : 0.26)}
        bodyBottomRight={rgba(analogDeep, isDark ? 0.12 : 0.09)}
        rimColor="#FFFFFF"
        rimAlpha={isDark ? 0.22 : 0.80}
      />
      <PlushGlassVolumeBlock
        blockRef={b3Ref}
        size={252}
        cornerRadius={72}
        bodyTopLeft={rgba(analogBright, isDark ? 0.26 : 0.20)}
        bodyBottomRight={rgba(primary, isDark ? 0.09 : 0.07)}
        rimColor="#FFFFFF"
        rimAlpha={isDark ? 0.20 : 0.78}
      />
    </div>
  )
}

// 1:1 port of Android UpdateScreen.kt HacBoxBouncyAssemblyEmblem
// Two sculptural overlapping rounded squares with real spring assembly physics + glass sheen sweep
const HacBoxBouncyAssemblyEmblem: React.FC<{
  palette: GlassPalette
  checking: boolean
  bounceSeq: number
  onTapBounce: () => void
}> = ({ palette, checking, bounceSeq, onTapBounce }) => {
  const pedestalRef = useRef<HTMLDivElement>(null)
  const backSqRef = useRef<HTMLDivElement>(null)
  const frontSqRef = useRef<HTMLDivElement>(null)
  const sheenRef = useRef<HTMLDivElement>(null)

  const backSpring = useRef<SpringState>({ value: 1, velocity: 0, target: 1, dampingRatio: 0.44, stiffness: 265 })
  const frontSpring = useRef<SpringState>({ value: 1, velocity: 0, target: 1, dampingRatio: 0.39, stiffness: 245 })
  const squashSpring = useRef<SpringState>({ value: 0, velocity: 0, target: 0, dampingRatio: 0.42, stiffness: 290 })
  const sheenState = useRef<{ active: boolean; startMs: number; durationMs: number }>({
    active: false,
    startMs: 0,
    durationMs: 580
  })

  const timersRef = useRef<number[]>([])
  const clearTimers = () => {
    for (const id of timersRef.current) window.clearTimeout(id)
    timersRef.current = []
  }

  const triggerAssembleSnap = (fromEntry: boolean) => {
    clearTimers()
    const schedule = (fn: () => void, ms: number) => {
      const id = window.setTimeout(fn, ms)
      timersRef.current.push(id)
    }

    if (fromEntry) {
      backSpring.current = { value: 1, velocity: 0, target: 1, dampingRatio: 0.46, stiffness: 260 }
      frontSpring.current = { value: 1, velocity: 0, target: 1, dampingRatio: 0.40, stiffness: 240 }
      schedule(() => {
        backSpring.current.target = 0
      }, 60)
      schedule(() => {
        frontSpring.current.target = 0
      }, 135)
      schedule(() => {
        sheenState.current = { active: true, startMs: performance.now(), durationMs: 600 }
      }, 315)
    } else {
      squashSpring.current.target = 1
      squashSpring.current.velocity = 11
      backSpring.current.target = 0.72
      backSpring.current.velocity = 7
      frontSpring.current.target = 0.78
      frontSpring.current.velocity = 7.5
      schedule(() => {
        squashSpring.current.target = 0
      }, 95)
      schedule(() => {
        backSpring.current.target = 0
      }, 110)
      schedule(() => {
        frontSpring.current.target = 0
      }, 160)
      schedule(() => {
        sheenState.current = { active: true, startMs: performance.now(), durationMs: 560 }
      }, 250)
    }
  }

  // Play Q-elastic assembly on mount
  useEffect(() => {
    triggerAssembleSnap(true)
    return () => clearTimers()
  }, [])

  // Replay Q-elastic bounce whenever triggered externally (tap / Check Updates)
  const lastSeqRef = useRef(bounceSeq)
  useEffect(() => {
    if (bounceSeq > lastSeqRef.current) {
      lastSeqRef.current = bounceSeq
      triggerAssembleSnap(false)
    }
  }, [bounceSeq])

  // Gently bounce-assemble every 1.25s while actively checking updates
  useEffect(() => {
    if (!checking) return
    const id = window.setInterval(() => triggerAssembleSnap(false), 1250)
    return () => window.clearInterval(id)
  }, [checking])

  // Continuous 60/120fps GPU RAF physics loop
  useEffect(() => {
    let raf = 0
    let lastTs = performance.now()
    let breathPhase = 0

    const tick = (now: number) => {
      const dt = Math.min(0.05, (now - lastTs) / 1000)
      lastTs = now
      breathPhase = (breathPhase + (dt * Math.PI * 2) / 5.2) % (Math.PI * 2)
      const breath = Math.sin(breathPhase)

      stepSpring(backSpring.current, dt)
      stepSpring(frontSpring.current, dt)
      stepSpring(squashSpring.current, dt)

      const bSplit = backSpring.current.value
      const fSplit = frontSpring.current.value
      const sq = squashSpring.current.value

      if (pedestalRef.current) {
        const s = 1 + breath * 0.03
        pedestalRef.current.style.transform = `scale(${s})`
      }

      if (backSqRef.current) {
        const tx = 10 + bSplit * 15
        const ty = -10 - bSplit * 12 + breath * 1.4 - sq * 4
        const rot = bSplit * 11 + breath * 0.9
        const sx = (1 - bSplit * 0.12) * (1 + sq * 0.07 + breath * 0.012)
        const sy = (1 - bSplit * 0.12) * (1 - sq * 0.06 - breath * 0.008)
        backSqRef.current.style.transform = `translate3d(${tx}px, ${ty}px, 0) rotate(${rot}deg) scale(${sx}, ${sy})`
      }

      if (frontSqRef.current) {
        const tx = -11 - fSplit * 16
        const ty = 10 + fSplit * 13 - breath * 1.4 - sq * 2
        const rot = -fSplit * 12 - breath * 0.8
        const sx = (1 - fSplit * 0.12) * (1 + sq * 0.08 - breath * 0.008)
        const sy = (1 - fSplit * 0.12) * (1 - sq * 0.07 + breath * 0.012)
        frontSqRef.current.style.transform = `translate3d(${tx}px, ${ty}px, 0) rotate(${rot}deg) scale(${sx}, ${sy})`
      }

      if (sheenRef.current) {
        if (sheenState.current.active) {
          const t = (now - sheenState.current.startMs) / sheenState.current.durationMs
          if (t >= 1) {
            sheenState.current.active = false
            sheenRef.current.style.opacity = '0'
          } else {
            // FastOutSlowIn approximation
            const eased = t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2
            const pos = -70 + eased * 210
            sheenRef.current.style.opacity = '1'
            sheenRef.current.style.transform = `translate3d(${pos}%, 0, 0) skewX(-22deg)`
          }
        }
      }

      raf = window.requestAnimationFrame(tick)
    }

    raf = window.requestAnimationFrame(tick)
    return () => window.cancelAnimationFrame(raf)
  }, [])

  const { primary, analogBright, analogDeep, isDark } = palette
  const cubeTop = lerpRgb(analogBright, [255, 255, 255], isDark ? 0.22 : 0.28)
  const cubeBottom = lerpRgb(analogDeep, [0, 0, 0], isDark ? 0.14 : 0.18)

  return (
    <button
      type="button"
      onClick={onTapBounce}
      aria-label="HacBox Emblem"
      className="relative h-[124px] w-[124px] flex items-center justify-center cursor-pointer outline-none focus:outline-none select-none"
    >
      {/* Soft luminous ambient pedestal cushion */}
      <div
        ref={pedestalRef}
        className="absolute h-[116px] w-[116px] rounded-full pointer-events-none"
        style={{
          background: `radial-gradient(circle, ${rgba(primary, isDark ? 0.32 : 0.18)} 0%, ${rgba(
            analogBright,
            isDark ? 0.10 : 0.06
          )} 55%, transparent 100%)`
        }}
      />

      {/* Square 1 (Back-Right): Plush theme-primary rounded square */}
      <div
        ref={backSqRef}
        className="absolute h-[66px] w-[66px] rounded-[18px] pointer-events-none"
        style={{
          background: `linear-gradient(135deg, ${rgba(cubeTop, 1)} 0%, ${rgba(primary, 1)} 55%, ${rgba(
            cubeBottom,
            1
          )} 100%)`,
          boxShadow: `0 12px 24px ${rgba(primary, isDark ? 0.46 : 0.28)}, inset 1px 1px 0 rgba(255, 255, 255, 0.42)`,
          willChange: 'transform'
        }}
      />

      {/* Square 2 (Front-Left): True translucent frosted glass with specular sheen sweep */}
      <div
        ref={frontSqRef}
        className="absolute h-[58px] w-[58px] rounded-[16px] overflow-hidden pointer-events-none"
        style={{
          background: isDark
            ? 'linear-gradient(135deg, rgba(132, 134, 144, 0.56) 0%, rgba(74, 76, 84, 0.48) 100%)'
            : 'linear-gradient(135deg, rgba(255, 255, 255, 0.78) 0%, rgba(255, 255, 255, 0.58) 100%)',
          backdropFilter: 'blur(12px) saturate(1.3)',
          WebkitBackdropFilter: 'blur(12px) saturate(1.3)',
          border: isDark
            ? '1.5px solid rgba(255, 255, 255, 0.42)'
            : '1.5px solid rgba(255, 255, 255, 0.92)',
          boxShadow: isDark
            ? '0 10px 22px rgba(0, 0, 0, 0.40)'
            : '0 8px 20px rgba(15, 23, 42, 0.09)',
          willChange: 'transform'
        }}
      >
        <div
          ref={sheenRef}
          className="absolute inset-y-0 left-0 w-[62%] pointer-events-none"
          style={{
            opacity: 0,
            background: `linear-gradient(90deg, transparent 0%, rgba(255, 255, 255, ${
              isDark ? 0.48 : 0.82
            }) 50%, transparent 100%)`
          }}
        />
      </div>
    </button>
  )
}

// 1:1 port of Android UpdateScreen.kt HacBoxArtWordmark
const UpdateWordmark: React.FC<{
  name?: string
  palette: GlassPalette
  versionLabel: string
  newVersionBadge?: string | null
}> = ({ palette, versionLabel, name = 'HacBox', newVersionBadge }) => {
  const { primary, analogBright, analogDeep, isDark } = palette
  const hacTop = isDark ? ([255, 255, 255] as RGB) : lerpRgb([16, 21, 34], analogDeep, 0.28)
  const hacBot = isDark ? lerpRgb([255, 255, 255], analogBright, 0.30) : lerpRgb([40, 52, 78], primary, 0.44)
  const boxStart = isDark ? lerpRgb(analogBright, [255, 255, 255], 0.26) : analogBright

  return (
    <div className="flex items-center justify-center gap-2 flex-wrap">
      <div aria-label={name} className="text-[35px] leading-[40px] select-none flex items-baseline">
        <span
          className="font-extrabold tracking-[-0.04em] bg-clip-text text-transparent"
          style={{
            backgroundImage: `linear-gradient(to bottom, ${rgba(hacTop, 1)}, ${rgba(hacBot, 1)})`,
            filter: `drop-shadow(0 3px 8px ${rgba(primary, isDark ? 0.22 : 0.14)})`
          }}
        >
          {name.slice(0, 3)}
        </span>
        <span
          className="font-black tracking-[-0.035em] bg-clip-text text-transparent"
          style={{
            backgroundImage: `linear-gradient(135deg, ${rgba(boxStart, 1)}, ${rgba(primary, 1)}, ${rgba(analogDeep, 1)})`,
            filter: `drop-shadow(0 4px 12px ${rgba(primary, isDark ? 0.40 : 0.22)})`
          }}
        >
          {name.slice(3)}
        </span>
      </div>

      <span
        className="px-2.5 py-[3px] rounded-[10px] text-[14px] font-bold hb-mono"
        style={{
          backgroundColor: isDark ? 'rgba(255, 255, 255, 0.12)' : 'rgba(255, 255, 255, 0.74)',
          border: isDark
            ? '1px solid rgba(255, 255, 255, 0.24)'
            : '1px solid rgba(255, 255, 255, 0.96)',
          color: isDark ? rgba(lerpRgb(analogBright, [255, 255, 255], 0.28), 1) : rgba(primary, 1),
          backdropFilter: 'blur(12px)'
        }}
      >
        {versionLabel}
      </span>

      {newVersionBadge && (
        <span
          className="px-2.5 py-[3px] rounded-full text-[11px] font-semibold hb-mono"
          style={{
            backgroundColor: rgba(primary, isDark ? 0.24 : 0.14),
            color: rgba(primary, 1)
          }}
        >
          NEW {newVersionBadge}
        </span>
      )}
    </div>
  )
}

const GITHUB_RELEASES_URL = 'https://github.com/hacrubin/HacBox/releases'

function macUpdateMessage(code: string, t: ReturnType<typeof macText>) {
  switch (code) {
    case 'mac_update_unavailable':
      return t('暂时无法检查更新，请稍后重试。', '暫時無法檢查更新，請稍後重試。', 'Could not check for updates. Try again later.')
    case 'mac_update_no_asset':
      return t('尚无适用于这台 Mac 的可验证安装包，请稍后再检查。', '尚無適用於這台 Mac 的可驗證安裝檔，請稍後再檢查。',
        'No verifiable installer is available for this Mac yet. Check again later.')
    case 'mac_update_download_failed':
      return t('下载失败，请检查网络和可用磁盘空间。', '下載失敗，請檢查網路和可用磁碟空間。',
        'Download failed. Check your connection and free disk space.')
    case 'mac_update_storage':
      return t('无法创建下载文件，请检查可用空间和数据目录权限。','無法建立下載檔案，請檢查可用空間和目錄權限。','Could not create the download. Check disk space and data folder permissions.')
    case 'mac_update_recovered':
      return t('已确认安装包信息与上次一致，可以继续下载。','已確認安裝檔資訊與上次相同，可以繼續下載。','The latest release matches your saved download. Resume when ready.')
    case 'mac_update_cache_invalid':
      return t('下载缓存不可用，需重新下载。','下載快取無法使用，請重新下載。','The partial file is unavailable. Download again.')
    case 'mac_update_interrupted':
      return t('下载中断，已保留进度。网络恢复后可点「继续下载」。重启后检查更新即可找回匹配的进度。',
        '下載中斷，已保留進度。網路復原後可按「繼續下載」。重新啟動後，檢查更新即可找回相符的進度。',
        'Download interrupted. Resume when you’re back online. After relaunch, check for updates to recover a matching download.')
    case 'mac_update_invalid':
      return t('安装包未通过验证，请重新下载。', '安裝檔未通過驗證，請重新下載。', 'Verification failed. Download the update again.')
    case 'mac_update_restore_failed':
      return t('无法确认连接已关闭和网络已恢复，已暂停安装。请检查网络状态后重试。',
        '無法確認連線已關閉且網路已復原，已暫停安裝。請檢查網路狀態後重試。',
        'Installation paused. Radium could not confirm that connections closed and network settings were restored. Check the network status and retry.')
    case 'mac_update_busy':
      if (isRadium) return t('网络操作尚未完成或内核不可用，请稍后重试。', '網路操作尚未完成或核心無法使用，請稍後重試。',
        'A network change is in progress or the core is unavailable. Try again shortly.')
      return t(`请先断开 ${appName}，等网络设置恢复后再安装。`, `請先中斷 ${appName} 連線，等網路設定復原後再安裝。`,
        `Disconnect ${appName} and wait for network settings to be restored before installing.`)
    case 'mac_update_mount_busy':
      return t('安装卷仍在使用，安装包已保留。请推出安装卷后重试。', '安裝卷仍在使用，安裝檔已保留。請退出安裝卷後重試。',
        'The installer volume is busy. Eject it and retry. Your download has been kept.')
    case 'mac_update_location':
      return t(`请从 /Applications/${appName}.app 打开，并确认你有写入权限。`, `請從 /Applications/${appName}.app 開啟，並確認你有寫入權限。`,
        `Open /Applications/${appName}.app and make sure you have write access.`)
    case 'mac_update_cancelled':
      return t('已取消安装，可稍后继续。', '已取消安裝，可稍後繼續。', 'Installation cancelled. You can install later.')
    case 'mac_update_install_failed':
      return t('未能安装更新，请重试。', '未能安裝更新，請重試。', 'Installation failed. Try again.')
    default:
      return t('更新失败，请重试。', '更新失敗，請重試。', 'Update failed. Try again.')
  }
}

function MacSoftwareUpdate({ currentVersion, language, onCheck, palette }: {
  palette: GlassPalette
  currentVersion: string
  language: AppLanguage
  onCheck: () => void
}) {
  const state = useAppStore((s) => s.updateState)
  const download = useAppStore((s) => s.downloadDesktopUpdate)
  const pause = useAppStore((s) => s.pauseDesktopUpdate)
  const cancel = useAppStore((s) => s.cancelDesktopUpdate)
  const install = useAppStore((s) => s.installAndRestartDesktopUpdate)
  const canPrepare = useAppStore(canPrepareMacUpdate)
  const installPending = useAppStore(s => s.installPending)
  const connected = useAppStore(s => s.status?.state === 'RUNNING' && !s.coreDisconnected)
  const toast = useAppStore((s) => s.toast)
  const t = macText(language)
  const card = 'hb-update-glass-panel rounded-[20px] min-w-0 p-5 space-y-3.5'
  if (macEdition !== 'release' || state?.macAutomatic === undefined) {
    return (
      <section className={card}>
        <h2 className="text-[18px] font-semibold">{appName} v{currentVersion}</h2>
        <p className="text-[13px] text-[var(--hb-text-muted)]">
          {isMacLab ? t('隔离测试版仅使用本地端口，已停用软件更新。', '隔離測試版僅使用本機連接埠，已停用軟體更新。',
            'This isolated build only uses local ports. Software updates are disabled.')
            : t('此构建未配置更新来源。', '此版本未設定更新來源。', 'No update source is configured for this build.')}
        </p>
      </section>
    )
  }

  const { phase, release, hasUpdate } = state
  const radium = appName === 'Radium'
  const checked = state.checkedAtMs > 0 ? new Date(state.checkedAtMs) : null
  const checkedTime = checked && Number.isFinite(checked.getTime())
    ? [formatRelativeDate(state.checkedAtMs), [checked.getHours(), checked.getMinutes()].map(n => String(n).padStart(2, '0')).join(':')].join(' ')
    : ''
  // Two installers can share a public version. An equal or older feed must
  // not overwrite the notes bundled with this particular installation.
  const useLocalNotes = radium && !hasUpdate &&
    (currentVersion === macFallbackVersion || release?.latestVersion !== currentVersion)
  const notesRelease = useLocalNotes ? undefined : release
  const notes = radium ? radiumNotes(language, notesRelease?.releaseNotes, currentVersion) : release?.releaseNotes
  const result = isRadium && macUpdateResult(state.macResult, language)
  const { download: canDownload, ready, pause: canPause, cancel: canCancel } = macUpdateActions(state)
  const asset = release?.installerAsset
  const total = state.totalBytes || asset?.size || 0
  const percent = total > 0 ? Math.min(100, Math.floor(100 * state.downloadedBytes / total)) : undefined
  const busy = installPending || state.macChecking || phase === 'CHECKING' || phase === 'VERIFYING' || phase === 'INSTALLING'
  const error = state.error === 'mac_update_restore_failed' ? state.error :
    ready && !canPrepare ? 'mac_update_busy' : state.error ||
    (phase === 'IDLE' && hasUpdate && !asset ? 'mac_update_no_asset' :
      phase === 'READY' && !ready && !state.macChecking && !state.macPackageReplaced ? 'mac_update_invalid' : null)
  const title = () => {
    switch (phase) {
      case 'CHECKING': return t('正在检查更新…', '正在檢查更新…', 'Checking for updates…')
      case 'DOWNLOADING': return t('正在下载更新', '正在下載更新', 'Downloading update')
      case 'PAUSED': return t('下载已暂停', '下載已暫停', 'Download paused')
      case 'VERIFYING': return t('正在验证安装包…', '正在驗證安裝檔…', 'Verifying update…')
      // The updater reserves this state before opening the confirmation sheet.
      // Radium exits before the separate installer replaces the application.
      case 'INSTALLING':
        if (!radium) return t(`正在安装并重启 ${appName}…`, `正在安裝並重新啟動 ${appName}…`, `Installing and restarting ${appName}…`)
        switch (state.macInstallStep) {
          case 'checkingApp': return t('正在检查新版应用…', '正在檢查新版應用程式…', 'Checking the new app…')
          case 'restoringNetwork': return t('正在恢复网络设置…', '正在復原網路設定…', 'Restoring network settings…')
          case 'preparingRestart': return t('正在准备重启 Radium…', '正在準備重新啟動 Radium…', 'Preparing to restart Radium…')
          default: return t('正在准备更新 Radium…', '正在準備更新 Radium…', 'Preparing to update Radium…')
        }
      case 'READY': return ready ? t('更新已验证', '更新已驗證', 'Update verified') : t('无法安装', '無法安裝', 'Cannot install')
      case 'FAILED': return t('未完成更新', '未完成更新', 'Update incomplete')
      default: return !release && radium ? t('尚未检查更新', '尚未檢查更新', 'Not checked yet')
        : !release ? t('软件更新', '軟體更新', 'Software Update')
        : hasUpdate ? t('发现新版本', '發現新版本', 'Update available') : t('已是最新版本', '已是最新版本', 'Up to date')
    }
  }

  return (
    <>
      <section className={radium ? 'radium-update-hero' : card}>
        <div className={radium ? 'flex flex-col items-center text-center gap-2' : 'flex items-center gap-3'}>
          {radium ? <>
            <RadiumAnimatedIcon />
            <UpdateWordmark name={appName} palette={palette} versionLabel={`v${currentVersion}`} />
          </> : <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl"
            style={{ backgroundColor: 'rgba(var(--hb-primary-rgb), 0.12)', color: 'var(--hb-primary)' }}>
            <HacIcon glyph={ready ? 'Check' : 'Update'} size={24} className={busy ? 'animate-spin' : ''} />
          </span>}
          <div className="min-w-0">
            <h2 role="status" className="text-[17px] font-semibold [overflow-wrap:anywhere]">{title()}</h2>
            <div className="text-[12.5px] text-[var(--hb-text-muted)] [overflow-wrap:anywhere]">
              {!radium && appName + ' '}v{currentVersion}
              {radium && !hasUpdate && checkedTime && <> · {checkedTime}</>}
              {hasUpdate && release && <> → {release.latestTag}{asset && <> · DMG {formatBytes(asset.size)}</>}</>}
              {!hasUpdate && (!radium || !checkedTime) && <> · {state.macAutomatic
                ? t('自动检查已开启', '自動檢查已開啟', 'Automatic checks on')
                : t('自动检查已关闭', '自動檢查已關閉', 'Automatic checks off')}</>}
            </div>
          </div>
        </div>
        {state.macOfferedVersion && <p role="status" className="text-[13px]" style={{color:'var(--hb-text-muted)'}}>
          {state.macPackageReplaced
            ? t('发布的安装包已变更，请移除旧包后重新检查。','發佈的安裝檔已變更，請移除舊檔後重新檢查。','The published package changed. Discard this file and check again.')
            : t('发现新版，移除当前安装包后可下载','發現新版，移除目前安裝檔後可下載','Discard the current download to get') + ' v' + state.macOfferedVersion}
        </p>}
        {result && phase === 'IDLE' && (
          <p role="status" className="text-[13px]"
            style={{ color: state.macResult === 'installed' ? 'var(--hb-text-muted)' : 'var(--hb-red)' }}>
            {result}
          </p>
        )}
        {(phase === 'DOWNLOADING' || phase === 'PAUSED') && (
          <div className="space-y-1.5">
            <progress className="block w-full h-2 accent-[var(--hb-primary)]" max={100} value={percent}
              aria-label={t('下载进度', '下載進度', 'Download progress')} />
            <div className="flex flex-wrap justify-between gap-x-3 text-[12px] tabular-nums text-[var(--hb-text-muted)]">
              <span>{formatBytes(state.downloadedBytes)}{total > 0 && <> / {formatBytes(total)} · {percent}%</>}</span>
              {phase === 'DOWNLOADING' && <span>{formatSpeed(state.speedBytesPerSec)}</span>}
            </div>
          </div>
        )}
        {isRadium && ready && connected && !busy && !error && (
          <p className="text-center text-[13px] leading-relaxed text-[var(--hb-text-muted)]">
            {t('确认更新后，Radium 会自动断开所有代理连接，恢复系统网络设置并重启。',
              '確認更新後，Radium 會自動中斷所有代理連線、復原系統網路設定並重新啟動。',
              'After you confirm, Radium will close all proxy connections, restore network settings and restart.')}
          </p>
        )}
        {error && (
          <p role="status" className="text-[13px] leading-relaxed [overflow-wrap:anywhere]"
            style={{ color: error === 'mac_update_cancelled' || error === 'mac_update_busy' ? 'var(--hb-text-muted)' : 'var(--hb-red)' }}>
            {macUpdateMessage(error, t)}
          </p>
        )}
        {!busy && (
          <div className={'flex flex-wrap items-center gap-2' + (radium ? ' justify-center radium-update-actions' : '')}>
            {canDownload && (
              <PrismPillButton variant="primary" glyph="Download" onClick={() => void download()}>
                {phase === 'PAUSED' ? t('继续下载', '繼續下載', 'Resume Download')
                  : phase === 'FAILED' ? t('重新下载', '重新下載', 'Retry Download') : t('下载更新', '下載更新', 'Download Update')}
              </PrismPillButton>
            )}
            {canPause && (
              <PrismPillButton variant="primary" onClick={() => void pause()}>
                {t('暂停下载', '暫停下載', 'Pause Download')}
              </PrismPillButton>
            )}
            {ready && (
              <PrismPillButton variant="primary" disabled={!canPrepare || installPending} onClick={() => void install()}>
                {isRadium ? t('更新并重启', '更新並重新啟動', 'Update and Restart') :
                  t('安装并重启', '安裝並重新啟動', 'Install and Restart')}
              </PrismPillButton>
            )}
            {canCancel && (
              <PrismPillButton variant="ghost" onClick={() => void cancel()}>
                {phase === 'READY' ? t('移除安装包', '移除安裝檔', 'Discard Download') : t('取消下载', '取消下載', 'Cancel Download')}
              </PrismPillButton>
            )}
            {(!canCancel || phase === 'PAUSED' || phase === 'READY') && (
              <PrismPillButton variant={canDownload || canCancel ? 'ghost' : 'primary'} onClick={onCheck}
                glyph={radium ? 'Sync' : undefined} size={radium ? 'lg' : 'md'}>
                {t('检查更新', '檢查更新', 'Check for Updates')}
              </PrismPillButton>
            )}
          </div>
        )}
      </section>
      {(notesRelease || !!notes) && (
        <section className={card}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-semibold text-[15px]">{t('更新日志', '更新日誌', 'Release Notes')}</h3>
            <span className="radium-notes-version">{notesRelease?.latestTag ?? 'v' + currentVersion}</span>
            {hasUpdate && (
              <button type="button" className="text-[12px] text-[var(--hb-primary)] inline-flex items-center gap-1 hover:underline"
                onClick={() => void window.hacbox.updateOpenRelease().catch(() => toast(
                  t('无法打开发行页。', '無法開啟發行頁。', 'Could not open the release page.'), 'error'))}>
                <HacIcon glyph="Link" size={13} />{t('发布页', '發行頁', 'Release page')}
              </button>
            )}
          </div>
          <div className={radium ? 'text-[13px]' : 'text-[13px] max-h-[240px] overflow-y-auto'}>
            {notes?.trim() ? <ReleaseNotesMarkdown text={notes} />
              : <p className="text-[var(--hb-text-muted)]">{resolveStrings(language).updatePromptNoNotes}</p>}
          </div>
        </section>
      )}
    </>
  )
}

export const UpdatePage: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
  const settings = useAppStore((s) => s.settings)
  const status = useAppStore((s) => s.status)
  const meta = useAppStore((s) => s.meta)
  const updateState = useAppStore((s) => s.updateState)
  const updateTab = useAppStore((s) => s.updateTab)
  const setUpdateTab = useAppStore((s) => s.setUpdateTab)
  const checkDesktopUpdate = useAppStore((s) => s.checkDesktopUpdate)
  const downloadDesktopUpdate = useAppStore((s) => s.downloadDesktopUpdate)
  const pauseDesktopUpdate = useAppStore((s) => s.pauseDesktopUpdate)
  const cancelDesktopUpdate = useAppStore((s) => s.cancelDesktopUpdate)
  const installAndRestartDesktopUpdate = useAppStore((s) => s.installAndRestartDesktopUpdate)
  const updateRuleSets = useAppStore((s) => s.updateRuleSets)
  const goBack = useAppStore((s) => s.goBack)

  const [bounceSeq, setBounceSeq] = useState(0)
  const [updatingRules, setUpdatingRules] = useState(false)
  const scrollTopRef = useRef(0)

  const palette = useUpdateGlassPalette(settings?.seedColorIndex || 0, settings?.themeMode || 'SYSTEM')

  if (!settings) return null

  const lang = settings.language || 'ZH_CN'
  const strings = resolveStrings(lang)
  const tr = macText(lang)
  const isEn = resolvedLanguage(lang) === 'EN'
  const phase = updateState?.phase || 'IDLE'
  const checking = phase === 'CHECKING'
  const canCheck = !checking && phase !== 'DOWNLOADING' && phase !== 'VERIFYING' && phase !== 'INSTALLING'
  const release = updateState?.release || null
  const currentVersion = updateState?.currentVersion || meta?.appVersion || (isMacDesktop ? macFallbackVersion : '0.2.4')
  const currentCoreVersion = status?.singBoxVersion || '1.14.6'

  const majorMinor = (() => {
    const parts = currentVersion.split('-')[0].split('.')
    return parts.length >= 2 ? `${parts[0]}.${parts[1]}` : currentVersion
  })()

  const hasNewApp = Boolean(updateState?.hasUpdate && release)

  const pct =
    updateState && updateState.totalBytes > 0
      ? Math.min(100, Math.round((updateState.downloadedBytes / updateState.totalBytes) * 100))
      : 0

  const handleRunCheck = () => {
    setBounceSeq((n) => n + 1)
    void checkDesktopUpdate()
  }

  const appHeroTitle = (() => {
    if (phase === 'READY') return isEn ? 'Update ready' : '更新已就绪'
    if (phase === 'DOWNLOADING') return isEn ? 'Downloading update…' : '正在下载更新…'
    if (phase === 'PAUSED') return isEn ? 'Download paused' : '下载已暂停'
    if (phase === 'VERIFYING') return isEn ? 'Verifying update' : '正在校验安装包'
    if (phase === 'INSTALLING') return isEn ? 'Applying update & restarting…' : '正在应用更新并重启…'
    if (phase === 'FAILED' && updateState?.downloadedBytes && updateState.downloadedBytes > 0) {
      return isEn ? 'Download interrupted; click to resume' : '下载中断，点击继续'
    }
    if (checking) return isEn ? 'Checking for updates…' : '正在检查更新…'
    if (hasNewApp && release) return isEn ? `New version v${release.latestVersion} available` : `发现新版本 v${release.latestVersion}`
    if (release) return isEn ? "You're up to date" : '已是最新版本'
    return `HacBox v${currentVersion}`
  })()

  const compactSubline = (() => {
    const parts: string[] = [`v${currentVersion}`]
    if ((hasNewApp || phase !== 'IDLE') && release?.updateAsset?.size) {
      parts.push(formatBytes(release.updateAsset.size))
    } else if (updateState?.checkedAtMs) {
      parts.push(formatRelativeDate(updateState.checkedAtMs))
    }
    return parts.join(' · ')
  })()

  const tabIndex = updateTab === 'core' ? 1 : 0

  return (
    <PrismPageShell
      title={isMacDesktop && appName !== 'Radium' ? appName :
        macText(lang)('软件与内核更新', '軟體與核心更新', 'Software & Core Updates')}
      showBack={!embedded}
      onBack={goBack}
      embedded={embedded}
      onScrollTopChange={(top) => {
        scrollTopRef.current = top
      }}
      backdrop={
        <FullScreenPlushGlassBackdrop
          palette={palette}
          checking={checking || phase === 'VERIFYING'}
          bounceSeq={bounceSeq}
          tabIndex={tabIndex}
          scrollTopRef={scrollTopRef}
        />
      }
      actions={!isMacDesktop && (
        <div className="flex items-center gap-2">
          <PrismTopIconButton
            glyph="Link"
            title={isEn ? 'View GitHub Releases' : '查看 GitHub Releases'}
            onClick={() => void window.hacbox.openExternal(release?.htmlUrl || GITHUB_RELEASES_URL)}
          />
          <PrismTopIconButton
            glyph="Sync"
            active
            disabled={!canCheck}
            spinning={checking}
            title={isEn ? 'Check for Updates' : '检查更新'}
            onClick={handleRunCheck}
          />
        </div>
      )}
      toolbar={
        <div className="max-w-[460px] mx-auto w-full">
          <PrismSegmentedControl
            fullWidth
            variant="glass"
            value={updateTab}
            options={[
              { value: 'app', label: isRadium && updateState?.macAutomatic !== undefined
                ? macText(lang)('软件更新', '軟體更新', 'Software Update')
                : isMacDesktop ? appName : isEn ? 'App Update' : '软件更新' },
              { value: 'core', label: macText(lang)('内核与规则', '核心與規則', 'Core & Rules') }
            ]}
            onChange={(v) => setUpdateTab(v as 'app' | 'core')}
          />
        </div>
      }
    >
      <div className="max-w-[520px] mx-auto w-full min-w-0 pb-8 space-y-4">
        {!isMacDesktop && updateState?.error && (
          <div
            className="hb-update-glass-panel rounded-[20px] px-4 py-3 text-[12.5px] leading-relaxed flex items-center justify-between gap-3"
            style={{
              backgroundColor: palette.isDark ? 'rgba(255, 59, 48, 0.22)' : 'rgba(255, 59, 48, 0.12)',
              borderColor: 'rgba(255, 59, 48, 0.22)',
              color: palette.isDark ? '#FF8A80' : '#D32F2F'
            }}
          >
            <span className="break-words">{updateState.error}</span>
          </div>
        )}

        <div key={updateTab} className="hb-page-enter min-w-0 w-full space-y-4">
          {isMacDesktop && updateTab === 'app' ? (
            <MacSoftwareUpdate currentVersion={currentVersion} language={lang} onCheck={handleRunCheck} palette={palette} />
          ) : updateTab === 'app' ? (
            <>
              {/* Centered App Hero Stage — 1:1 Android UpdateScreen.kt vertical rhythm */}
              <div className="flex flex-col items-center text-center pt-5 pb-2">
                <HacBoxBouncyAssemblyEmblem
                  palette={palette}
                  checking={checking || phase === 'VERIFYING'}
                  bounceSeq={bounceSeq}
                  onTapBounce={() => setBounceSeq((n) => n + 1)}
                />

                <div className="mt-[18px]">
                  <UpdateWordmark
                    palette={palette}
                    versionLabel={majorMinor}
                    newVersionBadge={hasNewApp && release ? `v${release.latestVersion}` : null}
                  />
                </div>

                <div className="mt-2.5 text-[16px] font-semibold tracking-[-0.015em]">{appHeroTitle}</div>
                <div className="mt-1 text-[12px] hb-mono" style={{ color: 'var(--hb-text-muted)' }}>
                  {compactSubline}
                </div>

                {(phase === 'DOWNLOADING' || phase === 'PAUSED' || phase === 'VERIFYING') && updateState && (
                  <div className="w-full max-w-[380px] mt-4 space-y-1.5">
                    <div
                      className="w-full h-[7px] rounded-full overflow-hidden"
                      style={{
                        backgroundColor: palette.isDark ? 'rgba(255, 255, 255, 0.10)' : 'rgba(255, 255, 255, 0.65)'
                      }}
                    >
                      <div
                        className="h-full rounded-full transition-[width] duration-200"
                        style={{
                          width: `${Math.max(pct, pct > 0 ? 2 : 0)}%`,
                          backgroundColor: 'var(--hb-primary)'
                        }}
                      />
                    </div>
                    <div className="flex items-center justify-between text-[11.5px] hb-mono">
                      <span style={{ color: 'var(--hb-text-muted)' }}>
                        {updateState.totalBytes > 0
                          ? `${formatBytes(updateState.downloadedBytes)} / ${formatBytes(updateState.totalBytes)}`
                          : formatBytes(updateState.downloadedBytes)}
                      </span>
                      <span style={{ color: 'var(--hb-primary)' }}>
                        {phase === 'PAUSED'
                          ? isEn
                            ? 'Download paused'
                            : '下载已暂停'
                          : phase === 'VERIFYING'
                            ? isEn
                              ? 'Verifying…'
                              : '校验中…'
                            : `${updateState.viaProxy ? (isEn ? 'Proxy' : '代理') : isEn ? 'Direct' : '直连'} · ${formatSpeed(updateState.speedBytesPerSec)}`}
                      </span>
                    </div>
                  </div>
                )}

                {phase === 'READY' && updateState?.sha256Verified && (
                  <div
                    className="mt-3 inline-flex items-center gap-1.5 text-[12px] font-medium"
                    style={{ color: palette.isDark ? '#38D160' : '#1F9D45' }}
                  >
                    <HacIcon glyph="Check" size={14} color={palette.isDark ? '#38D160' : '#1F9D45'} />
                    <span>{isEn ? 'SHA-256 verified' : 'SHA-256 校验通过'}</span>
                  </div>
                )}

                {/* Full-width 48px pill Hero CTA (exact Android UpdateActionButton CircleShape) */}
                <div className="w-full max-w-[360px] mt-[22px] space-y-2.5">
                  {phase === 'DOWNLOADING' ? (
                    <>
                      <PrismPillButton
                        size="lg"
                        variant="secondary"
                        glyph="Pause"
                        className="w-full h-[48px] justify-center"
                        onClick={() => void pauseDesktopUpdate()}
                      >
                        {isEn ? 'Pause Download' : '暂停下载'}
                      </PrismPillButton>
                      <button
                        type="button"
                        onClick={() => void cancelDesktopUpdate()}
                        className="text-[12px] cursor-pointer hover:underline outline-none"
                        style={{ color: 'var(--hb-text-muted)' }}
                      >
                        {strings.cancel}
                      </button>
                    </>
                  ) : phase === 'VERIFYING' || phase === 'INSTALLING' ? (
                    <PrismPillButton size="lg" variant="primary" disabled className="w-full h-[48px] justify-center">
                      {phase === 'INSTALLING'
                        ? isEn
                          ? 'Applying update & restarting…'
                          : '正在应用更新并重启…'
                        : isEn
                          ? 'Verifying update'
                          : '正在校验安装包'}
                    </PrismPillButton>
                  ) : (phase === 'PAUSED' ||
                      (phase === 'FAILED' && updateState?.downloadedBytes && updateState.downloadedBytes > 0)) &&
                    release?.updateAsset ? (
                    <>
                      <PrismPillButton
                        size="lg"
                        variant="primary"
                        glyph="Download"
                        className="w-full h-[48px] justify-center"
                        onClick={() => void downloadDesktopUpdate()}
                      >
                        {isEn ? 'Resume Download' : '继续下载'}
                      </PrismPillButton>
                      <button
                        type="button"
                        onClick={() => void cancelDesktopUpdate()}
                        className="text-[12px] cursor-pointer hover:underline outline-none"
                        style={{ color: 'var(--hb-text-muted)' }}
                      >
                        {strings.cancel}
                      </button>
                    </>
                  ) : phase === 'READY' ? (
                    <>
                      <PrismPillButton
                        size="lg"
                        variant="primary"
                        glyph="Download"
                        className="w-full h-[48px] justify-center"
                        onClick={() => void installAndRestartDesktopUpdate()}
                      >
                        {isEn ? 'Restart & Install' : '重启并安装'}
                      </PrismPillButton>
                      <button
                        type="button"
                        onClick={() => void cancelDesktopUpdate()}
                        className="text-[12px] cursor-pointer hover:underline outline-none"
                        style={{ color: 'var(--hb-text-muted)' }}
                      >
                        {isEn ? 'Discard package' : '清除已下载缓存'}
                      </button>
                    </>
                  ) : !checking && hasNewApp && release?.updateAsset ? (
                    <PrismPillButton
                      size="lg"
                      variant="primary"
                      glyph="Download"
                      className="w-full h-[48px] justify-center"
                      onClick={() => {
                        setBounceSeq((n) => n + 1)
                        void downloadDesktopUpdate()
                      }}
                    >
                      {isEn ? 'Download Update' : '下载更新'}
                    </PrismPillButton>
                  ) : (
                    <PrismPillButton
                      size="lg"
                      variant="primary"
                      glyph="Sync"
                      disabled={!canCheck}
                      className="w-full h-[48px] justify-center"
                      onClick={handleRunCheck}
                    >
                      {checking
                        ? isEn
                          ? 'Checking for updates…'
                          : '正在检查更新…'
                        : isEn
                          ? 'Check for Updates'
                          : '检查更新'}
                    </PrismPillButton>
                  )}
                </div>
              </div>

              {release?.releaseNotes?.trim() && (
                <div className="hb-update-glass-panel rounded-[26px] p-5 space-y-3.5 min-w-0 w-full overflow-hidden">
                  <div className="flex items-center justify-between gap-2 min-w-0">
                    <span className="text-[15px] font-semibold truncate">{isEn ? 'Release Notes' : '更新说明'}</span>
                    <span
                      className="px-3 py-1 rounded-full text-[11px] font-medium hb-mono shrink-0"
                      style={{
                        backgroundColor: palette.isDark ? 'rgba(255, 255, 255, 0.09)' : 'rgba(255, 255, 255, 0.68)',
                        border: palette.isDark
                          ? '1px solid rgba(255, 255, 255, 0.14)'
                          : '1px solid rgba(255, 255, 255, 0.90)',
                        color: 'var(--hb-text-muted)'
                      }}
                    >
                      v{release.latestVersion}
                    </span>
                  </div>
                  <ReleaseNotesMarkdown text={release.releaseNotes} />
                </div>
              )}
            </>
          ) : (
            /* CORE & RULE-SETS TAB — 1:1 mirror of Android UpdateScreen.kt */
            <div className="space-y-4 pt-2">
              <div className="hb-update-glass-panel rounded-[26px] p-5 space-y-4">
                <div className="flex items-center gap-3.5">
                  <div
                    className="h-[46px] w-[46px] rounded-[15px] flex items-center justify-center shrink-0"
                    style={{
                      backgroundColor: rgba(palette.primary, palette.isDark ? 0.20 : 0.12)
                    }}
                  >
                    <HacIcon glyph="Memory" size={22} filled color="var(--hb-primary)" />
                  </div>
                  <div className="min-w-0">
                    <div className="text-[17px] font-semibold tracking-tight">
                      {tr('sing-box 内核', 'sing-box 核心', 'sing-box Core')}
                    </div>
                    <div className="text-[12px] hb-mono mt-0.5" style={{ color: 'var(--hb-text-muted)' }}>
                      sing-box v{currentCoreVersion} · {meta?.platform || 'desktop'}/{meta?.arch || 'x64'}
                    </div>
                  </div>
                </div>

                <div
                  className="rounded-[18px] px-3.5 py-3.5 space-y-2.5 text-[13px]"
                  style={{
                    backgroundColor: palette.isDark ? 'rgba(255, 255, 255, 0.06)' : 'rgba(255, 255, 255, 0.56)'
                  }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span style={{ color: 'var(--hb-text-muted)' }}>{tr('当前版本', '目前版本', 'Installed')}</span>
                    <span className="font-semibold hb-mono" style={{ color: 'var(--hb-primary)' }}>
                      v{currentCoreVersion}
                    </span>
                  </div>
                </div>
              </div>

              <div className="hb-update-glass-panel rounded-[26px] p-5 space-y-3.5">
                <div className="flex items-center gap-2.5">
                  <div
                    className="h-9 w-9 rounded-[12px] flex items-center justify-center shrink-0"
                    style={{
                      backgroundColor: palette.isDark
                        ? 'rgba(255, 255, 255, 0.08)'
                        : rgba(palette.primary, 0.10)
                    }}
                  >
                    <HacIcon glyph="RuleSets" size={18} color="var(--hb-primary)" />
                  </div>
                  <div className="text-[15px] font-semibold">
                    {tr('规则集热更新', '規則集熱更新', 'Rule-Set Hot Update')}
                  </div>
                </div>
                <PrismPillButton
                  size="lg"
                  variant="secondary"
                  glyph="Sync"
                  disabled={updatingRules}
                  className="w-full h-[48px] justify-center"
                  onClick={async () => {
                    setBounceSeq((n) => n + 1)
                    setUpdatingRules(true)
                    await updateRuleSets()
                    setUpdatingRules(false)
                  }}
                >
                  {updatingRules
                    ? tr('正在更新规则集…', '正在更新規則集…', 'Updating Rule-Sets…')
                    : tr('立即更新规则集', '立即更新規則集', 'Update Rule-Sets Now')}
                </PrismPillButton>
              </div>
            </div>
          )}
        </div>
      </div>
    </PrismPageShell>
  )
}
