import React, { createContext, useContext, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { TitleBar } from '@/components/TitleBar'
import { PrismTopIconButton } from '@/prism/PrismKit'
import { isMacDesktop } from '@/utils/identity'

/* ============================================================================
 * Prism Fluid Layout Engine
 * Container-aware adaptive layout system for HacBox Desktop across every window
 * proportion: Compact floating companion (540px) -> Regular -> Expanded -> Wide.
 * ========================================================================== */

export type WindowTier = 'compact' | 'regular' | 'expanded' | 'wide'
export type StageTier = 'narrow' | 'medium' | 'large' | 'xlarge'
// Use the outer window for navigation. Measuring the stage instead would
// repeatedly cross this breakpoint as the sidebar consumes/releases 206px.
export const COMPACT_WINDOW_WIDTH = 780

export interface PrismViewportState {
  windowTier: WindowTier
  stageTier: StageTier
  railCollapsed: boolean
  canSplit: boolean
  canTwoCol: boolean
  gutterX: number
}

const defaultViewport: PrismViewportState = {
  windowTier: 'expanded',
  stageTier: 'large',
  railCollapsed: false,
  canSplit: true,
  canTwoCol: true,
  gutterX: 24
}

const PrismViewportContext = createContext<PrismViewportState>(defaultViewport)
const PrismShellTopOffsetContext = createContext<number>(0)

export function usePrismViewport(): PrismViewportState {
  return useContext(PrismViewportContext)
}

function viewportEqual(a: PrismViewportState, b: PrismViewportState): boolean {
  return (
    a.windowTier === b.windowTier &&
    a.stageTier === b.stageTier &&
    a.railCollapsed === b.railCollapsed &&
    a.canSplit === b.canSplit &&
    a.canTwoCol === b.canTwoCol &&
    a.gutterX === b.gutterX
  )
}

function deriveViewport(windowWidth: number, stageWidth: number): PrismViewportState {
  const windowTier: WindowTier =
    windowWidth < COMPACT_WINDOW_WIDTH
      ? 'compact'
      : windowWidth < 1100
        ? 'regular'
        : windowWidth < 1460
          ? 'expanded'
          : 'wide'

  const stageTier: StageTier =
    stageWidth < 620
      ? 'narrow'
      : stageWidth < 880
        ? 'medium'
        : stageWidth < 1220
          ? 'large'
          : 'xlarge'

  return {
    windowTier,
    stageTier,
    railCollapsed: windowWidth < COMPACT_WINDOW_WIDTH,
    canSplit: stageWidth >= 840,
    canTwoCol: stageWidth >= 780,
    gutterX: stageWidth < 580 ? 16 : stageWidth < 1160 ? 24 : 28
  }
}

// Observes container width via RAF-batched ResizeObserver and ONLY commits React state
// when the derived discrete value changes — eliminating per-pixel re-render storms during window resize.
function useQuantizedWidth<T>(
  ref: React.RefObject<HTMLElement | null>,
  derive: (width: number) => T,
  equals: (a: T, b: T) => boolean,
  fallbackWidth = 900,
  depsKey?: string | number
): T {
  const deriveRef = useRef(derive)
  const equalsRef = useRef(equals)
  deriveRef.current = derive
  equalsRef.current = equals

  const [value, setValue] = useState<T>(() => derive(fallbackWidth))

  useEffect(() => {
    const el = ref.current
    if (!el) return
    let raf = 0
    const measure = () => {
      raf = 0
      const w = el.clientWidth || Math.round(el.getBoundingClientRect().width)
      if (w <= 0) return
      const next = deriveRef.current(w)
      setValue((prev) => (equalsRef.current(prev, next) ? prev : next))
    }
    measure()
    const ro = new ResizeObserver(() => {
      if (!raf) raf = window.requestAnimationFrame(measure)
    })
    ro.observe(el)
    return () => {
      if (raf) window.cancelAnimationFrame(raf)
      ro.disconnect()
    }
  }, [ref, depsKey])

  return value
}

export const PrismViewportProvider: React.FC<{
  stageRef: React.RefObject<HTMLElement | null>
  children: React.ReactNode
}> = ({ stageRef, children }) => {
  const [value, setValue] = useState<PrismViewportState>(() => {
    const w = typeof window !== 'undefined' ? window.innerWidth : 1120
    return deriveViewport(w, isMacDesktop && w < COMPACT_WINDOW_WIDTH ? w : Math.max(460, w - 206))
  })

  useEffect(() => {
    let raf = 0
    const measure = () => {
      raf = 0
      const ww = window.innerWidth
      const sw = stageRef.current?.clientWidth || Math.max(460, ww - 212)
      const next = deriveViewport(ww, sw)
      setValue((prev) => (viewportEqual(prev, next) ? prev : next))
    }
    const schedule = () => {
      if (!raf) raf = window.requestAnimationFrame(measure)
    }
    measure()
    window.addEventListener('resize', schedule, { passive: true })
    const el = stageRef.current
    const ro = el ? new ResizeObserver(schedule) : null
    if (el && ro) ro.observe(el)
    return () => {
      if (raf) window.cancelAnimationFrame(raf)
      window.removeEventListener('resize', schedule)
      ro?.disconnect()
    }
  }, [stageRef])

  return <PrismViewportContext.Provider value={value}>{children}</PrismViewportContext.Provider>
}

/* ----------------------------------------------------------------------------
 * PrismProgressiveHeaderBackdrop — Android PrismFloatingHeader 1:1 progressive
 * frosted blur + 5-stop monotone vertical fade scrim.
 * -------------------------------------------------------------------------- */
const PrismProgressiveHeaderBackdrop: React.FC = () => (
  <div className="hb-progressive-header" aria-hidden="true">
    <div className="hb-progressive-header-layer hb-progressive-blur-1" />
    <div className="hb-progressive-header-layer hb-progressive-scrim" />
  </div>
)

function useMeasuredHeight(ref: React.RefObject<HTMLElement | null>, initial: number): number {
  const [height, setHeight] = useState(initial)

  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    const update = () => {
      const next = Math.round(el.getBoundingClientRect().height)
      if (next > 0) setHeight((prev) => (prev === next ? prev : next))
    }
    update()
    const ro = new ResizeObserver(update)
    ro.observe(el)
    return () => ro.disconnect()
  }, [ref])

  return height
}

/* ----------------------------------------------------------------------------
 * PrismPageShell — Unified page chrome, Android-aligned progressive blur header,
 * responsive padding, and fluid canvas. Supports standalone & embedded split panes.
 * -------------------------------------------------------------------------- */
export const PrismPageShell: React.FC<{
  title: string
  subtitle?: string
  showBack?: boolean
  onBack?: () => void
  actions?: React.ReactNode
  stackActions?: boolean
  toolbar?: React.ReactNode
  backdrop?: React.ReactNode
  onScrollTopChange?: (scrollTop: number) => void
  embedded?: boolean
  maxWidth?: number
  scroll?: boolean
  children: React.ReactNode
}> = ({
  title,
  subtitle,
  showBack = false,
  onBack,
  actions: suppliedActions,
  stackActions = false,
  toolbar: suppliedToolbar,
  backdrop,
  onScrollTopChange,
  embedded = false,
  maxWidth = 1600,
  scroll = true,
  children
}) => {
  const { gutterX, railCollapsed, stageTier } = usePrismViewport()
  const stacked = isMacDesktop && stackActions && !embedded &&
    (railCollapsed || stageTier === 'narrow' || stageTier === 'medium')
  const actions = stacked ? undefined : suppliedActions
  const toolbar = stacked
    ? <div className="space-y-2">{suppliedActions}{suppliedToolbar}</div>
    : suppliedToolbar
  const headerRef = useRef<HTMLDivElement>(null)
  const initialHeaderHeight = embedded ? (toolbar ? 92 : 46) : toolbar ? 108 : 58
  const headerHeight = useMeasuredHeight(headerRef, initialHeaderHeight)

  if (embedded) {
    const headerNode = (
      <div
        ref={headerRef}
        className={`relative pointer-events-auto ${backdrop ? 'pt-3 px-4' : ''}`}
      >
        <div className="flex flex-wrap items-center justify-between gap-3 pb-3">
          <div className="flex items-baseline gap-2.5 min-w-0">
            {showBack && onBack && <PrismTopIconButton glyph="Back" onClick={onBack} />}
            <h2 className="text-[17px] font-bold tracking-tight truncate">{title}</h2>
            {subtitle && (
              <span className="text-[12px] truncate" style={{ color: 'var(--hb-text-muted)' }}>
                {subtitle}
              </span>
            )}
          </div>
          {actions && <div className="flex items-center gap-2 shrink-0 max-w-full flex-wrap">{actions}</div>}
        </div>
        {toolbar && <div className="pb-2.5">{toolbar}</div>}
      </div>
    )

    if (!scroll) {
      return (
        <div className="relative h-full flex flex-col min-h-0 min-w-0 overflow-hidden">
          {backdrop && <div className="absolute inset-0 z-0 pointer-events-none">{backdrop}</div>}
          <div className="shrink-0 relative z-20">{headerNode}</div>
          <div className="relative z-10 flex-1 min-h-0 flex flex-col">{children}</div>
        </div>
      )
    }

    return (
      <div className={`relative h-full w-full min-h-0 min-w-0 overflow-hidden ${backdrop ? 'rounded-[24px]' : ''}`}>
        {backdrop && <div className="absolute inset-0 z-0 pointer-events-none">{backdrop}</div>}
        <div
          data-prism-scroll=""
          className="relative z-10 h-full w-full min-w-0 overflow-y-auto overflow-x-hidden pr-2 pb-5"
          style={{
            paddingTop: headerHeight + 4,
            paddingLeft: backdrop ? 16 : 0,
            paddingRight: backdrop ? 16 : undefined
          }}
          onScroll={onScrollTopChange ? (e) => onScrollTopChange(e.currentTarget.scrollTop) : undefined}
        >
          {children}
        </div>
        <div className="absolute top-0 left-0 right-0 z-20 pointer-events-none">
          {!backdrop && <PrismProgressiveHeaderBackdrop />}
          {headerNode}
        </div>
      </div>
    )
  }

  const topHeaderNode = (
    <div ref={headerRef} className="relative pointer-events-auto">
      <TitleBar
        title={title}
        subtitle={subtitle}
        showBack={showBack}
        onBack={onBack}
        actions={actions}
        gutterX={gutterX}
        compactWindow={railCollapsed}
        maxWidth={maxWidth}
      />
      {toolbar && (
        <div className="pb-2.5 pt-1" style={{ paddingLeft: gutterX, paddingRight: gutterX }}>
          <div className="mx-auto w-full" style={{ maxWidth }}>
            {toolbar}
          </div>
        </div>
      )}
    </div>
  )

  if (!scroll) {
    return (
      <div className="relative h-full min-h-0 min-w-0 overflow-hidden">
        {backdrop && <div className="absolute inset-0 z-0 pointer-events-none">{backdrop}</div>}
        <div
          className="relative z-10 h-full flex flex-col min-h-0"
          style={{ paddingLeft: gutterX, paddingRight: gutterX }}
        >
          <div className="mx-auto w-full flex-1 min-h-0 flex flex-col" style={{ maxWidth }}>
            <PrismShellTopOffsetContext.Provider value={headerHeight + 6}>
              {children}
            </PrismShellTopOffsetContext.Provider>
          </div>
        </div>

        <div className="absolute top-0 left-0 right-0 z-20 pointer-events-none">
          <PrismProgressiveHeaderBackdrop />
          {topHeaderNode}
        </div>
      </div>
    )
  }

  return (
    <div className="relative h-full min-h-0 min-w-0 overflow-hidden">
      {backdrop && <div className="absolute inset-0 z-0 pointer-events-none">{backdrop}</div>}
      <div
        data-prism-scroll=""
        className="relative z-10 h-full overflow-y-auto pb-7"
        style={{
          paddingTop: headerHeight + 6,
          paddingLeft: gutterX,
          paddingRight: gutterX
        }}
        onScroll={onScrollTopChange ? (e) => onScrollTopChange(e.currentTarget.scrollTop) : undefined}
      >
        <div className="mx-auto w-full" style={{ maxWidth }}>
          {children}
        </div>
      </div>

      <div className="absolute top-0 left-0 right-0 z-20 pointer-events-none">
        <PrismProgressiveHeaderBackdrop />
        {topHeaderNode}
      </div>
    </div>
  )
}

/* ----------------------------------------------------------------------------
 * PrismToolbar — Unified responsive action/filter strip
 * -------------------------------------------------------------------------- */
export const PrismToolbar: React.FC<{
  left?: React.ReactNode
  right?: React.ReactNode
  className?: string
}> = ({ left, right, className = '' }) => (
  <div className={`flex flex-wrap items-center justify-between gap-2.5 ${className}`}>
    {left && <div className="flex items-center gap-2 flex-wrap min-w-0">{left}</div>}
    {right && <div className="flex items-center gap-2 flex-wrap ml-auto">{right}</div>}
  </div>
)

/* ----------------------------------------------------------------------------
 * PrismFluidGrid — Container-measured adaptive grid (1 -> N columns seamlessly)
 * Only re-renders when column count crosses a threshold (0 re-renders per pixel).
 * -------------------------------------------------------------------------- */
export const PrismFluidGrid: React.FC<{
  minItemWidth: number
  maxCols?: number
  fixedCols?: number
  gap?: number
  className?: string
  onLayoutChange?: (info: { effectiveCols: number; maxAvailableCols: number }) => void
  children: React.ReactNode | ((columns: number) => React.ReactNode)
}> = ({ minItemWidth, maxCols, fixedCols, gap = 14, className = '', onLayoutChange, children }) => {
  const ref = useRef<HTMLDivElement>(null)
  const calc = (w: number) => {
    const rawAuto = Math.max(1, Math.floor((w + gap) / (minItemWidth + gap)))
    const maxAvailableCols = maxCols ? Math.min(maxCols, rawAuto) : rawAuto
    const effectiveCols = fixedCols ? Math.min(fixedCols, maxAvailableCols) : maxAvailableCols
    return { effectiveCols, maxAvailableCols }
  }
  const layout = useQuantizedWidth(
    ref,
    calc,
    (a, b) => a.effectiveCols === b.effectiveCols && a.maxAvailableCols === b.maxAvailableCols,
    900,
    `${minItemWidth}:${maxCols ?? 0}:${fixedCols ?? 0}:${gap}`
  )

  const onLayoutRef = useRef(onLayoutChange)
  onLayoutRef.current = onLayoutChange
  useEffect(() => {
    onLayoutRef.current?.(layout)
  }, [layout.effectiveCols, layout.maxAvailableCols])

  return (
    <div
      ref={ref}
      className={`grid ${className}`}
      style={{
        gridTemplateColumns: `repeat(${layout.effectiveCols}, minmax(0, 1fr))`,
        gap
      }}
    >
      {typeof children === 'function' ? children(layout.effectiveCols) : children}
    </div>
  )
}

/* ----------------------------------------------------------------------------
 * PrismMasonryColumns — Balanced 2-column desktop flow -> 1-column compact stack
 * -------------------------------------------------------------------------- */
export const PrismMasonryColumns: React.FC<{
  left: React.ReactNode
  right: React.ReactNode
  breakpoint?: number
  gap?: number
  leftWeight?: string
  rightWeight?: string
  className?: string
}> = ({
  left,
  right,
  breakpoint = 780,
  gap = 18,
  leftWeight = '1fr',
  rightWeight = '1fr',
  className = ''
}) => {
  const ref = useRef<HTMLDivElement>(null)
  const isTwoCol = useQuantizedWidth(ref, (w) => w >= breakpoint, (a, b) => a === b, 900)

  if (!isTwoCol) {
    return (
      <div ref={ref} className={`flex flex-col ${className}`} style={{ gap }}>
        <div className="space-y-4 min-w-0">{left}</div>
        <div className="space-y-4 min-w-0">{right}</div>
      </div>
    )
  }

  return (
    <div
      ref={ref}
      className={`grid items-start ${className}`}
      style={{
        gridTemplateColumns: `${leftWeight} ${rightWeight}`,
        gap
      }}
    >
      <div className="space-y-4 min-w-0">{left}</div>
      <div className="space-y-4 min-w-0">{right}</div>
    </div>
  )
}

/* ----------------------------------------------------------------------------
 * PrismSplitWorkspace — Adaptive Master-Detail workspace for desktop Tools Hub
 * Wide (>= splitThreshold): Side-by-side Master Rail + Live Detail Stage (0 void!)
 * Narrow (< splitThreshold): Centered single-column Master Hub with push-in detail
 * -------------------------------------------------------------------------- */
// A dialog is rendered into document.body. Keep its owning detail instance
// alive across compact layout changes until the editor has actually closed.
const DetailDraft = createContext<((active: boolean) => void) | null>(null)

export function usePrismDetailDraft(active: boolean) {
  const hold = useContext(DetailDraft)
  useLayoutEffect(() => {
    if (!active || !hold) return
    hold(true)
    return () => hold(false)
  }, [hold, active])
}

export const PrismSplitWorkspace: React.FC<{
  master: (isSplit: boolean) => React.ReactNode
  detail: React.ReactNode
  activeKey?: string
  masterWidth?: number
  splitThreshold?: number
  gap?: number
}> = ({ master, detail, activeKey, masterWidth = 286, splitThreshold = 820, gap = 22 }) => {
  const ref = useRef<HTMLDivElement>(null)
  const topOffset = useContext(PrismShellTopOffsetContext)
  const { railCollapsed, canSplit } = usePrismViewport()
  const layout = useQuantizedWidth(
    ref,
    (w) => ({ isSplit: w >= splitThreshold, wideMaster: w >= 1220 }),
    (a, b) => a.isSplit === b.isSplit && a.wideMaster === b.wideMaster,
    canSplit ? 900 : 0
  )

  const [editing, holdDetail] = useState(false)
  const split = !(isMacDesktop && railCollapsed) && layout.isSplit
  // Opening a tool from another tab, or returning from a narrow detail page,
  // should reveal its group without moving the detail pane or stealing focus.
  useLayoutEffect(() => {
    if (!activeKey) return
    const group = ref.current?.querySelector<HTMLElement>('[data-active-tool-group]')
    group?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
  }, [activeKey, split, topOffset])
  // Keep scrolling group headings below the translucent title bar.
  const masterLayout = activeKey
    ? { marginTop: topOffset, scrollPaddingTop: 8, scrollPaddingBottom: 24 }
    : { paddingTop: topOffset }

  // Never mount an offscreen details page (or trigger its loads) while the
  // first compact measurement is still pending.
  if (!split && !editing) {
    return (
      <div
        ref={ref}
        className="flex-1 min-h-0 overflow-y-auto pb-6 pr-1"
        style={masterLayout}
      >
        <div className="max-w-xl mx-auto w-full">{master(false)}</div>
      </div>
    )
  }

  return (
    <div ref={ref} className="flex-1 min-h-0 flex" style={{ gap }}>
      <div
        className="shrink-0 overflow-y-auto pb-6 pr-1.5"
        style={{
          width: !split ? '100%' : layout.wideMaster ? masterWidth + 24 : masterWidth,
          ...masterLayout
        }}
      >
        {master(split)}
      </div>
      <div
        className="flex-1 min-h-0 min-w-0 h-full flex flex-col overflow-hidden pb-5"
        style={{ paddingTop: topOffset, display: split ? undefined : 'none' }}
      >
        <DetailDraft.Provider value={holdDetail}>{detail}</DetailDraft.Provider>
      </div>
    </div>
  )
}
