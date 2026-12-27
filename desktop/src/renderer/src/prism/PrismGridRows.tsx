import React, { useLayoutEffect, useRef, useState } from 'react'
import { flushSync } from 'react-dom'

interface GridRowsProps<T> {
  columns: number
  keepItem?: (item: T) => boolean
  items: T[]
  rowKind: (row: T[]) => string
  children: (item: T) => React.ReactNode
}

// Only node grids opt in. Keep native scrolling and the regular grid layout
// for short lists. An empty kind denotes a row with non-uniform content.
export function PrismGridRows<T>(props: GridRowsProps<T>) {
  if (props.items.length <= 64) return <>{props.items.map(props.children)}</>
  return <WindowedRows {...props} />
}

type RowListeners = Map<Element, (visible: boolean) => void>

function WindowedRows<T>({ columns, items, rowKind, children, keepItem }: GridRowsProps<T>) {
  const listeners = useRef<RowListeners>(new Map()).current
  const first = useRef<HTMLDivElement>(null)
  const count = Math.ceil(items.length / columns)
  const samples = new Set<string>()
  const rows = Array.from({ length: count }, (_, index) => {
    const row = items.slice(index * columns, (index + 1) * columns)
    const kind = rowKind(row)
    const sample = Boolean(kind) && !samples.has(kind)
    samples.add(kind)
    return { row, kind, sample }
  })

  // Measure a real row of each kind before paint. A change in columns or
  // latency can move the representative row without changing the item count.
  const signature = rows.map(({ sample, kind }, index) => sample ? index + kind : '').join('')
  useLayoutEffect(() => {
    const grid = first.current?.parentElement
    if (!grid) return
    const resize = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const kind = (entry.target as HTMLElement).dataset.sample
        if (kind) grid.style.setProperty('--hb-row-' + kind, entry.contentRect.height + 'px')
      }
    })
    for (const row of grid.querySelectorAll<HTMLElement>(':scope > [data-sample]')) {
      if (row.dataset.sample) {
        grid.style.setProperty('--hb-row-' + row.dataset.sample, row.getBoundingClientRect().height + 'px')
        resize.observe(row)
      }
    }
    return () => resize.disconnect()
  }, [signature, columns])

  useLayoutEffect(() => {
    const grid = first.current?.parentElement
    if (!grid) return
    const viewport = grid.closest<HTMLElement>('[data-prism-scroll]')
    if (!viewport) {
      for (const notify of listeners.values()) notify(true)
      return
    }
    const elements = grid.children
    let start = 0
    let end = 0
    for (const notify of listeners.values()) notify(false)

    // Search actual row boundaries so changing columns, mixed heights and the
    // policy accordion can all share the same scroll container.
    const rowAt = (y: number, limit: number) => {
      let lo = 0
      let hi = limit
      while (lo < hi) {
        const mid = (lo + hi) >>> 1
        const el = elements[mid]
        if (!el) break
        if (el.getBoundingClientRect().bottom < y) lo = mid + 1
        else hi = mid
      }
      return lo
    }

    const update = (scroll = false) => {
      const limit = Math.min(count, elements.length)
      const bounds = viewport.getBoundingClientRect()
      const nextStart = rowAt(bounds.top - bounds.height, limit)
      const nextEnd = Math.min(limit, rowAt(bounds.bottom + bounds.height, limit) + 1)
      if (nextStart === start && nextEnd === end) return
      const apply = () => {
        for (let i = start; i < end; i++) {
          if (i < nextStart || i >= nextEnd) listeners.get(elements[i])?.(false)
        }
        for (let i = nextStart; i < nextEnd; i++) {
          if (i < start || i >= end) listeners.get(elements[i])?.(true)
        }
        start = nextStart
        end = nextEnd
      }
      // A scrollbar jump can skip the entire preload margin in one frame.
      if (scroll && (nextStart >= end || nextEnd <= start)) flushSync(apply)
      else apply()
    }
    const onScroll = () => update(true)
    const observer = new ResizeObserver(() => update())
    observer.observe(grid)
    observer.observe(viewport)
    if (viewport.firstElementChild) observer.observe(viewport.firstElementChild)
    viewport.addEventListener('scroll', onScroll, { passive: true })
    update()
    return () => {
      observer.disconnect()
      viewport.removeEventListener('scroll', onScroll)
    }
  }, [count, listeners])

  return rows.map(({ row, kind, sample }, index) => (
    <GridRow
      key={index}
      first={index === 0 ? first : undefined}
      listeners={listeners}
      kind={kind}
      sample={sample}
      keep={index < 12 || index === count - 1 || (!!keepItem && row.some(keepItem))}
    >
      {() => row.map(children)}
    </GridRow>
  ))
}

const GridRow: React.FC<{
  first?: React.RefObject<HTMLDivElement | null>
  listeners: RowListeners
  kind: string
  sample: boolean
  keep: boolean
  children: () => React.ReactNode
}> = ({ first, listeners, kind, sample, keep, children }) => {
  const local = useRef<HTMLDivElement>(null)
  const ref = first || local
  const [visible, setVisible] = useState(false)
  const [focused, setFocused] = useState(false)
  useLayoutEffect(() => {
    const element = ref.current!
    listeners.set(element, (inView) => {
      // In an inactive window, a button can own focus without firing focusin.
      // Check at eviction so scrolling never drops the keyboard target.
      setFocused(!inView && element.contains(document.activeElement))
      setVisible(inView)
    })
    return () => {
      listeners.delete(element)
    }
  }, [listeners, ref])

  const mounted = keep || sample || !kind || visible || focused
  return (
    <div
      ref={ref}
      data-sample={sample ? kind : undefined}
      className="col-span-full grid grid-cols-subgrid"
      style={{ height: mounted ? undefined : `var(--hb-row-${kind})` }}
      onBlurCapture={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) setFocused(false)
      }}
    >
      {mounted && children()}
    </div>
  )
}
