import React, { useEffect, useRef, useState } from 'react'
import type { TrafficPoint } from '@/store/useAppStore'

// Exact recreation of Android TrafficBeatChart (TrafficChart.kt):
// - Smooth dual cubic Bezier curves with vertical area gradients
// - Download in primary accent (#007AFF / theme seed), Upload in calm neutral secondary
// - Only 2 crisp subtle horizontal gridlines (1/3 and 2/3)
export const TrafficChart: React.FC<{ history: TrafficPoint[]; height?: number; fill?: boolean }> = ({
  history,
  height = 122,
  fill = false
}) => {
  const wrapRef = useRef<HTMLDivElement | null>(null)
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const [boxSize, setBoxSize] = useState<{ w: number; h: number }>({ w: 0, h: height })

  useEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const measure = () => {
      const rect = el.getBoundingClientRect()
      const nextW = Math.round(rect.width)
      const nextH = fill ? Math.max(height, Math.round(rect.height)) : height
      setBoxSize((prev) => (prev.w === nextW && prev.h === nextH ? prev : { w: nextW, h: nextH }))
    }
    measure()
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [fill, height])

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const dpr = window.devicePixelRatio || 1
    const rect = canvas.getBoundingClientRect()
    const w = Math.max(100, boxSize.w || rect.width)
    const h = fill ? Math.max(height, boxSize.h || rect.height) : height
    // Assigning either dimension resets the backing store, even at the same size.
    const pixelWidth = Math.round(w * dpr)
    const pixelHeight = Math.round(h * dpr)
    if (canvas.width !== pixelWidth) canvas.width = pixelWidth
    if (canvas.height !== pixelHeight) canvas.height = pixelHeight
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.clearRect(0, 0, pixelWidth / dpr, pixelHeight / dpr)
    ctx.lineCap = 'butt'

    const style = getComputedStyle(document.documentElement)
    const primaryRgb = style.getPropertyValue('--hb-primary-rgb').trim() || '0, 122, 255'
    const divider = style.getPropertyValue('--hb-divider').trim() || 'rgba(128,128,128,0.10)'

    // 2 subtle horizontal guide lines matching Android TrafficChart.kt
    ctx.strokeStyle = divider
    ctx.lineWidth = 1
    for (let i = 1; i <= 2; i++) {
      const y = Math.round((h * i) / 3) + 0.5
      ctx.beginPath()
      ctx.moveTo(0, y)
      ctx.lineTo(w, y)
      ctx.stroke()
    }

    if (history.length < 2) return

    let maxRate = 16 * 1024
    for (const pt of history) {
      maxRate = Math.max(maxRate, pt.proxyDown + pt.directDown, pt.proxyUp + pt.directUp)
    }
    const usableH = h * 0.86
    const bottomPad = h * 0.06
    const stepX = w / (history.length - 1)

    const drawCubicSeries = (
      values: number[],
      strokeColor: string,
      gradTop: string,
      gradBottom: string,
      lineWidth: number
    ) => {
      const yAt = (v: number) => h - Math.min(1, Math.max(0, v / maxRate)) * usableH - bottomPad

      const fillPath = new Path2D()
      const strokePath = new Path2D()
      let prevX = 0
      let prevY = yAt(values[0])
      strokePath.moveTo(prevX, prevY)
      fillPath.moveTo(prevX, h)
      fillPath.lineTo(prevX, prevY)

      for (let i = 1; i < values.length; i++) {
        const x = i * stepX
        const y = yAt(values[i])
        const midX = (prevX + x) * 0.5
        strokePath.bezierCurveTo(midX, prevY, midX, y, x, y)
        fillPath.bezierCurveTo(midX, prevY, midX, y, x, y)
        prevX = x
        prevY = y
      }
      fillPath.lineTo(prevX, h)
      fillPath.closePath()

      const grad = ctx.createLinearGradient(0, 0, 0, h)
      grad.addColorStop(0, gradTop)
      grad.addColorStop(1, gradBottom)
      ctx.fillStyle = grad
      ctx.fill(fillPath)

      ctx.strokeStyle = strokeColor
      ctx.lineWidth = lineWidth
      ctx.lineCap = 'round'
      ctx.lineJoin = 'round'
      ctx.stroke(strokePath)
    }

    // Download (Primary accent)
    drawCubicSeries(
      history.map((p) => p.proxyDown + p.directDown),
      `rgba(${primaryRgb}, 0.96)`,
      `rgba(${primaryRgb}, 0.26)`,
      `rgba(${primaryRgb}, 0.01)`,
      2.3
    )

    // Upload (Calm neutral secondary matching Android DashboardScreen.kt)
    drawCubicSeries(
      history.map((p) => p.proxyUp + p.directUp),
      'rgba(142, 142, 147, 0.62)',
      'rgba(142, 142, 147, 0.16)',
      'rgba(142, 142, 147, 0.01)',
      1.8
    )
  }, [history, height, fill, boxSize])

  return (
    <div
      ref={wrapRef}
      className={fill ? 'w-full h-full' : 'w-full'}
      style={fill ? { minHeight: height } : { height }}
    >
      <canvas ref={canvasRef} className="block w-full h-full" />
    </div>
  )
}
