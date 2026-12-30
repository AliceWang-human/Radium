import React, { useCallback, useEffect, useEffectEvent, useRef, useState } from 'react'
import { HacIcon } from '@/prism/HacIcon'
import { PrismDialog, PrismPillButton, PrismSegmentedControl } from '@/prism/PrismKit'

interface QrImportDialogProps {
  open: boolean
  isEnglish: boolean
  onClose: () => void
  onDecoded: (text: string) => Promise<void> | void
}

type QrStage = 'idle' | 'reading' | 'decoding' | 'importing'

function nextPaint(): Promise<void> {
  return new Promise((resolve) => requestAnimationFrame(() => resolve()))
}

async function decodeImageSource(img: HTMLImageElement): Promise<string | null> {
  const natW = img.naturalWidth || img.width
  const natH = img.naturalHeight || img.height
  if (!natW || !natH) return null

  const { default: jsQR } = await import('jsqr')
  const runPass = (maxDim: number): string | null => {
    const scale = Math.min(1, maxDim / Math.max(natW, natH))
    const w = Math.max(1, Math.round(natW * scale))
    const h = Math.max(1, Math.round(natH * scale))
    const canvas = document.createElement('canvas')
    canvas.width = w
    canvas.height = h
    const ctx = canvas.getContext('2d', { willReadFrequently: true })
    if (!ctx) return null
    ctx.drawImage(img, 0, 0, w, h)
    const imageData = ctx.getImageData(0, 0, w, h)
    const hit = jsQR(imageData.data, w, h, { inversionAttempts: 'attemptBoth' })
    const text = hit?.data?.trim()
    return text || null
  }

  // Fast 1200px pass first for instant response; only run 2200px fallback on high-res screenshots if needed.
  const first = runPass(1200)
  if (first) return first
  if (Math.max(natW, natH) > 1200) {
    await nextPaint()
    const second = runPass(2200)
    if (second) return second
  }
  return null
}

function loadImageFromUrl(src: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const img = new Image()
    img.onload = () => resolve(img)
    img.onerror = () => reject(new Error('Failed to load image'))
    img.src = src
  })
}

export const QrImportDialog: React.FC<QrImportDialogProps> = ({ open, isEnglish, onClose, onDecoded }) => {
  const [mode, setMode] = useState<'image' | 'camera'>('image')
  const [dragOver, setDragOver] = useState(false)
  const [stage, setStage] = useState<QrStage>('idle')
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [cameraReady, setCameraReady] = useState(false)
  const fileInputRef = useRef<HTMLInputElement>(null)
  const videoRef = useRef<HTMLVideoElement>(null)
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const handledRef = useRef(false)

  const busy = stage !== 'idle'

  const formatImportError = useCallback(
    (err: unknown) => {
      const raw = err instanceof Error ? err.message : String(err || '')
      const cleaned = raw.replace(/^Error invoking remote method '[^']+':\s*(Error:\s*)?/i, '').trim()
      if (!cleaned) return isEnglish ? 'Import failed' : '导入失败'
      if (/context deadline exceeded|timeout|timed out/i.test(cleaned)) {
        return isEnglish
          ? 'Connection timed out — please check the subscription URL or network'
          : '连接订阅超时，请检查链接可用性或当前网络'
      }
      return cleaned
    },
    [isEnglish]
  )

  const handlePayload = useCallback(
    async (text: string) => {
      if (handledRef.current) return
      handledRef.current = true
      setStage('importing')
      await nextPaint()
      try {
        await onDecoded(text)
        onClose()
      } catch (err) {
        handledRef.current = false
        setErrorMsg(formatImportError(err))
      } finally {
        setStage('idle')
      }
    },
    [onDecoded, onClose, formatImportError]
  )

  const decodeDataUrl = useCallback(
    async (dataUrl: string) => {
      setStage('decoding')
      setErrorMsg(null)
      await nextPaint()
      try {
        const img = await loadImageFromUrl(dataUrl)
        const text = await decodeImageSource(img)
        if (!text) {
          setErrorMsg(isEnglish ? 'No QR code found in the image' : '未在图片中识别到二维码')
          setStage('idle')
          return
        }
        await handlePayload(text)
      } catch {
        setErrorMsg(isEnglish ? 'Failed to read selected image' : '无法读取所选图片')
        setStage('idle')
      }
    },
    [handlePayload, isEnglish]
  )

  const decodeFile = useCallback(
    async (file: File) => {
      const objUrl = URL.createObjectURL(file)
      try {
        await decodeDataUrl(objUrl)
      } finally {
        URL.revokeObjectURL(objUrl)
      }
    },
    [decodeDataUrl]
  )

  const handlePasteClipboardImage = useCallback(async () => {
    if (busy) return
    setErrorMsg(null)
    setStage('reading')
    await nextPaint()
    try {
      const dataUrl = await window.hacbox.readClipboardImage()
      if (!dataUrl) {
        setErrorMsg(isEnglish ? 'No image in clipboard' : '剪贴板中没有图片')
        setStage('idle')
        return
      }
      await decodeDataUrl(dataUrl)
    } catch {
      setErrorMsg(isEnglish ? 'Failed to read clipboard image' : '读取剪贴板图片失败')
      setStage('idle')
    }
  }, [busy, decodeDataUrl, isEnglish])

  useEffect(() => {
    if (open) {
      handledRef.current = false
      setErrorMsg(null)
      setStage('idle')
      setDragOver(false)
      setMode('image')
      setCameraReady(false)
    }
  }, [open])

  useEffect(() => {
    if (!open || mode !== 'image') return
    const onPaste = (e: ClipboardEvent) => {
      if (busy) return
      const items = e.clipboardData?.items
      if (items) {
        for (const item of Array.from(items)) {
          if (item.type.startsWith('image/')) {
            const file = item.getAsFile()
            if (file) {
              e.preventDefault()
              void decodeFile(file)
              return
            }
          }
        }
      }
      void handlePasteClipboardImage()
    }
    window.addEventListener('paste', onPaste)
    return () => window.removeEventListener('paste', onPaste)
  }, [open, mode, busy, decodeFile, handlePasteClipboardImage])

  // Parent callbacks change with snapshots. Keep one stream per camera session.
  const importFrame = useEffectEvent(handlePayload)
  useEffect(() => {
    if (!open || mode !== 'camera') {
      setCameraReady(false)
      return
    }
    let cancelled = false
    let stream: MediaStream | null = null
    let timerId: number | null = null

    const release = () => {
      stream?.getTracks().forEach((t) => t.stop())
      if (videoRef.current?.srcObject === stream && videoRef.current) videoRef.current.srcObject = null
      stream = null
    }
    const startCamera = async () => {
      setErrorMsg(null)
      setCameraReady(false)
      if (!navigator.mediaDevices?.getUserMedia) {
        setErrorMsg(isEnglish ? 'Camera is not available on this device' : '当前设备不支持摄像头')
        return
      }
      try {
        const { default: jsQR } = await import('jsqr')
        if (cancelled) return
        stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: 'environment', width: { ideal: 1280 }, height: { ideal: 720 } },
          audio: false
        })
        const video = videoRef.current
        if (cancelled || !video) return release()
        video.srcObject = stream
        await video.play()
        if (cancelled) return
        setCameraReady(true)

        let rejected: string | undefined
        const scanFrame = async () => {
          if (cancelled || handledRef.current) return
          const v = videoRef.current
          if (v && v.readyState >= 2 && v.videoWidth > 0 && v.videoHeight > 0) {
            if (!canvasRef.current) canvasRef.current = document.createElement('canvas')
            const c = canvasRef.current
            const scale = Math.min(1, 960 / Math.max(v.videoWidth, v.videoHeight))
            const w = Math.max(1, Math.round(v.videoWidth * scale))
            const h = Math.max(1, Math.round(v.videoHeight * scale))
            if (c.width !== w || c.height !== h) {
              c.width = w
              c.height = h
            }
            const ctx = c.getContext('2d', { willReadFrequently: true })
            if (ctx) {
              ctx.drawImage(v, 0, 0, w, h)
              const imgData = ctx.getImageData(0, 0, w, h)
              const hit = jsQR(imgData.data, w, h, { inversionAttempts: 'attemptBoth' })
              const text = hit?.data?.trim()
              // Ignore a stationary invalid code until it leaves the frame.
              if (!text) rejected = undefined
              else if (text !== rejected) {
                setErrorMsg(null)
                await importFrame(text)
                if (cancelled || handledRef.current) return
                rejected = text
              }
            }
          }
          timerId = window.setTimeout(scanFrame, 180)
        }
        timerId = window.setTimeout(scanFrame, 220)
      } catch {
        release()
        if (!cancelled) {
          setErrorMsg(
            isEnglish
              ? 'Unable to access camera. Switch to Image mode instead.'
              : '无法打开摄像头，可切换到图片识别。'
          )
        }
      }
    }

    void startCamera()
    return () => {
      cancelled = true
      if (timerId !== null) window.clearTimeout(timerId)
      release()
      canvasRef.current = null
    }
  }, [open, mode, isEnglish])

  const stageLabel =
    stage === 'reading'
      ? isEnglish
        ? 'Reading clipboard…'
        : '正在读取剪贴板…'
      : stage === 'decoding'
        ? isEnglish
          ? 'Scanning QR code…'
          : '正在识别二维码…'
        : stage === 'importing'
          ? isEnglish
            ? 'Importing…'
            : '正在导入…'
          : isEnglish
            ? 'Drop or click to choose QR image'
            : '点击选择或拖拽二维码图片'

  return (
    <PrismDialog
      open={open}
      title={isEnglish ? 'QR Import' : '扫码导入'}
      onClose={onClose}
      widthClass="max-w-[392px]"
    >
      <div className="space-y-3.5">
        <PrismSegmentedControl
          fullWidth
          value={mode}
          options={[
            { value: 'image', label: isEnglish ? 'Image' : '图片' },
            { value: 'camera', label: isEnglish ? 'Camera' : '摄像头' }
          ]}
          onChange={(v) => {
            if (busy) return
            setErrorMsg(null)
            setMode(v as 'image' | 'camera')
          }}
        />

        {mode === 'image' ? (
          <div className="space-y-3">
            <input
              ref={fileInputRef}
              type="file"
              accept="image/*"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0]
                e.target.value = ''
                if (file) void decodeFile(file)
              }}
            />
            <div
              onDragOver={(e) => {
                e.preventDefault()
                if (!busy) setDragOver(true)
              }}
              onDragLeave={() => setDragOver(false)}
              onDrop={(e) => {
                e.preventDefault()
                setDragOver(false)
                if (busy) return
                const file = e.dataTransfer.files?.[0]
                if (file) void decodeFile(file)
              }}
              onClick={() => !busy && fileInputRef.current?.click()}
              className="rounded-[20px] px-5 py-7 text-center transition-all duration-150"
              style={{
                cursor: busy ? 'default' : 'pointer',
                backgroundColor: dragOver ? 'rgba(var(--hb-primary-rgb), 0.10)' : 'var(--hb-block)',
                border: dragOver
                  ? '1.5px dashed var(--hb-primary)'
                  : '1.5px dashed var(--hb-card-border)'
              }}
            >
              <div
                className="h-11 w-11 rounded-[14px] mx-auto mb-2.5 flex items-center justify-center"
                style={{
                  backgroundColor: 'rgba(var(--hb-primary-rgb), 0.12)',
                  color: 'var(--hb-primary)'
                }}
              >
                {busy ? (
                  <span
                    className="w-5 h-5 rounded-full border-2 animate-spin"
                    style={{
                      borderColor: 'rgba(var(--hb-primary-rgb), 0.25)',
                      borderTopColor: 'var(--hb-primary)'
                    }}
                  />
                ) : (
                  <HacIcon glyph="QrCode" size={22} color="var(--hb-primary)" />
                )}
              </div>
              <div className="text-[13.5px] font-semibold">{stageLabel}</div>
              {!busy && (
                <div className="text-[11.5px] mt-1" style={{ color: 'var(--hb-text-muted)' }}>
                  {isEnglish ? 'Or press Ctrl+V to paste screenshot' : '支持 Ctrl+V 直接粘贴截图'}
                </div>
              )}
            </div>

            <PrismPillButton
              className="w-full"
              variant="primary"
              glyph="Clipboard"
              disabled={busy}
              onClick={() => void handlePasteClipboardImage()}
            >
              {busy
                ? stageLabel
                : isEnglish
                  ? 'Paste Clipboard Image'
                  : '识别剪贴板图片'}
            </PrismPillButton>
          </div>
        ) : (
          <div className="space-y-2.5">
            <div className="relative rounded-[20px] overflow-hidden bg-[#0a0d14] aspect-[4/3] flex items-center justify-center">
              <video
                ref={videoRef}
                muted
                playsInline
                className="w-full h-full object-cover transition-opacity duration-200"
                style={{ opacity: cameraReady ? 1 : 0 }}
              />
              <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
                <div
                  className="w-[176px] h-[176px] rounded-[22px]"
                  style={{
                    border: '2px solid rgba(var(--hb-primary-rgb), 0.92)',
                    boxShadow:
                      '0 0 0 9999px rgba(0, 0, 0, 0.48), 0 0 18px rgba(var(--hb-primary-rgb), 0.35)'
                  }}
                />
              </div>
              {(!cameraReady || busy) && !errorMsg && (
                <div className="absolute flex items-center gap-2 rounded-full bg-black/55 px-3.5 py-1.5 text-[12px] text-white/90">
                  <span className="w-3.5 h-3.5 rounded-full border-[1.8px] border-white/30 border-t-white animate-spin" />
                  <span>
                    {busy ? stageLabel : isEnglish ? 'Opening camera…' : '正在打开摄像头…'}
                  </span>
                </div>
              )}
            </div>
            <div className="text-center text-[11.5px]" style={{ color: 'var(--hb-text-muted)' }}>
              {isEnglish ? 'Place QR code inside the frame' : '将二维码置于框内自动识别'}
            </div>
          </div>
        )}

        {errorMsg && (
          <div
            className="rounded-[14px] px-3.5 py-2.5 text-[12px] leading-relaxed break-words"
            style={{
              backgroundColor: 'rgba(255, 59, 48, 0.10)',
              color: 'var(--hb-red)'
            }}
          >
            {errorMsg}
          </div>
        )}
      </div>
    </PrismDialog>
  )
}
