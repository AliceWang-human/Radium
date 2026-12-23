import { deflateSync } from 'node:zlib'
import { mkdirSync, writeFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = dirname(fileURLToPath(import.meta.url))
const buildDir = resolve(__dirname, '..', 'build')
mkdirSync(buildDir, { recursive: true })

// Exact HacBoxAppIcon visual language with 4x4 MSAA supersampling & small-size optical tuning
// so 16/20/24/32px Windows tray frames and 22/44px macOS Retina frames render razor-sharp.
function sdfRoundRect(px, py, cx, cy, hw, hh, r) {
  const qx = Math.abs(px - cx) - (hw - r)
  const qy = Math.abs(py - cy) - (hh - r)
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - r
}

function clamp01(v) {
  return v < 0 ? 0 : v > 1 ? 1 : v
}

function mix(a, b, t) {
  return a + (b - a) * t
}

function blendOver(dst, srcR, srcG, srcB, srcA) {
  const a = clamp01(srcA)
  const outA = a + dst.a * (1 - a)
  if (outA <= 1e-6) return { r: 0, g: 0, b: 0, a: 0 }
  return {
    r: (srcR * a + dst.r * dst.a * (1 - a)) / outA,
    g: (srcG * a + dst.g * dst.a * (1 - a)) / outA,
    b: (srcB * a + dst.b * dst.a * (1 - a)) / outA,
    a: outA
  }
}

// Evaluate one subpixel sample in normalized 0..72 canvas space
function sampleHacBoxIcon(nx, ny, accentRgb, isTraySmall, isIdle) {
  const [pr, pg, pb] = accentRgb
  const cubeTop = [mix(pr, 255, 0.28), mix(pg, 255, 0.28), mix(pb, 255, 0.28)]
  const cubeMid = [pr, pg, pb]
  const cubeBot = [mix(pr, 0, 0.24), mix(pg, 0, 0.24), mix(pb, 0, 0.24)]

  let col = { r: 0, g: 0, b: 0, a: 0 }

  if (isTraySmall) {
    // Optically tuned crisp small-size tray icon (16..64px):
    // Full-bleed high-contrast squircle backdrop + bold dual-layer glass cube geometry
    // (no hazy drop shadow or thin muddy strokes that turn blurry at 16-24px).
    const dOuter = sdfRoundRect(nx, ny, 36, 36, 34.5, 34.5, 16.5)
    if (dOuter > 0) return col

    // Crisp bright background card (slightly warmer slate tint when idle so it stays sharp on dark & light taskbars)
    const gt = clamp01((nx + ny) / 144)
    const bgR = isIdle ? mix(246, 224, gt) : mix(255, mix(240, pr, 0.12), gt)
    const bgG = isIdle ? mix(247, 226, gt) : mix(255, mix(244, pg, 0.12), gt)
    const bgB = isIdle ? mix(250, 232, gt) : mix(255, mix(252, pb, 0.12), gt)
    col = blendOver(col, bgR, bgG, bgB, 1)

    // Subtle crisp 1.6u dark border for separation against bright taskbars
    if (dOuter > -2.0) {
      col = blendOver(col, 0, 0, 0, 0.12)
    }

    // Back primary colored cube (top-right, bolder silhouette for small DPI clarity)
    const dCube = sdfRoundRect(nx, ny, 41.5, 30.5, 22.0, 22.0, 9.5)
    if (dCube <= 0) {
      const ct = clamp01(((nx - 19.5) + (ny - 8.5)) / 88)
      const cr = ct < 0.5 ? mix(cubeTop[0], cubeMid[0], ct * 2) : mix(cubeMid[0], cubeBot[0], (ct - 0.5) * 2)
      const cg = ct < 0.5 ? mix(cubeTop[1], cubeMid[1], ct * 2) : mix(cubeMid[1], cubeBot[1], (ct - 0.5) * 2)
      const cb = ct < 0.5 ? mix(cubeTop[2], cubeMid[2], ct * 2) : mix(cubeMid[2], cubeBot[2], (ct - 0.5) * 2)
      col = blendOver(col, cr, cg, cb, 1)
    }

    // Front frosted glass squircle (bottom-left, crisp bright edge)
    const dGlass = sdfRoundRect(nx, ny, 29.5, 42.5, 19.0, 19.0, 8.5)
    if (dGlass <= 0) {
      col = blendOver(col, 255, 255, 255, 0.90)
      if (dGlass > -2.6) {
        col = blendOver(col, 255, 255, 255, 0.95)
      }
    }

    // Inner core accent square (crisp geometric center)
    const dCore = sdfRoundRect(nx, ny, 30.5, 42.5, 10.0, 10.0, 4.5)
    if (dCore <= 0) {
      col = blendOver(col, pr, pg, pb, isIdle ? 0.55 : 0.45)
    }

    return col
  }

  // Full-resolution App Icon (64..512px) mirroring Android PrismUiKit.kt HacBoxAppIcon 1:1
  const vx = nx + 18
  const vy = ny + 18

  const dOuter = sdfRoundRect(nx, ny, 36, 36, 35, 35, 16)
  if (dOuter > 0) return col

  const gt = clamp01((nx + ny) / 144)
  const bgR = mix(255, mix(243, pr, 0.08), gt)
  const bgG = mix(255, mix(245, pg, 0.08), gt)
  const bgB = mix(255, mix(250, pb, 0.08), gt)
  col = blendOver(col, bgR, bgG, bgB, 1)

  if (dOuter > -1.0) {
    col = blendOver(col, 0, 0, 0, 0.08)
  }

  // Primary jelly squircle
  const dCube = sdfRoundRect(vx, vy, 55.5, 52.5, 22.5, 22.5, 11)
  if (dCube <= 0) {
    const ct = clamp01(((vx - 33) + (vy - 30)) / 90)
    const cr = ct < 0.55 ? mix(cubeTop[0], cubeMid[0], ct / 0.55) : mix(cubeMid[0], cubeBot[0], (ct - 0.55) / 0.45)
    const cg = ct < 0.55 ? mix(cubeTop[1], cubeMid[1], ct / 0.55) : mix(cubeMid[1], cubeBot[1], (ct - 0.55) / 0.45)
    const cb = ct < 0.55 ? mix(cubeTop[2], cubeMid[2], ct / 0.55) : mix(cubeMid[2], cubeBot[2], (ct - 0.55) / 0.45)
    col = blendOver(col, cr, cg, cb, 1)
  }

  // Overlapping frosted glass squircle
  const dGlass = sdfRoundRect(vx, vy, 46.5, 61.5, 19.5, 19.5, 10)
  if (dGlass <= 0) {
    col = blendOver(col, 255, 255, 255, 0.85)
    if (dGlass > -1.6) {
      col = blendOver(col, 255, 255, 255, 0.96)
    }
  }

  // Core translucent dot
  const dCore = sdfRoundRect(vx, vy, 49.5, 61.5, 12.5, 12.5, 6)
  if (dCore <= 0) {
    col = blendOver(col, pr, pg, pb, 0.30)
  }

  return col
}

// Barium. Two swept paths share a diagonal cut, with a wider lower bowl.
// The smaller menu-bar mark uses more of the canvas and a wider gap.
function sampleBariumIcon(nx, ny, lab, small, idle) {
  const scale = small ? 0.95 : 0.82
  const u = (nx - 36) / scale, v = (ny - 36) / scale
  // A continuous-curvature tile with a subtle top rim.
  const dx = Math.max(0, Math.abs(u) - 8)
  const dy = Math.max(0, Math.abs(v) - 8)
  const edge = 28 - Math.pow(dx ** 3.4 + dy ** 3.4, 1 / 3.4)
  if (edge < 0) return { r: 0, g: 0, b: 0, a: 0 }
  const x = u + v * 0.14 + 36, y = v + 36
  const bowl = (left, center, mid, r) =>
    x >= left && Math.max(x - center, 0) ** 2 + (y - mid) ** 2 <= r ** 2
  const slit = y - 41.2 + (x - 20.5) * 0.34
  const top = slit < 0
  const mark = (top ? bowl(20.5, 38.1, 27.8, 11.8) : bowl(20.5, 39.8, 43.7, 12.3)) &&
    !bowl(29.1, 37.3, 27.9, 4.1) && !bowl(29.1, 38.6, 44.3, 4.0) &&
    Math.abs(slit) > (small ? 1.5 : 1)
  const gradient = (from, to, t, light = 0) => {
    const channel = i => Math.min(255, Math.max(0, mix(from[i], to[i], clamp01(t)) + light))
    return { r: channel(0), g: channel(1), b: channel(2), a: 1 }
  }
  if (mark) {
    if (idle) return gradient([89, 103, 130], [45, 54, 77], y / 72)
    const t = (x - 20 + (y - (top ? 16 : 32)) * 0.9) / 41
    if (top) return lab ? gradient([255, 172, 21], [244, 70, 62], t)
      : gradient([0, 207, 192], [0, 129, 246], t)
    return lab ? gradient([253, 84, 107], [145, 52, 231], t)
      : gradient([0, 151, 255], [59, 60, 226], t)
  }
  const light = -clamp01(1 - edge / (small ? 1.7 : 0.55)) * (25 + v / 3) +
    12 * Math.exp(-((u - 20) ** 2 + (v - 21) ** 2) / 330)
  const t = (v + u * 0.35 + 20) / 48
  return lab ? gradient([255, 251, 245], [255, 218, 222], t, light)
    : gradient([253, 255, 255], [205, 228, 255], t, light)
}

// 4x4 MSAA supersampled renderer (2x2 for 256+ where pixels are already ultra fine)
function renderHacBoxRGBA(size, accentRgb = [0, 122, 255], opts = {}) {
  const { isTraySmall = size <= 48, isIdle = false } = opts
  const buf = Buffer.alloc(size * size * 4)
  const ss = size <= 64 ? 4 : size <= 128 ? 3 : 2
  const invTotal = 1 / (ss * ss)

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let sumR = 0
      let sumG = 0
      let sumB = 0
      let sumA = 0
      for (let sy = 0; sy < ss; sy++) {
        const ny = ((y + (sy + 0.5) / ss) / size) * 72
        for (let sx = 0; sx < ss; sx++) {
          const nx = ((x + (sx + 0.5) / ss) / size) * 72
          const c = opts.barium
            ? sampleBariumIcon(nx, ny, opts.lab, isTraySmall, isIdle)
            : sampleHacBoxIcon(nx, ny, accentRgb, isTraySmall, isIdle)
          // Premultiply before averaging for mathematically accurate crisp anti-aliasing
          sumR += c.r * c.a
          sumG += c.g * c.a
          sumB += c.b * c.a
          sumA += c.a
        }
      }
      const outA = sumA * invTotal
      const idx = (y * size + x) * 4
      if (outA > 1e-6) {
        buf[idx] = Math.min(255, Math.round((sumR * invTotal) / outA))
        buf[idx + 1] = Math.min(255, Math.round((sumG * invTotal) / outA))
        buf[idx + 2] = Math.min(255, Math.round((sumB * invTotal) / outA))
        buf[idx + 3] = Math.min(255, Math.round(outA * 255))
      } else {
        buf[idx] = 0
        buf[idx + 1] = 0
        buf[idx + 2] = 0
        buf[idx + 3] = 0
      }
    }
  }
  return buf
}

// Minimal PNG encoder
const crcTable = new Uint32Array(256)
for (let n = 0; n < 256; n++) {
  let c = n
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1)
  crcTable[n] = c >>> 0
}
function crc32(buf) {
  let c = 0xffffffff
  for (let i = 0; i < buf.length; i++) c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8)
  return (c ^ 0xffffffff) >>> 0
}
function chunk(type, data) {
  const len = Buffer.alloc(4)
  len.writeUInt32BE(data.length, 0)
  const t = Buffer.from(type, 'ascii')
  const crc = Buffer.alloc(4)
  crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0)
  return Buffer.concat([len, t, data, crc])
}
function encodePNG(size, rgba) {
  const raw = Buffer.alloc(size * (size * 4 + 1))
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4)
  }
  const ihdr = Buffer.alloc(13)
  ihdr.writeUInt32BE(size, 0)
  ihdr.writeUInt32BE(size, 4)
  ihdr[8] = 8 // bit depth
  ihdr[9] = 6 // RGBA
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])
  return Buffer.concat([
    sig,
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0))
  ])
}

// Standard 32-bit BGRA DIB + 1-bit AND mask for Win32 ICO frames (< 256px)
// Ensures 100% compatibility across Explorer, Task Manager, MSI ARPPRODUCTICON, and legacy Win32 loaders.
function encodeBMPDIB(size, rgba) {
  const headerSize = 40
  const xorSize = size * size * 4
  const andRowBytes = Math.ceil(size / 32) * 4
  const andSize = andRowBytes * size
  const out = Buffer.alloc(headerSize + xorSize + andSize)

  out.writeUInt32LE(headerSize, 0)
  out.writeInt32LE(size, 4)
  out.writeInt32LE(size * 2, 8) // XOR + AND combined height
  out.writeUInt16LE(1, 12) // planes
  out.writeUInt16LE(32, 14) // bpp
  out.writeUInt32LE(0, 16) // BI_RGB
  out.writeUInt32LE(xorSize + andSize, 20)

  const xorBase = headerSize
  const andBase = headerSize + xorSize
  for (let y = 0; y < size; y++) {
    const dstY = size - 1 - y // bottom-up DIB
    const xorRow = xorBase + dstY * size * 4
    const andRow = andBase + dstY * andRowBytes
    for (let x = 0; x < size; x++) {
      const srcIdx = (y * size + x) * 4
      const dstIdx = xorRow + x * 4
      const a = rgba[srcIdx + 3]
      out[dstIdx] = rgba[srcIdx + 2] // B
      out[dstIdx + 1] = rgba[srcIdx + 1] // G
      out[dstIdx + 2] = rgba[srcIdx] // R
      out[dstIdx + 3] = a // A
      if (a === 0) {
        out[andRow + (x >>> 3)] |= 0x80 >>> (x & 7)
      }
    }
  }
  return out
}

// Multi-size ICO encoder: 32-bit BGRA DIB for < 256px + PNG for 256px (Microsoft Win32 ICO spec)
function encodeICO(entries) {
  const header = Buffer.alloc(6)
  header.writeUInt16LE(0, 0)
  header.writeUInt16LE(1, 2) // icon
  header.writeUInt16LE(entries.length, 4)

  const dir = Buffer.alloc(entries.length * 16)
  let offset = 6 + dir.length
  for (let i = 0; i < entries.length; i++) {
    const { size, data } = entries[i]
    const pos = i * 16
    dir[pos] = size >= 256 ? 0 : size
    dir[pos + 1] = size >= 256 ? 0 : size
    dir[pos + 2] = 0
    dir[pos + 3] = 0
    dir.writeUInt16LE(1, pos + 4)
    dir.writeUInt16LE(32, pos + 6)
    dir.writeUInt32LE(data.length, pos + 8)
    dir.writeUInt32LE(offset, pos + 12)
    offset += data.length
  }
  return Buffer.concat([header, dir, ...entries.map((e) => e.data)])
}

function encodeICOFrame(size, rgba) {
  return { size, data: size >= 256 ? encodePNG(size, rgba) : encodeBMPDIB(size, rgba) }
}

const ACTIVE_RGB = [0, 122, 255]
const IDLE_RGB = [108, 112, 122]

for (const lab of [false, true]) {
  const stem = lab ? 'barium-lab' : 'barium'
  function write(size, suffix, isIdle = false) {
    const rgba = renderHacBoxRGBA(size, ACTIVE_RGB, { barium: true, lab, isIdle })
    writeFileSync(resolve(buildDir, stem + suffix + '.png'), encodePNG(size, rgba))
  }
  write(1024, '')
  for (const size of [22, 44]) {
    const dpi = size === 44 ? '@2x' : ''
    write(size, '-idle' + dpi, true)
    write(size, '-active' + dpi)
  }
  // A high-DPI sidebar asset shared with the renderer, including dev builds.
  const asset = resolve(__dirname, '../src/renderer/src/assets')
  mkdirSync(asset, { recursive: true })
  writeFileSync(resolve(asset, stem + '.png'), encodePNG(96, renderHacBoxRGBA(96, ACTIVE_RGB, { barium: true, lab })))
}

if (process.argv.includes('--mac-only')) process.exit(0)

writeFileSync(resolve(buildDir, 'icon.png'), encodePNG(512, renderHacBoxRGBA(512, ACTIVE_RGB, { isTraySmall: false })))

const appIcoSizes = [16, 20, 24, 32, 48, 64, 128, 256]
const appIcoEntries = appIcoSizes.map((s) =>
  encodeICOFrame(s, renderHacBoxRGBA(s, ACTIVE_RGB, { isTraySmall: s <= 32 }))
)
writeFileSync(resolve(buildDir, 'icon.ico'), encodeICO(appIcoEntries))

// 2. Native multi-DPI Windows tray ICOs (16=100%, 20=125%, 24=150%, 32=200%, 48=300%, 64=400%)
const trayIcoSizes = [16, 20, 24, 32, 48, 64]
writeFileSync(
  resolve(buildDir, 'tray-active.ico'),
  encodeICO(trayIcoSizes.map((s) => encodeICOFrame(s, renderHacBoxRGBA(s, ACTIVE_RGB, { isTraySmall: true }))))
)
writeFileSync(
  resolve(buildDir, 'tray-idle.ico'),
  encodeICO(trayIcoSizes.map((s) => encodeICOFrame(s, renderHacBoxRGBA(s, IDLE_RGB, { isTraySmall: true, isIdle: true }))))
)

// 3. macOS / fallback crisp 1x (22px) + Retina 2x (44px) PNGs
writeFileSync(resolve(buildDir, 'tray-active.png'), encodePNG(22, renderHacBoxRGBA(22, ACTIVE_RGB, { isTraySmall: true })))
writeFileSync(resolve(buildDir, 'tray-active@2x.png'), encodePNG(44, renderHacBoxRGBA(44, ACTIVE_RGB, { isTraySmall: true })))
writeFileSync(resolve(buildDir, 'tray-idle.png'), encodePNG(22, renderHacBoxRGBA(22, IDLE_RGB, { isTraySmall: true, isIdle: true })))
writeFileSync(resolve(buildDir, 'tray-idle@2x.png'), encodePNG(44, renderHacBoxRGBA(44, IDLE_RGB, { isTraySmall: true, isIdle: true })))

console.log('[generate-icons] Generated HiDPI 4x-MSAA icon.png, icon.ico, tray-{active,idle}.ico (16..64px), and @1x/@2x PNGs')
