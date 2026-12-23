export function formatBytes(bytes: number): string {
  const n = Math.max(0, Number(bytes) || 0)
  if (n < 1024) return `${n.toFixed(0)} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let v = n / 1024
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${units[i]}`
}

export function formatSpeed(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`
}

export function formatDuration(ms: number): string {
  const totalSec = Math.max(0, Math.floor(ms / 1000))
  const h = Math.floor(totalSec / 3600)
  const m = Math.floor((totalSec % 3600) / 60)
  const s = totalSec % 60
  const pad = (x: number) => String(x).padStart(2, '0')
  return h > 0 ? `${pad(h)}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`
}

export function maskIp(ip: string): string {
  if (!ip) return '--'
  if (ip.includes(':')) {
    const parts = ip.split(':')
    if (parts.length <= 2) return ip
    return `${parts[0]}:••••:${parts[parts.length - 1]}`
  }
  const parts = ip.split('.')
  if (parts.length !== 4) return ip
  return `${parts[0]}.${parts[1]}.•••.${parts[3]}`
}

export function countryCodeToFlag(code: string): string {
  const c = (code || '').trim().toUpperCase()
  if (c.length !== 2) return '🌐'
  const A = 0x1f1e6
  return String.fromCodePoint(A + c.charCodeAt(0) - 65, A + c.charCodeAt(1) - 65)
}

export function protocolShortTag(protocol: string): string {
  switch (protocol) {
    case 'VLESS':
      return 'VLESS'
    case 'VMESS':
      return 'VMess'
    case 'SHADOWSOCKS':
      return 'SS'
    case 'TROJAN':
      return 'Trojan'
    case 'HYSTERIA2':
      return 'HY2'
    case 'HYSTERIA':
      return 'HY1'
    case 'TUIC':
      return 'TUIC'
    case 'ANYTLS':
      return 'AnyTLS'
    case 'SHADOWTLS':
      return 'STLS'
    case 'SSH':
      return 'SSH'
    case 'SNELL':
      return 'Snell'
    case 'WIREGUARD':
      return 'WG'
    case 'NAIVE':
      return 'Naive'
    case 'SHADOWSOCKSR':
      return 'SSR'
    case 'JUICITY':
      return 'Juicity'
    case 'MIERU':
      return 'Mieru'
    case 'TRUSTTUNNEL':
      return 'TT'
    case 'MASQUE':
      return 'MASQUE'
    case 'OPENCONNECT':
      return 'OC'
    case 'OPENVPN':
      return 'OVPN'
    case 'SOCKS5':
      return 'SOCKS'
    case 'HTTP':
      return 'HTTP'
    case 'CHAIN':
      return 'CHAIN'
    case 'CUSTOM':
      return 'JSON'
    default:
      return protocol
  }
}

export function formatRelativeDate(ms: number): string {
  if (!ms || ms <= 0) return '--'
  const d = new Date(ms)
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}
