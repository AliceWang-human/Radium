// Form feedback only. The core validates the address and configuration again
// using the resolver parser and the current sing-box network policy.
export function validDnsAddress(input: string): boolean {
  const raw = input.trim()
  if (/^local$/i.test(raw)) return true
  if (!raw || /[\s#\\]/.test(raw) || /%(?![\da-f]{2})/i.test(raw)) return false
  const match = /^(?:(udp|tcp|tls|quic|https|h3):\/\/)?([^/?]+)(.*)$/i.exec(raw)
  if (!match) return false
  const [, scheme, authority, rest] = match
  if (!/^(https|h3)$/i.test(scheme ?? '') && rest && rest !== '/') return false
  if (/[@%]/.test(authority)) return false
  const bareV6 = !scheme && !authority.startsWith('[') && authority.split(':').length > 2
  if (bareV6 && rest) return false
  const parts = /^(\[[^\]]+\]|[^:[\]]+)(?::([0-9]+))?$/.exec(bareV6 ? `[${authority}]` : authority)
  if (!parts || (parts[2] !== undefined && (Number(parts[2]) < 1 || Number(parts[2]) > 65535))) return false
  try {
    // Use a special scheme for hostname/IPv6 parsing, including DoQ and H3.
    // Parse the original port separately. URL otherwise discards an empty port.
    const { hostname } = new URL(`https://${parts[1]}/`)
    if (hostname.startsWith('[')) return true
    if (/^[\d.]+$/.test(hostname)) return hostname === parts[1]
    const host = hostname.replace(/\.$/, '')
    return host.length <= 253 && host.split('.').every(label =>
      label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label)
    )
  } catch {
    return false
  }
}

export function customConfigObject(raw: string | undefined): boolean {
  if (!raw?.trim()) return false
  try {
    const obj: unknown = JSON.parse(raw)
    return obj !== null && typeof obj === 'object' && !Array.isArray(obj)
  } catch {
    return false
  }
}
