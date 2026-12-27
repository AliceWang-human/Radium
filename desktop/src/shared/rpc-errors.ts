import catalog from '../../../core-daemon/internal/rpc/public_errors.json'

/** No free-form descriptions or configuration values cross this boundary. */
export interface RpcProblem {
  code: string
  certainty: 'unapplied' | 'applied' | 'unknown'
  retryable: boolean
  controller?: 'native' | 'clash'
  port?: number
}

const unknown = (): RpcProblem => ({ code: 'operation_failed', certainty: 'unknown', retryable: false })

function decode(value: unknown): RpcProblem {
  if (!value || typeof value !== 'object') return unknown()
  const { code, certainty, retryable, controller, port } = value as RpcProblem
  if (typeof code !== 'string' || !Object.hasOwn(catalog, code)) return unknown()
  const spec = catalog[code as keyof typeof catalog]
  if (spec.certainty !== certainty || spec.retryable !== retryable) return unknown()
  const needsController = spec.arguments === 'controller' || spec.arguments === 'controllerPort'
  const needsPort = spec.arguments === 'controllerPort' || spec.arguments === 'port'
  if (needsController ? controller !== 'clash' && controller !== 'native' : controller !== undefined) return unknown()
  if (needsPort ? port === undefined || !Number.isInteger(port) || port < 1 || port > 65535 : port !== undefined) return unknown()
  return { code, certainty, retryable, ...(needsController && { controller }), ...(needsPort && { port }) }
}

export function commandError(value: unknown): Error {
  if (typeof value === 'string') return new Error(value)
  const problem = decode(value)
  return Object.assign(new Error(problem.code), { problem })
}

// Only pre-contract backends encode control names and numbers in the message.
export function readProblem(value: unknown): RpcProblem {
  if (value && typeof value === 'object' && 'problem' in value) return decode(value.problem)
  const label = typeof value === 'string' ? value : (value as Error | null)?.message ?? ''
  if (typeof label !== 'string') return unknown()
  const match = label.match(/(?:^|\s)(?:(controller_port_busy|controller_host_unavailable):(clash|native)|(local_port_busy)):(\d+|[^:\s]+)(?:[:\s]|$)/i)
  if (!match) return unknown()
  const code = (match[1] || match[3]).toLowerCase()
  return decode({ code, controller: match[2]?.toLowerCase(), port: code === 'controller_host_unavailable' ? undefined : Number(match[4]), certainty: 'unapplied', retryable: false })
}
