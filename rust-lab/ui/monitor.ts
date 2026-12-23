import { SnapshotVersionGuard } from '../../desktop/src/shared/types'

export type Snapshot = {
  phase: 'starting' | 'ready' | 'error' | 'stopped'
  pid: number | null
  version: string
  instanceId: string
  revision: number
  nodes: number
  groups: number
  rules: number
  logs: Array<{ level: string; message: string }>
  error: string | null
}

export type Invoke = (command: 'lab_snapshot' | 'lab_visible') => Promise<unknown>
export const initial: Snapshot = {
  phase: 'starting', pid: null, version: '', instanceId: '', revision: 0,
  nodes: 0, groups: 0, rules: 0, logs: [], error: null
}

// The host sends its own summaries. Never fall back to raw IPC exceptions or daemon output.
function summary(value: unknown): string {
  if (typeof value !== 'string' || !/[\u4e00-\u9fff]/u.test(value) || value.length > 128 ||
      /[^\u4e00-\u9fffa-zA-Z0-9 ，。！？、（）·：-]|[a-zA-Z0-9]{16}|password|token|secret/i.test(value)) {
    return '未显示未识别的消息'
  }
  return value
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

export function readSnapshot(value: unknown): Snapshot {
  const data = value as Snapshot
  if (!data || !['starting', 'ready', 'error', 'stopped'].includes(data.phase) ||
      !(data.pid === null || (count(data.pid) && data.pid > 0)) ||
      typeof data.version !== 'string' || typeof data.instanceId !== 'string' ||
      !count(data.revision) || !count(data.nodes) || !count(data.groups) || !count(data.rules) ||
      !Array.isArray(data.logs)) {
    throw new Error('Invalid lab snapshot')
  }
  return {
    phase: data.phase,
    pid: data.pid,
    version: /^(?:sing-box )?v?\d+\.\d+\.\d+(?:-[\w.-]+)?(?: \(go[\d.]+ darwin\/(?:arm64|amd64)\))?$/.test(data.version)
      ? data.version : '',
    instanceId: /^[a-f\d]{1,64}$/i.test(data.instanceId) ? data.instanceId : '',
    revision: data.revision,
    nodes: data.nodes,
    groups: data.groups,
    rules: data.rules,
    logs: data.logs.slice(-80).map(({ level, message }) => ({
      level: ['info', 'warn', 'error'].includes(level) ? level : 'info',
      message: summary(message)
    })),
    error: data.error ? summary(data.error) : null
  }
}

// WebKit can start a single read while fetching the module. Never replay it
// after a background launch, or use it for any other command.
export function withInitialRead(invoke: Invoke, pending?: Promise<unknown>): Invoke {
  if (!pending || document.hidden) return invoke
  return async command => {
    if (command === 'lab_snapshot' && pending) {
      const first = pending
      pending = undefined
      const value = await first.catch(() => null)
      if (value != null) return value
    }
    return invoke(command)
  }
}

// Read the host cache serially. A hidden window needs no polling or new daemon connection.
export function monitor(invoke: Invoke, update: (state: Snapshot) => void): () => void {
  const versions = new SnapshotVersionGuard()
  let timer: number | undefined
  let pending = false
  let closed = false
  async function poll() {
    window.clearTimeout(timer)
    if (closed || pending || document.hidden) return
    pending = true
    let delay = 1000
    try {
      const state = readSnapshot(await invoke('lab_snapshot'))
      if (state.phase === 'starting') delay = 50
      if (!closed && (state.phase !== 'ready' || versions.accept(state))) update(state)
    } catch {
      if (!closed) update({ ...initial, phase: 'error', error: '暂时无法读取核心状态，正在重试。' })
    } finally {
      pending = false
      if (!closed && !document.hidden) timer = window.setTimeout(poll, delay)
    }
  }
  document.addEventListener('visibilitychange', poll)
  window.addEventListener('focus', poll)
  void poll()
  return () => {
    closed = true
    window.clearTimeout(timer)
    document.removeEventListener('visibilitychange', poll)
    window.removeEventListener('focus', poll)
  }
}

export function afterPaint(invoke: Invoke): () => void {
  let frame = requestAnimationFrame(() => {
    frame = requestAnimationFrame(() => {
      void invoke('lab_visible').catch(() => {})
    })
  })
  return () => cancelAnimationFrame(frame)
}
