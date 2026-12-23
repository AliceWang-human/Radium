import { session } from 'electron'

const PROXY_HEDGE_DELAY_MS = 1200
const CHECK_TIMEOUT_MS = 30_000
const REQUEST_TIMEOUT_MS = 10_000
const MAX_METADATA_BYTES = 4 * 1024 * 1024

class UpdateHttpError extends Error {}

function pickFailure(primaryErr: unknown, fallbackErr: unknown): unknown {
  if (primaryErr instanceof UpdateHttpError && !(fallbackErr instanceof UpdateHttpError)) {
    return primaryErr
  }
  return fallbackErr ?? primaryErr
}

export async function fetchUpdateResource(url: string, init: RequestInit, proxyPort: number): Promise<Response> {
  init.signal?.throwIfAborted()
  const partition = proxyPort > 0 ? 'hacbox-updater-proxy' : 'hacbox-updater-direct'
  const ses = session.fromPartition(partition, { cache: false })
  await ses.setProxy(proxyPort > 0 ? { proxyRules: `http://127.0.0.1:${proxyPort}` } : { mode: 'direct' })
  init.signal?.throwIfAborted()
  return ses.fetch(url, init)
}

// Bound the entire check, including the core snapshot and any follow-up manifests.
// A late IPC response cannot publish state after the deadline or external cancellation.
export async function withUpdateDeadline<T>(
  load: (signal: AbortSignal) => Promise<T>,
  externalSignal?: AbortSignal
): Promise<T> {
  const controller = new AbortController()
  let timer: ReturnType<typeof setTimeout> | undefined
  let onExternalAbort: (() => void) | undefined
  const deadline = new Promise<never>((_, reject) => {
    const abortWith = (reason: unknown) => {
      reject(reason)
      controller.abort(reason)
    }
    if (externalSignal?.aborted) {
      abortWith(externalSignal.reason ?? new Error('检查更新已取消'))
      return
    }
    if (externalSignal) {
      onExternalAbort = () => abortWith(externalSignal.reason ?? new Error('检查更新已取消'))
      externalSignal.addEventListener('abort', onExternalAbort, { once: true })
    }
    timer = setTimeout(() => {
      abortWith(new Error('检查更新超时，请稍后重试'))
    }, CHECK_TIMEOUT_MS)
  })
  try {
    return await Promise.race([load(controller.signal), deadline])
  } finally {
    clearTimeout(timer)
    if (externalSignal && onExternalAbort) {
      externalSignal.removeEventListener('abort', onExternalAbort)
    }
  }
}

async function readMetadata(res: Response, signal: AbortSignal): Promise<string> {
  if (signal.aborted || !res.ok || !res.body) {
    void res.body?.cancel().catch(() => undefined)
    signal.throwIfAborted()
    if (res.status === 403 || res.status === 429) {
      throw new UpdateHttpError('GitHub API 请求频率受限，请稍后重试或开启代理后再检查')
    }
    if (res.status === 404) throw new UpdateHttpError('未找到更新资源')
    throw new UpdateHttpError(`检查更新失败（HTTP ${res.status}）`)
  }

  const reader = res.body.getReader()
  // Some fetch implementations stop observing the signal after handing off the body.
  const cancel = () => void reader.cancel().catch(() => undefined)
  signal.addEventListener('abort', cancel, { once: true })
  const decoder = new TextDecoder()
  let size = 0
  let text = ''
  try {
    while (true) {
      const { value, done } = await reader.read()
      if (done) return text + decoder.decode()
      size += value.byteLength
      if (size > MAX_METADATA_BYTES) {
        cancel()
        throw new Error('更新信息过大')
      }
      text += decoder.decode(value, { stream: true })
    }
  } finally {
    signal.removeEventListener('abort', cancel)
    reader.releaseLock()
  }
}

/**
 * Race complete, decoded metadata only. Streaming package downloads keep their
 * own Range and cancellation lifecycle and never start a second transfer here.
 */
export async function fetchUpdateMetadata<T>(
  url: string,
  headers: Record<string, string>,
  proxyPort: number,
  signal: AbortSignal,
  decode: (text: string) => T
): Promise<T> {
  signal.throwIfAborted()
  const proxy = new AbortController()
  const direct = new AbortController()
  const attempt = async (port: number, controller: AbortController): Promise<T> => {
    const requestSignal = AbortSignal.any([signal, controller.signal])
    const timer = setTimeout(() => controller.abort(new Error('检查更新连接超时')), REQUEST_TIMEOUT_MS)
    try {
      const res = await fetchUpdateResource(url, { method: 'GET', headers, signal: requestSignal }, port)
      const text = await readMetadata(res, requestSignal)
      requestSignal.throwIfAborted()
      return decode(text)
    } catch (error) {
      throw requestSignal.aborted ? requestSignal.reason : error
    } finally {
      clearTimeout(timer)
    }
  }

  if (proxyPort <= 0) return attempt(0, direct)

  // Release the direct attempt immediately on a proxy failure, or after its head start.
  let timer: ReturnType<typeof setTimeout> | undefined
  let startDirect: () => void
  const wait = new Promise<void>((resolve) => {
    startDirect = resolve
    timer = setTimeout(resolve, PROXY_HEDGE_DELAY_MS)
  })
  const primary = attempt(proxyPort, proxy).catch((error) => {
    startDirect()
    throw error
  })
  const fallback = wait.then(() => attempt(0, direct))
  try {
    const [value, loser] = await Promise.any([
      primary.then((value) => [value, direct] as const),
      fallback.then((value) => [value, proxy] as const)
    ])
    loser.abort()
    return value
  } catch (error) {
    if (signal.aborted) throw signal.reason
    if (error instanceof AggregateError) throw pickFailure(error.errors[0], error.errors[1])
    throw error
  } finally {
    clearTimeout(timer)
  }
}
