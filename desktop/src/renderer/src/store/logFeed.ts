import { compareLogEntries, type CoreLogEntry } from '@shared/types'
import type { AppStoreState, AppWrite } from './model'
import type { SessionResources } from './session'

const MAX_UI_LOGS = 1000
const LOG_FLUSH_INTERVAL_MS = 100

class LogRingBuffer {
  private buf: Array<CoreLogEntry | undefined> = []
  private head = 0
  private count = 0

  constructor(private readonly capacity: number) {}

  get size(): number {
    return this.count
  }

  push(entry: CoreLogEntry): void {
    if (this.capacity <= 0) return
    if (this.count < this.capacity) {
      this.buf[(this.head + this.count) % this.capacity] = entry
      this.count += 1
    } else {
      this.buf[this.head] = entry
      this.head = (this.head + 1) % this.capacity
    }
  }

  drain(): CoreLogEntry[] {
    if (this.count === 0) return []
    const out = new Array<CoreLogEntry>(this.count)
    for (let i = 0; i < this.count; i++) {
      const idx = (this.head + i) % this.capacity
      out[i] = this.buf[idx] as CoreLogEntry
      this.buf[idx] = undefined
    }
    this.head = 0
    this.count = 0
    return out
  }

  filterOut(seen: ReadonlySet<string>): void {
    if (this.count === 0 || seen.size === 0) return
    const items = this.drain()
    for (let i = 0; i < items.length; i++) {
      const item = items[i]
      if (!seen.has(`${item.id}:${item.timestampMs}`)) {
        this.push(item)
      }
    }
  }

  clear(): void {
    if (this.buf.length > 0) {
      this.buf.length = 0
    }
    this.head = 0
    this.count = 0
  }
}

function appendCappedLogs(base: CoreLogEntry[], tail: CoreLogEntry[]): CoreLogEntry[] {
  if (tail.length >= MAX_UI_LOGS) {
    return tail.slice(-MAX_UI_LOGS)
  }
  const overflow = base.length + tail.length - MAX_UI_LOGS
  if (overflow <= 0) {
    return [...base, ...tail]
  }
  return [...base.slice(overflow), ...tail]
}

export function createLogFeed(scope: SessionResources, set: AppWrite) {
  let logSubscriberCount = 0
  let logHydrateSeq = 0
  const pendingLogQueue = new LogRingBuffer(MAX_UI_LOGS)
  let activeHydrateTail: LogRingBuffer | null = null
  let logFlushTimer: number | null = null
  let logStreamReceivedDuringClear = false
  function resetPendingLogs(): void {
    pendingLogQueue.clear()
    if (activeHydrateTail !== null) {
      activeHydrateTail.clear()
      activeHydrateTail = null
    }
    if (logFlushTimer !== null) {
      scope.clear(logFlushTimer)
      logFlushTimer = null
    }
  }

  function hydrateRecentLogs(
    set: (fn: (prev: AppStoreState) => Partial<AppStoreState>) => void
  ): void {
    const seq = ++logHydrateSeq
    const capturedTail = new LogRingBuffer(MAX_UI_LOGS)
    activeHydrateTail = capturedTail
    void scope.host
      .rpc<CoreLogEntry[]>('logs/recent')
      .then((recent) => {
        if (seq !== logHydrateSeq || logSubscriberCount <= 0) {
          capturedTail.clear()
          return
        }
        if (activeHydrateTail === capturedTail) {
          activeHydrateTail = null
        }
        // Treat server logs/recent (including CoreClient's merged [core] stderr ring) as authoritative,
        // deduplicate with live events captured while the request was in flight, sort deterministically
        // so evicted older ring entries (e.g. >200 stderr burst) never invert behind newer ones, then cap.
        const base = recent || []
        const seen = new Set<string>()
        const combined: CoreLogEntry[] = []
        for (const item of base) {
          const key = `${item.id}:${item.timestampMs}`
          if (!seen.has(key)) {
            seen.add(key)
            combined.push(item)
          }
        }
        const capturedItems = capturedTail.drain()
        capturedTail.clear()
        for (const item of capturedItems) {
          const key = `${item.id}:${item.timestampMs}`
          if (!seen.has(key)) {
            seen.add(key)
            combined.push(item)
          }
        }
        pendingLogQueue.filterOut(seen)
        combined.sort(compareLogEntries)
        const merged = combined.length > MAX_UI_LOGS ? combined.slice(-MAX_UI_LOGS) : combined
        set(() => ({ logs: merged, logCount: merged.length }))
      })
      .catch(() => {
        capturedTail.clear()
        if (activeHydrateTail === capturedTail) {
          activeHydrateTail = null
        }
      })
  }

  function invalidate() {
    logHydrateSeq++
    resetPendingLogs()
  }

  scope.own(() => {
    invalidate()
    if (logSubscriberCount) void scope.host.rpc('logs/setStream', { enabled: false }).catch(() => undefined)
    logSubscriberCount = 0
  })

  return {
    get active() { return logSubscriberCount > 0 },
    invalidate,
    resume() { if (logSubscriberCount > 0) hydrateRecentLogs(set) },
    push(entry: CoreLogEntry) {
      if (logSubscriberCount <= 0) {
        if (entry && entry.id < 0) {
          set((prev) => ({ logCount: Math.min(MAX_UI_LOGS, prev.logCount + 1) }))
        }
        return
      }
      logStreamReceivedDuringClear = true
      if (activeHydrateTail !== null) {
        activeHydrateTail.push(entry)
      }
      pendingLogQueue.push(entry)
      if (logFlushTimer === null) {
        logFlushTimer = scope.later(() => {
          logFlushTimer = null
          if (logSubscriberCount <= 0 || pendingLogQueue.size === 0) {
            pendingLogQueue.clear()
            return
          }
          const batch = pendingLogQueue.drain()
          set((prev) => {
            const recentWindow = prev.logs.slice(-Math.min(prev.logs.length, 64))
            const seen = new Set(recentWindow.map((item) => `${item.id}:${item.timestampMs}`))
            const fresh: CoreLogEntry[] = []
            for (const item of batch) {
              const key = `${item.id}:${item.timestampMs}`
              if (!seen.has(key)) {
                seen.add(key)
                fresh.push(item)
              }
            }
            if (fresh.length === 0) return prev
            const combined = appendCappedLogs(prev.logs, fresh)
            return { logs: combined, logCount: combined.length }
          })
        }, LOG_FLUSH_INTERVAL_MS)
      }
    },
    subscribeLogs: () => {
      if (scope.disposed) return () => undefined
      let active = true
      logSubscriberCount += 1
      if (logSubscriberCount === 1) {
        void scope.host.rpc('logs/setStream', { enabled: true }).catch(() => undefined)
        hydrateRecentLogs(set)
      }
      return () => {
        if (!active || scope.disposed) return
        active = false
        logSubscriberCount = Math.max(0, logSubscriberCount - 1)
        if (logSubscriberCount === 0) {
          logHydrateSeq += 1
          resetPendingLogs()
          void scope.host.rpc('logs/setStream', { enabled: false }).catch(() => undefined)
          set({ logs: [] })
        }
      }
    },

    clearLogs: async () => {
      const seq = ++logHydrateSeq
      logStreamReceivedDuringClear = false
      resetPendingLogs()
      set({ logs: [], logCount: 0 })
      try {
        await scope.host.rpc('logs/clear')
      } catch (err) {
        if (logSubscriberCount > 0) {
          hydrateRecentLogs(set)
        }
        throw err
      }
      if (scope.disposed) return
      if (logSubscriberCount <= 0) {
        resetPendingLogs()
        set({ logs: [], logCount: 0 })
        return
      }
      if (seq !== logHydrateSeq || logStreamReceivedDuringClear) {
        // A foreground refresh overlapped clear, or live logs arrived while clear was in flight:
        // drop any pre-clear pending flush entries and re-fetch the authoritative post-clear snapshot
        // so stale logs never stick and post-clear logs aren't lost.
        resetPendingLogs()
        hydrateRecentLogs(set)
        return
      }
      set({ logs: [], logCount: 0 })
    },
  } satisfies Pick<AppStoreState, 'subscribeLogs' | 'clearLogs'> & {
    readonly active: boolean
    resume(): void
    invalidate(): void
    push(entry: CoreLogEntry): void
  }
}
