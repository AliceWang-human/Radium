type Host = Window['hacbox']
type Cleanup = () => void

/** A renderer owns one of these scopes. The bridge can outlive the renderer.
 * Stop listening before releasing timers and settling outstanding backoffs. */
export class SessionResources {
  private cleanups = new Set<Cleanup>()
  private timers = new Map<number, Cleanup | undefined>()
  private operations?: Cleanup
  disposed = false

  constructor(private readonly suppliedHost?: Host) {}
  get host(): Host { return this.suppliedHost ?? window.hacbox }

  own(release: void | Cleanup) {
    if (typeof release !== 'function') return
    if (this.disposed) release()
    else this.cleanups.add(release)
  }

  bindOperations(...args: Parameters<NonNullable<Host['macOperations']>['attach']>) {
    if (this.disposed) return
    const release = this.host.macOperations?.attach(...args)
    if (release) {
      this.operations?.()
      this.operations = release
    }
  }

  unbindOperations() {
    this.operations?.()
    this.operations = undefined
  }

  later(fn: Cleanup, ms: number, cancel?: Cleanup): number {
    if (this.disposed) {
      cancel?.()
      return -1
    }
    const schedule = window.setTimeout?.bind(window) ?? setTimeout
    const id = schedule(() => {
      this.timers.delete(id)
      if (!this.disposed) fn()
    }, ms) as unknown as number
    this.timers.set(id, cancel)
    return id
  }

  clear(id: number) {
    const cancel = this.timers.get(id)
    this.timers.delete(id)
    if (typeof window.clearTimeout === 'function') window.clearTimeout(id)
    else if (typeof clearTimeout === 'function') clearTimeout(id)
    cancel?.()
  }

  wait(ms: number) {
    return new Promise<void>(resolve => this.later(resolve, ms, resolve))
  }

  dispose() {
    if (this.disposed) return
    this.disposed = true
    this.unbindOperations()
    for (const release of this.cleanups) {
      try { release() } catch { /* A closed bridge may already have removed it. */ }
    }
    this.cleanups.clear()
    for (const id of this.timers.keys()) this.clear(id)
  }
}
