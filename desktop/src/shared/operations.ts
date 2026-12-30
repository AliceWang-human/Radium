// A dropped reply does not imply that a write failed. Track durable IDs only
// for the lifetime of the issuing core. A replacement may serve the same file.
const batch = 'subscription/refreshAll'
const tracked = new Set([batch, 'ruleset/updateAll', 'sync/push', 'sync/pull', 'backup/import'])
type Call = <T>(method: string, params?: unknown) => Promise<T>
export type OperationResult = {
  updatedGroups?: number
  totalNodes?: number
  updated?: number
  failedTags?: string[]
  skippedTags?: string[]
  retainedTags?: string[]
  conflict?: boolean
  ok?: boolean
  reconciled?: boolean
  results?: {status:string}[]
}

type Translate = (zh: string, tw: string, en: string) => string

// Direct replies, recovered acknowledgements and reopened windows must
// agree about what was actually committed. These helpers never start a job.
export function cloudResult(result: OperationResult, t: Translate) {
  if (result.conflict) return t('云端内容有变化，请重新预览。','雲端內容有變化，請重新預覽。','Remote contents changed. Review again.')
  if (result.reconciled) return t('已核对上次上传。新的本地修改尚未上传。','已核對上次上傳。新的本機修改尚未上傳。','Previous upload verified. New local edits have not been uploaded.')
  return result.ok === true
    ? t('已上传到云端','已上傳至雲端','Synced to cloud')
    : t('上传结果待核对。','上傳結果待核對。','Upload not confirmed.')
}

export function ruleSetResult(result: OperationResult, t: Translate) {
  const failed = result.failedTags ?? []
  const skipped = result.skippedTags ?? []
  const retained = new Set(result.retainedTags ?? []).size
  const parts = [t('已更新规则集 ', '已更新規則集 ', 'Updated rule sets ') + (result.updated ?? 0)]
  if (failed.length) parts.push(t('失败 ', '失敗 ', 'Failed ') + failed.length + ' · ' + failed.join(', '))
  if (skipped.length) parts.push(t('未尝试 ', '未嘗試 ', 'Not attempted ') + skipped.length)
  if (retained) parts.push(t('沿用旧版 ', '沿用舊版 ', 'Kept previous files ') + retained)
  const tone = failed.length || skipped.length || retained ? (result.updated ? 'info' : 'error') : 'success'
  return {message: parts.join(' · '), tone, failed, skipped} as const
}
type Status = {
  operationId: string
  method: string
  done: number
  total: number
  finished: boolean
  stopping?: boolean
  result?: OperationResult
  code?: string
}
type Handle = { status: Status; stop?: boolean; stopping?: boolean }
type Notice =
  | { kind: 'pending'; active: boolean; batch?: {done:number;total:number;stopping:boolean} }
  | { kind: 'waiting'; method: string }
  | { kind: 'recovered'; status: Status }
type Session = {
  instance: string
  epoch: number
  jobs: Map<string, Handle>
  notify: (value: Notice) => void
}

export interface OperationBridge {
  attach(instance: string, epoch: number, notify: Session['notify']): void | (() => void)
  cancelRefresh(): void
}
const delay = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms))
const unknown = 'operation_outcome_unknown'
const errorCode = (e: unknown) => (e as Error)?.message ?? unknown
function operationId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2, '0')).join('')
}

export class CoreOperations implements OperationBridge {
  private session?: Session
  constructor(private readonly call: Call) {}

  detach() { this.session = undefined }

  attach(instance: string, epoch: number, notify: Session['notify']) {
    if (!instance) return this.detach()
    if (this.session?.instance === instance && this.session.epoch === epoch) return
    const session: Session = { instance, epoch, notify, jobs: new Map() }
    this.session = session
    void this.resume(session)
    return () => { if (this.session === session) this.detach() }
  }

  private async resume(session: Session) {
    for (let i = 0; i < 3 && session === this.session; ++i) {
      try {
        const report = await this.call<{ instance: string; items: Status[] }>('operation/list')
        if (session !== this.session || report.instance !== session.instance) return
        for (const status of report.items) {
          if (tracked.has(status.method) && !session.jobs.has(status.operationId)) {
            const handle = { status }
            session.jobs.set(status.operationId, handle)
            void this.observe(session, handle)
          }
        }
        this.emit(session)
        return
      } catch { await delay(350 * (i + 1)) }
    }
  }

  private emit(s: Session) {
    if (this.session !== s) return
    const task = Array.from(s.jobs.values()).find(job => job.status.method === batch && !job.status.finished)
    s.notify({
      kind: 'pending', active: s.jobs.size > 0,
      batch: task ? {done: task.status.done, total: task.status.total, stopping: !!(task.stop || task.status.stopping)} : undefined
    })
  }

  private params(s: Session, job: Handle) {
    return { operationId: job.status.operationId, operationInstance: s.instance }
  }

  cancelRefresh() {
    const s = this.session
    if (!s) return
    for (const job of s.jobs.values()) {
      if (job.status.method !== batch || job.status.finished) continue
      job.stop = true
      void this.stop(s, job)
    }
  }

  private async stop(s: Session, job: Handle) {
    if (job.stopping || job.status.stopping) return
    job.stopping = true
    try { await this.call('operation/cancel', this.params(s, job)) }
    catch { /* The task may still be in transit. Retry on the next progress poll. */ }
    finally { job.stopping = false }
  }

  private release(s: Session, job: Handle, ack: boolean) {
    if (!s.jobs.delete(job.status.operationId) || this.session !== s) return
    if (ack) void this.call('operation/ack', this.params(s, job)).catch(() => {})
    this.emit(s)
  }

  private async poll(s: Session, job: Handle, progressOnly = false): Promise<Status | undefined> {
    let failures = 0
    while (s === this.session && s.jobs.has(job.status.operationId)) {
      if (progressOnly || failures > 0) await delay(400)
      if (s !== this.session || !s.jobs.has(job.status.operationId)) return
      try {
        if (job.stop) void this.stop(s, job)
        const status = await this.call<Status>('operation/get', this.params(s, job))
        if (s !== this.session || !s.jobs.has(job.status.operationId)) return
        if (status.operationId !== job.status.operationId || status.method !== job.status.method) return
        job.status = status
        if (status.finished) return status
        failures = 0
        this.emit(s)
        if (!progressOnly) await delay(550)
      } catch {
        if (++failures >= 4) return
      }
    }
  }

  private async observe(s: Session, job: Handle) {
    const status = await this.poll(s, job)
    if (s === this.session) {
      s.notify({ kind: 'recovered', status: status ?? { ...job.status, code: unknown } })
    }
    this.release(s, job, !!status)
  }

  async run<T>(method: string, params?: unknown,
    submit?: (receipt?: {operationId: string; operationInstance: string}) => Promise<T>
  ): Promise<T> {
    const s = this.session
    if (!s || !tracked.has(method)) return submit ? submit() : this.call<T>(method, params)
    if (Array.from(s.jobs.values()).some(j => j.status.method === method && !j.status.finished)) {
      throw new Error('operation_busy')
    }
    const payload = (params ?? {}) as {groupIds?:number[]}
    const id = operationId()
    const job: Handle = { status: { method, operationId: id, done: 0, total: payload.groupIds?.length ?? 0, finished: false } }
    s.jobs.set(id, job)
    this.emit(s)
    if (method === batch) void this.poll(s, job, true)
    let ack = true
    try {
      const receipt = this.params(s, job)
      const result = await (submit ? submit(receipt) : this.call<T>(method, { ...payload, ...receipt }))
      if (s !== this.session) throw new Error(unknown)
      return result
    } catch (e) {
      if (![unknown, 'operation_registered'].includes(errorCode(e))) throw e
      ack = false
      if (s !== this.session) throw new Error(unknown)
      s.notify({ kind: 'waiting', method })
      // Never replay the write. Re-read only from the same process.
      const final = await this.poll(s, job)
      if (!final) throw new Error(unknown)
      if (final.code) { ack = true; throw new Error(final.code) }
      if (!final.result) throw new Error(unknown)
      const state = await this.call<{serverInstanceId?:string}>('state/get')
      if (s !== this.session || state.serverInstanceId !== s.instance) throw new Error(unknown)
      ack = true
      return { ...final.result, state } as T
    } finally {
      this.release(s, job, ack)
    }
  }
}
