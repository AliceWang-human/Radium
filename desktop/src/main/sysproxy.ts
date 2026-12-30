import { execFile, execFileSync, type ChildProcess } from 'node:child_process'
import { existsSync } from 'node:fs'
import { subscriptionRules, type CoreStatus, type RoutingRule, type StateSnapshot, type SystemProxyCheck } from '../shared/types'

function resolveActiveScopedRules(snap: StateSnapshot): RoutingRule[] {
  const all = snap.rules || []
  if (all.length === 0) return []
  const settings = snap.settings
  const groups = snap.groups || []
  const profiles = snap.profiles || []
  const routingProfiles = snap.routingProfiles || []

  let activeGroupId = 0
  if (settings.selectedProfileId) {
    const sel = profiles.find((p) => p.id === settings.selectedProfileId)
    if (sel && sel.groupId && groups.some((g) => g.id === sel.groupId)) {
      activeGroupId = sel.groupId
    }
  }
  if (!activeGroupId && settings.selectedGroupId && groups.some((g) => g.id === settings.selectedGroupId)) {
    activeGroupId = settings.selectedGroupId
  }
  if (!activeGroupId && groups.length > 0) {
    activeGroupId = groups[0].id
  }

  const activeGroup = groups.find((g) => g.id === activeGroupId)
  if (settings.policyGroupsEnabled) {
    const owned = subscriptionRules(activeGroup, all)
    if (owned) return owned
  }

  const knownProfileIds = new Set(routingProfiles.map((rp) => (rp.id || '').trim()).filter(Boolean))
  const boundId = (activeGroup?.routingProfileId || '').trim()
  const globalId = (settings.activeRoutingProfileId || '').trim()
  let targetProfileId = 'default'
  if (boundId && (knownProfileIds.size === 0 || knownProfileIds.has(boundId))) {
    targetProfileId = boundId
  } else if (globalId && (knownProfileIds.size === 0 || knownProfileIds.has(globalId))) {
    targetProfileId = globalId
  }

  return all
    .filter((r) => (r.originGroupId || 0) === 0 && ((r.profileId || '').trim() || 'default') === targetProfileId)
    .slice()
    .sort((a, b) => (a.orderIndex ?? 0) - (b.orderIndex ?? 0) || (a.id ?? 0) - (b.id ?? 0))
}

function extractDirectBypassArg(snap: StateSnapshot): string {
  const mode = (snap.settings?.outboundMode || 'RULE').trim().toUpperCase()
  if (mode !== 'RULE') return ''
  if (Array.isArray(snap.effectiveSysProxyBypass)) {
    return snap.effectiveSysProxyBypass
      .map((s) => (s || '').trim())
      .filter(Boolean)
      .join(';')
  }

  const rules = resolveActiveScopedRules(snap)
  if (rules.length === 0) return ''

  const shadowedExact = new Set<string>()
  const shadowedSuffixes: string[] = []
  const shadowedKeywords: string[] = []
  const isShadowed = (host: string) => {
    const h = host.trim().replace(/^\.+/, '').toLowerCase()
    if (!h) return true
    if (shadowedExact.has(h)) return true
    for (const sfx of shadowedSuffixes) {
      if (h === sfx || h.endsWith(`.${sfx}`)) return true
    }
    for (const kw of shadowedKeywords) {
      if (h.includes(kw)) return true
    }
    return false
  }

  const seen = new Set<string>()
  const out: string[] = []
  const add = (raw: string) => {
    const clean = raw.trim().replace(/^\.+/, '')
    if (!clean) return
    const key = clean.toLowerCase()
    if (seen.has(key) || out.length >= 64) return
    seen.add(key)
    out.push(clean)
  }
  const splitTokens = (raw: string | undefined) =>
    (raw || '')
      .split(/[,;\r\n]+/)
      .map((s) => s.trim())
      .filter(Boolean)

  for (const r of rules) {
    if (!r.enabled) continue
    if ((r.outbound || '').trim().toLowerCase() !== 'direct') {
      // Stop emitting OS bypass exceptions once an earlier non-direct rule relies on matchers
      // that WinINet/OS proxy exceptions cannot evaluate safely.
      if (
        r.invert ||
        r.ruleSets?.trim() ||
        r.domainRegexes?.trim() ||
        r.ports?.trim() ||
        r.network?.trim() ||
        r.ipCidrs?.trim() ||
        r.packages?.trim() ||
        r.processNames?.trim() ||
        r.processPaths?.trim() ||
        r.processPathRegexes?.trim()
      ) {
        break
      }
      for (const d of splitTokens(r.domains)) {
        const clean = d.replace(/^\.+/, '').toLowerCase()
        if (clean) shadowedExact.add(clean)
      }
      for (const s of splitTokens(r.domainSuffixes)) {
        const clean = s.replace(/^\.+/, '').toLowerCase()
        if (clean) shadowedSuffixes.push(clean)
      }
      for (const kw of splitTokens(r.domainKeywords)) {
        const clean = kw.toLowerCase()
        if (clean) shadowedKeywords.push(clean)
      }
      continue
    }
    if (
      r.invert ||
      r.originGroupId ||
      r.ruleSets?.trim() ||
      r.domainRegexes?.trim() ||
      r.ports?.trim() ||
      r.network?.trim() ||
      r.ipCidrs?.trim() ||
      r.packages?.trim() ||
      r.processNames?.trim() ||
      r.processPaths?.trim() ||
      r.processPathRegexes?.trim()
    ) {
      continue
    }
    for (const d of splitTokens(r.domains)) {
      const clean = d.replace(/^\.+/, '')
      if (clean && !isShadowed(clean)) {
        add(clean)
      }
    }
    for (const s of splitTokens(r.domainSuffixes)) {
      const clean = s.replace(/^\.+/, '')
      if (!clean || isShadowed(clean)) continue
      if (shadowedKeywords.length > 0) continue
      const lc = clean.toLowerCase()
      let subShadowed = false
      for (const ex of shadowedExact) {
        if (ex === lc || ex.endsWith(`.${lc}`)) {
          subShadowed = true
          break
        }
      }
      if (!subShadowed) {
        for (const sfx of shadowedSuffixes) {
          if (sfx === lc || sfx.endsWith(`.${lc}`)) {
            subShadowed = true
            break
          }
        }
      }
      if (!subShadowed) {
        add(clean)
        add(`*.${clean}`)
      }
    }
  }
  return out.join(';')
}

const VERIFY_DELAY_MS = 2500
const RETRY_DELAYS_MS = [1000, 3000]
const PROXY_CHANGED = 3 // sysproxy.ProxyChangedExitCode
const PROXY_RECOVERY_DEFERRED = 6 // sysproxy.ProxyRecoveryDeferredExitCode

interface ProxyTarget {
  target: string | null
  bypass: string
  key: string | null
}

function proxyTarget(snap: StateSnapshot): ProxyTarget {
  const { settings, status } = snap
  if (status.state !== 'RUNNING' || !settings.systemProxyEnabled || settings.mixedPort <= 0) {
    return { target: null, bypass: '', key: null }
  }
  const target = `127.0.0.1:${settings.mixedPort}`
  const bypass = extractDirectBypassArg(snap)
  return { target, bypass, key: `${target}|${bypass}` }
}

/**
 * Manages Windows per-user WinINet system proxy from Electron Main (the interactive
 * desktop user session) so Connections\DefaultConnectionSettings and WM_SETTINGCHANGE
 * always take effect immediately in Chrome, Edge, Electron, and Windows Settings even
 * when hacbox-core runs in Session 0 as LocalSystem Windows Service.
 */
export class UserSessionSysProxy {
  private desired?: ProxyTarget
  private beforeRestart?: ProxyTarget
  private check: SystemProxyCheck = 'OFF'
  private ownedTarget: string | null = null
  private readonly uncertainTargets = new Set<string>()
  private disabledPortCandidate: string | null = null
  private inflightTarget: string | null = null
  private inflightRecovery = false
  private provisionalRecovery = false
  private staleRecoveryChecked = false
  private staleRecoveryPending = false
  private recoveryAttempts = 0
  private shuttingDown = false
  private activeChild: ChildProcess | null = null
  private timer?: ReturnType<typeof setTimeout>
  private queue: Promise<void> = Promise.resolve()

  constructor(
    private readonly getCoreBinaryPath: () => string,
    private readonly onCheck?: (check: SystemProxyCheck) => void,
    private readonly getDataDir?: () => string
  ) {}

  public get state(): SystemProxyCheck {
    return this.check
  }

  private report(check: SystemProxyCheck): void {
    if (this.check === check || this.shuttingDown) return
    this.check = check
    this.onCheck?.(check)
  }

  public syncFromSnapshot(snap: StateSnapshot): void {
    this.syncSnapshot(snap, false)
  }

  public forceResync(snap: StateSnapshot): void {
    this.syncSnapshot(snap, true)
  }

  public recoverStale(): void {
    if (
      process.platform !== 'win32' ||
      this.shuttingDown ||
      this.ownedTarget ||
      this.uncertainTargets.size > 0 ||
      this.staleRecoveryChecked
    ) {
      return
    }
    const marker: ProxyTarget = { target: null, bypass: '', key: null }
    this.staleRecoveryPending = true
    this.provisionalRecovery = true
    this.desired = marker
    this.enqueue(marker, false, 0, false, true)
  }

  public observeCoreStatus(status: CoreStatus | null | undefined): void {
    if (process.platform !== 'win32' || this.shuttingDown || !status) return
    if (status.state === 'STARTING' || (status.state === 'STOPPED' && status.systemProxyWaiting)) {
      this.resetStaleRecoveryCycle()
    }
  }

  public resetStaleRecoveryCycle(): void {
    if (
      process.platform !== 'win32' ||
      this.shuttingDown ||
      this.ownedTarget ||
      this.uncertainTargets.size > 0 ||
      this.staleRecoveryChecked
    ) {
      return
    }
    // Preserve prior target intent (e.g. STOPPED -> RUNNING) separately from the
    // stale-recovery retry cycle so helper callback timing never changes whether
    // an automatic start issues --set-sysproxy vs --sync-sysproxy.
    const previous = this.desired ?? this.beforeRestart
    if (this.timer) clearTimeout(this.timer)
    this.timer = undefined
    this.desired = undefined
    this.beforeRestart = previous
    this.recoveryAttempts = 0
  }

  private syncSnapshot(snap: StateSnapshot, force: boolean): void {
    if (process.platform !== 'win32' || this.shuttingDown) return
    const { settings, status } = snap
    // A startup probe has no snapshot and carries no user intent. Reconcile
    // the first real snapshot even if the probe saw a live mixed listener.
    if (this.provisionalRecovery) {
      this.provisionalRecovery = false
      this.cancelPending()
      this.staleRecoveryChecked = false
      this.recoveryAttempts = 0
    }
    const previous = this.desired ?? this.beforeRestart
    // A failed attempt can briefly report STOPPED while the wake retry is pending.
    // Retire the old work without releasing the proxy or forgetting its owner.
    if (settings.systemProxyEnabled && (
      status.state === 'STARTING' || (status.state === 'STOPPED' && status.systemProxyWaiting)
    )) {
      this.cancelPending()
      this.beforeRestart = previous
      this.recoveryAttempts = 0
      return
    }
    if (!this.ownedTarget && this.uncertainTargets.size === 0 && (
      status.state === 'STARTING' || (status.state === 'STOPPED' && status.systemProxyWaiting)
    )) {
      this.resetStaleRecoveryCycle()
      return
    }

    const next = proxyTarget(snap)
    const disabledPortTarget =
      status.state === 'RUNNING' && !settings.systemProxyEnabled && settings.mixedPort > 0
        ? `127.0.0.1:${settings.mixedPort}`
        : null
    const allowStaleRecovery =
      !next.target &&
      !status.systemProxyWaiting &&
      (status.state === 'STOPPED' || status.state === 'RUNNING')
    if (allowStaleRecovery && !this.ownedTarget && this.uncertainTargets.size === 0 && !this.staleRecoveryChecked) {
      this.staleRecoveryPending = true
      if (disabledPortTarget) this.disabledPortCandidate = disabledPortTarget
    }
    const retryPendingRecovery =
      allowStaleRecovery &&
      !this.ownedTarget &&
      this.uncertainTargets.size === 0 &&
      !this.staleRecoveryChecked &&
      !this.inflightRecovery &&
      this.recoveryAttempts < RETRY_DELAYS_MS.length + 1
    if (!force && this.desired?.key === next.key && !retryPendingRecovery) return
    // An explicit enable or port change may replace the current proxy. Reattaching
    // to an existing core and changing only bypass rules require an ownership check.
    const restore = force || !previous || previous.target === next.target
    this.cancelPending()
    this.desired = next
    this.report(next.target ? 'CHECKING' : 'OFF')
    this.enqueue(next, restore, 0, restore && next.target !== null, allowStaleRecovery, disabledPortTarget)
  }

  public cancelPending(): void {
    if (this.timer) clearTimeout(this.timer)
    this.timer = undefined
    this.desired = undefined
    this.beforeRestart = undefined
  }

  private collectClearTargets(pending?: string | null): string[] {
    const out: string[] = []
    const add = (candidate: string | null | undefined): void => {
      if (candidate && !out.includes(candidate)) out.push(candidate)
    }
    add(pending)
    for (const candidate of Array.from(this.uncertainTargets).reverse()) {
      add(candidate)
    }
    add(this.ownedTarget)
    return out
  }

  private enqueue(
    next: ProxyTarget,
    restore: boolean,
    attempt: number,
    verify: boolean,
    allowStaleRecovery = false,
    disabledPortTarget: string | null = null
  ): void {
    // A newer wake owns its own check, even if an older helper finishes with the same key.
    this.queue = this.queue.then(async () => {
      if (this.shuttingDown || next !== this.desired) return
      const { target, bypass } = next
      if (!target) {
        const clearTargets = this.collectClearTargets()
        if (clearTargets.length > 0) {
          try {
            for (const candidate of clearTargets) {
              if (this.shuttingDown || next !== this.desired) return
              await this.applyAsync(candidate, '', restore, true)
              this.uncertainTargets.delete(candidate)
              if (this.ownedTarget === candidate) this.ownedTarget = null
            }
          } catch (err) {
            if ((err as { code?: number }).code === PROXY_CHANGED) return
            if (next !== this.desired || this.shuttingDown) return
            if (attempt < RETRY_DELAYS_MS.length) {
              this.schedule(next, RETRY_DELAYS_MS[attempt], true, attempt + 1, false, allowStaleRecovery, disabledPortTarget)
            } else {
              console.warn('[sysproxy] failed to clear Windows proxy after retries')
              this.report('FAILED')
            }
            return
          }
          if (next !== this.desired || this.shuttingDown) return
          // If an earlier startup recovery was deferred and a write never confirmed ownership,
          // finish stale recovery after clearing any in-session candidate targets.
          if (this.staleRecoveryPending && !this.staleRecoveryChecked) {
            await this.runStaleRecoveryStep(next, attempt, disabledPortTarget)
            if (next !== this.desired || this.shuttingDown) return
          } else {
            this.staleRecoveryChecked = true
            this.staleRecoveryPending = false
            this.disabledPortCandidate = null
          }
          this.report('OFF')
          return
        }
        if (allowStaleRecovery && !this.staleRecoveryChecked) {
          await this.runStaleRecoveryStep(next, attempt, disabledPortTarget)
        }
        return
      }

      try {
        await this.applyAsync(target, bypass, restore, false)
        this.ownedTarget = target
        this.uncertainTargets.clear()
        this.disabledPortCandidate = null
        this.staleRecoveryChecked = true
        this.staleRecoveryPending = false
      } catch (err) {
        if ((err as { code?: number }).code === PROXY_CHANGED) {
          // Never treat a first-time external refusal as HacBox ownership. Only retain
          // an already-owned target (e.g. user later added a PAC) for guarded cleanup.
          this.disabledPortCandidate = null
          this.staleRecoveryChecked = true
          this.staleRecoveryPending = false
          if (next === this.desired) this.report('EXTERNAL')
          return
        }
        // A timeout or lost reply may follow a successful write on the new port while
        // the old port remains owned. Track both until a subsequent write or clear confirms.
        if (!this.ownedTarget) {
          this.ownedTarget = target
        } else if (this.ownedTarget !== target) {
          this.uncertainTargets.add(target)
        }
        if (next !== this.desired || this.shuttingDown) return
        if (attempt < RETRY_DELAYS_MS.length) {
          this.schedule(next, RETRY_DELAYS_MS[attempt], restore, attempt + 1, verify)
        } else {
          console.warn('[sysproxy] failed to synchronize Windows proxy after retries')
          this.report('FAILED')
        }
        return
      }

      if (next !== this.desired || this.shuttingDown) return
      this.report('ACTIVE')
      // Network profiles can settle after the resume notification. Check once more
      // without retaining the full snapshot or polling throughout the session.
      if (verify) this.schedule(next, VERIFY_DELAY_MS, true, 0, false)
    })
  }

  private async runStaleRecoveryStep(
    next: ProxyTarget,
    attempt: number,
    disabledPortTarget: string | null = null
  ): Promise<void> {
    this.recoveryAttempts++
    this.inflightRecovery = true
    try {
      // When the running core keeps the mixed inbound listening with system proxy
      // disabled, --recover-sysproxy skips the live loopback listener. Perform a
      // persisted-ownership guarded clear for our own running mixed port first
      // (zero writes for unowned/external proxies), then run stale recovery for
      // any different dead port recorded on disk.
      if (disabledPortTarget) {
        await this.applyAsync(disabledPortTarget, '', true, true)
        if (this.shuttingDown || next !== this.desired || this.ownedTarget || this.uncertainTargets.size > 0) {
          return
        }
      }
      await this.recoverStaleAsync()
      // Only treat recovery as completed if core state stayed stable throughout the
      // helper run; if STARTING intervened, re-check once startup settles.
      if (!this.shuttingDown && next === this.desired && !this.ownedTarget && this.uncertainTargets.size === 0) {
        this.staleRecoveryChecked = true
        this.staleRecoveryPending = false
        this.disabledPortCandidate = null
      }
    } catch (err) {
      if (next !== this.desired || this.shuttingDown || this.ownedTarget || this.uncertainTargets.size > 0) return
      const deferred = (err as { code?: number })?.code === PROXY_RECOVERY_DEFERRED
      const nextDelay = RETRY_DELAYS_MS[this.recoveryAttempts - 1]
      if (nextDelay !== undefined) {
        this.scheduleRecovery(next, nextDelay, attempt + 1, disabledPortTarget)
      } else if (deferred) {
        console.warn('[sysproxy] stale proxy recovery remained deferred after retries')
      }
    } finally {
      this.inflightRecovery = false
    }
  }

  private schedule(
    next: ProxyTarget,
    delay: number,
    restore: boolean,
    attempt: number,
    verify: boolean,
    allowStaleRecovery = false,
    disabledPortTarget: string | null = null
  ): void {
    this.timer = setTimeout(() => {
      this.timer = undefined
      this.enqueue(next, restore, attempt, verify, allowStaleRecovery, disabledPortTarget)
    }, delay)
  }

  private scheduleRecovery(
    next: ProxyTarget,
    delay: number,
    attempt: number,
    disabledPortTarget: string | null = null
  ): void {
    this.timer = setTimeout(() => {
      this.timer = undefined
      this.enqueue(next, false, attempt, false, true, disabledPortTarget)
    }, delay)
  }

  public async readyForBackground(snap: StateSnapshot): Promise<boolean> {
    if (process.platform !== 'win32') return true
    const next = this.desired
    const expected = proxyTarget(snap)
    if (!next || next.key !== expected.key) return false
    await this.queue
    if (this.shuttingDown || next !== this.desired || this.timer || this.check === 'EXTERNAL') return false
    if (next.target) {
      // The last successful write may predate a Windows network change.
      this.enqueue(next, true, 0, false)
      await this.queue
    }
    return (
      !this.shuttingDown &&
      next === this.desired &&
      !this.timer &&
      (next.target
        ? this.check === 'ACTIVE'
        : this.check === 'OFF' && !this.ownedTarget && this.uncertainTargets.size === 0)
    )
  }

  public clearSync(): void {
    if (process.platform !== 'win32') return
    this.shuttingDown = true
    this.cancelPending()
    if (this.activeChild) {
      try {
        this.activeChild.kill()
      } catch {
        // The helper may already have exited.
      }
      this.activeChild = null
    }
    const pending = this.inflightTarget
    const pendingRecovery = this.inflightRecovery
    this.inflightTarget = null
    this.inflightRecovery = false
    const targets = this.collectClearTargets(pending)
    if (!this.staleRecoveryChecked && this.disabledPortCandidate && !targets.includes(this.disabledPortCandidate)) {
      targets.push(this.disabledPortCandidate)
    }
    this.disabledPortCandidate = null
    for (const owner of targets) {
      this.clearOwned(owner)
    }
    const needsRecovery =
      targets.length === 0
        ? pendingRecovery || !this.staleRecoveryChecked
        : (pendingRecovery || this.staleRecoveryPending) && !this.staleRecoveryChecked
    if (needsRecovery) {
      this.staleRecoveryChecked = true
      this.staleRecoveryPending = false
      this.recoverStaleSync()
    }
  }

  private withDataDir(args: string[]): string[] {
    const dir = this.getDataDir?.()?.trim()
    return dir ? [...args, '--data-dir', dir] : args
  }

  private clearOwned(owner: string): void {
    const bin = this.getCoreBinaryPath()
    if (!existsSync(bin)) return
    try {
      const args = this.withDataDir(['--clear-sysproxy', '--sync-sysproxy', owner])
      execFileSync(bin, args, { windowsHide: true, timeout: 3000 })
      this.uncertainTargets.delete(owner)
      if (this.ownedTarget === owner) this.ownedTarget = null
    } catch {
      // Another application may have taken ownership before shutdown.
    }
  }

  private recoverStaleSync(): void {
    const bin = this.getCoreBinaryPath()
    if (!existsSync(bin)) return
    try {
      const args = this.withDataDir(['--recover-sysproxy'])
      execFileSync(bin, args, { windowsHide: true, timeout: 3000 })
    } catch {
      // Best-effort cleanup during exit.
    }
  }

  private recoverStaleAsync(): Promise<void> {
    const bin = this.getCoreBinaryPath()
    if (!existsSync(bin)) return Promise.resolve()
    const args = this.withDataDir(['--recover-sysproxy'])
    return new Promise((resolve, reject) => {
      this.activeChild = execFile(bin, args, { windowsHide: true, timeout: 4000 }, (err) => {
        this.activeChild = null
        if (err) reject(err)
        else resolve()
      })
    })
  }

  private applyAsync(endpoint: string, bypass: string, restore: boolean, clear: boolean): Promise<void> {
    const bin = this.getCoreBinaryPath()
    if (!existsSync(bin)) return Promise.reject(new Error('hacbox-core binary not found'))
    const args = clear
      ? ['--clear-sysproxy', '--sync-sysproxy', endpoint]
      : [restore ? '--sync-sysproxy' : '--set-sysproxy', endpoint]
    if (bypass) args.push('--sysproxy-bypass', bypass)
    const fullArgs = this.withDataDir(args)
    this.inflightTarget = clear ? null : endpoint
    return new Promise((resolve, reject) => {
      this.activeChild = execFile(bin, fullArgs, { windowsHide: true, timeout: 4000 }, (err) => {
        this.activeChild = null
        this.inflightTarget = null
        if (!err && !clear && this.shuttingDown) this.clearOwned(endpoint)
        if (err) reject(err)
        else resolve()
      })
    })
  }
}
