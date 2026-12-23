import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { EventEmitter, once } from 'node:events'
import { closeSync, constants, createReadStream, existsSync, fstatSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import net from 'node:net'
import { basename, join, resolve } from 'node:path'
import readline from 'node:readline'
import { setTimeout as delay } from 'node:timers/promises'
import { app } from 'electron'
import { compareLogEntries, macNetworkAuthorized, type CoreLogEntry, type PrivilegeStatus, type StateSnapshot } from '../shared/types'
import * as lab from '../shared/mac-lab.json'

const isMacOS = process.platform === 'darwin'
declare const __BOREAL_PATCH_HELPER__: string
const patchHelperHash = isMacOS && lab.edition === 'release' && typeof __BOREAL_PATCH_HELPER__ === 'string'
  ? __BOREAL_PATCH_HELPER__ : ''
const installedTool = '/Library/PrivilegedHelperTools/io.github.beargrandfather.boreal.network'
const MAC_RETRY_MS = [1000, 2000, 4000, 8000, 16000]
const MAC_STABLE_MS = 30_000
const MAC_EXIT_DRAIN_MS = 150
// The helper exchange has a 15 s read deadline. Allow time for the reply,
// then check the same transport once instead of leaving the UI waiting.
const MAC_STOP_MS = 19_000
export class RpcTimeoutError extends Error {}

function cleanupPending(status: StateSnapshot['status']): boolean {
  // A v1.0.5-compatible background core may only have the diagnostic.
  return !!status.coreCleanupPending || !!status.lastError?.includes('core_restart_required')
}
const MAC_STATE_FAILURES = new Set([
  'mac_keychain_unavailable', 'mac_keychain_missing', 'mac_state_invalid', 'mac_state_busy', 'mac_state_write_failed'
])
const MAX_STDERR_LOGS = 200
const MAX_RECENT_LOGS = 1000

// Only fixed categories and the OS exit status may survive an app restart.
// Panic text and stacks can contain URLs, node credentials and local paths.
const macExitReasons = {
  dns: 'DNS rule set validation (ValidateRuleSetMetadataUpdate)',
  conversion: 'interface conversion',
  panic: 'Go panic',
  fatal: 'fatal runtime error',
  unknown: 'unexpected termination'
}
type MacExitReason = keyof typeof macExitReasons
type MacExit = { timestampMs: number; reason: MacExitReason; status: string }

function macFatalReason(text: string): MacExitReason | undefined {
  if (text.startsWith('fatal error:')) return 'fatal'
  if (!text.startsWith('panic:')) return
  if (text.includes('ValidateRuleSetMetadataUpdate')) return 'dns'
  return text.startsWith('panic: interface conversion:') ? 'conversion' : 'panic'
}

function macExitMessage(exit: MacExit): string {
  return `[core] ${macExitReasons[exit.reason]} (${exit.status})`
}

function readMacExit(file: string): MacExit | undefined {
  try {
    const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
    try {
      const info = fstatSync(fd)
      if (!info.isFile() || info.size > 256) return
      const entry = JSON.parse(readFileSync(fd, 'utf8')) as MacExit
      if (Number.isSafeInteger(entry.timestampMs) && entry.timestampMs > 0 && entry.timestampMs <= Date.now() &&
          typeof entry.reason === 'string' && Object.hasOwn(macExitReasons, entry.reason) &&
          typeof entry.status === 'string' && /^(?:code \d{1,3}|SIG[A-Z0-9]{1,12}|EOF)$/.test(entry.status)) return entry
    } finally {
      closeSync(fd)
    }
  } catch { /* No valid previous diagnostic. */ }
}

function saveMacExit(file: string, entry: MacExit): void {
  // One private record per edition. Do not follow a pre-existing symlink.
  try {
    const temp = file + '.' + randomUUID()
    writeFileSync(temp, JSON.stringify(entry), { mode: 0o600, flag: 'wx' })
    try {
      renameSync(temp, file)
    } catch {
      unlinkSync(temp)
    }
  } catch { /* A read-only profile must not block recovery. */ }
}

// Apply the same boundary to replies, nested sync results and state events
// before they reach either the tray or Electron IPC, even from an older core.
function redactMacSyncPasswords(value: unknown): void {
  if (!value || typeof value !== 'object') return
  const reply = value as { state?: StateSnapshot; settings?: StateSnapshot['settings'] }
  const settings = reply.settings ?? reply.state?.settings
  if (!settings || typeof settings !== 'object') return
  if ('syncEncryptionPassword' in settings) settings.syncEncryptionPassword = ''
  if ('webdavPassword' in settings) settings.webdavPassword = ''
}

interface PendingCall {
  resolve: (value: unknown) => void
  reject: (err: Error) => void
  timer: NodeJS.Timeout
}

export interface ServiceEndpointFile {
  addr: string
  token: string
  pid: number
  startedAt: number
  binaryPath?: string
  binarySha256?: string
}

export interface ServiceEndpointFreshnessInput {
  endpoint: ServiceEndpointFile
  expectedBinaryPath: string
  expectedBinarySha256: string | null
  expectedBinaryMtimeMs: number | null
  platform?: NodeJS.Platform
}

export interface ServiceEndpointFreshnessResult {
  fresh: boolean
  reason: 'ok' | 'missing-hash' | 'hash-mismatch' | 'path-mismatch' | 'mtime-stale'
}

export function isServiceEndpointFresh(input: ServiceEndpointFreshnessInput): ServiceEndpointFreshnessResult {
  const platform = input.platform || process.platform
  const normalizePath = (p: string): string => {
    const resolved = resolve(p.trim())
    return platform === 'win32' ? resolved.toLowerCase() : resolved
  }

  const epPath = typeof input.endpoint.binaryPath === 'string' ? input.endpoint.binaryPath.trim() : ''
  if (epPath && input.expectedBinaryPath && normalizePath(epPath) !== normalizePath(input.expectedBinaryPath)) {
    return { fresh: false, reason: 'path-mismatch' }
  }

  const expectedSha = (input.expectedBinarySha256 || '').trim().toLowerCase()
  if (expectedSha) {
    const epSha = typeof input.endpoint.binarySha256 === 'string' ? input.endpoint.binarySha256.trim().toLowerCase() : ''
    if (!epSha) {
      return { fresh: false, reason: 'missing-hash' }
    }
    if (epSha !== expectedSha) {
      return { fresh: false, reason: 'hash-mismatch' }
    }
    return { fresh: true, reason: 'ok' }
  }

  if (
    input.expectedBinaryMtimeMs !== null &&
    input.endpoint.startedAt > 0 &&
    input.endpoint.startedAt + 2000 < input.expectedBinaryMtimeMs
  ) {
    return { fresh: false, reason: 'mtime-stale' }
  }
  return { fresh: true, reason: 'ok' }
}

function sha256File(filePath: string): Promise<string> {
  return new Promise((resolveHash, rejectHash) => {
    const hash = createHash('sha256')
    const stream = createReadStream(filePath)
    stream.on('data', (chunk) => hash.update(chunk))
    stream.on('end', () => resolveHash(hash.digest('hex').toLowerCase()))
    stream.on('error', rejectHash)
  })
}

export class CoreClient extends EventEmitter {
  private child: ChildProcessWithoutNullStreams | null = null
  private socket: net.Socket | null = null
  private rl: readline.Interface | null = null
  private nextId = 1
  private pending = new Map<number, PendingCall>()
  private mode: 'service' | 'stdio' = 'stdio'
  private shuttingDown = false
  private committingUpdate = false
  private startPromise: Promise<void> | null = null
  private desiredLogStream = false
  private logStreamSeq = 0
  private hasConnectedOnce = false
  private macRetryTimer: NodeJS.Timeout | null = null
  private macRetryCount = 0
  private macStateFailure: string | null = null
  private macConnectedAt: number | null = null
  private macDisconnectEpoch = 0
  private macEngineRequested = false
  private macLastBackground: ServiceEndpointFile | null = null
  private stderrLogSeq = 0
  private stderrRing: Array<CoreLogEntry | undefined> = []
  private stderrHead = 0
  private stderrCount = 0
  private staleServiceSkipped = false
  private background: { pid: number; legacy: boolean } | null = null
  private privilegeChanged = false
  private resumeAfterUpgrade = false
  private binaryHashCache: { path: string; size: number; mtimeMs: number; sha256: string } | null = null

  public readonly dataDir: string
  private readonly exitFile: string
  public readonly rulesetDir: string
  public readonly coreBinaryPath: string

  constructor() {
    super()
    this.dataDir = join(app.getPath('appData'), isMacOS ? lab.dataName : 'HacBox')
    this.exitFile = join(this.dataDir, 'last-core-exit.json')
    if (isMacOS) {
      const last = readMacExit(this.exitFile)
      if (last) this.recordStderrLog(macExitMessage(last), 2, last.timestampMs)
    }
    this.coreBinaryPath = this.resolveCoreBinary()
    this.rulesetDir = this.resolveRulesetDir()
  }

  private resolveCoreBinary(): string {
    if (isMacOS) {
      // Never fall back to a legacy executable in the CWD or the production bundle.
      const resources = app.isPackaged ? process.resourcesPath : join(app.getAppPath(), 'resources')
      return join(resources, 'bin', lab.coreName)
    }
    const binName = process.platform === 'win32' ? 'hacbox-core.exe' : 'hacbox-core'
    const candidates = app.isPackaged
      ? [
          join(process.resourcesPath, 'bin', binName),
          join(process.resourcesPath, binName)
        ]
      : [
          resolve(app.getAppPath(), 'resources', 'bin', binName),
          resolve(process.cwd(), 'resources', 'bin', binName)
        ]
    for (const c of candidates) {
      if (existsSync(c)) return c
    }
    return candidates[0]
  }

  private resolveRulesetDir(): string {
    const candidates = app.isPackaged
      ? [join(process.resourcesPath, 'rulesets')]
      : [
          resolve(app.getAppPath(), 'resources', 'rulesets'),
          resolve(app.getAppPath(), '..', 'app', 'src', 'main', 'assets', 'rulesets'),
          resolve(process.cwd(), 'resources', 'rulesets')
        ]
    for (const c of candidates) {
      if (existsSync(c)) return c
    }
    return candidates[0]
  }

  public getMode(): 'service' | 'stdio' {
    return this.mode
  }

  public isStaleServiceSkipped(): boolean {
    return this.staleServiceSkipped
  }

  private async getExpectedBinaryInfo(): Promise<{ sha256: string | null; mtimeMs: number | null }> {
    if (!existsSync(this.coreBinaryPath)) {
      return { sha256: null, mtimeMs: null }
    }
    try {
      const st = statSync(this.coreBinaryPath)
      if (
        this.binaryHashCache &&
        this.binaryHashCache.path === this.coreBinaryPath &&
        this.binaryHashCache.size === st.size &&
        this.binaryHashCache.mtimeMs === st.mtimeMs
      ) {
        return { sha256: this.binaryHashCache.sha256, mtimeMs: st.mtimeMs }
      }
      const sha256 = await sha256File(this.coreBinaryPath)
      this.binaryHashCache = { path: this.coreBinaryPath, size: st.size, mtimeMs: st.mtimeMs, sha256 }
      return { sha256, mtimeMs: st.mtimeMs }
    } catch {
      return { sha256: null, mtimeMs: null }
    }
  }

  public connect({ userRetry = false } = {}): Promise<{ mode: 'service' | 'stdio' }> {
    if (userRetry && !this.startPromise) this.macStateFailure = null
    return this.start(false)
  }

  public reconnect(): Promise<{ mode: 'service' | 'stdio' }> {
    return this.start(true)
  }

  private cancelMacRetry(): void {
    if (this.macRetryTimer) clearTimeout(this.macRetryTimer)
    this.macRetryTimer = null
  }

  private scheduleMacRetry(): void {
    if (this.shuttingDown || this.macStateFailure || this.macRetryTimer || this.socket || this.child) return
    // A ping followed by a crash must not renew the budget indefinitely.
    if (this.macConnectedAt !== null && Date.now() - this.macConnectedAt >= MAC_STABLE_MS) {
      this.macRetryCount = 0
    }
    this.macConnectedAt = null
    const wait = MAC_RETRY_MS[this.macRetryCount]
    if (wait === undefined) return
    const timer = setTimeout(() => {
      if (this.macRetryTimer !== timer) return
      this.macRetryTimer = null
      if (this.shuttingDown || this.socket || this.child) return
      this.macRetryCount++
      void this.connect().catch(() => this.scheduleMacRetry())
    }, wait)
    this.macRetryTimer = timer
  }

  private async start(reconnect: boolean): Promise<{ mode: 'service' | 'stdio' }> {
    if (this.committingUpdate) throw new Error('mac_update_busy')
    if (this.shuttingDown) throw new Error('Core client is shutting down')
    // Wake notifications, background refreshes and reconnects must never
    // repeat a denied Keychain prompt. Only the explicit Retry action clears it.
    if (this.macStateFailure) throw new Error(this.macStateFailure)
    if (!this.startPromise) {
      // The macOS network helper never replaces the user core. Keep incoming
      // renderer calls queued until the old owner has released its resources.
      this.startPromise = this.doConnect(reconnect).finally(() => {
        this.startPromise = null
      })
    }
    await this.startPromise
    if (isMacOS && this.shuttingDown) throw new Error('Core client is shutting down')
    return { mode: this.mode }
  }

  private async doConnect(reconnect: boolean): Promise<void> {
    if (reconnect) {
      if (this.privilegeChanged && this.background && this.socket) {
        await this.exitBackground(this.background)
      }
      this.disconnectTransport(false)
    }
    if (this.socket || this.child) return

    this.staleServiceSkipped = false
    this.background = null
    const epoch = this.macDisconnectEpoch
    const connected = (await this.tryConnectService(true)) || (!isMacOS && await this.tryConnectService(false))
    // A failed replacement cannot authorize a later retry to start the engine.
    const resume = this.resumeAfterUpgrade
    if (isMacOS) this.resumeAfterUpgrade = false
    if (this.shuttingDown) return
    if (connected) {
      this.mode = 'service'
    } else {
      await this.spawnStdioCore()
      this.mode = 'stdio'
    }
    this.privilegeChanged = false

    if (resume && !this.macDisconnectEpoch && !this.macEngineRequested) {
      this.resumeAfterUpgrade = false
      try {
        const snap = await this.sendRawCall<StateSnapshot>('state/get')
        if (!this.shuttingDown && !this.staleServiceSkipped && !this.macEngineRequested && snap.status.state === 'STOPPED' && !cleanupPending(snap.status)) {
          await this.sendRawCall('core/start')
        }
      } catch (err) {
        // Keep the new core transport alive even if resuming fails (e.g. macOS TUN after upgrade).
        console.warn('[core-client] failed to resume core after upgrade:', err)
      }
    }

    const isReconnect = this.hasConnectedOnce || this.macDisconnectEpoch > 0
    if (!isMacOS) this.hasConnectedOnce = true
    let syncedLogStream = false
    if (this.desiredLogStream) {
      syncedLogStream = true
      await this.sendRawCall('logs/setStream', { enabled: true }, 2500).catch(() => undefined)
    }
    if (syncedLogStream && !this.desiredLogStream) {
      await this.sendRawCall('logs/setStream', { enabled: false }, 2500).catch(() => undefined)
    }
    if (isMacOS) {
      if (this.shuttingDown) return
      if (epoch !== this.macDisconnectEpoch) throw new Error('Core disconnected during startup')
      this.cancelMacRetry()
      this.macConnectedAt = Date.now()
      this.hasConnectedOnce = true
    }
    if (isReconnect) {
      this.emit('event', { method: 'event/coreReconnected', params: { mode: this.mode } })
    }
  }

  private async tryConnectService(background: boolean, closing?: ServiceEndpointFile): Promise<boolean> {
    const epPath = join(this.dataDir, background ? 'background-endpoint.json' : 'service-endpoint.json')
    let ep: ServiceEndpointFile
    try {
      ep = JSON.parse(readFileSync(epPath, 'utf-8')) as ServiceEndpointFile
    } catch (err) {
      // Older releases could leave a partial JSON file after an abrupt exit.
      if (background && !(err instanceof SyntaxError) && (err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw new Error('Cannot read the background core endpoint')
      }
      return false
    }
    const port = Number(/^127\.0\.0\.1:(\d+)$/.exec(ep?.addr)?.[1])
    if (
      !Number.isInteger(port) || port <= 0 || port > 65535 ||
      typeof ep.token !== 'string' || !ep.token || !Number.isSafeInteger(ep.pid) || ep.pid <= 0
    ) {
      if (background) throw new Error('Invalid background core endpoint')
      return false
    }

    // A copied production endpoint must never be contacted, even to retire a stale core.
    if (isMacOS && (typeof ep.binaryPath !== 'string' || basename(ep.binaryPath) !== lab.coreName)) {
      throw new Error(lab.productName + ' cannot use a background endpoint from another edition')
    }
    // Quit during a short socket outage may only retire the same authenticated
    // listener. Never replace a daemon or discard a record on this path.
    if (closing && (
      closing.addr !== ep.addr || closing.token !== ep.token || closing.pid !== ep.pid ||
      closing.startedAt !== ep.startedAt || closing.binaryPath !== ep.binaryPath ||
      closing.binarySha256 !== ep.binarySha256
    )) return false

    // ZIP extraction may preserve CI timestamps. Prefer the actual binary hash.
    const binInfo = closing ? { sha256: null, mtimeMs: null } : await this.getExpectedBinaryInfo()
    if (isMacOS && this.shuttingDown && !closing) return false
    const check = isServiceEndpointFresh({
      endpoint: ep,
      expectedBinaryPath: this.coreBinaryPath,
      expectedBinarySha256: binInfo.sha256,
      expectedBinaryMtimeMs: binInfo.mtimeMs
    })
    if (!background && !check.fresh) {
      this.staleServiceSkipped = true
      console.warn(`[core-client] skipping stale HacBoxCoreService (${check.reason})`)
      return false
    }

    const sock = net.createConnection({ host: '127.0.0.1', port })
    try {
      await once(sock, 'connect', { signal: AbortSignal.timeout(background ? 4000 : 1200) })
    } catch (err) {
      sock.destroy()
      if (!background || (isMacOS && this.shuttingDown)) return false
      // A recycled PID says nothing about ownership. Only a refused connection
      // proves that this listener is gone. A timeout may still have a live owner.
      if ((err as NodeJS.ErrnoException).code !== 'ECONNREFUSED') {
        if (isMacOS) {
          this.macDisconnectEpoch++
          this.emit('event', { method: 'event/coreDisconnected', params: { message: 'Background core did not respond' } })
          this.scheduleMacRetry()
        }
        throw new Error('Background core did not respond')
      }
      try {
        const current = JSON.parse(readFileSync(epPath, 'utf-8')) as ServiceEndpointFile
        if (current.token !== ep.token || current.addr !== ep.addr) throw new Error('Background core changed')
        unlinkSync(epPath)
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
          throw new Error('Cannot discard the stale background endpoint')
        }
      }
      return false
    }

    if (isMacOS && this.shuttingDown && !closing) {
      sock.destroy()
      return false
    }
    let attached = false
    this.socket = sock
    this.attachReader(sock, () => attached, () => sock.destroy())
    sock.on('error', () => sock.destroy())
    sock.once('close', () => {
      if (this.socket !== sock) return
      if (isMacOS) {
        this.disconnectTransport(false, new Error('Core service disconnected'))
        this.scheduleMacRetry()
        return
      }
      this.socket = null
      this.background = null
      this.rejectAllPending(new Error('Core service disconnected'))
      if (attached && !this.shuttingDown) {
        this.emit('event', {
          method: 'event/coreDisconnected',
          params: { message: 'Core service disconnected' }
        })
        setTimeout(() => {
          void this.connect().catch(() => undefined)
        }, 800)
      }
    })
    let authenticating = true
    try {
      const auth = await this.sendRawCall<{ ok: boolean; background?: boolean; pid?: number }>(
        'auth', { token: ep.token }, 2500
      )
      if (isMacOS && (this.socket !== sock || sock.destroyed)) throw new Error('Core service disconnected')
      authenticating = false
      if (
        auth?.ok !== true ||
        (closing && (auth.background !== true || auth.pid !== ep.pid)) ||
        (auth.background !== undefined && auth.background !== background) ||
        (auth.pid !== undefined && auth.pid !== ep.pid)
      ) {
        throw new Error('Unexpected core endpoint identity')
      }
      if (isMacOS && this.shuttingDown && !closing) {
        this.disconnectTransport(true)
        return false
      }
      const owner = background ? { pid: ep.pid, legacy: auth.background === undefined } : null
      if (!closing && owner && (!check.fresh || this.privilegeChanged)) {
        if (!binInfo.sha256) throw new Error('Replacement core unavailable')
        const resume =
          !this.privilegeChanged && (await this.sendRawCall<StateSnapshot>('state/get')).status.state === 'RUNNING'
        await this.exitBackground(owner)
        this.resumeAfterUpgrade = resume
        return false
      }
      this.background = owner
      if (isMacOS && owner) this.macLastBackground = ep
      attached = true
      return true
    } catch (err) {
      if (this.socket === sock) {
        const interrupted = isMacOS && authenticating
        this.disconnectTransport(!interrupted, err as Error)
        if (interrupted) this.scheduleMacRetry()
      }
      if (background) throw err
      return false
    }
  }

  private async exitBackground(owner: { pid: number; legacy: boolean }): Promise<void> {
    // Only a user background listener accepts this RPC. A generic core/stop
    // could stop an installed service if its endpoint was copied by mistake.
    const accepted = await this.sendRawCall<boolean>('core/exitBackground', {}, isMacOS && lab.edition === 'release' ? MAC_STOP_MS : 5000)
    if (accepted !== true) throw new Error('Core declined background exit')
    this.macLastBackground = null
    this.disconnectTransport(true)
    const path = join(this.dataDir, 'background-endpoint.json')
    const deadline = Date.now() + 6000
    while (Date.now() < deadline) {
      if (!existsSync(path)) {
        if (!owner.legacy) return
        // Older cores removed their file before stopping the engine. Only
        // after authenticated exit do we also wait for that process to finish.
        try {
          process.kill(owner.pid, 0)
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === 'ESRCH') return
        }
      }
      await delay(50)
    }
    throw new Error('Background core has not finished shutting down')
  }

  private async spawnStdioCore(): Promise<void> {
    if (!existsSync(this.coreBinaryPath)) {
      throw new Error(`Core binary not found at ${this.coreBinaryPath}`)
    }

    const args = [
      '--stdio',
      '--data-dir',
      this.dataDir,
      '--ruleset-dir',
      this.rulesetDir
    ]

    const child = spawn(this.coreBinaryPath, args, {
      // Normal stdio EOF still stops the independent process unless the
      // desktop has explicitly prepared an authenticated handoff.
      detached: true,
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true
    })

    this.macLastBackground = null
    this.child = child

    const pingId = this.nextId
    let starting = true
    let unlocking = false
    let stateExit = false
    let stderrClosed = false
    let deferredClose: Error | undefined
    let exitStatus: string | undefined
    let reason: MacExitReason | undefined
    let drainTimer: NodeJS.Timeout | undefined
    const stateFailure = (code: string) => {
      if (this.child !== child) return
      this.macStateFailure = code
      this.cancelMacRetry()
      // The core exits on its own after reporting a state error.
      this.disconnectTransport(false, new Error(code), false)
    }

    // A failed write can reach both the RPC callback and the stream. Only
    // the current child owns the transport, including during a handoff.
    const disconnected = (err: Error, expired = false) => {
      if (this.child !== child) return
      if (isMacOS && starting && !this.shuttingDown) {
        // Node can deliver exit or stdout EOF before the last stderr line.
        if (!stderrClosed && (stateExit || unlocking || err.message === 'Core output closed')) {
          deferredClose = err
          return
        }
        if (stateExit || unlocking) return stateFailure('mac_keychain_unavailable')
      }
      if (isMacOS && !starting && !this.shuttingDown &&
          (exitStatus || err.message === 'Core output closed' || (err as NodeJS.ErrnoException).code === 'EPIPE')) {
        // The child's stdout, exit status and final stderr line can arrive in
        // any order. Only wait for this specific child and never indefinitely.
        if (!expired && (!exitStatus || !stderrClosed)) {
          drainTimer ??= setTimeout(() => disconnected(err, true), MAC_EXIT_DRAIN_MS)
          return
        }
        const exit = { timestampMs: Date.now(), status: exitStatus ?? 'EOF', reason: reason ?? 'unknown' } satisfies MacExit
        const entry = this.recordStderrLog(macExitMessage(exit), 2, exit.timestampMs)
        saveMacExit(this.exitFile, exit)
        if (this.desiredLogStream) this.emit('event', { method: 'event/log', params: entry })
        err = new Error(`mac_core_exit (${exit.status})`)
      }
      if (drainTimer) clearTimeout(drainTimer)
      this.disconnectTransport(false, err, !unlocking && !exitStatus)
      if (!this.shuttingDown && child.pid) {
        if (isMacOS) return this.scheduleMacRetry()
        setTimeout(() => {
          void this.connect().catch(() => undefined)
        }, 1000)
      }
    }
    this.attachReader(child.stdout, () => this.child === child, disconnected)
    child.on('error', disconnected)
    child.stdin.on('error', disconnected)
    if (isMacOS) {
      // A late stream error can arrive after readline has removed its listeners.
      child.stdout.on('error', disconnected)
      child.stderr.on('error', () => undefined)
    }
    child.on('exit', (code, signal) => {
      stateExit = code === 78
      if (isMacOS) exitStatus = signal || `code ${code}`
      disconnected(new Error(`hacbox-core exited (${signal || `code ${code}`})`))
    })

    const logStderr = (text: string) => {
      if (text) {
        const entry = this.recordStderrLog(`[core] ${text}`)
        this.emit('event', {
          method: 'event/log',
          params: entry
        })
      }
    }
    if (isMacOS) {
      const stderr = readline.createInterface({ input: child.stderr, crlfDelay: Infinity })
      stderr.on('error', () => stderr.close())
      stderr.on('close', () => {
        stderrClosed = true
        if (deferredClose) disconnected(deferredClose)
        else if (!starting && exitStatus) disconnected(new Error('Core output closed'))
      })
      stderr.on('line', line => {
        if (this.child !== child) return
        const text = line.trim()
        if (!starting) {
          reason ??= macFatalReason(text)
          if (reason) return
          if (text !== 'mac_state_unlocked' && text !== 'mac_state_unlocking') logStderr(text)
          return
        }
        // Only fixed codes may leave the startup path. Never record a raw
        // diagnostic that might include a path, a credential or invalid JSON.
        if (MAC_STATE_FAILURES.has(text)) return stateFailure(text)
        const ping = this.pending.get(pingId)
        if (!ping) return
        if (text === 'mac_state_unlocking' && !unlocking) {
          // A human may need longer than the normal first-ping deadline.
          unlocking = true
          clearTimeout(ping.timer)
        } else if (text === 'mac_state_unlocked' && unlocking) {
          unlocking = false
          ping.timer = setTimeout(() => disconnected(new Error('RPC timeout (ping)')), 5000)
        }
      })
    } else {
      child.stderr.on('data', (chunk: Buffer) => logStderr(chunk.toString('utf-8').trim()))
    }

    try {
      await this.sendRawCall('ping', {}, 5000)
      starting = false
      unlocking = false // stdout and stderr have independent delivery order
    } catch (err) {
      if (isMacOS) disconnected(err as Error)
      throw err
    }
  }

  private attachReader(stream: NodeJS.ReadableStream, acceptEvents: () => boolean, lost: (error: Error) => void): void {
    const previous = this.rl
    const rl = readline.createInterface({ input: stream, crlfDelay: Infinity })
    this.rl = rl
    previous?.close()
    if (isMacOS) {
      rl.on('error', (err) => {
        if (this.rl === rl) lost(err)
      })
      rl.on('close', () => {
        if (this.rl === rl) lost(new Error('Core output closed'))
      })
    }
    rl.on('line', (line) => {
      if (isMacOS && this.rl !== rl) return
      const trimmed = line.trim()
      if (!trimmed) return
      let msg: {
        id?: number
        method?: string
        params?: unknown
        result?: unknown
        error?: { code: number; message: string }
      }
      try {
        msg = JSON.parse(trimmed)
      } catch {
        return
      }
      if (typeof msg.id === 'number') {
        const pending = this.pending.get(msg.id)
        if (!pending) return
        this.pending.delete(msg.id)
        clearTimeout(pending.timer)
        if (msg.error) {
          pending.reject(new Error(msg.error.message || 'Core RPC error'))
        } else {
          if (isMacOS) redactMacSyncPasswords(msg.result)
          this.checkMacNetwork(msg.result)
          pending.resolve(msg.result)
        }
      } else if (msg.method && acceptEvents()) {
        if (isMacOS && msg.method === 'event/stateSync') {
          redactMacSyncPasswords(msg.params)
          this.checkMacNetwork(msg.params)
        }
        if (isMacOS && msg.method === 'event/stats') this.observeMacLease()
        if (patchHelperHash && msg.method === 'event/coreState') {
          const status = msg.params as StateSnapshot['status'] | undefined
          if (status?.systemProxyActive && status.privilegeAvailable === false) {
            status.systemProxyActive = false
            status.proxyRecoveryPending = true
          }
        }
        if (msg.method === 'event/stats' && this.stderrCount > 0 && msg.params && typeof msg.params === 'object') {
          const st = msg.params as { logCount?: number }
          if (typeof st.logCount === 'number') {
            msg.params = { ...st, logCount: Math.min(MAX_RECENT_LOGS, st.logCount + this.stderrCount) }
          }
        }
        this.emit('event', { method: msg.method, params: msg.params })
      }
    })
  }

  public async releaseLogStream(): Promise<void> {
    if (!this.desiredLogStream) return
    this.desiredLogStream = false
    this.logStreamSeq++
    // Startup checks the desired state again after replaying subscriptions.
    if (this.shuttingDown || this.startPromise || (!this.child && !this.socket)) return
    await this.sendRawCall('logs/setStream', { enabled: false }, 2500).catch(() => undefined)
  }

  // The patch retains the exact signed phase 11 core for Keychain access.
  // Its built-in installer pins the previous helper. Never route install to it.
  private macStopInFlight: Promise<unknown> | null = null
  private macStopSequence = 0
  private installingHelper = false
  private installedFingerprint = ''
  private watchProxy = false
  private nextProbe = 0
  private probing = false

  private helperCurrent(): boolean {
    if (!patchHelperHash) return true
    try {
      const info = statSync(installedTool)
      if (!info.isFile() || info.uid !== 0 || (info.mode & 0o022) || info.size > 64 * 1024 * 1024) return false
      const key = [info.dev, info.ino, info.size, info.ctimeMs, info.mtimeMs].join('/')
      if (key !== this.installedFingerprint) {
        if (createHash('sha256').update(readFileSync(installedTool)).digest('hex') !== patchHelperHash) return false
        this.installedFingerprint = key
      }
      return true
    } catch {
      return false
    }
  }

  private checkMacNetwork(value: unknown): void {
    if (!isMacOS || lab.edition !== 'release' || !value || typeof value !== 'object') return
    const reply = value as Partial<StateSnapshot> & { state?: StateSnapshot; platform?: string }
    const snap = reply.state && typeof reply.state === 'object' ? reply.state : reply
    const privilege = reply.platform === 'darwin' ? value as PrivilegeStatus : snap.privilege
    if (privilege?.platform !== 'darwin') return
    if (patchHelperHash && !this.helperCurrent()) {
      privilege.serviceRunning = false
      privilege.tunReady = false
      privilege.message = privilege.serviceInstalled ? 'mac_network_update_required' : 'mac_network_service_required'
    }
    const status = snap.status
    if (status?.macNetwork?.edition !== 'release') return
    this.watchProxy = status.state === 'RUNNING' && Boolean(status.systemProxyActive)
    if (this.watchProxy && (!privilege.serviceRunning || privilege.message === 'mac_network_recovery_pending')) {
      status.systemProxyActive = false
      status.proxyRecoveryPending = true
    }
  }

  // Poll only while a lease is active and telemetry arrives. A probe reports
  // handoff without issuing a stop, calling Apply or reconnecting any client.
  private observeMacLease(): void {
    if (!this.watchProxy || this.probing || this.shuttingDown || Date.now() < this.nextProbe) return
    this.nextProbe = Date.now() + 5000
    this.probing = true
    const epoch = this.macDisconnectEpoch
    void this.sendRawCall<PrivilegeStatus>('privilege/status', {}, 3500).then(async privilege => {
      if (privilege.serviceRunning && !privilege.message) return
      if (this.shuttingDown || epoch !== this.macDisconnectEpoch || !this.watchProxy) return
      const snap = await this.sendRawCall<StateSnapshot>('state/get', {}, 4000)
      if (epoch === this.macDisconnectEpoch && !this.shuttingDown && snap.status?.proxyRecoveryPending) {
        this.watchProxy = false
        this.emit('event', { method: 'event/stateSync', params: snap })
      }
    }).catch(() => undefined).finally(() => { this.probing = false })
  }

  private async installPatchHelper(): Promise<PrivilegeStatus> {
    if (this.installingHelper) throw new Error('mac_network_busy')
    const bin = '/Applications/Barium.app/Contents/Resources/bin'
    const setup = join(bin, 'boreal-network-setup')
    if (!app.isPackaged || this.coreBinaryPath !== join(bin, 'boreal-core')) {
      throw new Error('mac_network_install_location')
    }
    this.installingHelper = true
    try {
      const snap = await this.sendRawCall<StateSnapshot>('state/get')
      if (snap.status.state !== 'STOPPED' || cleanupPending(snap.status) || snap.status.tunActive || snap.status.systemProxyActive) {
        throw new Error('mac_network_busy')
      }
      if (this.helperCurrent() && macNetworkAuthorized(snap.privilege)) return snap.privilege
      await new Promise<void>((resolve, reject) => {
        const child = spawn(setup, ['install'], {
          stdio: 'ignore', cwd: '/', shell: false, env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin' }
        })
        child.once('error', () => reject(new Error('mac_network_install_failed')))
        child.once('exit', code => code === 0 ? resolve()
          : reject(new Error(code === 75 ? 'mac_network_busy' : 'mac_network_install_failed')))
      })
      this.installedFingerprint = ''
      for (let n = 0; n < 50; n++) {
        const status = await this.sendRawCall<PrivilegeStatus>('privilege/status', {}, 3000)
        if (macNetworkAuthorized(status) && this.helperCurrent()) return status
        await delay(150)
      }
      throw new Error('mac_network_install_failed')
    } finally {
      this.installingHelper = false
    }
  }

  public async call<T = unknown>(method: string, params?: unknown, timeoutMs = 35000): Promise<T> {
    if (this.committingUpdate) throw new Error('mac_update_busy')
    if (isMacOS && method === 'core/stop') {
      if (this.macStopInFlight) return this.macStopInFlight as Promise<T>
      this.macStopSequence++
      this.macStopInFlight = this.dispatchCall<T>(method, params, Math.min(timeoutMs, MAC_STOP_MS)).finally(() => {
        this.macStopInFlight = null
      })
      return this.macStopInFlight as Promise<T>
    }
    return this.dispatchCall<T>(method, params, timeoutMs)
  }

  private async dispatchCall<T>(method: string, params: unknown, timeoutMs: number): Promise<T> {
    const start = isMacOS && (method === 'core/start' || method === 'core/restart')
    const sequence = this.macStopSequence
    if (start && this.macStopInFlight) throw new Error('mac_start_cancelled')
    if (isMacOS && this.shuttingDown) throw new Error('Core client is shutting down')
    if (this.macStateFailure) throw new Error(this.macStateFailure)
    if (isMacOS && (method === 'privilege/install' || method === 'privilege/uninstall')) timeoutMs = Math.max(timeoutMs, 150000)
    if (isMacOS && (method === 'core/start' || method === 'core/stop')) this.macEngineRequested = true
    // Background refreshes cannot bypass the crash budget. Explicit connect,
    // power delivery and user start/stop requests remain available.
    const backingOff = isMacOS && !this.startPromise && !this.socket && !this.child &&
      (this.macRetryTimer !== null || this.macRetryCount >= MAC_RETRY_MS.length)
    if (backingOff && method === 'logs/recent') return this.snapshotStderrLogs() as T
    if (backingOff && method === 'logs/clear') {
      this.clearStderrLogsUpTo(this.stderrLogSeq)
      return true as T
    }
    if (backingOff && !['core/start', 'core/stop', 'core/powerEvent', 'logs/setStream'].includes(method)) {
      throw new Error('Core is disconnected')
    }
    if (method === 'logs/setStream') {
      const enabled = Boolean((params as { enabled?: unknown } | undefined)?.enabled)
      const seq = ++this.logStreamSeq
      this.desiredLogStream = enabled
      if (backingOff) return { enabled } as T
      if (this.startPromise || (!this.socket && !this.child)) {
        await this.connect()
      }
      if (seq !== this.logStreamSeq) {
        return { enabled: this.desiredLogStream } as T
      }
      return this.sendRawCall<T>(method, { enabled: this.desiredLogStream }, timeoutMs)
    }
    if (method === 'logs/recent') {
      try {
        if (this.startPromise || (!this.socket && !this.child)) {
          await this.connect()
        }
        const recent = await this.sendRawCall<CoreLogEntry[]>(method, params, timeoutMs)
        return this.mergeStderrLogs(recent) as T
      } catch (err) {
        if (this.stderrCount > 0) {
          // A single logs/recent RPC error/timeout is not a transport disconnect; return stderr
          // fallback without falsely marking a live core transport as disconnected.
          return this.snapshotStderrLogs() as T
        }
        throw err
      }
    }
    if (method === 'logs/clear') {
      const clearWatermark = this.stderrLogSeq
      if (this.startPromise || (!this.socket && !this.child)) {
        await this.connect()
      }
      const result = await this.sendRawCall<T>(method, params, timeoutMs)
      this.clearStderrLogsUpTo(clearWatermark)
      return result
    }
    if (this.startPromise || (!this.socket && !this.child)) {
      await this.connect()
    }
    if (patchHelperHash) {
      if (method === 'privilege/install') return this.installPatchHelper() as Promise<T>
      if (method === 'core/start' || method === 'core/restart' || method === 'settings/update') {
        if (this.installingHelper) throw new Error('mac_network_busy')
        if (!this.helperCurrent()) {
          const change = params as { macMode?: string; settings?: Partial<StateSnapshot['settings']>; fields?: string[] } | undefined
          if (method === 'core/start' && change?.macMode) throw new Error('mac_network_service_required')
          const target = method === 'settings/update' ? change?.settings
            : (await this.sendRawCall<StateSnapshot>('state/get')).settings
          const enabled = (key: 'systemProxyEnabled' | 'tunEnabled') => target?.[key] &&
            (method !== 'settings/update' || !change?.fields?.length || change.fields.includes(key))
          if (!target || enabled('systemProxyEnabled') || enabled('tunEnabled')) {
            throw new Error('mac_network_service_required')
          }
        }
      }
    }
    // connect() and the service preflight can finish after a later Stop.
    if (start && (this.shuttingDown || this.committingUpdate || sequence !== this.macStopSequence)) throw new Error('mac_start_cancelled')
    if (isMacOS && method === 'core/stop') return this.stopMacCore<T>(timeoutMs)
    const result = await this.sendRawCall<T>(method, params, timeoutMs)
    if (!isMacOS && (method === 'privilege/install' || method === 'privilege/uninstall')) this.privilegeChanged = true
    return result
  }

  private async stopMacCore<T>(timeoutMs: number): Promise<T> {
    const child = this.child
    const socket = this.socket
    try {
      return await this.sendRawCall<T>('core/stop', {}, timeoutMs)
    } catch (error) {
      // Only a missing reply can be reconciled. An explicit remote failure
      // must reach the caller even if a subsequent snapshot looks idle.
      if (!(error instanceof RpcTimeoutError)) throw error
      // Never spawn another process or trust a replacement's idle snapshot.
      if ((child || socket) && child === this.child && socket === this.socket) {
        const state = await this.sendRawCall<StateSnapshot>('state/get', {}, 3000).catch(() => null)
        const st = state?.status
        if (st && st.state === 'STOPPED' && st.macNetwork?.edition === lab.edition &&
            !st.systemProxyActive && !st.tunActive && !st.proxyRecoveryPending &&
            !cleanupPending(st) && !st.macStopDeferred && !st.systemProxyWaiting &&
            child === this.child && socket === this.socket) return state as T
      }
      throw error
    }
  }

  private recordStderrLog(message: string, level = 3, timestampMs = Date.now()): CoreLogEntry {
    // Negative monotonic IDs never collide with Go LogHub's positive IDs or same-ms stderr chunks.
    const entry: CoreLogEntry = {
      id: --this.stderrLogSeq,
      timestampMs,
      level,
      message
    }
    if (this.stderrCount < MAX_STDERR_LOGS) {
      const idx = (this.stderrHead + this.stderrCount) % MAX_STDERR_LOGS
      this.stderrRing[idx] = entry
      this.stderrCount += 1
    } else {
      this.stderrRing[this.stderrHead] = entry
      this.stderrHead = (this.stderrHead + 1) % MAX_STDERR_LOGS
    }
    return entry
  }

  private snapshotStderrLogs(): CoreLogEntry[] {
    if (this.stderrCount === 0) return []
    const out = new Array<CoreLogEntry>(this.stderrCount)
    for (let i = 0; i < this.stderrCount; i++) {
      out[i] = this.stderrRing[(this.stderrHead + i) % MAX_STDERR_LOGS] as CoreLogEntry
    }
    return out
  }

  private clearStderrLogsUpTo(watermark: number): void {
    if (isMacOS && !this.snapshotStderrLogs().some(e => e.level === 2 && e.id < watermark)) {
      try { unlinkSync(this.exitFile) } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw new Error('Could not clear core exit log')
      }
    }
    if (this.stderrCount === 0) return
    const kept: CoreLogEntry[] = []
    for (let i = 0; i < this.stderrCount; i++) {
      const entry = this.stderrRing[(this.stderrHead + i) % MAX_STDERR_LOGS]
      // IDs decrement (-1, -2, ...); entries strictly below watermark arrived AFTER clear began.
      if (entry && entry.id < watermark) {
        kept.push(entry)
      }
    }
    this.stderrRing.length = 0
    this.stderrHead = 0
    this.stderrCount = 0
    for (const entry of kept) {
      this.stderrRing[this.stderrCount] = entry
      this.stderrCount += 1
    }
  }

  private mergeStderrLogs(recent: CoreLogEntry[] | null | undefined): CoreLogEntry[] {
    const coreLogs = Array.isArray(recent) ? recent : []
    if (this.stderrCount === 0) {
      return coreLogs
    }
    const merged = [...coreLogs, ...this.snapshotStderrLogs()]
    merged.sort(compareLogEntries)
    return merged.length > MAX_RECENT_LOGS ? merged.slice(-MAX_RECENT_LOGS) : merged
  }

  private sendRawCall<T = unknown>(method: string, params?: unknown, timeoutMs = 35000): Promise<T> {
    const writer = this.socket ?? this.child?.stdin
    if (!writer || writer.destroyed) {
      return Promise.reject(new Error('hacbox-core transport is not connected'))
    }
    const id = this.nextId++
    const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params: params ?? {} }) + '\n'
    return new Promise<T>((resolveCall, rejectCall) => {
      const timer = setTimeout(() => {
        this.pending.delete(id)
        rejectCall(new RpcTimeoutError(`RPC timeout (${method})`))
      }, timeoutMs)

      this.pending.set(id, {
        resolve: (v) => resolveCall(v as T),
        reject: rejectCall,
        timer
      })

      writer.write(payload, (err) => {
        if (err) {
          const p = this.pending.get(id)
          if (p) {
            this.pending.delete(id)
            clearTimeout(p.timer)
            p.reject(err)
          }
        }
      })
    })
  }

  private rejectAllPending(err: Error): void {
    for (const [id, p] of this.pending.entries()) {
      clearTimeout(p.timer)
      p.reject(err)
      this.pending.delete(id)
    }
  }

  private disconnectTransport(silent: boolean, error = new Error('Transport disconnected'), terminate = true): void {
    const hadTransport = Boolean(this.socket || this.child)
    this.background = null
    const reader = this.rl
    this.rl = null
    reader?.close()
    if (this.socket) {
      this.socket.destroy()
      this.socket = null
    }
    if (this.child) {
      const ch = this.child
      this.child = null
      try {
        ch.stdin.end()
        if (terminate && (!isMacOS || (ch.exitCode == null && ch.signalCode == null))) ch.kill('SIGTERM')
      } catch {
        // ignore
      }
    }
    this.rejectAllPending(error)
    if (hadTransport && !this.shuttingDown && !silent) {
      if (isMacOS) this.macDisconnectEpoch++
      this.emit('event', {
        method: 'event/coreDisconnected',
        params: { message: error.message }
      })
    }
  }

  public async prepareBackground(): Promise<boolean> {
    if (this.shuttingDown || this.startPromise || this.pending.size > 0 || this.staleServiceSkipped) {
      return false
    }
    if (this.socket) return !this.socket.destroyed && !this.privilegeChanged
    const child = this.child
    if (!child) return false
    try {
      const ready = await this.sendRawCall<boolean>('core/prepareBackground', {}, 5000)
      if (ready !== true) {
        this.cancelBackground()
        return false
      }
      return !this.shuttingDown && child === this.child
    } catch {
      this.cancelBackground()
      return false
    }
  }

  public cancelBackground(): void {
    if (this.child && !this.shuttingDown) {
      void this.sendRawCall('core/cancelBackground', {}, 2500).catch(() => undefined)
    }
  }

  public detachBackground(): boolean {
    if (this.shuttingDown || this.startPromise || this.pending.size > 0 || this.privilegeChanged) return false
    if (!this.child && (!this.socket || this.socket.destroyed)) return false
    this.shuttingDown = true
    this.cancelMacRetry()
    this.macLastBackground = null
    const child = this.child
    this.child = null
    if (child) {
      child.stdin.end()
      child.unref()
    }
    this.disconnectTransport(false)
    return true
  }

  // Never spawn/reconnect a core to infer whether replacing this app is safe.
  // Re-read the same live transport after the user confirms and staging finishes.
  public async assertMacUpdateIdle(): Promise<void> {
    const child = this.child
    const socket = this.socket
    const busy = () => this.shuttingDown || this.startPromise || this.macStopInFlight ||
      this.installingHelper || this.pending.size ||
      (socket ? socket.destroyed || !this.background || this.background.legacy ||
        this.background.pid !== this.macLastBackground?.pid : !!this.macLastBackground) ||
      child !== this.child || socket !== this.socket
    if (!isMacOS || lab.edition !== 'release' || (!child && !socket) || busy()) throw new Error('mac_update_busy')
    const snap = await this.sendRawCall<StateSnapshot>('state/get', {}, 4000).catch(() => null)
    const status = snap?.status
    if (busy() || status?.state !== 'STOPPED' || status.macNetwork?.edition !== 'release' ||
        status.systemProxyActive !== false || status.tunActive !== false || status.proxyRecoveryPending ||
        status.systemProxyWaiting || status.macStopDeferred || cleanupPending(status)) throw new Error('mac_update_busy')
  }

  public async commitMacUpdate(replace: () => void): Promise<void> {
    if (this.committingUpdate) throw new Error('mac_update_busy')
    this.committingUpdate = true
    try {
      await this.assertMacUpdateIdle()
      const child = this.child
      // Use normal shutdown and its proxy recovery checks before any replacement.
      await this.shutdown().catch(() => { throw new Error('mac_update_busy') })
      try {
        if (child && child.exitCode == null && child.signalCode == null) {
          await once(child, 'exit', { signal: AbortSignal.timeout(6000) }).catch(() => {
            throw new Error('mac_update_busy')
          })
        }
        replace()
      } catch (error) {
        this.shuttingDown = false
        this.scheduleMacRetry()
        throw error
      }
    } finally {
      this.committingUpdate = false
    }
  }

  public async shutdown(): Promise<void> {
    this.shuttingDown = true
    this.macStopSequence++
    this.cancelMacRetry()
    if (isMacOS && this.startPromise && this.child) {
      this.rejectAllPending(new Error('Core client is shutting down'))
    }
    await this.startPromise?.catch(() => undefined)
    if (this.child) {
      // Normal Quit may race prepareBackground. Cancel in FIFO order before EOF.
      await this.sendRawCall('core/cancelBackground', {}, 2500).catch(() => undefined)
    }
    if (isMacOS && lab.edition === 'release') {
      try {
        // Keep the child and its pipes intact until the proxy owner confirms.
        // Only reconnect to the exact previously authenticated background core.
        if (!this.child && this.macLastBackground && (!this.socket || this.socket.destroyed)) {
          if (this.socket) this.disconnectTransport(true)
          if (!(await this.tryConnectService(true, this.macLastBackground)) || !this.background) {
            throw new Error('Cannot verify background core for a safe quit')
          }
        }
        const stopping = this.macStopInFlight
        if (stopping) await stopping
        if (this.background && this.socket) {
          await this.exitBackground(this.background)
        } else if (this.child && !stopping) {
          await this.stopMacCore(MAC_STOP_MS)
        }
      } catch (error) {
        this.shuttingDown = false
        this.scheduleMacRetry()
        throw error
      }
      this.disconnectTransport(false)
      this.macLastBackground = null
      return
    }
    if (this.background && this.socket) {
      await this.exitBackground(this.background).catch(() => undefined)
    } else if (this.child || (!isMacOS && this.socket)) {
      await this.sendRawCall('core/stop', {}, 3000).catch(() => undefined)
    }
    // The original socket may drop before Quit or while sending the exit RPC.
    // Once exit is acknowledged, exitBackground forgets the owner immediately.
    if (isMacOS && !this.child && this.macLastBackground && (!this.socket || this.socket.destroyed)) {
      if (this.socket) this.disconnectTransport(true)
      const verified = await this.tryConnectService(true, this.macLastBackground).catch(() => false)
      if (verified && this.background) await this.exitBackground(this.background).catch(() => undefined)
    }
    this.disconnectTransport(false)
    this.macLastBackground = null
  }
}
