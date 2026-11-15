import { Command } from '@tauri-apps/plugin-shell'
import { parseReady, SupervisorApiClient, type Fetcher } from './supervisorApi'

export interface SupervisorState {
  phase: 'stopped' | 'starting' | 'connecting' | 'connected' | 'stopping' | 'failed'
  pid?: number
  port?: number
  error?: string
}

export interface SupervisorProcess {
  pid: number
  onStdout(listener: (line: string) => void): void
  onClose(listener: () => void): void
  kill(): Promise<void>
}

export interface SupervisorControllerOptions {
  spawn?: () => Promise<SupervisorProcess>
  fetcher?: Fetcher
}

async function spawnSidecar(): Promise<SupervisorProcess> {
  const command = Command.sidecar('binaries/supervisor', [], { processGroup: true })
  let stdoutListener: ((line: string) => void) | undefined
  let closeListener: (() => void) | undefined
  const bufferedLines: string[] = []
  let closed = false
  command.stdout.on('data', (line) => {
    if (stdoutListener) stdoutListener(line.trim())
    else bufferedLines.push(line.trim())
  })
  command.on('close', () => {
    closed = true
    closeListener?.()
  })
  const child = await command.spawn()
  return {
    pid: child.pid,
    onStdout: (listener) => {
      stdoutListener = listener
      for (const line of bufferedLines.splice(0)) listener(line)
    },
    onClose: (listener) => {
      closeListener = listener
      if (closed) listener()
    },
    kill: () => child.kill(),
  }
}

const delay = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms))

// One controller per webview, outside React's StrictMode mount/unmount cycle.
// Serialize start/stop so a close request cannot race an in-progress launch.
export class SupervisorController {
  state: SupervisorState = { phase: 'stopped' }
  private listeners = new Set<() => void>()
  private queue = Promise.resolve()
  private child?: SupervisorProcess
  private api?: SupervisorApiClient
  private exited: Promise<void> = Promise.resolve()
  private readonly spawn: () => Promise<SupervisorProcess>
  private readonly fetcher?: Fetcher

  constructor(options: SupervisorControllerOptions = {}) {
    this.spawn = options.spawn ?? spawnSidecar
    this.fetcher = options.fetcher
  }

  subscribe = (listener: () => void) => {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  snapshot = () => this.state
  client = () => this.api

  private update(patch: Partial<SupervisorState>) {
    this.state = { ...this.state, ...patch }
    for (const listener of this.listeners) listener()
  }

  private enqueue(action: () => Promise<void>) {
    const result = this.queue.then(action)
    this.queue = result.catch(() => {})
    return result
  }

  start = () => this.enqueue(() => this.launch())
  stop = () => this.enqueue(() => this.shutdown())

  private async launch() {
    if (this.child && this.state.phase === 'connected') return
    if (this.child) await this.shutdown()
    this.update({ phase: 'starting', error: undefined, pid: undefined, port: undefined })

    let readyResolve!: (value: ReturnType<typeof parseReady>) => void
    let readyReject!: (reason: Error) => void
    const ready = new Promise<ReturnType<typeof parseReady>>((resolve, reject) => {
      readyResolve = resolve
      readyReject = reject
    })
    void ready.catch(() => {})
    let exitResolve!: () => void
    this.exited = new Promise<void>((resolve) => {
      exitResolve = resolve
    })
    const timeout = setTimeout(() => readyReject(new Error('READY timed out (30 seconds)')), 30000)

    try {
      this.child = await this.spawn()
      const child = this.child
      child.onStdout((line) => {
        try {
          readyResolve(parseReady(line))
        } catch {
          readyReject(new Error('Supervisor sent an invalid READY line'))
        }
      })
      child.onClose(() => {
        exitResolve()
        readyReject(new Error('Supervisor exited before READY'))
        this.child = undefined
        this.api = undefined
        if (this.state.phase !== 'stopping') {
          this.update({
            phase: this.state.phase === 'connected' ? 'failed' : 'stopped',
            error: this.state.phase === 'connected' ? 'Supervisor process exited' : undefined,
            pid: undefined,
          })
        }
      })
      this.update({ pid: child.pid })

      const info = await ready
      this.update({ phase: 'connecting', port: info.port })
      this.api = new SupervisorApiClient(info.port, info.token, this.fetcher)
      await this.api.listSessions()
      this.update({ phase: 'connected' })
    } catch (error) {
      if (this.child) {
        const child = this.child
        await child.kill()
        await Promise.race([this.exited, delay(1500)])
        this.child = undefined
      }
      this.api = undefined
      const message =
        error instanceof Error && error.name === 'SupervisorApiError'
          ? `Supervisor API request failed: ${error.message}`
          : `Supervisor failed to start: ${String(error)}`
      this.update({ phase: 'failed', error: message, pid: undefined, port: undefined })
    } finally {
      clearTimeout(timeout)
    }
  }

  async listSessions() {
    if (!this.api) throw new Error('Supervisor is not connected')
    try {
      return await this.api.listSessions()
    } catch (error) {
      this.update({ phase: 'failed', error: `Supervisor API request failed: ${String(error)}` })
      throw error
    }
  }

  private async shutdown() {
    if (!this.child) {
      this.api = undefined
      this.update({ phase: 'stopped', pid: undefined, port: undefined, error: undefined })
      return
    }
    this.update({ phase: 'stopping' })
    const child = this.child
    await child.kill()
    await Promise.race([this.exited, delay(1500)])
    if (this.child === child) this.child = undefined
    this.api = undefined
    this.update({ phase: 'stopped', pid: undefined, port: undefined, error: undefined })
  }
}

export const supervisor = new SupervisorController()
