import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { parseReady, SupervisorApiClient, type Fetcher, type Ready } from './supervisorApi'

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
  let pid: number | undefined
  let closeListener: (() => void) | undefined
  const exited = new Set<number>()
  const unlisten = await listen<number>('supervisor-exited', ({ payload }) => {
    if (pid === undefined || payload === pid) {
      exited.add(payload)
      if (pid === payload) {
        unlisten()
        closeListener?.()
      }
    }
  })
  try {
    const info = await invoke<{ pid: number; ready: Ready }>('start_supervisor')
    pid = info.pid
    return {
      pid,
      onStdout: (listener) => listener(`READY ${JSON.stringify(info.ready)}`),
      onClose: (listener) => {
        closeListener = listener
        if (exited.has(info.pid)) {
          unlisten()
          listener()
        }
      },
      kill: () => invoke('stop_supervisor'),
    }
  } catch (error) {
    unlisten()
    throw error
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
      if (this.child !== child) throw new Error('Supervisor exited while connecting')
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
