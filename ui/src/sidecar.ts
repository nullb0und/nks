import { Command, type Child } from '@tauri-apps/plugin-shell'

export interface Ready {
  port: number
  token: string
}

export function parseReady(line: string): Ready {
  if (!line.startsWith('READY ')) throw new Error('Invalid READY prefix')
  const value = JSON.parse(line.slice(6)) as Partial<Ready>
  if (
    !Number.isInteger(value.port) ||
    value.port! < 1 ||
    value.port! > 65535 ||
    typeof value.token !== 'string' ||
    !/^[A-Za-z0-9_-]{43}$/.test(value.token)
  ) {
    throw new Error('Invalid READY payload')
  }
  return value as Ready
}

export interface SidecarState {
  phase: 'stopped' | 'starting' | 'connecting' | 'connected' | 'stopping' | 'failed'
  pid?: number
  port?: number
  readyMs?: number
  rttMs?: number
  heartbeats: boolean
  pongs: number
  error?: string
}

const delay = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms))

// One controller per webview, outside React's StrictMode mount/unmount cycle.
// Serialize start/stop, so rapid clicks cannot race a pending spawn.
export class SidecarController {
  state: SidecarState = { phase: 'stopped', heartbeats: false, pongs: 0 }
  private listeners = new Set<() => void>()
  private queue = Promise.resolve()
  private child?: Child
  private socket?: WebSocket
  private token?: string
  private heartbeat?: ReturnType<typeof setInterval>
  private pingTimes = new Map<string, number>()
  private exited: Promise<void> = Promise.resolve()

  subscribe = (listener: () => void) => {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  snapshot = () => this.state

  private update(patch: Partial<SidecarState>) {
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

  private clearConnection() {
    clearInterval(this.heartbeat)
    this.heartbeat = undefined
    this.socket?.close()
    this.socket = undefined
    this.token = undefined
    this.pingTimes.clear()
  }

  private async launch() {
    if (this.child && this.state.phase === 'connected') return
    if (this.child) await this.shutdown()
    this.update({
      phase: 'starting',
      error: undefined,
      pid: undefined,
      port: undefined,
      readyMs: undefined,
      rttMs: undefined,
      pongs: 0,
      heartbeats: false,
    })
    const started = performance.now()
    const command = Command.sidecar('binaries/supervisor', [], { processGroup: true })
    let readyResolve!: (value: Ready) => void
    let readyReject!: (reason: Error) => void
    const ready = new Promise<Ready>((resolve, reject) => {
      readyResolve = resolve
      readyReject = reject
    })
    // Attach a rejection handler immediately, even if spawn has not returned yet.
    void ready.catch(() => {})
    let exitResolve!: () => void
    this.exited = new Promise<void>((resolve) => {
      exitResolve = resolve
    })
    const timeout = setTimeout(() => readyReject(new Error('READY timed out (30 seconds)')), 30000)
    command.stdout.on('data', (line) => {
      try {
        readyResolve(parseReady(line.trim()))
      } catch {
        readyReject(new Error('Supervisor sent an invalid READY line'))
      }
    })
    command.on('error', () => readyReject(new Error('Supervisor process error')))
    command.on('close', () => {
      exitResolve()
      readyReject(new Error('Supervisor exited before READY'))
      this.child = undefined
      this.clearConnection()
      if (this.state.phase !== 'stopping') {
        this.update({ phase: 'stopped', heartbeats: false, pid: undefined })
      }
    })
    try {
      this.child = await command.spawn()
      this.update({ pid: this.child.pid })
      const info = await ready
      clearTimeout(timeout)
      this.update({ phase: 'connecting', port: info.port, readyMs: performance.now() - started })
      this.token = info.token
      await this.connect(info)
      this.update({ phase: 'connected', heartbeats: true })
      this.send({ type: 'heartbeat' })
      this.heartbeat = setInterval(() => this.send({ type: 'heartbeat' }), 2000)
      this.ping()
    } catch (error) {
      this.clearConnection()
      if (this.child) {
        await this.child.kill()
        await Promise.race([this.exited, delay(1500)])
        this.child = undefined
      }
      this.update({ phase: 'failed', heartbeats: false, error: String(error), pid: undefined })
    } finally {
      clearTimeout(timeout)
    }
  }

  private connect(info: Ready) {
    return new Promise<void>((resolve, reject) => {
      const socket = new WebSocket(`ws://127.0.0.1:${info.port}/ws`)
      this.socket = socket
      const timeout = setTimeout(() => {
        reject(new Error('WebSocket authentication timed out'))
      }, 3000)
      socket.onopen = () => this.send({ type: 'auth' })
      socket.onmessage = (event) => {
        try {
          const message = JSON.parse(String(event.data))
          if (message.type === 'authenticated') {
            clearTimeout(timeout)
            resolve()
          } else if (message.type === 'pong' && this.pingTimes.has(message.id)) {
            const sent = this.pingTimes.get(message.id)!
            this.pingTimes.delete(message.id)
            this.update({ rttMs: performance.now() - sent, pongs: this.state.pongs + 1 })
          }
        } catch {
          reject(new Error('Invalid WebSocket message'))
        }
      }
      socket.onerror = () => {
        clearTimeout(timeout)
        reject(new Error('WebSocket connection failed'))
      }
      socket.onclose = () => {
        clearTimeout(timeout)
        reject(new Error('WebSocket closed'))
        clearInterval(this.heartbeat)
        if (this.state.phase === 'connected') {
          this.update({ phase: 'failed', heartbeats: false, error: 'WebSocket disconnected' })
        }
      }
    })
  }

  private send(message: Record<string, unknown>) {
    if (this.socket?.readyState === WebSocket.OPEN) {
      this.socket.send(JSON.stringify({ ...message, token: this.token }))
    }
  }

  ping = () => {
    if (this.state.phase !== 'connected' || this.socket?.readyState !== WebSocket.OPEN) return
    // Bound outstanding pings if the server stops responding.
    if (this.pingTimes.size >= 10) this.pingTimes.clear()
    const id = crypto.randomUUID()
    this.pingTimes.set(id, performance.now())
    this.send({ type: 'ping', id })
  }

  pauseHeartbeats = () => {
    clearInterval(this.heartbeat)
    this.update({ heartbeats: false })
  }

  private async shutdown() {
    this.update({ phase: 'stopping', heartbeats: false })
    clearInterval(this.heartbeat)
    this.send({ type: 'shutdown' })
    await Promise.race([this.exited, delay(1500)])
    if (this.child) {
      await this.child.kill()
      await Promise.race([this.exited, delay(1500)])
      this.child = undefined
    }
    this.clearConnection()
    this.update({ phase: 'stopped', pid: undefined })
  }
}

export const sidecar = new SidecarController()
