import { describe, expect, it } from 'vitest'
import { SupervisorController, type SupervisorProcess } from './sidecar'
import { connectionLabel } from './uiState'

const token = 'b'.repeat(43)

class FakeProcess implements SupervisorProcess {
  pid = 4321
  private stdout?: (line: string) => void
  private close?: () => void
  killed = false

  onStdout(listener: (line: string) => void) {
    this.stdout = listener
  }

  onClose(listener: () => void) {
    this.close = listener
  }

  ready(line = `READY {"port":53001,"token":"${token}"}`) {
    this.stdout?.(line)
  }

  async kill() {
    this.killed = true
    this.close?.()
  }
}

describe('supervisor connection UI state', () => {
  it.each([
    ['connected', 'Connected'],
    ['failed', 'Connection failed'],
    ['starting', 'Connecting'],
    ['connecting', 'Connecting'],
    ['stopping', 'Stopping'],
    ['stopped', 'Disconnected'],
  ])('labels %s as %s', (phase, label) => {
    expect(connectionLabel(phase)).toBe(label)
  })

  it('moves through start, connect, and stop while notifying subscribers', async () => {
    const process = new FakeProcess()
    const fetcher: typeof fetch = async () =>
      new Response('[]', { status: 200, headers: { 'content-type': 'application/json' } })
    const controller = new SupervisorController({
      spawn: async () => process,
      fetcher,
    })
    const phases: string[] = []
    controller.subscribe(() => phases.push(controller.snapshot().phase))

    const starting = controller.start()
    await Promise.resolve()
    await Promise.resolve()
    expect(controller.snapshot()).toMatchObject({ phase: 'starting', pid: 4321 })
    process.ready()
    await starting

    expect(controller.snapshot()).toMatchObject({ phase: 'connected', pid: 4321, port: 53001 })
    await controller.stop()

    expect(process.killed).toBe(true)
    expect(controller.snapshot()).toEqual({
      phase: 'stopped',
      pid: undefined,
      port: undefined,
      error: undefined,
    })
    expect(phases).toContain('connecting')
    expect(phases).toContain('connected')
    expect(phases).toContain('stopping')
  })

  it('shows a failed state and kills the sidecar when the API rejects auth', async () => {
    const process = new FakeProcess()
    const controller = new SupervisorController({
      spawn: async () => process,
      fetcher: async () => new Response(null, { status: 401 }),
    })
    const starting = controller.start()
    await Promise.resolve()
    await Promise.resolve()
    process.ready()
    await starting

    expect(process.killed).toBe(true)
    expect(controller.snapshot()).toMatchObject({
      phase: 'failed',
      error: expect.stringContaining(
        'Supervisor API request failed: Supervisor request failed (401)',
      ),
    })
  })

  it('distinguishes a sidecar start failure from an API request failure', async () => {
    const controller = new SupervisorController({
      spawn: async () => {
        throw new Error('sidecar executable not found')
      },
    })

    await controller.start()

    expect(controller.snapshot()).toMatchObject({
      phase: 'failed',
      error: 'Supervisor failed to start: Error: sidecar executable not found',
    })
  })

  it('includes the underlying API transport reason in the displayed error', async () => {
    const process = new FakeProcess()
    const controller = new SupervisorController({
      spawn: async () => process,
      fetcher: async () => {
        throw new TypeError('connection refused')
      },
    })
    const starting = controller.start()
    await Promise.resolve()
    await Promise.resolve()
    process.ready()
    await starting

    expect(controller.snapshot()).toMatchObject({
      phase: 'failed',
      error: expect.stringContaining(
        'Supervisor API request failed: Could not reach the supervisor: TypeError: connection refused',
      ),
    })
  })
})
