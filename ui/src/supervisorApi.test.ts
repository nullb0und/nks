import { describe, expect, it, vi } from 'vitest'
import { parseReady, SupervisorApiClient } from './supervisorApi'

const token = 'a'.repeat(43)

describe('supervisor READY trust boundary', () => {
  it('accepts a valid loopback port and URL-safe token', () => {
    expect(parseReady(`READY {"port":51234,"token":"${token}"}`)).toEqual({
      port: 51234,
      token,
    })
  })

  it.each([
    'log: starting',
    'READY null',
    'READY {}',
    'READY {',
    `READY {"port":0,"token":"${token}"}`,
    `READY {"port":65536,"token":"${token}"}`,
    `READY {"port":"51234","token":"${token}"}`,
    'READY {"port":51234,"token":"short"}',
  ])('rejects invalid startup output: %s', (line) => {
    expect(() => parseReady(line)).toThrow()
  })
})

describe('supervisor HTTP client', () => {
  it('sends the control token only as a Bearer authorization header', async () => {
    const fetcher = vi.fn<typeof fetch>(
      async () =>
        new Response('[]', { status: 200, headers: { 'content-type': 'application/json' } }),
    )
    const client = new SupervisorApiClient(51234, token, fetcher)

    await expect(client.listSessions()).resolves.toEqual([])

    const [url, init] = fetcher.mock.calls[0]
    expect(url).toBe('http://127.0.0.1:51234/sessions')
    expect(new Headers(init?.headers).get('Authorization')).toBe(`Bearer ${token}`)
    expect(String(url)).not.toContain(token)
  })

  it('checks the unauthenticated health endpoint without sending the token', async () => {
    const fetcher = vi.fn<typeof fetch>(async () => new Response(null, { status: 204 }))
    const client = new SupervisorApiClient(4000, token, fetcher)

    await client.health()

    const [url, init] = fetcher.mock.calls[0]
    expect(url).toBe('http://127.0.0.1:4000/health')
    expect(new Headers(init?.headers).has('Authorization')).toBe(false)
  })

  it('turns HTTP failures into errors with their status code', async () => {
    const client = new SupervisorApiClient(
      4000,
      token,
      async () => new Response(null, { status: 401 }),
    )

    await expect(client.listSessions()).rejects.toMatchObject({
      name: 'SupervisorApiError',
      status: 401,
    })
  })

  it('reports connection failures with status zero', async () => {
    const client = new SupervisorApiClient(4000, token, async () => {
      throw new TypeError('network down')
    })

    await expect(client.listSessions()).rejects.toMatchObject({
      name: 'SupervisorApiError',
      status: 0,
    })
  })
})
