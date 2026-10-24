export interface Ready {
  port: number
  token: string
}

export type SessionState = 'created' | 'running' | 'paused' | 'stopped'

export interface Session {
  id: string
  state: SessionState
  created_at: string
  updated_at: string
  runtime_port: number | null
}

export class SupervisorApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message)
    this.name = 'SupervisorApiError'
  }
}

export function parseReady(line: string): Ready {
  if (!line.startsWith('READY ')) throw new Error('Invalid READY prefix')

  let value: unknown
  try {
    value = JSON.parse(line.slice(6))
  } catch {
    throw new Error('Invalid READY JSON')
  }
  if (!value || typeof value !== 'object') throw new Error('Invalid READY payload')

  const ready = value as Partial<Ready>
  if (
    !Number.isInteger(ready.port) ||
    ready.port! < 1 ||
    ready.port! > 65535 ||
    typeof ready.token !== 'string' ||
    !/^[A-Za-z0-9_-]{43}$/.test(ready.token)
  ) {
    throw new Error('Invalid READY payload')
  }
  return ready as Ready
}

export type Fetcher = typeof fetch

export class SupervisorApiClient {
  private readonly baseUrl: string

  constructor(
    port: number,
    private readonly token: string,
    private readonly fetcher: Fetcher = fetch,
  ) {
    this.baseUrl = `http://127.0.0.1:${port}`
  }

  async health(): Promise<void> {
    await this.request('/health', { auth: false })
  }

  listSessions(): Promise<Session[]> {
    return this.request<Session[]>('/sessions')
  }

  private async request<T = void>(path: string, options: { auth?: boolean } = {}): Promise<T> {
    const headers = new Headers()
    if (options.auth !== false) headers.set('Authorization', `Bearer ${this.token}`)

    let response: Response
    try {
      response = await this.fetcher(`${this.baseUrl}${path}`, {
        method: 'GET',
        headers,
      })
    } catch {
      throw new SupervisorApiError('Could not reach the supervisor', 0)
    }
    if (!response.ok) {
      throw new SupervisorApiError(
        `Supervisor request failed (${response.status})`,
        response.status,
      )
    }
    if (response.status === 204 || response.headers.get('content-length') === '0') {
      return undefined as T
    }
    try {
      return (await response.json()) as T
    } catch {
      throw new SupervisorApiError('Supervisor returned an invalid response', response.status)
    }
  }
}
