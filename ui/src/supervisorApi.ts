import { fetch as tauriFetch } from '@tauri-apps/plugin-http'
import type { EventDetails, EventPage, EventQuery } from './feed/types'
import type { SessionOptions } from './desktop'
import type { SessionLaunch } from './SessionSettings'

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
  runtime_port?: number | null
  project_root?: string | null
}

export interface ReportSummary {
  task_summaries: string[]
  actions: { at: string; tool: string; decision: string; command?: string }[]
  file_changes: { path: string; lines_added: number; lines_removed: number }[]
  network_hosts: string[]
  totals: {
    actions: number
    allowed: number
    declined: number
    files_changed: number
    network_hosts: number
  }
  by_tool: Record<string, number>
  truncated: boolean
}

export interface ClaudeClient {
  name: 'claude-desktop' | 'claude-code' | 'other'
  version: string
}

export interface McpStatus {
  client: ClaudeClient | null
  last_call: { client: ClaudeClient; at: string } | null
  last_session_info?: { request_id: string; client: ClaudeClient } | null
  no_session_call_at: string | null
  session: Session | null
  task_summary: string | null
}

export type ChatRow = { id: string; text: string; seq?: number } & (
  | { kind: 'user' | 'agent' }
  | { kind: 'tool'; name: string; status: 'pending' | 'allowed' | 'denied' | 'cancelled' }
)

export interface ChatSnapshot {
  state: SessionState
  connected: boolean
  gateway_configured: boolean
  signed_in: boolean
  error: string | null
  turn: { id: string; cancelling: boolean } | null
  live: ChatRow[]
  rows: Array<ChatRow & { seq: number }>
  more: boolean
}

export class SupervisorApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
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

export type Fetcher = (
  input: RequestInfo | URL,
  init?: RequestInit & { maxRedirections?: number },
) => Promise<Response>

export class SupervisorApiClient {
  private readonly baseUrl: string

  constructor(
    port: number,
    private readonly token: string,
    private readonly fetcher: Fetcher = tauriFetch,
  ) {
    this.baseUrl = `http://127.0.0.1:${port}`
  }

  async health(): Promise<void> {
    await this.request('/health', { auth: false })
  }

  listSessions(): Promise<Session[]> {
    return this.request<Session[]>('/sessions')
  }

  mcpStatus(signal?: AbortSignal): Promise<McpStatus> {
    return this.request('/mcp-status', { signal })
  }

  eventSessions(signal?: AbortSignal): Promise<Session[]> {
    return this.request('/event-sessions', { signal })
  }

  events(sessionId: string, query: EventQuery = {}, signal?: AbortSignal): Promise<EventPage> {
    const params = new URLSearchParams({ limit: '500' })
    if (query.afterSeq !== undefined) params.set('after_seq', String(query.afterSeq))
    if (query.beforeSeq !== undefined) params.set('before_seq', String(query.beforeSeq))
    if (query.waitMs !== undefined) params.set('wait_ms', String(query.waitMs))
    return this.request(`/session/${encodeURIComponent(sessionId)}/events?${params}`, { signal })
  }

  eventDetails(sessionId: string, seq: number, signal?: AbortSignal): Promise<EventDetails> {
    return this.request(`/session/${encodeURIComponent(sessionId)}/events/${seq}`, { signal })
  }

  report(id: string, signal?: AbortSignal): Promise<{ summary: ReportSummary; report: string }> {
    return this.request(`/session/${encodeURIComponent(id)}/report`, { signal })
  }

  reportCode(id: string): Promise<{ code: string; expires_in: number; prompt: string }> {
    return this.request(`/session/${encodeURIComponent(id)}/report-code`, { method: 'POST' })
  }

  saveReport(id: string, text: string): Promise<void> {
    return this.request(`/session/${encodeURIComponent(id)}/report`, {
      method: 'POST',
      body: { text },
    })
  }

  images(): Promise<SessionOptions['images']> {
    return this.request('/images')
  }

  sessionOptions(): Promise<Omit<SessionOptions, 'images'>> {
    return this.request('/session-options')
  }

  createSession(launch: SessionLaunch): Promise<Session> {
    return this.request('/session', { method: 'POST', body: launch })
  }

  sessionAction(id: string, action: 'start' | 'pause' | 'resume' | 'stop'): Promise<Session> {
    return this.request(`/sessions/${encodeURIComponent(id)}/${action}`, { method: 'POST' })
  }

  chat(id: string, page: { after?: number; before?: number }, signal?: AbortSignal) {
    const query = new URLSearchParams()
    if (page.after !== undefined) query.set('after', String(page.after))
    if (page.before !== undefined) query.set('before', String(page.before))
    return this.request<ChatSnapshot>(`/sessions/${encodeURIComponent(id)}/chat?${query}`, {
      signal,
    })
  }

  sendMessage(id: string, content: string): Promise<{ turn_id: string }> {
    return this.request(`/session/${encodeURIComponent(id)}/message`, {
      method: 'POST',
      body: { content },
    })
  }

  cancelMessage(id: string): Promise<void> {
    return this.request(`/session/${encodeURIComponent(id)}/cancel`, { method: 'POST' })
  }

  private async request<T = void>(
    path: string,
    options: { auth?: boolean; method?: 'POST'; body?: object; signal?: AbortSignal } = {},
  ): Promise<T> {
    const headers = new Headers()
    // The HTTP plugin derives Origin from the webview unless unsafe-headers
    // is enabled and Origin is explicitly empty; its Rust side then removes it.
    headers.set('Origin', '')
    if (options.auth !== false) headers.set('Authorization', `Bearer ${this.token}`)
    if (options.body) headers.set('Content-Type', 'application/json')

    let response: Response
    try {
      response = await this.fetcher(`${this.baseUrl}${path}`, {
        method: options.method ?? 'GET',
        ...(options.body ? { body: JSON.stringify(options.body) } : {}),
        ...(options.signal ? { signal: options.signal } : {}),
        headers,
        maxRedirections: 0,
      })
    } catch (error) {
      throw new SupervisorApiError(`Could not reach the supervisor: ${String(error)}`, 0)
    }
    if (!response.ok) {
      let code: string | undefined
      try {
        const value: unknown = (await response.json()).detail?.code
        if (typeof value === 'string' && /^[a-z_]{1,64}$/.test(value)) code = value
      } catch {
        // Status remains available if an older supervisor has no structured error.
      }
      throw new SupervisorApiError(
        `Supervisor request failed (${response.status})`,
        response.status,
        code,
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
