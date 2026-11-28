export const eventTypes = {
  exec: 'Exec',
  file_read: 'File read',
  file_write: 'File write',
  host: 'Host',
  network: 'Network',
  syscall: 'Syscall',
  model: 'Model',
  mcp: 'MCP call',
  other: 'Session',
} as const

export type EventType = keyof typeof eventTypes

export interface AuditRecord {
  seq: number
  ts: string
  event: Record<string, unknown>
  prev_hash: string
  hash: string
  category: EventType
}

export interface AuditCounters {
  allowed: number
  denied: number
  by_type: Partial<Record<EventType, number>>
}

export interface EventPage {
  task_context?: { summary: string; timestamp: string; request_id: string } | null
  events: AuditRecord[]
  latest_seq: number
  has_older: boolean
  has_more: boolean
  live: boolean
  counters: AuditCounters
}

export interface EventQuery {
  afterSeq?: number
  beforeSeq?: number
  waitMs?: number
}

export interface EventDetails {
  diff?: string | null
  record: AuditRecord
  parsed_command: {
    commands?: { argv: string[]; background: boolean; depth: number }[]
    flags?: string[]
    reason?: string
  } | null
}
