import { eventTypes, type AuditRecord, type EventPage } from './types'
import { clientLabel } from '../uiState'

export const MAX_RECENT = 50_000
export const STORAGE_KEY = 'saw.live-feed.filters'

export const defaultFilters = { type: '', verdict: '', source: '', search: '', from: '', to: '' }
export type Filters = typeof defaultFilters

export function readFilters(): Filters {
  try {
    const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? '{}')
    return Object.fromEntries(
      Object.keys(defaultFilters).map((key) => [
        key,
        typeof stored?.[key] === 'string' ? stored[key] : '',
      ]),
    ) as Filters
  } catch {
    return { ...defaultFilters }
  }
}

function string(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

export function object(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

function targetFor(event: Record<string, unknown>): string {
  const summary = object(event.task_context).summary
  if (event.tool === 'begin_task' && typeof summary === 'string') return summary
  const { command, path, destination, host, port, syscall, model_alias, tool } = {
    ...object(event.arguments),
    ...event,
    ...object(event.payload),
  }
  if (typeof host === 'string') {
    if (typeof port !== 'number') return host
    return `${host.includes(':') && !host.startsWith('[') ? `[${host}]` : host}:${port}`
  }
  return (
    [command, path, destination, syscall, model_alias, tool].map(string).find(Boolean) ||
    string(event.type)
  )
}

export function describeRow(record: AuditRecord) {
  const event = record.event
  const decision = event.allow
  const rules = Array.isArray(event.rule_ids)
    ? event.rule_ids.filter((x) => typeof x === 'string')
    : []
  const rule = rules.join(', ') || string(event.rule_id)
  const target = targetFor(event)
  const source = string(event.source)
  const verdict = decision === true ? 'allowed' : decision === false ? 'denied' : ''
  const type = eventTypes[record.category] ?? eventTypes.other
  const identity = event.client ?? object(event.payload).client ?? event.mcp_client
  const client =
    typeof identity === 'string'
      ? clientLabel(identity, event.client_version)
      : clientLabel(object(identity).name, object(identity).version)
  return {
    ...record,
    time: Date.parse(record.ts),
    type,
    target,
    verdict,
    rule,
    source,
    client,
    latency: typeof event.latency_ms === 'number' ? event.latency_ms : undefined,
    search: [type, target, verdict, rule, source, client, event.type, event.tool, event.request_id]
      .map(string)
      .join('\n')
      .toLocaleLowerCase(),
  }
}

export type FeedRow = ReturnType<typeof describeRow>

export function filterRows(rows: FeedRow[], filters: Filters): FeedRow[] {
  const { type, verdict, source } = filters
  const search = filters.search.trim().toLocaleLowerCase()
  const from = filters.from ? Date.parse(filters.from) : Number.NEGATIVE_INFINITY
  const to = filters.to ? Date.parse(filters.to) : Number.POSITIVE_INFINITY
  if (!type && !verdict && !source && !search && !filters.from && !filters.to) return rows
  return rows.filter(
    (row) =>
      (!type || row.category === type) &&
      (!verdict || row.verdict === verdict) &&
      (!source || row.source === source) &&
      (!search || row.search.includes(search)) &&
      row.time >= from &&
      row.time <= to,
  )
}

export function contiguousPage(page: EventPage, after?: number): AuditRecord[] {
  const rows = after === undefined ? page.events : page.events.filter((row) => row.seq > after)
  const start = after === undefined ? (rows[0]?.seq ?? 0) : after + 1
  const end = start + rows.length - 1
  if (
    !rows.every((row, index) => row.seq === start + index) ||
    end > page.latest_seq ||
    (!page.has_more && end < page.latest_seq) ||
    (page.has_more && (!rows.length || end >= page.latest_seq))
  ) {
    throw new Error('Audit sequence gap')
  }
  return rows
}

export function recentRows(previous: FeedRow[], incoming: FeedRow[]): FeedRow[] {
  const keep = Math.max(0, MAX_RECENT - incoming.length)
  return [...previous.slice(Math.max(0, previous.length - keep)), ...incoming].slice(-MAX_RECENT)
}
