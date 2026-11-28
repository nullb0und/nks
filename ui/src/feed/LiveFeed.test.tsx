// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { Profiler } from 'react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import type { Session } from '../supervisorApi'
import {
  defaultFilters,
  describeRow,
  filterRows,
  MAX_RECENT,
  recentRows,
  STORAGE_KEY,
} from './feedModel'
import { LiveFeed } from './LiveFeed'
import { FeedTable } from './FeedTable'
import type { AuditRecord, EventDetails, EventPage, EventQuery } from './types'

const session: Session = {
  id: 'audit-session',
  state: 'running',
  created_at: '2026-11-15T12:00:00Z',
  updated_at: '2026-11-15T12:00:00Z',
  runtime_port: null,
}

function event(seq: number, overrides: Partial<AuditRecord> = {}): AuditRecord {
  return {
    seq,
    ts: new Date(Date.parse(session.created_at) + seq * 1000).toISOString(),
    category: 'exec',
    event: {
      type: 'policy.verdict',
      request_type: 'exec.request',
      allow: true,
      source: 'rule',
      rule_ids: ['allow-shell'],
      latency_ms: 1.5,
      payload: { command: `echo ${seq}` },
    },
    prev_hash: '0'.repeat(64),
    hash: '1'.repeat(64),
    ...overrides,
  }
}

function page(events: AuditRecord[], latest = events[events.length - 1]?.seq ?? -1): EventPage {
  return {
    events,
    latest_seq: latest,
    live: false,
    has_older: events.length > 0 && events[0].seq > 0,
    has_more: Boolean(events.length && events[events.length - 1].seq < latest),
    counters: { allowed: latest + 1, denied: 0, by_type: { exec: latest + 1 } },
  }
}

function setup(load: (query: EventQuery) => EventPage | Promise<EventPage>) {
  const api = {
    eventSessions: vi.fn(async () => [session]),
    events: vi.fn(async (_sessionId: string, query: EventQuery = {}) => load(query)),
    eventDetails: vi.fn(async (_sessionId: string, seq: number): Promise<EventDetails> => ({
      record: event(seq),
      parsed_command: {
        commands: [{ argv: ['echo', '1'], background: false, depth: 0 }],
        flags: [],
      },
    })),
  }
  return { api, ...render(<LiveFeed api={api} />) }
}

it('shows the active task and the client of an MCP call', async () => {
  const audit = event(0, {
    category: 'mcp',
    event: {
      type: 'mcp.call',
      tool: 'begin_task',
      client: { name: 'claude-desktop', version: '1.2.3' },
      task_summary: 'Review the README',
    },
  })
  const api = {
    events: vi.fn(async () => page([audit])),
    eventSessions: vi.fn(),
    eventDetails: vi.fn(),
  }
  render(<LiveFeed api={api} activeSessionId={session.id} taskSummary="Review the README" />)
  expect(screen.getByText('Review the README')).toBeTruthy()
  expect(screen.getByRole('columnheader', { name: 'Client' })).toBeTruthy()
  const row = await screen.findByRole('row', { name: /begin_task/ })
  expect(within(row).getByText('Claude Desktop 1.2.3')).toBeTruthy()
  expect(api.events).toHaveBeenCalledWith(session.id, {}, expect.any(AbortSignal))
  expect(api.eventSessions).not.toHaveBeenCalled()
})

beforeEach(() => {
  // Keep browser persistence tests independent of Node's global Web Storage API.
  const values = new Map<string, string>()
  const storage: Storage = {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => {
      values.set(key, String(value))
    },
    removeItem: (key) => {
      values.delete(key)
    },
    clear: () => values.clear(),
    key: (index) => [...values.keys()][index] ?? null,
    get length() {
      return values.size
    },
  }
  vi.stubGlobal('localStorage', storage)
  vi.spyOn(Element.prototype, 'clientHeight', 'get').mockReturnValue(420)
  vi.spyOn(Element.prototype, 'clientWidth', 'get').mockReturnValue(680)
  vi.spyOn(Element.prototype, 'scrollHeight', 'get').mockImplementation(function (this: Element) {
    const body = this.querySelector('tbody')
    return body ? 32 + Number.parseInt(body.style.height, 10) : 420
  })
  Object.defineProperties(HTMLElement.prototype, {
    scrollTo: {
      configurable: true,
      value(this: HTMLElement, options: ScrollToOptions) {
        this.scrollTop = Math.max(
          0,
          Math.min(options.top ?? 0, this.scrollHeight - this.clientHeight),
        )
        requestAnimationFrame(() => this.dispatchEvent(new Event('scroll')))
      },
    },
  })
  Object.defineProperties(HTMLDialogElement.prototype, {
    showModal: {
      configurable: true,
      value(this: HTMLDialogElement) {
        this.open = true
      },
    },
    close: {
      configurable: true,
      value(this: HTMLDialogElement) {
        this.open = false
      },
    },
  })
})

it('renders the latest task summary as plain text while retaining task history', async () => {
  const markup = '<img src=x onerror=alert(1)> **task** [link](https://example.com)'
  const context = { summary: markup, timestamp: session.created_at, request_id: 'task-request' }
  const task = event(0, {
    category: 'mcp',
    event: {
      type: 'mcp.completed',
      tool: 'begin_task',
      task_context: context,
      client: 'claude-desktop',
      client_version: '1.2.3',
    },
  })
  const { container } = setup(() => ({ ...page([task]), task_context: context }))
  const header = await screen.findByLabelText('Current task')
  expect(header.textContent).toBe(markup)
  expect(header.querySelector('img, a, strong')).toBeNull()
  expect(container.querySelector('img')).toBeNull()
  expect(await screen.findByRole('cell', { name: markup })).toBeTruthy()
  expect(screen.getByRole('cell', { name: 'Claude Desktop 1.2.3' })).toBeTruthy()
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

it('backfills from the last accepted sequence after disconnect and a discontinuous response', async () => {
  let attempts = 0
  const { api } = setup((query) => {
    if (query.afterSeq === undefined) return { ...page([event(0), event(1)]), live: true }
    if (++attempts === 1) throw new Error('connection lost')
    if (attempts === 2) return page([event(3)])
    return page([event(2), event(3)])
  })
  expect(await screen.findByText('Reconnecting to audit log…')).toBeTruthy()
  expect(await screen.findByRole('button', { name: 'Event 3, echo 3' })).toBeTruthy()
  expect(screen.getByRole('button', { name: 'Event 2, echo 2' })).toBeTruthy()
  expect(api.events.mock.calls.map(([, query]) => query?.afterSeq)).toEqual([undefined, 1, 1, 1])
})

it('renders a bounded row window during a 10,000-event replay and follows an incoming row', async () => {
  let addLatest: (value: EventPage) => void = () => {}
  const last = new Promise<EventPage>((resolve) => {
    addLatest = resolve
  })
  const { container } = setup(({ afterSeq }) => {
    const start = (afterSeq ?? -1) + 1
    if (start >= 10_000) return last
    return {
      ...page(
        Array.from({ length: 500 }, (_, i) => event(start + i)),
        9999,
      ),
      live: true,
    }
  })
  const table = await screen.findByRole('table')
  await waitFor(() => expect(table.getAttribute('aria-rowcount')).toBe('10001'))
  await waitFor(() =>
    expect(container.querySelector('[aria-label="Event 9999, echo 9999"]')).toBeTruthy(),
  )
  expect(within(table).getAllByRole('row').length).toBeLessThan(40)
  const start = performance.now()
  addLatest(page([event(10_000)]))
  await waitFor(() =>
    expect(container.querySelector('[aria-label="Event 10000, echo 10000"]')).toBeTruthy(),
  )
  expect(performance.now() - start).toBeLessThan(200)
  expect(within(table).getAllByRole('row').length).toBeLessThan(40)
})

it('continues receiving while scrolling back and jumps to the latest event', async () => {
  let addLatest: (value: EventPage) => void = () => {}
  const incoming = new Promise<EventPage>((resolve) => {
    addLatest = resolve
  })
  setup(({ afterSeq }) =>
    afterSeq === undefined
      ? { ...page(Array.from({ length: 16 }, (_, index) => event(index))), live: true }
      : incoming,
  )
  await screen.findByRole('button', { name: 'Event 15, echo 15' })
  const viewport = screen.getByRole('region', { name: 'Audit events' })
  fireEvent.wheel(viewport, { deltaY: -80 })
  viewport.scrollTop -= 80
  fireEvent.scroll(viewport)
  expect(screen.getByRole('button', { name: 'Jump to latest' })).toBeTruthy()
  addLatest(page([event(16)]))
  fireEvent.click(await screen.findByRole('button', { name: '1 new event' }))
  expect(screen.queryByRole('button', { name: 'Jump to latest' })).toBeNull()
})

it('opens past pages and returns to the recent window', async () => {
  const { api } = setup(({ beforeSeq }) =>
    beforeSeq === 2
      ? { ...page([event(0), event(1)], 3), has_more: false }
      : page([event(2), event(3)]),
  )
  fireEvent.click(await screen.findByRole('button', { name: 'Earlier events' }))
  expect(await screen.findByRole('button', { name: 'Event 1, echo 1' })).toBeTruthy()
  expect(api.events.mock.calls[1][1]).toEqual({ beforeSeq: 2 })
  fireEvent.click(screen.getByRole('button', { name: 'Jump to latest' }))
  expect(await screen.findByRole('button', { name: 'Event 3, echo 3' })).toBeTruthy()
})

it('intersects filters and caps the recent row window', () => {
  const network = event(2, {
    category: 'network',
    event: {
      type: 'policy.verdict',
      allow: false,
      source: 'default',
      payload: { host: 'EXAMPLE.TEST', port: 443 },
    },
  })
  const candidates = [event(0), event(1), network, { ...network, seq: 3, ts: event(3).ts }].map(
    describeRow,
  )
  const filters = {
    ...defaultFilters,
    type: 'network',
    verdict: 'denied',
    source: 'default',
    search: 'example.test:443',
    from: event(1).ts,
    to: event(2).ts,
  }
  expect(filterRows(candidates, filters).map((row) => row.seq)).toEqual([2])
  const kept = recentRows(
    Array.from({ length: MAX_RECENT }, () => candidates[0]),
    [candidates[1]],
  )
  expect(kept).toHaveLength(MAX_RECENT)
  expect(kept[kept.length - 1].seq).toBe(1)
})

it('persists filters locally and keeps counters for the whole selected session', async () => {
  localStorage.setItem(STORAGE_KEY, JSON.stringify({ search: 'echo 1' }))
  setup(() => page([event(0), event(1)]))
  const search = screen.getByRole<HTMLInputElement>('searchbox', { name: 'Search events' })
  expect(search.value).toBe('echo 1')
  expect(await screen.findByRole('button', { name: 'Event 1, echo 1' })).toBeTruthy()
  expect(screen.queryByRole('button', { name: 'Event 0, echo 0' })).toBeNull()
  fireEvent.change(search, { target: { value: 'missing' } })
  expect(await screen.findByText('No events match this view.')).toBeTruthy()
  expect(localStorage.getItem(STORAGE_KEY)).toContain('missing')
  expect(screen.getByLabelText('Session totals').textContent).toContain('Allowed2')
})

it('opens an accessible drawer and treats diff content as inert text', async () => {
  const diff = '+<img src=x onerror="window.injected=true">\n+<script>window.injected=true</script>'
  const write = event(0, {
    category: 'file_write',
    event: {
      type: 'policy.verdict',
      request_type: 'file.submit',
      allow: true,
      payload: { path: '/workspace/report', change_id: 'test-change' },
    },
  })
  const { api } = setup(() => page([write]))
  api.eventDetails.mockResolvedValueOnce({ record: write, parsed_command: null, diff })
  const button = await screen.findByRole('button', { name: 'Event 0, /workspace/report' })
  fireEvent.click(button)
  const drawer = screen.getByRole('dialog', { name: 'Event details' })
  expect((await within(drawer).findByLabelText('File diff')).textContent).toBe(diff)
  expect(api.eventDetails).toHaveBeenCalledWith(session.id, 0, expect.any(AbortSignal))
  expect(drawer.querySelector('script,img,[onerror]')).toBeNull()
  expect(within(drawer).getByRole<HTMLButtonElement>('button', { name: 'Override' }).disabled).toBe(
    true,
  )
  fireEvent.click(within(drawer).getByRole('button', { name: 'Close' }))
  expect(screen.queryByRole('dialog')).toBeNull()
})

it('shows parsed commands and recorded network measurements', async () => {
  const network = event(1, {
    category: 'network',
    event: {
      type: 'net.connect',
      payload: { host: '::1', port: 443, bytes_sent: 8, bytes_received: 40, duration_ms: 12 },
    },
  })
  const { api } = setup(() => page([event(0), network]))
  fireEvent.click(await screen.findByRole('button', { name: 'Event 0, echo 0' }))
  await screen.findByText('Flags None')
  expect(api.eventDetails).toHaveBeenCalledWith(session.id, 0, expect.any(AbortSignal))
  fireEvent.click(screen.getByRole('button', { name: 'Close' }))
  fireEvent.click(screen.getByRole('button', { name: 'Event 1, [::1]:443' }))
  expect(screen.getByText('8 B')).toBeTruthy()
  expect(screen.getByText('40 B')).toBeTruthy()
  expect(screen.getByText('12 ms')).toBeTruthy()
})

it('settles after the virtual window updates and opens an archived pwd row', async () => {
  const pwd = event(0, {
    event: { type: 'policy.verdict', allow: false, payload: { command: 'pwd' } },
  })
  const commits = vi.fn()
  const open = vi.fn()
  const view = (rows: AuditRecord[]) => (
    <Profiler id="feed-table" onRender={commits}>
      <FeedTable
        rows={rows.map(describeRow)}
        following
        pause={vi.fn()}
        follow={vi.fn()}
        open={open}
      />
    </Profiler>
  )
  const { rerender } = render(view([]))
  await act(async () => {})
  rerender(view([pwd]))
  await act(async () => {
    await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()))
  })
  fireEvent.click(screen.getByRole('button', { name: 'Event 0, pwd' }))
  expect(open).toHaveBeenCalledWith(expect.objectContaining({ seq: 0, target: 'pwd' }))
  expect(commits.mock.calls.length).toBeLessThan(10)
})
