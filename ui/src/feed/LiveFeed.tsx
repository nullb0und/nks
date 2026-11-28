import { useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import type { Session, SupervisorApiClient } from '../supervisorApi'
import { EventDetails } from './EventDetails'
import { FeedTable } from './FeedTable'
import {
  defaultFilters,
  describeRow,
  filterRows,
  readFilters,
  STORAGE_KEY,
  type FeedRow,
  type Filters,
} from './feedModel'
import { eventTypes, type AuditCounters, type EventType } from './types'
import { useAuditFeed } from './useAuditFeed'
import './feed.css'

type FeedApi = Pick<SupervisorApiClient, 'events' | 'eventSessions' | 'eventDetails'>
type ArchivePage = { rows: FeedRow[]; more: boolean; before: number; closer: number[] }

function Field({
  label,
  value,
  choices,
  change,
}: {
  label: string
  value: string
  choices: [string, string][]
  change: (value: string) => void
}) {
  return (
    <label>
      {label}
      <select value={value} onChange={(event) => change(event.target.value)}>
        <option value="">All</option>
        {choices.map(([key, name]) => (
          <option value={key} key={key}>
            {name}
          </option>
        ))}
      </select>
    </label>
  )
}

function FilterBar({ filters, set }: { filters: Filters; set: (value: Filters) => void }) {
  function update(field: keyof Filters, value: string) {
    set({ ...filters, [field]: value })
  }
  return (
    <section className="feed-filters" aria-label="Event filters">
      <label className="feed-search">
        Search events
        <input
          type="search"
          value={filters.search}
          onChange={(e) => update('search', e.target.value)}
          placeholder="Command, path, client or rule"
          maxLength={256}
        />
      </label>
      <Field
        label="Type"
        value={filters.type}
        choices={Object.entries(eventTypes)}
        change={(value) => update('type', value)}
      />
      <Field
        label="Verdict"
        value={filters.verdict}
        choices={[
          ['allowed', 'Allowed'],
          ['denied', 'Denied'],
        ]}
        change={(value) => update('verdict', value)}
      />
      <Field
        label="Source"
        value={filters.source}
        choices={[
          ['rule', 'Rule'],
          ['default', 'Default'],
          ['override', 'Override'],
        ]}
        change={(value) => update('source', value)}
      />
      <label>
        From
        <input
          type="datetime-local"
          value={filters.from}
          onChange={(e) => update('from', e.target.value)}
        />
      </label>
      <label>
        To
        <input
          type="datetime-local"
          step={1}
          value={filters.to}
          onChange={(e) => update('to', e.target.value)}
        />
      </label>
      <button type="button" onClick={() => set({ ...defaultFilters })}>
        Clear filters
      </button>
    </section>
  )
}

function Counters({ counters }: { counters: AuditCounters }) {
  return (
    <div className="feed-counters">
      <dl aria-label="Session totals">
        <div className="allowed">
          <dt>Allowed</dt>
          <dd>{counters.allowed.toLocaleString()}</dd>
        </div>
        <div className="denied">
          <dt>Denied</dt>
          <dd>{counters.denied.toLocaleString()}</dd>
        </div>
      </dl>
      <details>
        <summary>By type</summary>
        <dl aria-label="Event counts by type">
          {Object.entries(eventTypes).map(([kind, label]) => (
            <div key={kind}>
              <dt>{label}</dt>
              <dd>{(counters.by_type[kind as EventType] ?? 0).toLocaleString()}</dd>
            </div>
          ))}
        </dl>
      </details>
    </div>
  )
}

function SessionFeed({
  api,
  sessionId,
  filters,
  taskSummary,
}: {
  api: FeedApi
  sessionId: string
  filters: Filters
  taskSummary?: string | null
}) {
  const { rows, counters, phase, taskContext } = useAuditFeed(api, sessionId)
  const currentTask = taskContext?.summary ?? taskSummary
  const [pausedAt, setPausedAt] = useState<number | null>(null)
  const [archive, setArchive] = useState<ArchivePage>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(false)
  const [detail, setDetail] = useState<FeedRow>()
  const paging = useRef<AbortController>()
  const latest = rows[rows.length - 1]?.seq ?? -1
  const activeRows = archive?.rows ?? rows
  const deferred = useDeferredValue(filters)
  const filtered = useMemo(() => filterRows(activeRows, deferred), [activeRows, deferred])
  const newCount = pausedAt === null ? 0 : Math.max(0, latest - pausedAt)
  const before = activeRows[0]?.seq
  const hasOlder = archive ? archive.more : before !== undefined && before > 0

  useEffect(() => () => paging.current?.abort(), [])

  function pause() {
    if (!archive) setPausedAt((previous) => previous ?? latest)
  }
  function jump() {
    setArchive(undefined)
    setPausedAt(null)
  }

  async function browseOlder(cursor: number, closer: number[]) {
    const controller = new AbortController()
    paging.current = controller
    setBusy(true)
    setError(false)
    try {
      const page = await api.events(sessionId, { beforeSeq: cursor }, controller.signal)
      if (controller.signal.aborted) return
      setPausedAt((previous) => previous ?? latest)
      setArchive({
        rows: page.events.map(describeRow),
        more: page.has_older,
        before: cursor,
        closer,
      })
    } catch {
      if (!controller.signal.aborted) setError(true)
    } finally {
      if (!controller.signal.aborted) setBusy(false)
    }
  }

  return (
    <>
      {currentTask && (
        <p aria-label="Current task" className="home-task-summary">
          {currentTask}
        </p>
      )}
      <Counters counters={counters} />
      <div className="feed-toolbar">
        <span role="status">
          {archive
            ? 'Earlier events'
            : phase === 'live'
              ? 'Live'
              : phase === 'history'
                ? 'Saved audit history'
                : phase === 'reconnecting'
                  ? 'Reconnecting to audit log…'
                  : 'Loading audit log…'}
        </span>
        <div className="feed-actions">
          {hasOlder && before !== undefined && (
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                void browseOlder(before, archive ? [...archive.closer, archive.before] : [])
              }
            >
              Earlier events
            </button>
          )}
          {archive && archive.closer.length > 0 && (
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                const previous = archive.closer.slice(0, -1)
                void browseOlder(archive.closer[archive.closer.length - 1], previous)
              }}
            >
              Newer events
            </button>
          )}
          {(archive || pausedAt !== null) && (
            <button className="feed-jump" type="button" disabled={busy} onClick={jump}>
              {newCount > 0
                ? `${newCount.toLocaleString()} new ${newCount === 1 ? 'event' : 'events'}`
                : 'Jump to latest'}
            </button>
          )}
        </div>
      </div>
      {error && <p role="alert">Could not load earlier events. Try again.</p>}
      <FeedTable
        key={archive?.before ?? 'recent'}
        rows={filtered}
        following={!archive && pausedAt === null}
        pause={pause}
        follow={() => {
          if (!archive) setPausedAt(null)
        }}
        open={setDetail}
      />
      {detail && (
        <EventDetails
          api={api}
          sessionId={sessionId}
          row={detail}
          close={() => setDetail(undefined)}
        />
      )}
    </>
  )
}

export function LiveFeed({
  api,
  activeSessionId,
  taskSummary,
}: {
  api: FeedApi
  activeSessionId?: string
  taskSummary?: string | null
}) {
  const [sessions, setSessions] = useState<Session[]>([])
  const [selected, setSelected] = useState('')
  const [filters, setFilters] = useState(readFilters)
  const [loaded, setLoaded] = useState(false)
  const [error, setError] = useState(false)

  useEffect(() => {
    if (activeSessionId !== undefined) return
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout>
    async function refresh() {
      try {
        const items = await api.eventSessions(controller.signal)
        if (controller.signal.aborted) return
        setSessions(items)
        setLoaded(true)
        setError(false)
        setSelected((current) =>
          items.some((session) => session.id === current)
            ? current
            : ((items.find((session) => session.state !== 'stopped') ?? items[0])?.id ?? ''),
        )
      } catch {
        if (!controller.signal.aborted) setError(true)
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(refresh, 2500)
      }
    }
    void refresh()
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [api, activeSessionId])

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(filters))
    } catch {
      // Session filters still work when storage is disabled.
    }
  }, [filters])

  const sessionId = activeSessionId ?? selected
  return (
    <section className="feed panel" aria-label="Live feed">
      {activeSessionId ? (
        <header className="home-feed-heading">
          <h2>Live feed</h2>
        </header>
      ) : (
        <label className="feed-session">
          Session
          <select
            value={selected}
            onChange={(event) => setSelected(event.target.value)}
            disabled={!sessions.length}
          >
            {!sessions.length && <option value="">No sessions</option>}
            {sessions.map((session) => (
              <option key={session.id} value={session.id}>
                {new Date(session.created_at).toLocaleString()} · {session.state} ·{' '}
                {session.id.slice(0, 8)}
              </option>
            ))}
          </select>
        </label>
      )}
      {error && <p role="alert">Could not refresh the session list.</p>}
      <FilterBar filters={filters} set={setFilters} />
      {sessionId ? (
        <SessionFeed
          key={sessionId}
          api={api}
          sessionId={sessionId}
          filters={filters}
          taskSummary={taskSummary}
        />
      ) : (
        <p className="feed-empty">
          {loaded ? 'Audit events will appear when a session starts.' : 'Loading sessions…'}
        </p>
      )}
    </section>
  )
}
