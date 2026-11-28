import { useEffect, useState } from 'react'
import type { SupervisorApiClient } from '../supervisorApi'
import { contiguousPage, describeRow, MAX_RECENT, recentRows, type FeedRow } from './feedModel'
import type { AuditCounters, EventPage } from './types'

type FeedState = {
  taskContext: EventPage['task_context']
  rows: FeedRow[]
  counters: AuditCounters
  phase: 'loading' | 'live' | 'reconnecting' | 'history'
}

const initial: FeedState = {
  taskContext: null,
  rows: [],
  counters: { allowed: 0, denied: 0, by_type: {} },
  phase: 'loading',
}

function backoff(ms: number, signal: AbortSignal) {
  return new Promise<void>((resolve) => {
    if (signal.aborted) return resolve()
    const timer = setTimeout(done, ms)
    signal.addEventListener('abort', done, { once: true })
    function done() {
      clearTimeout(timer)
      signal.removeEventListener('abort', done)
      resolve()
    }
  })
}

export function useAuditFeed(api: Pick<SupervisorApiClient, 'events'>, sessionId: string) {
  const [state, setState] = useState(initial)

  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    let cursor: number | undefined
    let frame: number | undefined
    let attempts = 0
    let pending: FeedRow[] = []
    let latest: EventPage

    function flush() {
      frame = undefined
      const rows = pending
      const { counters, live } = latest
      pending = []
      const phase = attempts ? 'reconnecting' : live ? 'live' : 'history'
      setState((previous) => ({
        taskContext: latest.task_context ?? previous.taskContext,
        rows: rows.length ? recentRows(previous.rows, rows) : previous.rows,
        counters,
        phase,
      }))
    }

    async function connect() {
      while (!signal.aborted) {
        try {
          const page = await api.events(
            sessionId,
            cursor === undefined ? {} : { afterSeq: cursor, waitMs: 12_000 },
            signal,
          )
          if (signal.aborted) return
          const records = contiguousPage(page, cursor)
          cursor = records[records.length - 1]?.seq ?? cursor ?? -1
          pending.push(...records.map(describeRow))
          if (pending.length > MAX_RECENT) pending = pending.slice(-MAX_RECENT)
          latest = page
          attempts = 0
          frame ??= requestAnimationFrame(flush)
          if (!page.live && !page.has_more) return
        } catch {
          if (signal.aborted) return
          attempts += 1
          setState((previous) => ({ ...previous, phase: 'reconnecting' }))
          await backoff(Math.min(250 * 2 ** (attempts - 1), 2000), signal)
        }
      }
    }

    void connect()
    return () => {
      controller.abort()
      if (frame !== undefined) cancelAnimationFrame(frame)
    }
  }, [api, sessionId])

  return state
}
