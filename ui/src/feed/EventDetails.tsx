import { useEffect, useRef, useState } from 'react'
import type { SupervisorApiClient } from '../supervisorApi'
import { object, type FeedRow } from './feedModel'
import type { EventDetails as Details } from './types'

function measurement(value: unknown, unit: string): string {
  return typeof value === 'number' && Number.isFinite(value)
    ? `${value.toLocaleString()} ${unit}`
    : '—'
}

export function EventDetails({
  api,
  sessionId,
  row,
  close,
}: {
  api: Pick<SupervisorApiClient, 'eventDetails'>
  sessionId: string
  row: FeedRow
  close: () => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [details, setDetails] = useState<Details>()
  const [error, setError] = useState(false)
  const { seq, category, target, type } = row
  const event = details?.record.event ?? row.event
  const data = { ...event, ...object(event.payload) }
  const diff = details?.diff ?? (typeof data.diff === 'string' ? data.diff : null)
  const hasDiff =
    category === 'file_write' && event.allow === true && typeof data.change_id === 'string'
  const command = details?.parsed_command
  const record = { seq, ts: row.ts, event: row.event, prev_hash: row.prev_hash, hash: row.hash }

  useEffect(() => {
    const element = dialog.current
    const trigger = document.activeElement
    element?.showModal()
    return () => {
      element?.close()
      if (trigger instanceof HTMLElement && trigger.isConnected) trigger.focus()
    }
  }, [])

  useEffect(() => {
    if (category !== 'exec' && !hasDiff) return
    const controller = new AbortController()
    void api.eventDetails(sessionId, seq, controller.signal).then(
      (value) => {
        if (!controller.signal.aborted) setDetails(value)
      },
      () => {
        if (!controller.signal.aborted) setError(true)
      },
    )
    return () => controller.abort()
  }, [api, category, hasDiff, sessionId, seq])

  return (
    <dialog
      className="feed-drawer"
      ref={dialog}
      aria-labelledby="feed-detail-title"
      onCancel={(event) => {
        event.preventDefault()
        close()
      }}
    >
      <header className="feed-drawer-header">
        <div>
          <small>
            {type} · #{seq}
          </small>
          <h2 id="feed-detail-title">Event details</h2>
        </div>
        <button type="button" onClick={close} autoFocus>
          Close
        </button>
      </header>
      <code className="feed-detail-target">{target}</code>
      {category === 'exec' && (
        <section>
          <h3>Parsed commands</h3>
          {error && <p role="alert">Could not load the parsed command.</p>}
          {!error && !details && <p role="status">Parsing recorded command…</p>}
          {details && !command && <p>Command unavailable in this audit record.</p>}
          {command?.reason && <p>{command.reason}</p>}
          {command?.commands && <pre>{JSON.stringify(command.commands, null, 2)}</pre>}
          {command?.flags && <p>Flags {command.flags.join(', ') || 'None'}</p>}
        </section>
      )}
      {category === 'file_write' && (
        <section>
          <h3>File diff</h3>
          {error && <p role="alert">Could not load the file diff.</p>}
          {!error && hasDiff && !details && <p role="status">Loading file diff…</p>}
          {diff !== null ? (
            <pre aria-label="File diff">{diff}</pre>
          ) : (
            (!hasDiff || details) && <p>No diff recorded for this write.</p>
          )}
        </section>
      )}
      {category === 'network' && (
        <section>
          <h3>Network activity</h3>
          <dl>
            <dt>Sent</dt>
            <dd>{measurement(data.bytes_sent, 'B')}</dd>
            <dt>Received</dt>
            <dd>{measurement(data.bytes_received, 'B')}</dd>
            <dt>Total</dt>
            <dd>{measurement(data.bytes, 'B')}</dd>
            <dt>Duration</dt>
            <dd>{measurement(data.duration_ms, 'ms')}</dd>
          </dl>
        </section>
      )}
      <section>
        <h3>Audit record</h3>
        <pre aria-label="Audit record">{JSON.stringify(record, null, 2)}</pre>
      </section>
      <button type="button" disabled>
        Override
      </button>
    </dialog>
  )
}
