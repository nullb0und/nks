import { useEffect, useState } from 'react'
import type { ReportSummary, Session, SupervisorApiClient } from './supervisorApi'

function Report({ api, id }: { api: SupervisorApiClient; id: string }) {
  const [summary, setSummary] = useState<ReportSummary>()
  const [text, setText] = useState('')
  const [prompt, setPrompt] = useState('')
  const [notice, setNotice] = useState('')
  const [pending, setPending] = useState(false)
  useEffect(() => {
    const controller = new AbortController()
    void api.report(id, controller.signal).then(
      (data) => {
        if (!controller.signal.aborted) {
          setSummary(data.summary)
          setText(data.report)
        }
      },
      () => {
        if (!controller.signal.aborted) setNotice('Could not load the local report.')
      },
    )
    return () => controller.abort()
  }, [api, id])

  async function generate() {
    setPending(true)
    setNotice('')
    try {
      const data = await api.reportCode(id)
      setPrompt(data.prompt)
      try {
        await navigator.clipboard.writeText(data.prompt)
        setNotice(
          'Prompt copied. Paste it into Claude Desktop within 10 minutes. The code works once.',
        )
      } catch {
        setNotice(
          'Copy the prompt below into Claude Desktop within 10 minutes. The code works once.',
        )
      }
    } catch {
      setNotice('Could not create a report code.')
    } finally {
      setPending(false)
    }
  }

  async function save() {
    setPending(true)
    try {
      await api.saveReport(id, text)
      setNotice('Report saved locally.')
    } catch {
      setNotice('Could not save the report.')
    } finally {
      setPending(false)
    }
  }

  return (
    <section className="panel" aria-label="Session report">
      <h2>Session dashboard</h2>
      {notice && <p role="status">{notice}</p>}
      {summary && (
        <>
          <p>
            {summary.totals.actions} actions · {summary.totals.allowed} allowed ·{' '}
            {summary.totals.declined} declined
          </p>
          <h3>Tools</h3>
          <ul>
            {Object.entries(summary.by_tool).map(([tool, count]) => (
              <li key={tool}>
                {tool}: {count}
              </li>
            ))}
          </ul>
          <h3>Tasks</h3>
          <ul>
            {summary.task_summaries.map((task, i) => (
              <li key={i}>{task}</li>
            ))}
          </ul>
          <h3>Files changed ({summary.totals.files_changed})</h3>
          <ul>
            {summary.file_changes.map((file) => (
              <li key={file.path}>
                {file.path}: +{file.lines_added} −{file.lines_removed}
              </li>
            ))}
          </ul>
          <h3>Network hosts ({summary.totals.network_hosts})</h3>
          <ul>
            {summary.network_hosts.map((host) => (
              <li key={host}>{host}</li>
            ))}
          </ul>
          <h3>Timeline</h3>
          <ol>
            {summary.actions.map((action, i) => (
              <li key={i}>
                <time dateTime={action.at}>{new Date(action.at).toLocaleString()}</time> ·{' '}
                {action.tool} · {action.decision} {action.command && <code>{action.command}</code>}
              </li>
            ))}
          </ol>
          {summary.truncated && <p>The displayed details have been truncated.</p>}
          <button type="button" disabled={pending} onClick={() => void generate()}>
            Generate report with Claude
          </button>
          {prompt && (
            <label>
              Prompt to paste into Claude Desktop
              <textarea
                readOnly
                rows={4}
                value={prompt}
                onFocus={(event) => event.target.select()}
              />
            </label>
          )}
          <p>
            Claude receives a redacted summary. Command arguments and file contents are omitted.
          </p>
          <label>
            Paste report
            <textarea
              rows={10}
              maxLength={65536}
              value={text}
              onChange={(event) => setText(event.target.value)}
            />
          </label>
          <button type="button" disabled={pending} onClick={() => void save()}>
            Save report locally
          </button>
        </>
      )}
    </section>
  )
}

export function Reports({ api }: { api: SupervisorApiClient }) {
  const [sessions, setSessions] = useState<Session[]>([])
  const [selected, setSelected] = useState('')
  const [error, setError] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    void api.eventSessions(controller.signal).then(
      (items) => {
        if (!controller.signal.aborted) {
          const stopped = items.filter((item) => item.state === 'stopped')
          setSessions(stopped)
          setSelected(stopped[0]?.id ?? '')
        }
      },
      () => {
        if (!controller.signal.aborted) setError('Could not load stopped sessions.')
      },
    )
    return () => controller.abort()
  }, [api])
  return (
    <>
      {error && <p role="alert">{error}</p>}
      <label>
        Stopped session
        <select value={selected} onChange={(event) => setSelected(event.target.value)}>
          {!sessions.length && <option value="">No stopped sessions</option>}
          {sessions.map((session) => (
            <option key={session.id} value={session.id}>
              {new Date(session.created_at).toLocaleString()} · {session.id}
            </option>
          ))}
        </select>
      </label>
      {selected && <Report key={selected} api={api} id={selected} />}
    </>
  )
}
