import { lazy, Suspense, useEffect, useReducer, useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import type { Defaults, SessionOptions } from './desktop'
import { SessionLaunchForm, type SessionLaunch } from './SessionSettings'
import type { McpStatus, SupervisorApiClient } from './supervisorApi'
import { claudeStatus } from './uiState'
import './home.css'

const LiveFeed = lazy(() =>
  import('./feed/LiveFeed').then(({ LiveFeed }) => ({ default: LiveFeed })),
)

function useMcpStatus(api?: SupervisorApiClient) {
  const [snapshot, setSnapshot] = useState<{
    api: SupervisorApiClient
    status?: McpStatus
    error?: boolean
  }>()
  const [generation, refresh] = useReducer((value: number) => value + 1, 0)
  useEffect(() => {
    if (!api) return
    const controller = new AbortController()
    const { signal } = controller
    let timer: ReturnType<typeof setTimeout>
    async function poll(client: SupervisorApiClient) {
      try {
        const status = await client.mcpStatus(signal)
        if (!signal.aborted) setSnapshot({ api: client, status })
      } catch {
        if (!signal.aborted) setSnapshot({ api: client, error: true })
      } finally {
        if (!signal.aborted) timer = setTimeout(() => void poll(client), 1000)
      }
    }
    void poll(api)
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [api, generation])
  return { current: snapshot?.api === api ? snapshot : undefined, refresh }
}

function StartInstructions() {
  return (
    <ol className="home-steps">
      <li>Start a session here.</li>
      <li>Ask Claude in Claude Desktop.</li>
    </ol>
  )
}

export function Home({
  api,
  defaults,
  options,
  saveDefaults,
  modelGateway,
  setupOpened,
  openSetup,
}: {
  api?: SupervisorApiClient
  defaults?: Defaults
  options?: SessionOptions
  saveDefaults: (value: Defaults) => Promise<void>
  modelGateway: boolean
  setupOpened: boolean
  openSetup: () => void
}) {
  const { current, refresh } = useMcpStatus(api)
  const status = current?.status
  const session = status?.session
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const folder = useRef<HTMLButtonElement>(null)
  const connection = claudeStatus(status, setupOpened, Date.now())

  async function start(launch: SessionLaunch) {
    if (!api || pending) return
    setPending(true)
    setError('')
    try {
      const created = await api.createSession(launch)
      await api.sessionAction(created.id, 'start')
      if (defaults) {
        const recent_projects = [
          launch.project_root,
          ...defaults.recent_projects.filter((path) => path !== launch.project_root),
        ].slice(0, 8)
        await saveDefaults({ ...defaults, recent_projects }).catch(() => {
          setError('Session started. Could not save the recent project folder.')
        })
      }
    } catch {
      setError('Could not start a session. Check the project folder and runtime configuration.')
    } finally {
      refresh()
      setPending(false)
    }
  }

  async function sessionAction(action: 'start' | 'resume' | 'stop') {
    if (!api || !session || pending) return
    setPending(true)
    setError('')
    try {
      await api.sessionAction(session.id, action)
    } catch {
      setError(`Could not ${action} the session.`)
    } finally {
      refresh()
      setPending(false)
    }
  }

  return (
    <div className="home-layout">
      {status?.no_session_call_at && session?.state !== 'running' && (
        <div className="notice home-notice" role="alert">
          <span>Claude tried to use a tool. Start a session to continue.</span>
          <button
            type="button"
            disabled={pending || (!session && (!defaults || !options))}
            onClick={() =>
              session
                ? void sessionAction(session.state === 'paused' ? 'resume' : 'start')
                : folder.current?.focus()
            }
          >
            Start session
          </button>
        </div>
      )}
      <section className="panel desktop-settings home-session" aria-labelledby="home-session-title">
        <h2 id="home-session-title">Session</h2>
        {error && (
          <p role="alert" className="error">
            {error}
          </p>
        )}
        {session ? (
          <>
            <p className="home-project" title={session.project_root ?? undefined}>
              {session.project_root ?? 'Current session'}
            </p>
            <p className="home-session-state" role="status">
              {session.state}
            </p>
            <div className="settings-actions">
              {session.state === 'paused' && (
                <button
                  type="button"
                  disabled={pending}
                  onClick={() => void sessionAction('resume')}
                >
                  Resume session
                </button>
              )}
              {session.state === 'created' && (
                <button
                  type="button"
                  disabled={pending}
                  onClick={() => void sessionAction('start')}
                >
                  Start session
                </button>
              )}
              <button type="button" disabled={pending} onClick={() => void sessionAction('stop')}>
                Stop session
              </button>
            </div>
          </>
        ) : (
          <>
            <StartInstructions />
            {api && defaults && options && status ? (
              <SessionLaunchForm
                defaults={defaults}
                options={options}
                start={start}
                pending={pending}
                modelGateway={modelGateway}
                folderButton={folder}
              />
            ) : (
              <p className="help-text">
                {current?.error
                  ? 'Could not load the session status. Retrying…'
                  : 'Waiting for the local supervisor…'}
              </p>
            )}
          </>
        )}
      </section>
      <section className="panel home-claude" aria-labelledby="home-claude-title">
        <h2 id="home-claude-title">Claude connection</h2>
        <p className={`home-connection${status?.last_call ? ' connected' : ''}`} role="status">
          <span className="dot" aria-hidden="true" />
          {connection}
        </p>
        <a
          href="#claude-setup"
          onClick={(event) => {
            event.preventDefault()
            openSetup()
          }}
        >
          Open Claude setup
        </a>
      </section>
      {api && session ? (
        <Suspense fallback={<p role="status">Loading live feed…</p>}>
          <LiveFeed api={api} activeSessionId={session.id} taskSummary={status?.task_summary} />
        </Suspense>
      ) : (
        <section className="panel home-empty-feed" aria-label="Live feed">
          <h2>Live feed</h2>
          <p className="help-text">Claude’s tool calls will appear here after a session starts.</p>
        </section>
      )}
    </div>
  )
}

export function ClaudeSetup() {
  const [entry, setEntry] = useState<string>()
  const [error, setError] = useState(false)
  useEffect(() => {
    let active = true
    void invoke<{ command: string; args: string[] }>('claude_bridge_entry').then(
      (bridge) => {
        if (active) setEntry(JSON.stringify({ sandbox: bridge }, null, 2))
      },
      () => {
        if (active) setError(true)
      },
    )
    return () => {
      active = false
    }
  }, [])
  return (
    <section
      id="claude-setup"
      className="panel desktop-settings"
      aria-labelledby="claude-setup-title"
    >
      <h2 id="claude-setup-title">Claude setup</h2>
      <ol className="home-steps">
        <li>
          Add this entry under <code>mcpServers</code> in Claude Desktop’s local MCP configuration.
        </li>
        <li>
          Restart Claude Desktop, start a session in SAW, and ask Claude to call{' '}
          <code>session_info</code>.
        </li>
      </ol>
      {entry && (
        <pre className="claude-entry" aria-label="Claude MCP server entry">
          {entry}
        </pre>
      )}
      {error && <p role="alert">Could not locate the bundled supervisor.</p>}
    </section>
  )
}
