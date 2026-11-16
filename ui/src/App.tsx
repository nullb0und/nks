import { lazy, Suspense, useEffect, useState, useSyncExternalStore } from 'react'
import { isTauri } from '@tauri-apps/api/core'
import { getCurrentWindow } from '@tauri-apps/api/window'
import { supervisor } from './sidecar'
import { connectionLabel } from './uiState'

const pages = ['Status', 'Sessions', 'Live feed', 'Settings'] as const
type Page = (typeof pages)[number]
const LiveFeed = lazy(() =>
  import('./feed/LiveFeed').then(({ LiveFeed }) => ({ default: LiveFeed })),
)
const SessionsPage = lazy(() =>
  import('./chat/SessionsPage').then(({ SessionsPage }) => ({ default: SessionsPage })),
)

function App() {
  const state = useSyncExternalStore(supervisor.subscribe, supervisor.snapshot)
  const [page, setPage] = useState<Page>('Status')
  const native = isTauri()
  const api = state.phase === 'connected' ? supervisor.client() : undefined

  useEffect(() => {
    if (!native) return
    void supervisor.start()
    const unlisten = getCurrentWindow().onCloseRequested(async (event) => {
      event.preventDefault()
      try {
        await supervisor.stop()
      } finally {
        await getCurrentWindow().destroy()
      }
    })
    return () => {
      void unlisten.then((remove) => remove())
    }
  }, [native])

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            S
          </span>
          <div>
            <strong>SAW</strong>
            <small>Agent Workbench</small>
          </div>
        </div>
        <nav aria-label="Main navigation">
          {pages.map((item) => (
            <button
              key={item}
              className={`nav-item${page === item ? ' selected' : ''}`}
              aria-current={page === item ? 'page' : undefined}
              onClick={() => setPage(item)}
            >
              <span className="nav-indicator" aria-hidden="true" />
              {item}
            </button>
          ))}
        </nav>
        <div className={`connection ${state.phase}`} role="status" aria-live="polite">
          <span className="dot" aria-hidden="true" />
          <span>
            <small>Supervisor</small>
            <strong data-testid="connection-state">{connectionLabel(state.phase)}</strong>
          </span>
        </div>
      </aside>

      <main className={page === 'Live feed' ? 'content feed-content' : 'content'}>
        <header className="page-header">
          <div>
            <p className="eyebrow">SANDBOXED AGENT WORKBENCH</p>
            <h1>{page}</h1>
          </div>
          <span className={`status-pill ${state.phase}`}>
            <span className="dot" aria-hidden="true" />
            {connectionLabel(state.phase)}
          </span>
        </header>

        {!native && (
          <p role="alert" className="notice">
            Open the desktop app with <code>pnpm tauri dev</code> to launch the supervisor.
          </p>
        )}

        {page === 'Status' && (
          <section className="panel" aria-label="Supervisor status">
            <div className="panel-heading">
              <div>
                <p className="eyebrow">LOCAL SERVICE</p>
                <h2>Supervisor connection</h2>
              </div>
              <span className={`large-dot ${state.phase}`} aria-hidden="true" />
            </div>
            <dl className="details">
              <div>
                <dt>State</dt>
                <dd data-testid="phase">{state.phase}</dd>
              </div>
              <div>
                <dt>Process ID</dt>
                <dd data-testid="pid">{state.pid ?? '—'}</dd>
              </div>
              <div>
                <dt>Control API</dt>
                <dd>{state.port ? `127.0.0.1:${state.port}` : '—'}</dd>
              </div>
            </dl>
            {state.error && (
              <p role="alert" className="error">
                {state.error}
              </p>
            )}
            <p className="help-text">
              The supervisor starts with the desktop app and stops when its window closes.
            </p>
          </section>
        )}

        {page === 'Sessions' &&
          (api ? (
            <Suspense fallback={<p role="status">Loading sessions…</p>}>
              <SessionsPage api={api} />
            </Suspense>
          ) : (
            <section className="panel placeholder" aria-label="Sessions">
              <span className="placeholder-icon" aria-hidden="true">
                ◷
              </span>
              <h2>Sessions</h2>
              <p>Connect the supervisor to open a conversation.</p>
            </section>
          ))}

        {page === 'Live feed' &&
          (api ? (
            <Suspense fallback={<p role="status">Loading live feed…</p>}>
              <LiveFeed api={api} />
            </Suspense>
          ) : (
            <section className="panel placeholder" aria-label="Live feed">
              <h2>Supervisor connection required</h2>
              <p>Connect the supervisor to view audit events.</p>
            </section>
          ))}

        {page === 'Settings' && (
          <section className="panel placeholder" aria-label="Settings">
            <span className="placeholder-icon" aria-hidden="true">
              ⚙
            </span>
            <h2>Settings</h2>
            <p>Application settings will appear here in a later story.</p>
          </section>
        )}

        <footer>Local control connection · credentials stay in memory</footer>
      </main>
    </div>
  )
}

export default App
