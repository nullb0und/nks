import { lazy, Suspense, useEffect, useState, useSyncExternalStore } from 'react'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { getCurrentWindow } from '@tauri-apps/api/window'
import { supervisor } from './sidecar'
import { connectionLabel } from './uiState'
import { AccountPanel } from './AccountPanel'
import { SessionSettings } from './SessionSettings'
import { useAccount, useDefaults, type Account } from './desktop'
import { ClaudeSetup } from './ClaudeSetup'
import { Home } from './Home'
import { APP_VERSION } from './version'

const pages = ['Home', 'Chat', 'Live feed', 'Reports', 'Settings'] as const
type Page = (typeof pages)[number]
const LiveFeed = lazy(() =>
  import('./feed/LiveFeed').then(({ LiveFeed }) => ({ default: LiveFeed })),
)
const SessionsPage = lazy(() =>
  import('./chat/SessionsPage').then(({ SessionsPage }) => ({ default: SessionsPage })),
)

const Reports = lazy(() => import('./Reports').then(({ Reports }) => ({ default: Reports })))

function App() {
  const state = useSyncExternalStore(supervisor.subscribe, supervisor.snapshot)
  const [page, setPage] = useState<Page>('Home')
  const [setupOpened, setSetupOpened] = useState(false)
  const [modelGateway, setModelGateway] = useState(false)
  const native = isTauri()
  const api = state.phase === 'connected' ? supervisor.client() : undefined
  const { account, setAccount } = useAccount(native && modelGateway)
  const { defaults, options, save, settingsError, catalogError } = useDefaults(native, api)
  const [signingOut, setSigningOut] = useState(false)
  const [signOutError, setSignOutError] = useState(false)
  async function signOut() {
    setSigningOut(true)
    setSignOutError(false)
    try {
      setAccount(await invoke<Account>('logout'))
    } catch {
      setSignOutError(true)
    } finally {
      setSigningOut(false)
    }
  }

  useEffect(() => {
    if (!native) return
    let active = true
    void invoke<{ model_gateway: boolean }>('desktop_features').then(
      (features) => {
        if (active) setModelGateway(features.model_gateway === true)
      },
      () => {},
    )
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
      active = false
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
            <small>Agent Workbench · v{APP_VERSION}</small>
          </div>
        </div>
        <nav aria-label="Main navigation">
          {pages
            .filter((item) => item !== 'Chat' || modelGateway)
            .map((item) => (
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

      <main
        className={page === 'Live feed' || page === 'Home' ? 'content feed-content' : 'content'}
      >
        <header className="page-header">
          <div>
            <h1>{page}</h1>
          </div>
          <div className="settings-actions">
            <span
              className={`status-pill ${state.phase}`}
              data-testid="supervisor-status"
              data-phase={state.phase}
              data-pid={state.pid}
            >
              <span className="dot" aria-hidden="true" />
              {connectionLabel(state.phase)}
            </span>
            {modelGateway && account && (
              <div className="account-menu">
                {account.user ? (
                  <details>
                    <summary>{account.user.email}</summary>
                    <div className="account-menu-actions">
                      <button type="button" onClick={() => setPage('Settings')}>
                        Account settings
                      </button>
                      <button type="button" disabled={signingOut} onClick={() => void signOut()}>
                        Sign out
                      </button>
                    </div>
                  </details>
                ) : (
                  <button type="button" onClick={() => setPage('Settings')}>
                    Sign in
                  </button>
                )}
              </div>
            )}
          </div>
        </header>
        {signOutError && <p role="alert">Could not sign out. Try again.</p>}
        {page !== 'Settings' && account?.issue === 'logout_remote_failed' && (
          <p role="alert">
            Signed out on this device. The Gateway could not confirm remote sign-out.
          </p>
        )}

        {!native && (
          <p role="alert" className="notice">
            Open the desktop app with <code>pnpm tauri dev</code> to launch the supervisor.
          </p>
        )}

        {state.error && (
          <div className="notice">
            <p role="alert" className="error">
              {state.error}
            </p>
            {native && state.phase === 'failed' && (
              <button type="button" onClick={() => void supervisor.start()}>
                Retry startup
              </button>
            )}
          </div>
        )}

        {page === 'Reports' && api && (
          <Suspense fallback={<p role="status">Loading reports…</p>}>
            <Reports api={api} />
          </Suspense>
        )}

        {page === 'Home' && (
          <Home
            api={api}
            defaults={defaults}
            options={options}
            saveDefaults={save}
            modelGateway={modelGateway}
            setupOpened={setupOpened}
            openSetup={() => {
              setSetupOpened(true)
              setPage('Settings')
            }}
          />
        )}

        {page === 'Chat' &&
          modelGateway &&
          (api ? (
            <Suspense fallback={<p role="status">Loading sessions…</p>}>
              <SessionsPage
                api={api}
                defaults={defaults}
                options={options}
                saveDefaults={save}
                onSignIn={() => setPage('Settings')}
              />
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

        {page === 'Settings' && native && (
          <>
            <ClaudeSetup api={api} />
            {modelGateway &&
              (account ? (
                <AccountPanel account={account} update={setAccount} signOut={signOut} />
              ) : (
                <p role="status">Loading Gateway account…</p>
              ))}
            {defaults && options && (
              <SessionSettings
                defaults={defaults}
                options={options}
                save={save}
                modelGateway={modelGateway}
              />
            )}
            {settingsError && <p role="alert">Could not load desktop settings.</p>}
            {catalogError && <p role="alert">Could not load the image and policy catalogs.</p>}
          </>
        )}

        <footer>Local control connection · credentials stay in memory</footer>
      </main>
    </div>
  )
}

export default App
