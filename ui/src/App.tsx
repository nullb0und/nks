import { useEffect, useSyncExternalStore } from 'react'
import { isTauri } from '@tauri-apps/api/core'
import { getCurrentWindow } from '@tauri-apps/api/window'
import { sidecar } from './sidecar'

function App() {
  const state = useSyncExternalStore(sidecar.subscribe, sidecar.snapshot)
  const native = isTauri()
  useEffect(() => {
    if (!native) return
    void sidecar.start()
    const unlisten = getCurrentWindow().onCloseRequested(async (event) => {
      event.preventDefault()
      try {
        await sidecar.stop()
      } finally {
        await getCurrentWindow().destroy()
      }
    })
    return () => {
      void unlisten.then((remove) => remove())
    }
  }, [native])

  const connected = state.phase === 'connected'
  return (
    <main>
      <header>
        <span className="eyebrow">SANDBOXED AGENT WORKBENCH / SA-6</span>
        <h1>
          A small shell.
          <br />A Python supervisor.
        </h1>
        <p className="intro">Tauri v2 · React · FastAPI · authenticated localhost WebSocket</p>
      </header>
      {!native && (
        <p role="alert" className="notice">
          Open this demo with <code>pnpm tauri dev</code> to start the bundled supervisor.
        </p>
      )}
      <section className="panel" aria-label="Supervisor connection">
        <div className="status">
          <span className={connected ? 'dot online' : 'dot'} />
          <h2 data-testid="phase">{state.phase}</h2>
          <span className="tag">Python sidecar</span>
        </div>
        <div className="metrics">
          <div>
            <span>Cold start → READY</span>
            <strong data-testid="ready-ms">
              {state.readyMs?.toFixed(0) ?? '—'} <small>ms</small>
            </strong>
          </div>
          <div>
            <span>Ping round trip</span>
            <strong data-testid="rtt-ms">
              {state.rttMs?.toFixed(2) ?? '—'} <small>ms</small>
            </strong>
          </div>
          <div>
            <span>Replies received</span>
            <strong data-testid="pongs">{state.pongs}</strong>
          </div>
        </div>
        <dl>
          <div>
            <dt>Process</dt>
            <dd data-testid="pid">{state.pid ?? '—'}</dd>
          </div>
          <div>
            <dt>Endpoint</dt>
            <dd>{state.port ? `127.0.0.1:${state.port}` : '—'}</dd>
          </div>
          <div>
            <dt>Heartbeat</dt>
            <dd>{state.heartbeats ? 'Every 2 seconds' : 'Paused'}</dd>
          </div>
        </dl>
        <div className="actions">
          <button
            data-testid="start"
            disabled={!native || state.phase === 'stopping'}
            onClick={() => void sidecar.start()}
          >
            Start supervisor
          </button>
          <button data-testid="ping" disabled={!connected} onClick={sidecar.ping}>
            Send ping
          </button>
          <button data-testid="stop" disabled={!native} onClick={() => void sidecar.stop()}>
            Stop
          </button>
          <button
            data-testid="crash"
            disabled={!connected || !state.heartbeats}
            onClick={sidecar.pauseHeartbeats}
          >
            Stop heartbeats (crash test)
          </button>
        </div>
        {state.error && (
          <p role="alert" className="notice">
            {state.error}
          </p>
        )}
      </section>
      <footer>
        Closing the window stops the process tree. A lost heartbeat expires after 10 seconds.
        <br />
        Start is idempotent. A second app launch focuses this window.
      </footer>
    </main>
  )
}

export default App
