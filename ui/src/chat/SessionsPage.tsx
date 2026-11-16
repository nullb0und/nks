import { invoke } from '@tauri-apps/api/core'
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import {
  SupervisorApiError,
  type ChatRow,
  type ChatSnapshot,
  type Session,
  type SupervisorApiClient,
} from '../supervisorApi'
import { Transcript } from './Transcript'
import './chat.css'

const errors: Record<string, string> = {
  credentials_expired: 'Your gateway session has expired. Sign in to continue.',
  gateway_unavailable: 'The model gateway is unavailable. Try again in a moment.',
  gateway_timeout: 'The model gateway took too long to respond.',
  rate_limited: 'The gateway is rate limiting requests. Wait a moment and try again.',
  runtime_disconnected: 'The runtime is disconnected.',
  session_paused: 'This session is paused. Resume it to send a message.',
  session_inactive: 'This session has stopped.',
  invalid_request: 'Enter a message of up to 65,536 characters.',
  turn_running: 'A reply is already in progress.',
  turn_limit: 'The agent reached the tool turn limit.',
  turn_failed: 'The agent could not finish this turn.',
  history_unavailable: 'The local chat history is unavailable.',
  sign_in_rejected: 'Sign-in failed. Check your email and password.',
  supervisor_unavailable: 'The supervisor connection was lost.',
}
function errorCode(error: unknown, fallback = 'turn_failed') {
  if (error instanceof SupervisorApiError) {
    if (error.code) return error.code
    if (error.status === 0) return 'supervisor_unavailable'
    if (error.status === 429) return 'rate_limited'
  }
  return fallback
}

type LinkSelection = { url: string; source: HTMLButtonElement }

function LinkDialog({
  link,
  close,
  openExternal,
}: {
  link: LinkSelection
  close: () => void
  openExternal: (url: string) => Promise<unknown>
}) {
  const modal = useRef<HTMLDialogElement>(null)
  const [failed, setFailed] = useState(false)
  const [opening, setOpening] = useState(false)
  useEffect(() => {
    const dialog = modal.current
    dialog?.showModal()
    return () => {
      dialog?.close()
      if (link.source.isConnected) link.source.focus()
    }
  }, [link])
  async function confirm() {
    setOpening(true)
    try {
      await openExternal(link.url)
      close()
    } catch {
      setFailed(true)
      setOpening(false)
    }
  }
  return (
    <dialog
      ref={modal}
      aria-labelledby="external-title"
      onCancel={(event) => {
        event.preventDefault()
        close()
      }}
    >
      <h2 id="external-title">Open link in your browser?</h2>
      <p className="chat-url">{link.url}</p>
      {failed && <p role="alert">Could not open the link.</p>}
      <div className="chat-buttons">
        <button type="button" autoFocus onClick={close}>
          Cancel
        </button>
        <button type="button" disabled={opening} onClick={() => void confirm()}>
          Open link
        </button>
      </div>
    </dialog>
  )
}

type ChatApi = Pick<
  SupervisorApiClient,
  'chat' | 'sendMessage' | 'cancelMessage' | 'sessionAction' | 'signIn'
>
const nativeOpen = (url: string) => invoke('open_chat_link', { url })

export function ChatPane({
  api,
  session,
  onSessionChange,
  openExternal = nativeOpen,
}: {
  api: ChatApi
  session: Session
  onSessionChange: (session: Session) => void
  openExternal?: (url: string) => Promise<unknown>
}) {
  const [snapshot, setSnapshot] = useState<ChatSnapshot>()
  const [history, setHistory] = useState<Array<ChatRow & { seq: number }>>([])
  const cursor = useRef<number>()
  const [hasOlder, setHasOlder] = useState(false)
  const [draft, setDraft] = useState('')
  const [pending, setPending] = useState(false)
  const [loadingOlder, setLoadingOlder] = useState(false)
  const [error, setError] = useState<string>()
  const [pollError, setPollError] = useState<string>()
  const [signIn, setSignIn] = useState(false)
  const [link, setLink] = useState<LinkSelection>()
  const [activity, setActivity] = useState<string>()
  const [wake, setWake] = useState(0)
  const composer = useRef<HTMLTextAreaElement>(null)
  const activityRow = useRef<HTMLLIElement>(null)
  const focusComposerOnFinish = useRef(false)
  const sessionId = session.id
  const state = snapshot?.state ?? session.state
  const typing = Boolean(snapshot?.turn)
  const stopped = state === 'stopped'
  const blocked =
    pending ||
    typing ||
    state !== 'running' ||
    !snapshot?.connected ||
    !snapshot?.signed_in ||
    Boolean(pollError)
  const rows = [...history, ...(snapshot?.live ?? [])]

  useEffect(() => {
    if (!blocked && focusComposerOnFinish.current) {
      if (document.activeElement === document.body || document.activeElement === composer.current) {
        composer.current?.focus()
      }
      focusComposerOnFinish.current = false
    }
  }, [blocked])
  useEffect(() => {
    if (activity) activityRow.current?.focus()
  }, [activity])

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>
    const controller = new AbortController()
    async function poll() {
      try {
        const initial = cursor.current === undefined
        const data = await api.chat(sessionId, { after: cursor.current }, controller.signal)
        if (controller.signal.aborted) return
        if (initial) setHasOlder(data.more)
        cursor.current = data.rows[data.rows.length - 1]?.seq ?? cursor.current ?? 0
        if (data.rows.length) setHistory((previous) => [...previous, ...data.rows])
        setSnapshot(data)
        setPollError(undefined)
        if (data.state !== 'stopped' || (!initial && data.more)) {
          timer = setTimeout(poll, !initial && data.more ? 0 : data.turn ? 120 : 600)
        }
      } catch (caught) {
        if (!controller.signal.aborted) {
          setPollError(errorCode(caught, 'history_unavailable'))
          timer = setTimeout(poll, 1200)
        }
      }
    }
    void poll()
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [api, sessionId, wake])

  const selectLink = useCallback((url: string, source: HTMLButtonElement) => {
    setLink({ url, source })
  }, [])
  const showActivity = useCallback((id: string) => {
    setActivity(id)
    requestAnimationFrame(() => activityRow.current?.focus())
  }, [])

  async function act(action: () => Promise<unknown>): Promise<boolean> {
    if (pending) return false
    setPending(true)
    setError(undefined)
    try {
      await action()
      return true
    } catch (caught) {
      setError(errorCode(caught))
      return false
    } finally {
      setPending(false)
      setWake((value) => value + 1)
    }
  }

  async function send() {
    if (blocked || !draft.trim()) return
    focusComposerOnFinish.current = true
    if (
      await act(async () => {
        const result = await api.sendMessage(sessionId, draft)
        setSnapshot(
          (current) =>
            current && {
              ...current,
              error: null,
              turn: { id: result.turn_id, cancelling: false },
            },
        )
      })
    )
      setDraft('')
  }

  async function loadOlder() {
    const before = history[0]?.seq
    if (!before || loadingOlder) return
    setLoadingOlder(true)
    try {
      const page = await api.chat(sessionId, { before })
      setHistory((previous) => [...page.rows, ...previous])
      setHasOlder(page.more)
    } catch (caught) {
      setError(errorCode(caught, 'history_unavailable'))
    } finally {
      setLoadingOlder(false)
    }
  }

  async function submitSignIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const fields = new FormData(form)
    const email = String(fields.get('email') ?? '')
    const password = String(fields.get('password') ?? '')
    form.reset()
    if (await act(() => api.signIn(email, password))) {
      setSignIn(false)
      focusComposerOnFinish.current = true
    }
  }

  const banner =
    pollError ||
    error ||
    snapshot?.error ||
    (state === 'paused' ? 'session_paused' : undefined) ||
    (!stopped && snapshot && !snapshot.gateway_configured ? 'gateway_unavailable' : undefined) ||
    (!stopped && snapshot && !snapshot.signed_in ? 'credentials_expired' : undefined) ||
    (state === 'running' && snapshot && !snapshot.connected ? 'runtime_disconnected' : undefined)
  const needsSignIn = !stopped && snapshot?.gateway_configured && !snapshot.signed_in
  const tools = rows.filter((row): row is Extract<ChatRow, { kind: 'tool' }> => row.kind === 'tool')
  const recentTools = tools.slice(-20)
  const selectedTool = tools.find((tool) => tool.id === activity)
  const visibleTools =
    selectedTool && !recentTools.includes(selectedTool)
      ? [selectedTool, ...recentTools]
      : recentTools

  return (
    <section className="chat-workspace" aria-label="Session chat">
      <header className="chat-header">
        <div>
          <h2>Conversation</h2>
          <small>{stopped ? 'Session ended' : state}</small>
        </div>
        <div className="chat-buttons">
          {state === 'created' && (
            <button
              type="button"
              disabled={pending}
              onClick={() =>
                void act(async () => onSessionChange(await api.sessionAction(sessionId, 'start')))
              }
            >
              Start session
            </button>
          )}
          {state === 'paused' && (
            <button
              type="button"
              disabled={pending}
              onClick={() =>
                void act(async () => onSessionChange(await api.sessionAction(sessionId, 'resume')))
              }
            >
              Resume
            </button>
          )}
          {!stopped && (
            <button
              type="button"
              disabled={pending || typing}
              onClick={() =>
                void act(async () => onSessionChange(await api.sessionAction(sessionId, 'stop')))
              }
            >
              End session
            </button>
          )}
        </div>
      </header>
      {banner && (
        <div className="chat-banner" role="alert">
          <span>{errors[banner] ?? 'The agent could not complete the request.'}</span>
          {needsSignIn && !signIn && (
            <button type="button" onClick={() => setSignIn(true)}>
              Sign in
            </button>
          )}
          {error && (
            <button type="button" aria-label="Dismiss error" onClick={() => setError(undefined)}>
              Dismiss
            </button>
          )}
        </div>
      )}
      {signIn && (
        <form className="chat-sign-in" onSubmit={(event) => void submitSignIn(event)}>
          <label>
            Email
            <input
              type="email"
              name="email"
              autoComplete="username"
              required
              autoFocus
              maxLength={254}
            />
          </label>
          <label>
            Password
            <input
              type="password"
              name="password"
              autoComplete="current-password"
              required
              maxLength={128}
            />
          </label>
          <div className="chat-buttons">
            <button type="submit" disabled={pending}>
              Sign in
            </button>
            <button type="button" onClick={() => setSignIn(false)}>
              Cancel
            </button>
          </div>
        </form>
      )}
      <div className="chat-body">
        <div className="chat-thread">
          {hasOlder && (
            <button type="button" disabled={loadingOlder} onClick={() => void loadOlder()}>
              Load earlier messages
            </button>
          )}
          <Transcript rows={rows} onLink={selectLink} onTool={showActivity} typing={typing} />
        </div>
        {tools.length > 0 && (
          <aside className="chat-activity" id="chat-activity" aria-label="Live activity feed">
            <h3>Activity</h3>
            <ul>
              {visibleTools.map((tool) => (
                <li
                  key={tool.id}
                  tabIndex={-1}
                  ref={tool.id === activity ? activityRow : undefined}
                  className={tool.id === activity ? 'selected' : undefined}
                >
                  <strong>{tool.name}</strong>{' '}
                  <span className={`tool-status ${tool.status}`}>{tool.status}</span>
                  <code>{tool.text}</code>
                </li>
              ))}
            </ul>
          </aside>
        )}
      </div>
      {!stopped && (
        <form
          className="chat-composer"
          onSubmit={(event) => {
            event.preventDefault()
            void send()
          }}
        >
          <label className="sr-only" htmlFor="chat-message">
            Message
          </label>
          <textarea
            id="chat-message"
            ref={composer}
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
            disabled={blocked}
            maxLength={65536}
            rows={2}
            placeholder="Message the agent"
            aria-describedby="chat-composer-hint"
            onKeyDown={(event) => {
              if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
                event.preventDefault()
                void send()
              }
            }}
          />
          <div className="chat-composer-actions">
            <small id="chat-composer-hint">Enter to send · Shift+Enter for a new line</small>
            {typing ? (
              <button
                type="button"
                disabled={pending || snapshot?.turn?.cancelling}
                onClick={() => {
                  focusComposerOnFinish.current = true
                  void act(() => api.cancelMessage(sessionId))
                }}
              >
                {snapshot?.turn?.cancelling ? 'Stopping…' : 'Stop'}
              </button>
            ) : (
              <button type="submit" disabled={blocked || !draft.trim()}>
                Send
              </button>
            )}
          </div>
        </form>
      )}
      {link && (
        <LinkDialog link={link} close={() => setLink(undefined)} openExternal={openExternal} />
      )}
    </section>
  )
}

export function SessionsPage({ api }: { api: SupervisorApiClient }) {
  const [sessions, setSessions] = useState<Session[]>([])
  const [selected, setSelected] = useState<string>()
  const [keep, setKeep] = useState(true)
  const [pending, setPending] = useState(false)
  const [loadError, setLoadError] = useState('')
  const active = sessions.find((item) => item.state !== 'stopped')
  const session = sessions.find((item) => item.id === selected)
  const update = useCallback((value: Session) => {
    setSessions((current) => [value, ...current.filter((item) => item.id !== value.id)])
  }, [])

  useEffect(() => {
    let active = true
    void api.listSessions().then(
      (items) => {
        if (active) {
          setSessions(items)
          setSelected((previous) => previous ?? items.find((item) => item.state !== 'stopped')?.id)
        }
      },
      () => {
        if (active) setLoadError('Could not load sessions.')
      },
    )
    return () => {
      active = false
    }
  }, [api])

  async function create() {
    setPending(true)
    setLoadError('')
    try {
      const created = await api.createSession(keep)
      update(created)
      setSelected(created.id)
      update(await api.sessionAction(created.id, 'start'))
    } catch {
      const items = await api.listSessions().catch(() => undefined)
      if (items) setSessions(items)
      setLoadError('Could not start a session. Check the runtime configuration and try again.')
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="chat-layout">
      <aside className="chat-sessions" aria-label="Sessions">
        <button
          className="chat-primary"
          type="button"
          disabled={pending || Boolean(active)}
          onClick={() => void create()}
        >
          New session
        </button>
        <label>
          <input
            type="checkbox"
            checked={keep}
            onChange={(event) => setKeep(event.target.checked)}
          />{' '}
          Save chat locally
        </label>
        {loadError && <p role="alert">{loadError}</p>}
        <ul>
          {sessions.map((item) => (
            <li key={item.id}>
              <button
                type="button"
                onClick={() => setSelected(item.id)}
                aria-current={item.id === selected ? 'true' : undefined}
              >
                <strong>{item.state === 'stopped' ? 'Open history' : 'Open session'}</strong>
                <time dateTime={item.created_at}>{new Date(item.created_at).toLocaleString()}</time>
              </button>
            </li>
          ))}
        </ul>
      </aside>
      {session ? (
        <ChatPane key={session.id} api={api} session={session} onSessionChange={update} />
      ) : (
        <div className="chat-empty">
          <h2>No conversation open</h2>
          <p>Start a session or open a saved chat.</p>
        </div>
      )}
    </div>
  )
}
