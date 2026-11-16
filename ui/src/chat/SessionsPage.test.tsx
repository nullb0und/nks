// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ChatRow, ChatSnapshot, Session } from '../supervisorApi'
import { ChatPane } from './SessionsPage'
import { Transcript } from './Transcript'

const session: Session = {
  id: 'local-session',
  state: 'running',
  created_at: '2026-11-15T00:00:00Z',
  updated_at: '2026-11-15T00:00:00Z',
  runtime_port: 5600,
}

function setup(overrides: Partial<ChatSnapshot> = {}) {
  let snapshot: ChatSnapshot = {
    state: 'running',
    connected: true,
    signed_in: true,
    gateway_configured: true,
    error: null,
    turn: null,
    live: [],
    rows: [],
    more: false,
    ...overrides,
  }
  const api = {
    chat: vi.fn(async (_id: string, { after }: { after?: number; before?: number }) => ({
      ...snapshot,
      rows: snapshot.rows.filter((row) => after === undefined || row.seq > after),
    })),
    sendMessage: vi.fn(async (_id: string, text: string) => {
      snapshot = {
        ...snapshot,
        turn: { id: 'turn', cancelling: false },
        rows: [{ id: 'turn', kind: 'user', text, seq: 1 }],
        live: [{ id: 'reply', kind: 'agent', text: 'Partial reply' }],
      }
      return { turn_id: 'turn' }
    }),
    cancelMessage: vi.fn(async () => {
      snapshot = {
        ...snapshot,
        rows: [{ id: 'reply', kind: 'agent', text: 'Partial reply', seq: 2 }],
        live: [],
        turn: null,
      }
    }),
    sessionAction: vi.fn(),
    signIn: vi.fn(async () => {
      snapshot = { ...snapshot, signed_in: true, error: null }
    }),
  }
  const openExternal = vi.fn(async () => {})
  const result = render(
    <ChatPane api={api} session={session} onSessionChange={vi.fn()} openExternal={openExternal} />,
  )
  return { ...result, api, openExternal }
}

beforeEach(() => {
  vi.spyOn(Element.prototype, 'clientHeight', 'get').mockReturnValue(420)
  vi.spyOn(Element.prototype, 'clientWidth', 'get').mockReturnValue(620)
  vi.spyOn(HTMLElement.prototype, 'offsetHeight', 'get').mockReturnValue(100)
})
afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('session chat', () => {
  it('sends on Enter, renders deltas, and stops a turn without losing the reply', async () => {
    const { api } = setup()
    const input = screen.getByRole<HTMLTextAreaElement>('textbox', { name: 'Message' })
    await waitFor(() => expect(input.disabled).toBe(false))
    fireEvent.change(input, { target: { value: 'Hello\nagent' } })
    fireEvent.keyDown(input, { key: 'Enter', shiftKey: true })
    expect(api.sendMessage).not.toHaveBeenCalled()
    fireEvent.keyDown(input, { key: 'Enter' })
    const stop = await screen.findByRole('button', { name: 'Stop' })
    expect(await screen.findByText('Partial reply')).toBeTruthy()
    expect(screen.getByText('Agent is responding…')).toBeTruthy()
    expect(input.disabled).toBe(true)
    expect(api.sendMessage).toHaveBeenCalledWith(session.id, 'Hello\nagent')
    fireEvent.click(stop)
    await waitFor(() => expect(input.disabled).toBe(false))
    expect(api.cancelMessage).toHaveBeenCalledWith(session.id)
    expect(screen.getByText('Partial reply')).toBeTruthy()
    expect(screen.queryByText('Agent is responding…')).toBeNull()
  })

  it.each<[Partial<ChatSnapshot>, RegExp]>([
    [{ signed_in: false }, /session has expired/],
    [{ gateway_configured: false }, /gateway is unavailable/],
    [{ error: 'rate_limited' }, /rate limiting/],
    [{ connected: false }, /runtime is disconnected/],
    [{ state: 'paused' }, /session is paused/],
  ])('shows a safe error banner for %j', async (overrides, message) => {
    setup(overrides)
    expect((await screen.findByRole('alert')).textContent).toMatch(message)
  })

  it('can sign in again after credentials expire', async () => {
    const { api } = setup({ signed_in: false })
    fireEvent.click(await screen.findByRole('button', { name: 'Sign in' }))
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'test@example.org' } })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'test-only-password' } })
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull())
    expect(api.signIn).toHaveBeenCalledWith('test@example.org', 'test-only-password')
  })

  it('focuses the matching tool in the activity feed', async () => {
    setup({
      rows: [
        { id: 'tool-1', seq: 1, kind: 'tool', text: '/tmp/file', name: 'file', status: 'allowed' },
      ],
    })
    fireEvent.click(await screen.findByRole('button', { name: 'View in activity' }))
    const feed = screen.getByRole('complementary', { name: 'Live activity feed' })
    const row = within(feed).getByRole('listitem')
    await waitFor(() => expect(document.activeElement).toBe(row))
    expect(row.textContent).toContain('/tmp/file')
  })

  it('sanitizes untrusted Markdown and opens only a confirmed browser link', async () => {
    const text = [
      '<script>window.injected = true</script>',
      '<img src=x onerror="window.injected = true">',
      '[attack](javascript:alert%281%29) and [Docs](https://example.org/)',
      '![tracking](https://example.org/tracker.png)',
      '```javascript\nconst value = 2\n```',
    ].join('\n\n')
    const { container, openExternal } = setup({
      rows: [{ id: 'reply', seq: 1, kind: 'agent', text }],
    })
    const link = await screen.findByRole('button', { name: 'Docs' })
    expect(container.querySelector('script,img,a,[onerror]')).toBeNull()
    expect(screen.queryByRole('button', { name: 'attack' })).toBeNull()
    expect(container.querySelector('code.hljs')).toBeTruthy()
    const writeText = vi.fn(async () => {})
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } })
    fireEvent.click(screen.getByRole('button', { name: 'Copy code block' }))
    await waitFor(() => expect(writeText).toHaveBeenCalledWith('const value = 2\n'))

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
    link.focus()
    fireEvent.click(link)
    expect(openExternal).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('dialog', { name: 'Open link in your browser?' })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Open link' }))
    await waitFor(() => expect(openExternal).toHaveBeenCalledWith('https://example.org/'))
    await waitFor(() => expect(document.activeElement).toBe(link))
  })

  it('keeps the rendered window bounded with 2,000 messages', () => {
    const rows: ChatRow[] = Array.from({ length: 2000 }, (_, index) => ({
      id: String(index),
      kind: 'agent',
      text: `Message ${index}`,
      seq: index + 1,
    }))
    const started = performance.now()
    render(<Transcript rows={rows} onTool={vi.fn()} onLink={vi.fn()} typing={false} />)
    expect(performance.now() - started).toBeLessThan(1000)
    const items = screen.getAllByRole('listitem')
    expect(items.length).toBeLessThan(40)
    expect(items[0].getAttribute('aria-setsize')).toBe('2000')
    fireEvent.wheel(screen.getByRole('region', { name: 'Conversation transcript' }), {
      deltaY: -120,
    })
    fireEvent.click(screen.getByRole('button', { name: 'Jump to latest' }))
    expect(screen.queryByRole('button', { name: 'Jump to latest' })).toBeNull()
  })
})
