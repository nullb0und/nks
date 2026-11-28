// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import App from './App'
import type { McpStatus, Session } from './supervisorApi'
import { claudeStatus } from './uiState'

const mocks = vi.hoisted(() => ({
  invoke: vi.fn(),
  api: {
    mcpStatus: vi.fn(),
    images: vi.fn(),
    sessionOptions: vi.fn(),
    createSession: vi.fn(),
    sessionAction: vi.fn(),
    events: vi.fn(),
  },
}))

vi.mock('@tauri-apps/api/core', () => ({ invoke: mocks.invoke, isTauri: () => true }))
vi.mock('@tauri-apps/api/window', () => ({
  getCurrentWindow: () => ({ onCloseRequested: async () => () => {}, destroy: vi.fn() }),
}))
vi.mock('@tauri-apps/api/event', () => ({ listen: async () => () => {} }))
vi.mock('./sidecar', () => {
  const state = { phase: 'connected', pid: 123, port: 1400 }
  return {
    supervisor: {
      subscribe: () => () => {},
      snapshot: () => state,
      start: vi.fn(),
      stop: vi.fn(),
      client: () => mocks.api,
    },
  }
})

const defaults = { model_alias: '', image_id: '', policy_ref: '', fresh: true, recent_projects: [] }
const initial: McpStatus = {
  client: null,
  last_call: null,
  no_session_call_at: null,
  session: null,
  task_summary: null,
}
const client = { name: 'claude-desktop', version: '1.2.3' } as const
const session: Session = {
  id: 'test-session',
  state: 'running',
  project_root: '/project',
  created_at: '2026-11-28T12:00:00Z',
  updated_at: '2026-11-28T12:00:00Z',
  runtime_port: null,
}

beforeEach(() => {
  vi.resetAllMocks()
  mocks.api.mcpStatus.mockResolvedValue(initial)
  mocks.api.images.mockResolvedValue([{ id: 'ubuntu', name: 'Ubuntu', description: '' }])
  mocks.api.sessionOptions.mockResolvedValue({
    policy_presets: ['restricted'],
    model_aliases: ['claude-default'],
  })
  mocks.api.events.mockResolvedValue({
    events: [],
    latest_seq: -1,
    live: false,
    has_more: false,
    has_older: false,
    counters: { allowed: 0, denied: 0, by_type: {} },
  })
  mocks.invoke.mockImplementation(async (command: string) => {
    if (command === 'desktop_features') return { model_gateway: false }
    if (command === 'load_settings') return defaults
    if (command === 'choose_project_folder') return '/project'
    if (command === 'claude_bridge_entry') return { command: '/app/supervisor', args: ['mcp'] }
  })
})
afterEach(cleanup)

it('opens a Gateway-free home and settings with the flag off', async () => {
  render(<App />)
  expect(screen.getByRole('heading', { name: 'Home' })).toBeTruthy()
  expect(screen.getByText('Start a session here.')).toBeTruthy()
  expect(screen.getByText('Ask Claude in Claude Desktop.')).toBeTruthy()
  await screen.findByRole('button', { name: 'Choose folder…' })
  expect(screen.getByText('Not set up')).toBeTruthy()
  expect(screen.queryByRole('button', { name: 'Chat' })).toBeNull()
  expect(screen.queryByRole('button', { name: 'Sign in' })).toBeNull()
  fireEvent.click(screen.getByRole('link', { name: 'Open Claude setup' }))
  await screen.findByLabelText('Claude MCP server entry')
  expect(screen.queryByRole('region', { name: 'Gateway account' })).toBeNull()
  expect(mocks.invoke.mock.calls.map(([command]) => command)).not.toContain('current_user')
  fireEvent.click(screen.getByRole('button', { name: 'Home' }))
  expect(screen.getByText('Waiting for Claude')).toBeTruthy()
})

it('shows chat and restores the account when the flag is on', async () => {
  const fixture = mocks.invoke.getMockImplementation()!
  mocks.invoke.mockImplementation(async (command: string) => {
    if (command === 'desktop_features') return { model_gateway: true }
    if (command === 'current_user') return { user: null, session_only: false, issue: null }
    return fixture(command)
  })
  render(<App />)
  expect(await screen.findByRole('button', { name: 'Chat' })).toBeTruthy()
  expect(await screen.findByRole('button', { name: 'Sign in' })).toBeTruthy()
})

it('offers to start from a sessionless call and starts and stops on Home', async () => {
  const at = new Date().toISOString()
  let status: McpStatus = { ...initial, client, last_call: { client, at }, no_session_call_at: at }
  mocks.api.mcpStatus.mockImplementation(async () => status)
  mocks.api.createSession.mockResolvedValue({ ...session, state: 'created' })
  mocks.api.sessionAction.mockImplementation(async (_id, action) => {
    status = { ...status, session: action === 'start' ? session : null, no_session_call_at: null }
    return action === 'start' ? session : { ...session, state: 'stopped' }
  })
  render(<App />)
  const picker = await screen.findByRole('button', { name: 'Choose folder…' })
  const banner = screen.getByRole('alert')
  expect(banner.textContent).toContain('Claude tried to use a tool')
  fireEvent.click(within(banner).getByRole('button', { name: 'Start session' }))
  expect(document.activeElement).toBe(picker)
  fireEvent.click(picker)
  await screen.findByText('/project')
  const section = screen.getByRole('region', { name: 'Session' })
  fireEvent.click(within(section).getByRole('button', { name: 'Start session' }))
  const stop = await screen.findByRole('button', { name: 'Stop session' })
  expect(mocks.api.createSession).toHaveBeenCalledWith({
    project_root: '/project',
    image_id: 'ubuntu',
    policy_ref: undefined,
    model_alias: undefined,
    fresh: true,
    save_chat: false,
  })
  expect(mocks.api.sessionAction).toHaveBeenCalledWith(session.id, 'start')
  fireEvent.click(stop)
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Stop session' })).toBeNull())
  expect(mocks.api.sessionAction).toHaveBeenCalledWith(session.id, 'stop')
})

it('distinguishes setup, announced clients and calls with an elapsed time', () => {
  const now = Date.parse('2026-11-28T12:00:05Z')
  expect(claudeStatus(initial, false, now)).toBe('Not set up')
  expect(claudeStatus({ ...initial, client }, false, now)).toBe('Waiting for Claude')
  expect(
    claudeStatus({ ...initial, last_call: { client, at: session.created_at } }, false, now),
  ).toBe('Connected: Claude Desktop 1.2.3, last call 5 s ago')
})
