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
    if (command === 'claude_setup')
      return {
        bridge: { command: '/opt/SAW App/supervisor', args: ['mcp'] },
        config_path: '/home/demo/.config/Claude/claude_desktop_config.json',
        extension: 'saw-claude-linux-x86_64.mcpb',
        windows: false,
      }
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
  await screen.findByRole('button', { name: 'Show extension file' })
  expect(screen.queryByRole('region', { name: 'Gateway account' })).toBeNull()
  expect(mocks.invoke.mock.calls.map(([command]) => command)).not.toContain('current_user')
  fireEvent.click(screen.getByRole('button', { name: 'Home' }))
  expect(screen.getByText('Waiting for Claude')).toBeTruthy()
})

it('tests a fresh session_info call and ignores an earlier successful call', async () => {
  const oldCheck = { request_id: 'earlier', client }
  mocks.api.mcpStatus.mockResolvedValue({ ...initial, session, last_session_info: oldCheck })
  render(<App />)
  fireEvent.click(screen.getByRole('link', { name: 'Open Claude setup' }))
  fireEvent.click(await screen.findByRole('button', { name: 'Test connection' }))
  await screen.findByText('Waiting for Claude to call session_info…')
  expect(screen.queryByText('Connected to Claude Desktop 1.2.3')).toBeNull()
  mocks.api.mcpStatus.mockResolvedValue({
    ...initial,
    last_call: { client, at: session.created_at },
    session,
    last_session_info: { request_id: 'fresh', client },
  })
  const connected = await screen.findByText(
    'Connected to Claude Desktop 1.2.3',
    {},
    { timeout: 2000 },
  )
  expect(connected.classList.contains('connected')).toBe(true)
})

it('shows the config backup on failure and invokes the native disconnect action', async () => {
  const fixture = mocks.invoke.getMockImplementation()!
  mocks.invoke.mockImplementation(async (command: string, options?: { connect: boolean }) => {
    if (command !== 'update_claude_config') return fixture(command)
    if (options?.connect) {
      throw { message: 'Claude config is invalid.', backup: '/test/config-backup.json' }
    }
    return { changed: true, backup: '/test/config-backup.json' }
  })
  render(<App />)
  fireEvent.click(screen.getByRole('link', { name: 'Open Claude setup' }))
  fireEvent.click(await screen.findByText('Use Claude Desktop’s config file'))
  fireEvent.click(screen.getByRole('button', { name: 'Connect automatically' }))
  expect((await screen.findByRole('alert')).textContent).toContain('/test/config-backup.json')
  fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }))
  await screen.findByText('SAW was removed from the config. Quit and reopen Claude Desktop.')
  expect(mocks.invoke).toHaveBeenCalledWith('update_claude_config', { connect: false })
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
