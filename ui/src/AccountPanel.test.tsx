// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { invoke } from '@tauri-apps/api/core'
import { afterEach, expect, it, vi } from 'vitest'
import { AccountPanel } from './AccountPanel'
import { blankAccount, type Defaults, type SessionOptions } from './desktop'
import { StartSessionDialog } from './SessionSettings'

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }))
const command = vi.mocked(invoke)

afterEach(() => {
  cleanup()
  command.mockReset()
})

function credentials() {
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'desktop@example.org' } })
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'test-only-password' } })
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
}

it('returns only public account state from native sign-in', async () => {
  const account = {
    ...blankAccount,
    user: { id: 'test', email: 'desktop@example.org', email_verified: true },
  }
  const update = vi.fn()
  command.mockResolvedValueOnce(account)
  render(<AccountPanel account={blankAccount} update={update} signOut={vi.fn()} />)
  credentials()
  await waitFor(() => expect(update).toHaveBeenCalledWith(account))
  expect(command).toHaveBeenCalledWith('login', {
    email: 'desktop@example.org',
    password: 'test-only-password',
    sessionOnly: false,
  })
})

it('shows a safe login error, then offers explicit session-only sign-in without a keychain', async () => {
  command
    .mockRejectedValueOnce('auth_rejected')
    .mockRejectedValueOnce('keychain_unavailable')
    .mockResolvedValueOnce({ ...blankAccount, session_only: true })
  render(<AccountPanel account={blankAccount} update={vi.fn()} signOut={vi.fn()} />)
  credentials()
  expect((await screen.findByRole('alert')).textContent).toMatch(/Sign-in failed/)
  credentials()
  const sessionOnly = await screen.findByRole('checkbox', {
    name: 'Stay signed in for this session only',
  })
  fireEvent.click(sessionOnly)
  credentials()
  expect(command).toHaveBeenLastCalledWith('login', expect.objectContaining({ sessionOnly: true }))
})

it.each([false, true])('uses the Gateway invite requirement (%s)', async (required) => {
  command.mockResolvedValueOnce({ invite_required: required })
  render(<AccountPanel account={blankAccount} update={vi.fn()} signOut={vi.fn()} />)
  fireEvent.click(screen.getByRole('button', { name: 'Register' }))
  await waitFor(() => {
    const invite = screen.queryByLabelText<HTMLInputElement>('Invite code')
    expect(invite?.required ?? false).toBe(required)
    expect(Boolean(invite)).toBe(required)
  })
  expect(command).toHaveBeenCalledWith('registration_config')
})

it('requires a project folder before start and sends the native picker path', async () => {
  vi.stubGlobal('HTMLDialogElement', window.HTMLDialogElement)
  Object.defineProperties(window.HTMLDialogElement.prototype, {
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
  const defaults: Defaults = {
    image_id: 'ubuntu-python',
    model_alias: 'claude-default',
    policy_ref: 'restricted',
    fresh: false,
    recent_projects: [],
  }
  const options: SessionOptions = {
    images: [{ id: 'ubuntu-python', name: 'Ubuntu + Python', description: '' }],
    model_aliases: ['claude-default'],
    policy_presets: ['restricted'],
  }
  const start = vi.fn(async () => {})
  command.mockResolvedValueOnce('F:\\Projects\\example')
  render(
    <StartSessionDialog
      defaults={defaults}
      options={options}
      pending={false}
      close={vi.fn()}
      start={start}
    />,
  )
  const submit = screen.getByRole<HTMLButtonElement>('button', { name: 'Start session' })
  expect(submit.disabled).toBe(true)
  fireEvent.click(submit)
  expect(start).not.toHaveBeenCalled()
  fireEvent.click(screen.getByRole('button', { name: 'Choose folder…' }))
  await waitFor(() => expect(submit.disabled).toBe(false))
  fireEvent.click(submit)
  expect(start).toHaveBeenCalledWith({
    project_root: 'F:\\Projects\\example',
    image_id: 'ubuntu-python',
    policy_ref: 'restricted',
    model_alias: 'claude-default',
    fresh: false,
    save_chat: true,
  })
  vi.unstubAllGlobals()
})
