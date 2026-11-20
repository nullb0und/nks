import { useEffect, useState, type FormEvent } from 'react'
import { invoke } from '@tauri-apps/api/core'
import type { Account } from './desktop'
import './settings.css'

const messages: Record<string, string> = {
  gateway_unconfigured: 'Set SAW_MODEL_GATEWAY_URL and restart the desktop app.',
  gateway_unavailable: 'The Gateway is unavailable. Try again in a moment.',
  auth_rejected: 'Sign-in failed. Check your email and password and verify your email.',
  invalid_input: 'Check the fields and try again. Use the latest code from your email.',
  rate_limited: 'Too many attempts. Wait and try again.',
  keychain_unavailable:
    'The system keychain is unavailable. Unlock it or choose to stay signed in for this session only.',
  session_expired: 'Your Gateway session expired. Sign in again.',
  logout_remote_failed: 'Signed out on this device. The Gateway could not confirm remote sign-out.',
  already_signed_in: 'You are already signed in.',
}

type Screen = 'login' | 'register' | 'verify' | 'reset-request' | 'reset-confirm'

export function AccountPanel({
  account,
  update,
  signOut,
}: {
  account: Account
  update: (next: Account) => void
  signOut: () => Promise<void>
}) {
  const [screen, setScreen] = useState<Screen>('login')
  const [invite, setInvite] = useState<boolean | null>(null)
  const [error, setError] = useState<string>()
  const [notice, setNotice] = useState<string>()
  const [sessionOnly, setSessionOnly] = useState(false)
  const [pending, setPending] = useState(false)
  const issue = error ?? account.issue
  const allowSessionOnly = issue === 'keychain_unavailable' || sessionOnly

  useEffect(() => {
    if (screen !== 'register') return
    let active = true
    void invoke<{ invite_required: boolean | null }>('registration_config').then(
      (result) => {
        if (active) setInvite(result.invite_required)
      },
      () => {
        if (active) setInvite(null)
      },
    )
    return () => {
      active = false
    }
  }, [screen])

  function select(next: Screen) {
    setError(undefined)
    setNotice(undefined)
    setScreen(next)
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending) return
    const form = event.currentTarget
    const data = new FormData(form)
    const field = (name: string) => String(data.get(name) ?? '')
    setPending(true)
    setError(undefined)
    setNotice(undefined)
    try {
      if (screen === 'login') {
        update(
          await invoke<Account>('login', {
            email: field('email'),
            password: field('password'),
            sessionOnly,
          }),
        )
      } else if (screen === 'register') {
        await invoke('register', {
          email: field('email'),
          password: field('password'),
          inviteCode: field('invite'),
        })
        setScreen('verify')
        setNotice(
          'Check your email. If registration was accepted, you will receive a verification code.',
        )
      } else if (screen === 'verify') {
        await invoke('verify_email', { token: field('token') })
        setScreen('login')
        setNotice('Email verified. You can sign in.')
      } else if (screen === 'reset-request') {
        await invoke('request_password_reset', { email: field('email') })
        setScreen('reset-confirm')
        setNotice('If the account is eligible, you will receive a password reset code.')
      } else {
        await invoke('confirm_password_reset', {
          token: field('token'),
          password: field('password'),
        })
        setScreen('login')
        setNotice('Password updated. Sign in with your new password.')
      }
    } catch (code) {
      setError(typeof code === 'string' ? code : 'gateway_unavailable')
    } finally {
      for (const key of ['password', 'token', 'invite']) data.delete(key)
      for (const key of ['password', 'token', 'invite']) {
        const input = form.elements.namedItem(key)
        if (input instanceof HTMLInputElement) input.value = ''
      }
      setPending(false)
    }
  }

  const title = {
    login: 'Sign in',
    register: 'Register',
    verify: 'Verify email',
    'reset-request': 'Request password reset',
    'reset-confirm': 'Reset password',
  }[screen]

  return (
    <section className="panel desktop-settings" aria-label="Gateway account">
      <h2>{account.user ? 'Gateway account' : title}</h2>
      {issue && (
        <p role="alert" className="error">
          {messages[issue] ?? 'Check the fields and try again.'}
        </p>
      )}
      {notice && <p role="status">{notice}</p>}
      {account.user ? (
        <>
          <p>{account.user.email}</p>
          <p>
            {account.session_only
              ? 'Signed in for this session only'
              : 'Signed in with system keychain'}
          </p>
          <button
            type="button"
            disabled={pending}
            onClick={() => {
              setPending(true)
              void signOut()
                .catch(() => setError('gateway_unavailable'))
                .finally(() => setPending(false))
            }}
          >
            Sign out
          </button>
        </>
      ) : (
        <>
          <form key={screen} className="settings-fields" onSubmit={(event) => void submit(event)}>
            {(['login', 'register', 'reset-request'] as Screen[]).includes(screen) && (
              <label>
                Email
                <input name="email" type="email" required maxLength={254} autoComplete="username" />
              </label>
            )}
            {(['login', 'register', 'reset-confirm'] as Screen[]).includes(screen) && (
              <label>
                Password
                <input
                  name="password"
                  type="password"
                  required
                  minLength={screen === 'login' ? 1 : 12}
                  maxLength={128}
                  autoComplete={screen === 'login' ? 'current-password' : 'new-password'}
                />
              </label>
            )}
            {screen === 'register' && invite !== false && (
              <label>
                Invite code
                <input name="invite" required={invite === true} maxLength={256} />
              </label>
            )}
            {(screen === 'verify' || screen === 'reset-confirm') && (
              <label>
                {screen === 'verify' ? 'Verification code' : 'Reset code'}
                <input
                  name="token"
                  type="password"
                  required
                  minLength={43}
                  maxLength={43}
                  autoComplete="off"
                />
              </label>
            )}
            {screen === 'login' && allowSessionOnly && (
              <label className="settings-check">
                <input
                  type="checkbox"
                  checked={sessionOnly}
                  onChange={(event) => setSessionOnly(event.target.checked)}
                />
                Stay signed in for this session only
              </label>
            )}
            <button type="submit" disabled={pending}>
              {title}
            </button>
          </form>
          <div className="settings-actions">
            {screen !== 'login' && (
              <button type="button" disabled={pending} onClick={() => select('login')}>
                Back to sign in
              </button>
            )}
            {screen === 'login' && (
              <>
                <button type="button" disabled={pending} onClick={() => select('register')}>
                  Register
                </button>
                <button type="button" disabled={pending} onClick={() => select('verify')}>
                  Verify email
                </button>
                <button type="button" disabled={pending} onClick={() => select('reset-request')}>
                  Forgot password?
                </button>
              </>
            )}
            {screen === 'reset-request' && (
              <button type="button" disabled={pending} onClick={() => select('reset-confirm')}>
                I already have a reset code
              </button>
            )}
          </div>
        </>
      )}
    </section>
  )
}
