import { useEffect, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import type { SupervisorApiClient } from './supervisorApi'
import { clientLabel } from './uiState'

interface Setup {
  bridge: { command: string; args: string[] }
  config_path: string
  extension: string | null
  windows: boolean
}

interface Feedback {
  message: string
  backup?: string | null
  error?: boolean
}

function cliCommand(setup: Setup): string {
  const { command, args } = setup.bridge
  const quote = (value: string) => "'" + value.replace(/'/g, setup.windows ? "''" : "'\\''") + "'"
  return [
    'claude mcp add --scope user --transport stdio sandbox --',
    ...[command, ...args].map(quote),
  ].join(' ')
}

function messageFor(error: unknown): Feedback {
  if (typeof error === 'string') return { message: error, error: true }
  if (
    error &&
    typeof error === 'object' &&
    'message' in error &&
    typeof error.message === 'string'
  ) {
    const backup = 'backup' in error && typeof error.backup === 'string' ? error.backup : null
    return { message: error.message, backup, error: true }
  }
  return { message: 'Claude setup could not complete this action.', error: true }
}

export function ClaudeSetup({ api }: { api?: SupervisorApiClient }) {
  const [setup, setSetup] = useState<Setup>()
  const [pending, setPending] = useState(false)
  const [feedback, setFeedback] = useState<Feedback>()
  const [attempt, setAttempt] = useState(0)
  const [test, setTest] = useState({ message: '', connected: false })

  useEffect(() => {
    let active = true
    void invoke<Setup>('claude_setup').then(
      (info) => {
        if (active) setSetup(info)
      },
      (error: unknown) => {
        if (active) setFeedback(messageFor(error))
      },
    )
    return () => {
      active = false
    }
  }, [])

  useEffect(() => {
    if (!api || !attempt) return
    const controller = new AbortController()
    const { signal } = controller
    const deadline = Date.now() + 120_000
    let timer: ReturnType<typeof setTimeout>

    async function waitForSessionInfo(client: SupervisorApiClient) {
      const baseline = (await client.mcpStatus(signal)).last_session_info?.request_id
      if (signal.aborted) return
      setTest({ message: 'Waiting for Claude to call session_info…', connected: false })

      async function poll() {
        try {
          const result = (await client.mcpStatus(signal)).last_session_info
          if (signal.aborted) return
          if (result && result.request_id !== baseline) {
            const name = clientLabel(result.client.name, result.client.version)
            setTest({ message: name ? `Connected to ${name}` : 'Connected', connected: true })
          } else if (Date.now() >= deadline) {
            setTest({
              message:
                'Connection timed out. Check that Claude loaded the Sandbox tools and try again.',
              connected: false,
            })
          } else {
            timer = setTimeout(() => void poll(), 750)
          }
        } catch (error) {
          if (!signal.aborted) setTest({ message: messageFor(error).message, connected: false })
        }
      }
      timer = setTimeout(() => void poll(), 750)
    }

    void waitForSessionInfo(api).catch((error: unknown) => {
      if (!signal.aborted) setTest({ message: messageFor(error).message, connected: false })
    })
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [api, attempt])

  async function updateConfig(connect: boolean) {
    setPending(true)
    setFeedback(undefined)
    try {
      const result = await invoke<{ changed: boolean; backup: string | null } | null>(
        'update_claude_config',
        { connect },
      )
      if (result) {
        const message = connect
          ? 'SAW is in the config. Quit and reopen Claude Desktop.'
          : result.changed
            ? 'SAW was removed from the config. Quit and reopen Claude Desktop.'
            : 'There was no SAW config entry to remove.'
        setFeedback({ message, backup: result.backup })
      }
    } catch (error) {
      setFeedback(messageFor(error))
    } finally {
      setPending(false)
    }
  }

  async function copy(text: string, label: string) {
    try {
      await navigator.clipboard.writeText(text)
      setFeedback({ message: label + ' copied.' })
    } catch {
      setFeedback({
        message: 'The clipboard is unavailable. Select and copy the text manually.',
        error: true,
      })
    }
  }

  const command = setup ? cliCommand(setup) : ''
  const stateDirectory = setup?.bridge.args[2]
  return (
    <section
      id="claude-setup"
      className="panel desktop-settings claude-setup"
      aria-labelledby="claude-setup-title"
    >
      <h2 id="claude-setup-title">Claude setup</h2>
      <p>
        SAW controls what Claude does through SAW tools. Disable other local extensions and built-in
        tools with shell or file access while using the sandbox.
      </p>
      {setup && (
        <>
          <section aria-labelledby="claude-extension-title">
            <h3 id="claude-extension-title">Claude Desktop extension</h3>
            {setup.extension ? (
              <>
                <ol className="home-steps">
                  <li>
                    In Claude Desktop, open Settings → Desktop app and select Manage next to
                    Extensions. In the older layout, open Settings → Extensions.
                  </li>
                  <li>
                    Open Advanced settings, select{' '}
                    {setup.windows ? 'Install extension' : 'Install Extension'}, and choose{' '}
                    <code>{setup.extension}</code>.
                  </li>
                  <li>
                    In the extension settings, choose this file for{' '}
                    <strong>SAW bridge executable</strong>.
                  </li>
                </ol>
                <pre className="claude-entry">{setup.bridge.command}</pre>
                {stateDirectory && (
                  <p>
                    Enter <code>{stateDirectory}</code> for <strong>SAW state directory</strong>.
                  </p>
                )}
                <div className="settings-actions">
                  <button
                    type="button"
                    onClick={() => {
                      void invoke('reveal_claude_extension').catch((error: unknown) =>
                        setFeedback(messageFor(error)),
                      )
                    }}
                  >
                    Show extension file
                  </button>
                  <button
                    type="button"
                    onClick={() => void copy(setup.bridge.command, 'Bridge path')}
                  >
                    Copy bridge path
                  </button>
                </div>
              </>
            ) : (
              <p>This build has no extension file. Use the config option below.</p>
            )}
            <p>
              In Claude Desktop, you can always allow the SAW tools. SAW policy still checks every
              call. Manual approval works too and prompts you each time.
            </p>
          </section>
          <details open={!setup.extension || undefined}>
            <summary>Use Claude Desktop’s config file</summary>
            <p>
              Quit Claude Desktop before connecting or disconnecting. SAW asks for confirmation and
              backs up the existing config before changing the sandbox entry.
            </p>
            <p>
              <code>{setup.config_path}</code>
            </p>
            <div className="settings-actions">
              <button type="button" disabled={pending} onClick={() => void updateConfig(true)}>
                Connect automatically
              </button>
              <button type="button" disabled={pending} onClick={() => void updateConfig(false)}>
                Disconnect
              </button>
            </div>
            <p>To remove the extension itself, use Claude Desktop’s Extensions settings.</p>
            <details>
              <summary>Manual server entry</summary>
              <p>
                Add this entry under <code>mcpServers</code> and restart Claude Desktop.
              </p>
              <pre className="claude-entry" aria-label="Claude MCP server entry">
                {JSON.stringify({ sandbox: setup.bridge }, null, 2)}
              </pre>
            </details>
          </details>
          <section aria-labelledby="claude-code-title">
            <h3 id="claude-code-title">Claude Code</h3>
            <p>Run this command in {setup.windows ? 'PowerShell' : 'your terminal'}.</p>
            <pre className="claude-entry">{command}</pre>
            <button type="button" onClick={() => void copy(command, 'Claude Code command')}>
              Copy command
            </button>
          </section>
        </>
      )}
      {feedback && (
        <div
          className={feedback.error ? 'error' : 'notice'}
          role={feedback.error ? 'alert' : 'status'}
        >
          <p>{feedback.message}</p>
          {feedback.backup && (
            <p>
              Backup saved to <code>{feedback.backup}</code>
            </p>
          )}
        </div>
      )}
      <section aria-labelledby="claude-test-title">
        <h3 id="claude-test-title">Test the connection</h3>
        <p>
          Select Test connection, then ask Claude to call <code>session_info</code> using the
          Sandbox tools. You can start a session on Home when you’re ready to use them.
        </p>
        <button
          type="button"
          disabled={!api}
          onClick={() => {
            setTest({ message: 'Starting connection test…', connected: false })
            setAttempt((value) => value + 1)
          }}
        >
          Test connection
        </button>
        {test.message && (
          <p role="status" className={`home-connection${test.connected ? ' connected' : ''}`}>
            <span className="dot" aria-hidden="true" />
            {test.message}
          </p>
        )}
      </section>
    </section>
  )
}
