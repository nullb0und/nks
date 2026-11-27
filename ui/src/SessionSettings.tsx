import { useEffect, useRef, useState, type FormEvent, type Ref } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { effectiveDefaults, type Defaults, type SessionOptions } from './desktop'
import './settings.css'

export interface SessionLaunch {
  image_id: string
  policy_ref?: string
  model_alias?: string
  fresh: boolean
  project_root: string
  save_chat: boolean
}

function ContainerFields({
  value,
  options,
  change,
  modelGateway,
}: {
  value: Defaults
  options: SessionOptions
  change: (value: Defaults) => void
  modelGateway: boolean
}) {
  return (
    <>
      {modelGateway && (
        <label>
          Model
          <select
            value={value.model_alias}
            onChange={(event) => change({ ...value, model_alias: event.target.value })}
          >
            {options.model_aliases.map((alias) => (
              <option key={alias}>{alias}</option>
            ))}
          </select>
        </label>
      )}
      <label>
        Image
        <select
          value={value.image_id}
          onChange={(event) => change({ ...value, image_id: event.target.value })}
        >
          {options.images.map((image) => (
            <option key={image.id} value={image.id}>
              {image.name}
            </option>
          ))}
        </select>
      </label>
      <label>
        Policy preset
        <select
          value={value.policy_ref}
          onChange={(event) => change({ ...value, policy_ref: event.target.value })}
        >
          <option value="">Default policy</option>
          {options.policy_presets.map((name) => (
            <option key={name}>{name}</option>
          ))}
        </select>
      </label>
      <label className="settings-check">
        <input
          type="checkbox"
          checked={value.fresh}
          onChange={(event) => change({ ...value, fresh: event.target.checked })}
        />
        Fresh container
      </label>
    </>
  )
}

export function SessionSettings({
  defaults,
  options,
  save,
  modelGateway = true,
}: {
  defaults: Defaults
  options: SessionOptions
  save: (value: Defaults) => Promise<void>
  modelGateway?: boolean
}) {
  const [value, setValue] = useState(() => effectiveDefaults(defaults, options))
  const [pending, setPending] = useState(false)
  const [result, setResult] = useState<'saved' | 'error'>()
  async function submit(event: FormEvent) {
    event.preventDefault()
    setPending(true)
    try {
      await save(value)
      setResult('saved')
    } catch {
      setResult('error')
    } finally {
      setPending(false)
    }
  }

  return (
    <section className="panel desktop-settings" aria-label="Session defaults">
      <h2>Session defaults</h2>
      <form className="settings-fields" onSubmit={(event) => void submit(event)}>
        <ContainerFields
          value={value}
          options={options}
          modelGateway={modelGateway}
          change={(next) => {
            setValue(next)
            setResult(undefined)
          }}
        />
        <button type="submit" disabled={pending}>
          Save defaults
        </button>
      </form>
      {result === 'saved' && <p role="status">Defaults saved.</p>}
      {result === 'error' && <p role="alert">Could not save defaults.</p>}
      {defaults.recent_projects.length > 0 && (
        <>
          <h3>Recent project folders</h3>
          <ul className="settings-paths">
            {defaults.recent_projects.map((path) => (
              <li key={path}>{path}</li>
            ))}
          </ul>
        </>
      )}
    </section>
  )
}

export function SessionLaunchForm({
  defaults,
  options,
  close,
  start,
  pending,
  modelGateway,
  folderButton,
}: {
  defaults: Defaults
  options: SessionOptions
  close?: () => void
  start: (launch: SessionLaunch) => Promise<void>
  pending: boolean
  modelGateway: boolean
  folderButton?: Ref<HTMLButtonElement>
}) {
  const [value, setValue] = useState(() => effectiveDefaults(defaults, options))
  const [folder, setFolder] = useState('')
  const [saveChat, setSaveChat] = useState(true)
  const [picking, setPicking] = useState(false)
  const [error, setError] = useState('')
  async function pick() {
    setPicking(true)
    setError('')
    try {
      const path = await invoke<string | null>('choose_project_folder')
      if (path) setFolder(path)
    } catch {
      setError('Could not open the project folder picker.')
    } finally {
      setPicking(false)
    }
  }
  async function submit(event: FormEvent) {
    event.preventDefault()
    if (!folder || picking || pending) return
    setError('')
    try {
      await start({
        project_root: folder,
        image_id: value.image_id,
        model_alias: modelGateway ? value.model_alias : undefined,
        policy_ref: value.policy_ref || undefined,
        fresh: value.fresh,
        save_chat: modelGateway && saveChat,
      })
    } catch {
      setError('Could not start a session. Check the project folder and runtime configuration.')
    }
  }
  return (
    <>
      {error && <p role="alert">{error}</p>}
      <form className="settings-fields" onSubmit={(event) => void submit(event)}>
        <ContainerFields
          value={value}
          options={options}
          change={setValue}
          modelGateway={modelGateway}
        />
        <div className="settings-folder">
          <span>Project folder</span>
          <output aria-label="Selected project folder">
            {folder || 'Select a project folder to start.'}
          </output>
          <button
            type="button"
            ref={folderButton}
            disabled={picking || pending}
            onClick={() => void pick()}
          >
            Choose folder…
          </button>
        </div>
        {defaults.recent_projects.length > 0 && (
          <label>
            Recent project folders
            <select
              value={defaults.recent_projects.includes(folder) ? folder : ''}
              onChange={(event) => setFolder(event.target.value)}
            >
              <option value="">Choose a recent folder</option>
              {defaults.recent_projects.map((path) => (
                <option key={path}>{path}</option>
              ))}
            </select>
          </label>
        )}
        {modelGateway && (
          <label className="settings-check">
            <input
              type="checkbox"
              checked={saveChat}
              onChange={(event) => setSaveChat(event.target.checked)}
            />
            Save chat locally
          </label>
        )}
        <div className="settings-actions">
          <button type="submit" disabled={!folder || !value.image_id || pending || picking}>
            Start session
          </button>
          {close && (
            <button type="button" disabled={pending || picking} onClick={close}>
              Cancel
            </button>
          )}
        </div>
      </form>
    </>
  )
}

export function StartSessionDialog({
  defaults,
  options,
  close,
  start,
  pending,
}: {
  defaults: Defaults
  options: SessionOptions
  close: () => void
  start: (launch: SessionLaunch) => Promise<void>
  pending: boolean
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const element = dialog.current
    element?.showModal()
    return () => {
      element?.close()
    }
  }, [])
  return (
    <dialog
      ref={dialog}
      className="desktop-settings start-session"
      aria-labelledby="start-session-title"
      onCancel={(event) => {
        event.preventDefault()
        if (!pending) close()
      }}
    >
      <h2 id="start-session-title">Start a session</h2>
      <SessionLaunchForm
        defaults={defaults}
        options={options}
        close={close}
        start={start}
        pending={pending}
        modelGateway
      />
    </dialog>
  )
}
