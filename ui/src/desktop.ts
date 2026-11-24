import { useEffect, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import type { SupervisorApiClient } from './supervisorApi'

export interface Account {
  user: { id: string; email: string; email_verified: boolean } | null
  session_only: boolean
  issue: string | null
}

export interface Defaults {
  model_alias: string
  image_id: string
  policy_ref: string
  fresh: boolean
  recent_projects: string[]
}

export interface SessionOptions {
  images: { id: string; name: string; description: string }[]
  policy_presets: string[]
  model_aliases: string[]
}

export const blankAccount: Account = { user: null, session_only: false, issue: null }

export function useAccount(enabled: boolean) {
  const [account, setAccount] = useState<Account>()
  useEffect(() => {
    if (!enabled) return
    let active = true
    let receivedUpdate = false
    const listener = listen<Account>('account-changed', ({ payload }) => {
      receivedUpdate = true
      if (active) setAccount(payload)
    })
    void listener
      .then(() => invoke<Account>('current_user'))
      .then(
        (value) => {
          if (active && !receivedUpdate) setAccount(value)
        },
        () => {
          if (active) setAccount({ ...blankAccount, issue: 'gateway_unavailable' })
        },
      )
    return () => {
      active = false
      void listener.then(
        (unlisten) => unlisten(),
        () => {},
      )
    }
  }, [enabled])
  return { account, setAccount }
}

export function useDefaults(enabled: boolean, api?: SupervisorApiClient) {
  const [defaults, setDefaults] = useState<Defaults>()
  const [options, setOptions] = useState<SessionOptions>()
  const [settingsError, setSettingsError] = useState(false)
  const [catalogError, setCatalogError] = useState(false)
  useEffect(() => {
    if (!enabled) return
    let active = true
    void invoke<Defaults>('load_settings').then(
      (value) => {
        if (active) setDefaults(value)
      },
      () => {
        if (active) setSettingsError(true)
      },
    )
    return () => {
      active = false
    }
  }, [enabled])
  useEffect(() => {
    if (!api) return
    let active = true
    void Promise.all([api.images(), api.sessionOptions()]).then(
      ([images, catalog]) => {
        if (active) {
          setOptions({ images, ...catalog })
          setCatalogError(false)
        }
      },
      () => {
        if (active) setCatalogError(true)
      },
    )
    return () => {
      active = false
    }
  }, [api])
  async function save(value: Defaults) {
    await invoke('save_settings', { settings: value })
    setDefaults(value)
  }
  return { defaults, options, save, settingsError, catalogError }
}

export function effectiveDefaults(defaults: Defaults, options: SessionOptions): Defaults {
  return {
    ...defaults,
    model_alias: options.model_aliases.includes(defaults.model_alias)
      ? defaults.model_alias
      : (options.model_aliases[0] ?? ''),
    image_id: options.images.some(({ id }) => id === defaults.image_id)
      ? defaults.image_id
      : (options.images[0]?.id ?? ''),
    policy_ref: options.policy_presets.includes(defaults.policy_ref) ? defaults.policy_ref : '',
  }
}
