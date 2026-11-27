import type { McpStatus } from './supervisorApi'

export function connectionLabel(phase: string) {
  if (phase === 'connected') return 'Connected'
  if (phase === 'failed') return 'Connection failed'
  if (phase === 'starting' || phase === 'connecting') return 'Connecting'
  if (phase === 'stopping') return 'Stopping'
  return 'Disconnected'
}
export function clientLabel(name: unknown, version: unknown): string {
  const labels = {
    'claude-desktop': 'Claude Desktop',
    'claude-code': 'Claude Code',
    other: 'MCP client',
  }
  if (name !== 'claude-desktop' && name !== 'claude-code' && name !== 'other') return ''
  const label = labels[name]
  return typeof version === 'string' && version !== 'unknown' && version
    ? `${label} ${version}`
    : label
}

export function claudeStatus(
  status: McpStatus | undefined,
  setupOpened: boolean,
  now: number,
): string {
  if (status?.last_call) {
    const { at, client } = status.last_call
    const seconds = Math.max(0, Math.floor((now - Date.parse(at)) / 1000))
    const elapsed = seconds < 60 ? `${seconds} s` : `${Math.floor(seconds / 60)} min`
    return `Connected: ${clientLabel(client.name, client.version)}, last call ${elapsed} ago`
  }
  return status?.client || setupOpened ? 'Waiting for Claude' : 'Not set up'
}
