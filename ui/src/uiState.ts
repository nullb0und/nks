export function connectionLabel(phase: string) {
  if (phase === 'connected') return 'Connected'
  if (phase === 'failed') return 'Connection failed'
  if (phase === 'starting' || phase === 'connecting') return 'Connecting'
  if (phase === 'stopping') return 'Stopping'
  return 'Disconnected'
}
