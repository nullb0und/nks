// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { Reports } from './Reports'
import { SupervisorApiClient } from './supervisorApi'

afterEach(cleanup)

it('lists stopped sessions, copies an explicitly requested prompt, and saves plain report text', async () => {
  const requests: { path: string; method?: string; body?: string }[] = []
  const prompt = 'Call get_report_data with code ABCD-EFG'
  const copy = vi.fn().mockResolvedValue(undefined)
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: copy } })
  const api = new SupervisorApiClient(1234, 'test', async (url, init) => {
    const path = new URL(String(url)).pathname
    requests.push({ path, method: init?.method, body: init?.body as string | undefined })
    if (path === '/event-sessions')
      return Response.json([
        { id: 'running', state: 'running', created_at: '2026-11-29T10:00:00Z' },
        { id: 'stopped', state: 'stopped', created_at: '2026-11-29T09:00:00Z' },
      ])
    if (path.endsWith('/report-code'))
      return Response.json({ code: 'ABCD-EFG', expires_in: 600, prompt })
    if (init?.method === 'POST') return new Response(null, { status: 204 })
    return Response.json({
      report: '',
      summary: {
        task_summaries: ['Review docs'],
        actions: [{ at: '2026-11-29T09:00:00Z', tool: 'run_command', decision: 'declined' }],
        file_changes: [{ path: 'README.md', lines_added: 2, lines_removed: 1 }],
        network_hosts: ['example.org'],
        totals: { actions: 1, allowed: 0, declined: 1, files_changed: 1, network_hosts: 1 },
        by_tool: { run_command: 1 },
        truncated: false,
      },
    })
  })
  render(<Reports api={api} />)
  const generate = await screen.findByRole('button', { name: 'Generate report with Claude' })
  expect(screen.getAllByRole('option')).toHaveLength(1)
  expect(requests.some((r) => r.path.endsWith('/report-code'))).toBe(false)
  expect(screen.getByText('README.md: +2 −1')).toBeTruthy()
  fireEvent.click(generate)
  await screen.findByText(/Prompt copied/)
  expect(copy).toHaveBeenCalledWith(prompt)
  fireEvent.change(screen.getByLabelText('Paste report'), {
    target: { value: '<script>plain text</script>' },
  })
  fireEvent.click(screen.getByRole('button', { name: 'Save report locally' }))
  await screen.findByText('Report saved locally.')
  expect(requests[requests.length - 1]?.body).toBe(
    JSON.stringify({ text: '<script>plain text</script>' }),
  )
})
