import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, test, vi } from 'vitest'
import type { Finding, Scan, ScanDetail } from './api.ts'
import { App } from './App.tsx'

const scan: Scan = {
  id: 'scan-1',
  project: { id: 1, name: 'Shop' },
  source: 'paste',
  label: 'app.py',
  status: 'done',
  error: null,
  created_at: '2026-12-26T10:00:00Z',
  started_at: '2026-12-26T10:00:00Z',
  finished_at: '2026-12-26T10:00:03Z',
  files_scanned: 2,
  lines_scanned: 1500,
  high: 1,
  medium: 1,
  low: 0,
  file_error_count: 0,
}

const finding: Finding = {
  id: 1,
  rule_id: 'SR001',
  title: 'SQL injection',
  severity: 'high',
  confidence: 'high',
  owasp: 'A05:2025 Injection',
  cwe: 'CWE-89',
  path: 'app.py',
  line: 18,
  column: 5,
  end_line: 18,
  snippet: 'cursor.execute(query)',
  message: '`user_id` is inserted into the SQL text.',
  recommendation: 'Pass values as query parameters.',
  example_fix: 'cursor.execute(query, (user_id,))',
  related_line: 17,
}

const detail: ScanDetail = {
  ...scan,
  findings: [
    finding,
    { ...finding, id: 2, rule_id: 'SR004', title: 'Weak cryptography', severity: 'medium', path: 'b.py' },
  ],
  file_errors: [],
}

type Reply = { status?: number; body?: unknown }
let replies: Record<string, Reply | Reply[]>
let requests: { path: string; body: unknown }[]

beforeEach(() => {
  requests = []
  replies = { 'GET /api/projects': { body: [] } }
  vi.stubGlobal('fetch', async (path: string, options?: RequestInit) => {
    const key = `${options?.method ?? 'GET'} ${path}`
    requests.push({ path: key, body: options?.body })
    const reply = replies[key]
    const next = Array.isArray(reply) ? (reply.length > 1 ? reply.shift() : reply[0]) : reply
    if (!next) return Response.json({ detail: `No reply for ${key}` }, { status: 404 })
    if (next.status === 204) return new Response(null, { status: 204 })
    return Response.json(next.body, { status: next.status ?? 200 })
  })
})

function openPage(path: string) {
  window.history.pushState({}, '', path)
  render(<App />)
  return userEvent.setup()
}

test('scanning the example shows the result', async () => {
  replies['POST /api/scans'] = { status: 202, body: { ...scan, status: 'queued' } }
  replies['GET /api/scans/scan-1'] = [
    { body: { ...detail, status: 'queued', findings: [] } },
    { body: detail },
  ]
  const user = openPage('/')
  const button = screen.getByRole('button', { name: 'Scan code' })
  expect(button).toBeDisabled()

  await user.click(screen.getByRole('button', { name: 'Load an example' }))
  await user.type(screen.getByLabelText(/Project name/), 'Shop')
  await user.click(button)

  expect(await screen.findByRole('heading', { name: 'Scanning app.py…' })).toBeVisible()
  expect(await screen.findByRole('heading', { name: '2 problems found' }, { timeout: 3000 })).toBeVisible()
  const sent = JSON.parse(requests.find((r) => r.path === 'POST /api/scans')!.body as string)
  expect(sent.project).toBe('Shop')
  expect(sent.code).toContain('pickle.loads')
})

test('uploading a file', async () => {
  replies['POST /api/scans/upload'] = { status: 202, body: scan }
  replies['GET /api/scans/scan-1'] = { body: detail }
  const user = openPage('/')
  await user.click(screen.getByRole('radio', { name: 'Upload' }))
  await user.upload(screen.getByLabelText(/A .py file/), new File(['x = 1'], 'tool.py'))
  await user.click(screen.getByRole('button', { name: 'Scan file' }))
  await screen.findByRole('heading', { name: '2 problems found' })
  const body = requests.find((r) => r.path === 'POST /api/scans/upload')!.body as FormData
  expect((body.get('file') as File).name).toBe('tool.py')
})

test('a refused scan shows the reason and keeps the input', async () => {
  replies['POST /api/scans/github'] = { status: 422, body: { detail: 'Enter a repository like owner/name' } }
  const user = openPage('/')
  await user.click(screen.getByRole('radio', { name: 'GitHub' }))
  await user.type(screen.getByLabelText('Public repository'), 'nonsense')
  await user.click(screen.getByRole('button', { name: 'Scan repository' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('Enter a repository like owner/name')
  expect(screen.getByLabelText('Public repository')).toHaveValue('nonsense')
})

test('findings are explained and can be filtered', async () => {
  replies['GET /api/scans/scan-1'] = { body: detail }
  const user = openPage('/scans/scan-1')
  const card = (await screen.findByRole('heading', { name: /SQL injection/ })).closest('article')!
  expect(card).toHaveTextContent('user_id is inserted into the SQL text. The string is built on line 17.')
  expect(within(card).getByRole('link', { name: 'CWE-89' })).toHaveAttribute(
    'href',
    'https://cwe.mitre.org/data/definitions/89.html',
  )
  expect(screen.getByText('Checked 2 files with 1,500 lines in 3 seconds.')).toBeVisible()
  expect(screen.queryByRole('radio', { name: /Low/ })).toBeNull()

  await user.click(screen.getByRole('radio', { name: /Medium 1/ }))
  expect(screen.queryByRole('heading', { name: /SQL injection/ })).toBeNull()
  expect(screen.getByRole('heading', { name: 'b.py' })).toBeVisible()

  await user.selectOptions(screen.getByLabelText('Kind of problem'), 'SQL injection')
  expect(screen.getByText('No problems match both filters.')).toBeVisible()
})

test('code from a scan is shown as text, not as HTML', async () => {
  const snippet = '<img src=x onerror="alert(1)">'
  replies['GET /api/scans/scan-1'] = { body: { ...detail, findings: [{ ...finding, snippet, path: snippet }] } }
  openPage('/scans/scan-1')
  await screen.findByRole('heading', { name: snippet })
  expect(document.querySelector('img')).toBeNull()
})

test('a scan without problems does not claim that the code is safe', async () => {
  replies['GET /api/scans/scan-1'] = { body: { ...detail, high: 0, medium: 0, findings: [] } }
  openPage('/scans/scan-1')
  expect(await screen.findByRole('heading', { name: 'No problems found' })).toBeVisible()
  expect(screen.getByText(/cannot prove that the code is safe/)).toBeVisible()
})

test('a failed scan shows why', async () => {
  replies['GET /api/scans/scan-1'] = {
    body: { ...detail, status: 'failed', error: 'app.py could not be scanned', findings: [] },
  }
  openPage('/scans/scan-1')
  expect(await screen.findByText('app.py could not be scanned')).toBeVisible()
})

test('files that were not scanned are listed', async () => {
  replies['GET /api/scans/scan-1'] = {
    body: { ...detail, file_error_count: 3, file_errors: [{ path: 'old.py', message: 'syntax error on line 1' }] },
  }
  openPage('/scans/scan-1')
  expect(await screen.findByText('3 files not completely scanned')).toBeVisible()
  expect(screen.getByText('and 2 more')).toBeInTheDocument()
})

test('a project shows its history and can be deleted', async () => {
  const older = { ...scan, id: 'scan-0', created_at: '2026-12-25T10:00:00Z', high: 4 }
  replies['GET /api/projects/1'] = { body: { id: 1, name: 'Shop', scan_count: 2, latest_scan: scan } }
  replies['GET /api/scans?project_id=1&limit=100'] = { body: { items: [scan, older], total: 2 } }
  replies['DELETE /api/projects/1'] = { status: 204 }
  const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true)
  const user = openPage('/projects/1')

  await screen.findByRole('heading', { name: 'Problems found in each scan' })
  const columns = screen.getAllByRole('link', { name: /^Scan of/ })
  expect(columns.map((column) => column.getAttribute('href'))).toEqual(['/scans/scan-0', '/scans/scan-1'])
  expect(columns[0]).toHaveAccessibleName(/5 problems \(4 high, 1 medium, 0 low\)/)

  const remove = screen.getByRole('button', { name: 'Delete this project' })
  await user.click(remove)
  expect(requests.some((r) => r.path.startsWith('DELETE'))).toBe(false)
  await user.click(remove)
  expect(await screen.findByRole('heading', { name: 'Find security problems in Python code' })).toBeVisible()
  expect(confirm).toHaveBeenCalledTimes(2)
})

test('missing pages and scans are explained', async () => {
  openPage('/scans/unknown')
  expect(await screen.findByRole('heading', { name: 'This scan cannot be shown' })).toBeVisible()
})
