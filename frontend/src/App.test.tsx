import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, test, vi } from 'vitest'
import type { Finding, Me, Scan, ScanDetail } from './api.ts'
import { App } from './App.tsx'

const scan: Scan = {
  id: 'scan-1',
  project: { id: 1, name: 'Shop' },
  source: 'paste',
  label: 'app.py',
  pull_number: null,
  commit: null,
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
  test_findings: 0,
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
  in_test_code: false,
}

const detail: ScanDetail = {
  ...scan,
  findings: [
    finding,
    { ...finding, id: 2, rule_id: 'SR004', title: 'Weak cryptography', severity: 'medium', path: 'b.py' },
  ],
  file_errors: [],
}

const local: Me = { user: { login: 'local', avatar_url: '' }, login_required: false, install_url: null }
const online: Me = {
  user: { login: 'alice', avatar_url: '' },
  login_required: true,
  install_url: 'https://github.com/apps/securereview/installations/new',
}
const visitor: Me = { ...online, user: null }

type Reply = { status?: number; body?: unknown }
let replies: Record<string, Reply | Reply[]>
let requests: { path: string; body: unknown }[]

beforeEach(() => {
  requests = []
  replies = { 'GET /api/projects': { body: [] }, 'GET /api/me': { body: local } }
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
  const button = await screen.findByRole('button', { name: 'Scan code' })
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
  await user.click(await screen.findByRole('radio', { name: 'Upload' }))
  await user.upload(screen.getByLabelText(/A .py file/), new File(['x = 1'], 'tool.py'))
  await user.click(screen.getByRole('button', { name: 'Scan file' }))
  await screen.findByRole('heading', { name: '2 problems found' })
  const body = requests.find((r) => r.path === 'POST /api/scans/upload')!.body as FormData
  expect((body.get('file') as File).name).toBe('tool.py')
})

test('a refused scan shows the reason and keeps the input', async () => {
  replies['POST /api/scans/github'] = { status: 422, body: { detail: 'Enter a repository like owner/name' } }
  const user = openPage('/')
  await user.click(await screen.findByRole('radio', { name: 'GitHub' }))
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

test('findings in test code are folded and not counted', async () => {
  const inTest = { ...finding, id: 3, title: 'Hardcoded secret', path: 'tests/a.py', in_test_code: true }
  const findings = [...detail.findings, inTest]
  replies['GET /api/scans/scan-1'] = { body: { ...detail, test_findings: 1, findings } }
  const user = openPage('/scans/scan-1')
  expect(await screen.findByRole('heading', { name: '2 problems found' })).toBeVisible()
  expect(screen.queryByRole('option', { name: 'Hardcoded secret' })).toBeNull()
  expect(screen.getByText('tests/a.py')).not.toBeVisible()

  await user.click(screen.getByText('1 finding in test code'))
  const card = screen.getByRole('heading', { name: 'Hardcoded secret' }).closest('article')!
  expect(card).toBeVisible()
  expect(card).not.toHaveTextContent('severity')
})

test('a scan that only found something in test code', async () => {
  const findings = [{ ...finding, in_test_code: true }]
  replies['GET /api/scans/scan-1'] = {
    body: { ...detail, high: 0, medium: 0, test_findings: 5, findings },
  }
  openPage('/scans/scan-1')
  expect(await screen.findByRole('heading', { name: 'No problems found outside of test code' })).toBeVisible()
  expect(screen.getByText('5 findings in test code')).toBeVisible()
  expect(screen.getByText('Only 1 of them are listed.')).toBeInTheDocument()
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

test('visitors can sign in and see an example report', async () => {
  replies['GET /api/me'] = { body: visitor }
  openPage('/?login=failed')
  expect(await screen.findByRole('link', { name: 'Sign in with GitHub' })).toHaveAttribute(
    'href',
    '/api/auth/login?next=%2F',
  )
  expect(screen.getByRole('alert')).toHaveTextContent('Signing in did not work')
  expect(screen.getByRole('heading', { name: /SQL injection/ })).toBeVisible()
  expect(requests.map((r) => r.path)).toEqual(['GET /api/me'])
})

test('visitors can scan without a login and see the report once', async () => {
  const { label, findings, file_errors, ...rest } = detail
  replies['GET /api/me'] = { body: visitor }
  replies['POST /api/guest-scans'] = { body: { ...rest, label, findings, file_errors } }
  const user = openPage('/')
  await user.type(await screen.findByLabelText('Python code'), 'x = 1')
  expect(screen.queryByLabelText(/Project name/)).toBeNull()
  await user.click(screen.getByRole('button', { name: 'Scan code' }))

  const heading = await screen.findByRole('heading', { name: '2 problems found' })
  expect(heading).toHaveFocus()
  expect(window.location.pathname).toBe('/report')
  expect(screen.getByRole('heading', { name: /SQL injection/ })).toBeVisible()
  expect(screen.getByText(/disappears when you reload/)).toBeVisible()
  expect(requests.map((r) => r.path)).toEqual(['GET /api/me', 'POST /api/guest-scans'])

  await user.click(screen.getByRole('link', { name: 'New scan' }))
  expect(await screen.findByRole('button', { name: 'Scan code' })).toBeVisible()
})

test('visitors can upload a file and scan a repository', async () => {
  replies['GET /api/me'] = { body: visitor }
  replies['POST /api/guest-scans/upload'] = { status: 422, body: { detail: 'Sign in to scan larger projects.' } }
  replies['POST /api/guest-scans/github'] = { body: { ...detail, high: 0, medium: 0, findings: [] } }
  const user = openPage('/')
  await user.click(await screen.findByRole('radio', { name: 'Upload' }))
  await user.upload(screen.getByLabelText(/A .py file/), new File(['x = 1'], 'tool.py'))
  await user.click(screen.getByRole('button', { name: 'Scan file' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('Sign in to scan larger projects.')

  await user.click(screen.getByRole('radio', { name: 'GitHub' }))
  await user.type(screen.getByLabelText('Public repository'), 'alice/shop')
  await user.click(screen.getByRole('button', { name: 'Scan repository' }))
  expect(await screen.findByRole('heading', { name: 'No problems found' })).toBeVisible()
})

test('people learn where the login goes before they leave', async () => {
  replies['GET /api/me'] = { body: visitor }
  const user = openPage('/report')
  const header = await screen.findByRole('navigation')
  await user.click(await within(header).findByRole('link', { name: 'Sign in' }))
  expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeVisible()
  expect(screen.getByText(/only enter your password there, never on this site/)).toBeVisible()
  expect(screen.getByRole('link', { name: 'Sign in with GitHub' })).toHaveAttribute(
    'href',
    '/api/auth/login?next=%2Freport',
  )
  expect(screen.getByRole('contentinfo')).toHaveTextContent('not part of GitHub')
})

test('a reloaded guest report explains where it went', async () => {
  replies['GET /api/me'] = { body: visitor }
  openPage('/report')
  expect(await screen.findByRole('heading', { name: 'This report is gone' })).toBeVisible()
  expect(screen.getByRole('link', { name: 'Start a new scan' })).toHaveAttribute('href', '/')
})

test('signing out', async () => {
  replies['GET /api/me'] = { body: online }
  replies['POST /api/auth/logout'] = { status: 204 }
  const user = openPage('/')
  expect(await screen.findByText('alice')).toBeVisible()
  expect(screen.getByRole('link', { name: 'Choose repositories' })).toHaveAttribute('href', online.install_url)
  await user.click(screen.getByRole('button', { name: 'Sign out' }))
  expect(await screen.findByRole('link', { name: 'Sign in with GitHub' })).toBeVisible()
  expect(screen.queryByText('alice')).toBeNull()
})

test('a site without login shows nothing about accounts', async () => {
  openPage('/')
  await screen.findByRole('button', { name: 'Scan code' })
  expect(screen.queryByText('local')).toBeNull()
  expect(screen.queryByText(/Sign/)).toBeNull()
  expect(screen.queryByText('Review pull requests')).toBeNull()
})

test('a report opened from GitHub asks for the login and comes back', async () => {
  replies['GET /api/me'] = { body: visitor }
  replies['GET /api/scans/scan-1'] = { status: 401, body: { detail: 'Sign in to continue.' } }
  openPage('/scans/scan-1')
  expect(await screen.findByRole('link', { name: 'Sign in with GitHub' })).toHaveAttribute(
    'href',
    '/api/auth/login?next=%2Fscans%2Fscan-1',
  )
})

test('when the login ends, the start page notices', async () => {
  replies['GET /api/me'] = [{ body: online }, { body: visitor }]
  replies['GET /api/projects'] = { status: 401, body: { detail: 'Sign in to continue.' } }
  openPage('/')
  expect(await screen.findByRole('link', { name: 'Sign in with GitHub' })).toBeVisible()
})

test('the result of a pull request', async () => {
  const pull = { source: 'pull_request', label: 'alice/Shop#12', pull_number: 12, commit: 'abcdef1234' } as const
  replies['GET /api/scans/scan-1'] = { body: { ...detail, ...pull } }
  openPage('/scans/scan-1')
  expect(await screen.findByRole('heading', { name: '2 problems found in the changed lines' })).toBeVisible()
  expect(screen.getByText(/at commit abcdef1/)).toBeVisible()
  expect(screen.getByRole('link', { name: 'pull request 12' })).toHaveAttribute(
    'href',
    'https://github.com/alice/Shop/pull/12',
  )
})

test('the chart of a project leaves out pull requests', async () => {
  const pull: Scan = { ...scan, id: 'pull', source: 'pull_request', label: 'alice/shop#12' }
  const whole: Scan = { ...scan, id: 'whole', source: 'github', label: 'alice/shop' }
  replies['GET /api/projects/1'] = { body: { id: 1, name: 'alice/shop', scan_count: 2, latest_scan: whole } }
  replies['GET /api/scans?project_id=1&limit=100'] = { body: { items: [pull, whole], total: 2 } }
  replies['POST /api/scans/github'] = { status: 202, body: whole }
  const user = openPage('/projects/1')
  expect(await screen.findByText(/After two scans of the whole repository/)).toBeVisible()
  await user.click(screen.getByRole('button', { name: 'Scan again' }))
  const sent = requests.find((r) => r.path === 'POST /api/scans/github')!.body as string
  expect(JSON.parse(sent)).toEqual({ repository: 'alice/shop' })
})
