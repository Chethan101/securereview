// Talks to the backend. The types mirror src/securereview_web/schemas.py.

export type Level = 'high' | 'medium' | 'low'
export type Counts = Record<Level, number>

/** What a scan found. Visitors without a login get this right away, and it is not stored. */
export type Report = Counts & {
  label: string
  started_at: string | null
  finished_at: string | null
  files_scanned: number
  lines_scanned: number
  /** In test code. These are not part of the counts by severity. */
  test_findings: number
  file_error_count: number
  findings: Finding[]
  file_errors: { path: string; message: string }[]
}

export type Scan = Omit<Report, 'findings' | 'file_errors'> & {
  id: string
  project: { id: number; name: string }
  source: 'paste' | 'upload' | 'github' | 'pull_request'
  pull_number: number | null
  commit: string | null
  status: 'queued' | 'running' | 'done' | 'failed'
  error: string | null
  created_at: string
}

export type Finding = {
  id: number
  rule_id: string
  title: string
  severity: Level
  confidence: Level
  owasp: string
  cwe: string
  path: string
  line: number
  column: number
  end_line: number
  snippet: string
  message: string
  recommendation: string
  example_fix: string
  related_line: number | null
  in_test_code: boolean
}

export type ScanDetail = Scan & Report

export type Project = {
  id: number
  name: string
  created_at: string
  scan_count: number
  latest_scan: Scan | null
}

export type Me = {
  user: { login: string; avatar_url: string } | null
  login_required: boolean
  install_url: string | null
}

export class ApiError extends Error {
  status: number

  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api${path}`, options)
  } catch {
    throw new ApiError('The server cannot be reached. Check that SecureReview is running.', 0)
  }
  if (!response.ok) {
    const body = await response.json().catch(() => null)
    const message = body?.detail ?? `The server answered with error ${response.status}.`
    throw new ApiError(message, response.status)
  }
  return response.status === 204 ? (undefined as T) : response.json()
}

const postJson = <T>(path: string, body: unknown) =>
  request<T>(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })

const postFile = <T>(path: string, fields: Record<string, string | File>) => {
  const body = new FormData()
  for (const [name, value] of Object.entries(fields)) body.append(name, value)
  return request<T>(path, { method: 'POST', body })
}

export const api = {
  getMe: () => request<Me>('/me'),
  logout: () => request<void>('/auth/logout', { method: 'POST' }),
  scanCode: (code: string, project: string) => postJson<Scan>('/scans', { code, project }),
  scanRepository: (repository: string) => postJson<Scan>('/scans/github', { repository }),
  scanFile: (file: File, project: string) => postFile<Scan>('/scans/upload', { file, project }),
  guestScanCode: (code: string) => postJson<Report>('/guest-scans', { code }),
  guestScanRepository: (repository: string) => postJson<Report>('/guest-scans/github', { repository }),
  guestScanFile: (file: File) => postFile<Report>('/guest-scans/upload', { file }),
  getScan: (id: string) => request<ScanDetail>(`/scans/${id}`),
  listScans: (projectId: string) =>
    request<{ items: Scan[]; total: number }>(`/scans?project_id=${projectId}&limit=100`),
  listProjects: () => request<Project[]>('/projects'),
  getProject: (id: string) => request<Project>(`/projects/${id}`),
  deleteProject: (id: number) => request<void>(`/projects/${id}`, { method: 'DELETE' }),
}
