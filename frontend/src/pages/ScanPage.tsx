import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from 'react-router'
import { api, type ScanDetail } from '../api.ts'
import { Findings, TestFindings } from '../components/Findings.tsx'
import { PageError } from '../components/PageError.tsx'
import { plural, pullRequestUrl, scanDuration, total } from '../format.ts'

export function ScanPage() {
  const scanId = useParams().scanId!
  const scan = useQuery({
    queryKey: ['scan', scanId],
    queryFn: () => api.getScan(scanId),
    refetchInterval: ({ state }) => (state.data && isActive(state.data) ? 1000 : false),
  })

  if (scan.isPending) return <p className="quiet">Loading…</p>
  if (scan.isError) {
    return (
      <PageError title="This scan cannot be shown" error={scan.error}>
        <Link to="/">Start a new scan</Link>
      </PageError>
    )
  }

  const { data } = scan
  return (
    <>
      <title>{`${data.label} - SecureReview`}</title>
      <p className="breadcrumb">
        <Link to={`/projects/${data.project.id}`}>{data.project.name}</Link>
        {data.label !== data.project.name && <> / {data.label}</>}
      </p>
      {/* Announced by screen readers when the scan finishes. */}
      <div aria-live="polite">
        <h1>{headline(data)}</h1>
      </div>
      {isActive(data) && (
        <>
          <div className="progress" />
          <p className="quiet">
            {data.status === 'queued'
              ? 'Waiting for its turn. This page updates by itself.'
              : 'This page updates by itself. Large projects can take a few minutes.'}
          </p>
        </>
      )}
      {data.status === 'failed' && (
        <>
          <p className="error">{data.error}</p>
          {data.source === 'pull_request' ? (
            <p>
              To try again, close and reopen <PullRequestLink scan={data} /> or push a commit.
            </p>
          ) : (
            <Link to="/">Start a new scan</Link>
          )}
        </>
      )}
      {data.status === 'done' && <Results scan={data} />}
    </>
  )
}

function isActive(scan: ScanDetail): boolean {
  return scan.status === 'queued' || scan.status === 'running'
}

function headline(scan: ScanDetail): string {
  if (isActive(scan)) return `Scanning ${scan.label}…`
  if (scan.status === 'failed') return 'The scan failed'
  if (total(scan) === 0 && scan.test_findings > 0) return 'No problems found outside of test code'
  const result = total(scan) === 0 ? 'No problems found' : `${plural(total(scan), 'problem')} found`
  return scan.source === 'pull_request' ? `${result} in the changed lines` : result
}

function PullRequestLink({ scan }: { scan: ScanDetail }) {
  return <a href={pullRequestUrl(scan)}>pull request {scan.pull_number}</a>
}

function Results({ scan }: { scan: ScanDetail }) {
  return (
    <>
      {scan.source === 'pull_request' ? (
        <p className="quiet">
          Checked {plural(scan.files_scanned, 'Python file')} that <PullRequestLink scan={scan} /> changes,
          at commit {scan.commit?.slice(0, 7)}.
        </p>
      ) : (
        <p className="quiet">
          Checked {plural(scan.files_scanned, 'file')} with {plural(scan.lines_scanned, 'line')} in{' '}
          {scanDuration(scan)}.
        </p>
      )}
      {scan.file_error_count > 0 && <FileErrors scan={scan} />}
      {total(scan) === 0 ? (
        <p>
          The scan looks for five common kinds of problems. It cannot prove that the code is safe.
        </p>
      ) : (
        <Findings scan={scan} />
      )}
      {scan.test_findings > 0 && <TestFindings scan={scan} />}
    </>
  )
}

function FileErrors({ scan }: { scan: ScanDetail }) {
  const hidden = scan.file_error_count - scan.file_errors.length
  return (
    <details className="file-errors">
      <summary>{plural(scan.file_error_count, 'file')} not completely scanned</summary>
      <ul>
        {scan.file_errors.map((error) => (
          <li key={error.path}>
            <code>{error.path}</code> {error.message}
          </li>
        ))}
        {hidden > 0 && <li>and {hidden} more</li>}
      </ul>
    </details>
  )
}
