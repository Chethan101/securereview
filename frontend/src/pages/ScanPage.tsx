import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from 'react-router'
import { api, type ScanDetail } from '../api.ts'
import { PageError } from '../components/PageError.tsx'
import { Results } from '../components/Results.tsx'
import { plural, pullRequestUrl, resultHeadline } from '../format.ts'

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
      {data.status === 'done' && (
        <Results
          scan={data}
          checked={data.source === 'pull_request' ? <CheckedPullRequest scan={data} /> : undefined}
        />
      )}
    </>
  )
}

function isActive(scan: ScanDetail): boolean {
  return scan.status === 'queued' || scan.status === 'running'
}

function headline(scan: ScanDetail): string {
  if (isActive(scan)) return `Scanning ${scan.label}…`
  if (scan.status === 'failed') return 'The scan failed'
  const result = resultHeadline(scan)
  return scan.source === 'pull_request' && !result.endsWith('test code')
    ? `${result} in the changed lines`
    : result
}

function PullRequestLink({ scan }: { scan: ScanDetail }) {
  return <a href={pullRequestUrl(scan)}>pull request {scan.pull_number}</a>
}

function CheckedPullRequest({ scan }: { scan: ScanDetail }) {
  return (
    <>
      Checked {plural(scan.files_scanned, 'Python file')} that <PullRequestLink scan={scan} /> changes, at
      commit {scan.commit?.slice(0, 7)}.
    </>
  )
}
