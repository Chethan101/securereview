import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useParams } from 'react-router'
import { api, type Finding, type Level, type ScanDetail } from '../api.ts'
import { FindingCard } from '../components/FindingCard.tsx'
import { SeverityIcon } from '../components/Severity.tsx'
import { LEVELS, LEVEL_NAMES, plural, scanDuration, total } from '../format.ts'

const PAGE_SIZE = 50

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
      <>
        <h1>This scan cannot be shown</h1>
        <p className="error">{scan.error.message}</p>
        <Link to="/">Start a new scan</Link>
      </>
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
          <Link to="/">Start a new scan</Link>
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
  return total(scan) === 0 ? 'No problems found' : `${plural(total(scan), 'problem')} found`
}

function Results({ scan }: { scan: ScanDetail }) {
  return (
    <>
      <p className="quiet">
        Checked {plural(scan.files_scanned, 'file')} with {plural(scan.lines_scanned, 'line')} in{' '}
        {scanDuration(scan)}.
      </p>
      {scan.file_error_count > 0 && <FileErrors scan={scan} />}
      {total(scan) === 0 ? (
        <p>
          The scan looks for five common kinds of problems. It cannot prove that the code is safe.
        </p>
      ) : (
        <Findings scan={scan} />
      )}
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

function Findings({ scan }: { scan: ScanDetail }) {
  const [level, setLevel] = useState<Level | 'all'>('all')
  const [rule, setRule] = useState('all')
  const [limit, setLimit] = useState(PAGE_SIZE)

  const rules = new Map(scan.findings.map((finding) => [finding.rule_id, finding.title]))
  const matching = scan.findings.filter(
    (finding) =>
      (level === 'all' || finding.severity === level) && (rule === 'all' || finding.rule_id === rule),
  )
  const notStored = total(scan) - scan.findings.length

  return (
    <>
      <div className="filters">
        <fieldset className="segments">
          <legend className="visually-hidden">Severity</legend>
          {(['all', ...LEVELS.filter((level) => scan[level] > 0)] as const).map((option) => (
            <label key={option}>
              <input
                type="radio"
                name="severity"
                checked={level === option}
                onChange={() => setLevel(option)}
              />
              {option === 'all' ? (
                'All'
              ) : (
                <>
                  <SeverityIcon level={option} />
                  {LEVEL_NAMES[option]} {scan[option]}
                </>
              )}
            </label>
          ))}
        </fieldset>
        {rules.size > 1 && (
          <select aria-label="Kind of problem" value={rule} onChange={(e) => setRule(e.target.value)}>
            <option value="all">All kinds</option>
            {[...rules].map(([id, title]) => (
              <option key={id} value={id}>
                {title}
              </option>
            ))}
          </select>
        )}
      </div>
      {notStored > 0 && (
        <p className="quiet">
          Only the {scan.findings.length.toLocaleString('en')} most severe problems are listed.
        </p>
      )}
      {matching.length === 0 && <p>No problems match both filters.</p>}
      {groupByFile(matching.slice(0, limit)).map(([path, findings]) => (
        <section key={path}>
          <h2 className="file-name">{path}</h2>
          {findings.map((finding) => (
            <FindingCard key={finding.id} finding={finding} />
          ))}
        </section>
      ))}
      {matching.length > limit && (
        <button type="button" onClick={() => setLimit(limit + PAGE_SIZE)}>
          Show more ({matching.length - limit} left)
        </button>
      )}
    </>
  )
}

/** Keeps the order, so the file with the most severe problem comes first. */
function groupByFile(findings: Finding[]): [string, Finding[]][] {
  const files = new Map<string, Finding[]>()
  for (const finding of findings) {
    files.set(finding.path, [...(files.get(finding.path) ?? []), finding])
  }
  return [...files]
}
