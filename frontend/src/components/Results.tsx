import type { ReactNode } from 'react'
import type { Report } from '../api.ts'
import { plural, scanDuration, total } from '../format.ts'
import { Findings, TestFindings } from './Findings.tsx'

/** Everything that a finished scan found. `checked` replaces the line about what was scanned. */
export function Results({ scan, checked }: { scan: Report; checked?: ReactNode }) {
  return (
    <>
      <p className="quiet">
        {checked ?? (
          <>
            Checked {plural(scan.files_scanned, 'file')} with {plural(scan.lines_scanned, 'line')} in{' '}
            {scanDuration(scan)}.
          </>
        )}
      </p>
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

function FileErrors({ scan }: { scan: Report }) {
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
