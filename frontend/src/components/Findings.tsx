import { useState } from 'react'
import type { Finding, Level, ScanDetail } from '../api.ts'
import { LEVELS, LEVEL_NAMES, plural, total } from '../format.ts'
import { FindingCard } from './FindingCard.tsx'
import { SeverityIcon } from './Severity.tsx'

const PAGE_SIZE = 50

/** The problems that a scan found, by file and with filters. Leaves out those in test code. */
export function Findings({ scan }: { scan: ScanDetail }) {
  const [level, setLevel] = useState<Level | 'all'>('all')
  const [rule, setRule] = useState('all')

  const problems = scan.findings.filter((finding) => !finding.in_test_code)
  const rules = new Map(problems.map((finding) => [finding.rule_id, finding.title]))
  const matching = problems.filter(
    (finding) =>
      (level === 'all' || finding.severity === level) && (rule === 'all' || finding.rule_id === rule),
  )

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
      {total(scan) > problems.length && (
        <p className="quiet">
          Only the {problems.length.toLocaleString('en')} most severe problems are listed.
        </p>
      )}
      {matching.length === 0 && <p>No problems match both filters.</p>}
      <FindingList findings={matching} />
    </>
  )
}

/** Folded, because these are usually harmless and would hide the problems that matter. */
export function TestFindings({ scan }: { scan: ScanDetail }) {
  const findings = scan.findings.filter((finding) => finding.in_test_code)
  return (
    <details className="test-findings">
      <summary>{plural(scan.test_findings, 'finding')} in test code</summary>
      <p className="quiet">
        These are usually harmless, because tests do not run on the live site and most passwords in them
        are made up. If one of these passwords is real, change it and remove it from the code.
      </p>
      {scan.test_findings > findings.length && (
        <p className="quiet">Only {findings.length.toLocaleString('en')} of them are listed.</p>
      )}
      <FindingList findings={findings} />
    </details>
  )
}

function FindingList({ findings }: { findings: Finding[] }) {
  const [limit, setLimit] = useState(PAGE_SIZE)
  return (
    <>
      {groupByFile(findings.slice(0, limit)).map(([path, findings]) => (
        <section key={path}>
          <h2 className="file-name">{path}</h2>
          {findings.map((finding) => (
            <FindingCard key={finding.id} finding={finding} />
          ))}
        </section>
      ))}
      {findings.length > limit && (
        <button type="button" onClick={() => setLimit(limit + PAGE_SIZE)}>
          Show more ({findings.length - limit} left)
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
