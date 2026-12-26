import { useState } from 'react'
import type { Finding, Level, ScanDetail } from '../api.ts'
import { LEVELS, LEVEL_NAMES, total } from '../format.ts'
import { FindingCard } from './FindingCard.tsx'
import { SeverityIcon } from './Severity.tsx'

const PAGE_SIZE = 50

/** Everything a scan found, by file and with filters. */
export function Findings({ scan }: { scan: ScanDetail }) {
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
