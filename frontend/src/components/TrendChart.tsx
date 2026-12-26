import { Link } from 'react-router'
import type { Scan } from '../api.ts'
import { axisTicks } from '../axis.ts'
import { formatDate, LEVELS, LEVEL_NAMES, plural, total } from '../format.ts'
import { SeverityIcon } from './Severity.tsx'

const MAX_COLUMNS = 24

/** Problems per finished scan, oldest first. The scan history table has the same numbers. */
export function TrendChart({ scans }: { scans: Scan[] }) {
  const columns = scans.slice(0, MAX_COLUMNS).reverse()
  const ticks = axisTicks(Math.max(...columns.map(total)))
  const top = ticks[ticks.length - 1]

  return (
    <figure className="chart">
      <figcaption>
        <h2>Problems found in each scan</h2>
        <ul className="legend">
          {LEVELS.filter((level) => columns.some((scan) => scan[level] > 0)).map((level) => (
            <li key={level}>
              <span className={`swatch ${level}`} />
              {LEVEL_NAMES[level]}
            </li>
          ))}
        </ul>
      </figcaption>
      <div className="plot">
        {ticks.map((tick) => (
          <div className="tick" key={tick} style={{ bottom: `${(tick / top) * 100}%` }}>
            <span>{tick}</span>
          </div>
        ))}
        <ol className={columns.length > 5 ? 'columns dense' : 'columns'}>
          {columns.map((scan, index) => (
            <li key={scan.id}>
              <Link to={`/scans/${scan.id}`} aria-label={describe(scan)}>
                <span className="column" style={{ height: `${(total(scan) / top) * 100}%` }}>
                  {LEVELS.toReversed()
                    .filter((level) => scan[level] > 0)
                    .map((level) => (
                      <span key={level} className={`segment ${level}`} style={{ flexGrow: scan[level] }} />
                    ))}
                </span>
                <span className={`tooltip ${index < columns.length / 2 ? 'left' : 'right'}`}>
                  <span className="quiet">{formatDate(scan.created_at)}</span>
                  {LEVELS.map((level) => (
                    <span key={level}>
                      <SeverityIcon level={level} />
                      <strong>{scan[level]}</strong> {LEVEL_NAMES[level].toLowerCase()}
                    </span>
                  ))}
                </span>
              </Link>
              {(index === 0 || index === columns.length - 1) && (
                <span className="date">{formatDate(scan.created_at)}</span>
              )}
            </li>
          ))}
        </ol>
      </div>
    </figure>
  )
}

function describe(scan: Scan): string {
  const counts = LEVELS.map((level) => `${scan[level]} ${level}`).join(', ')
  return `Scan of ${formatDate(scan.created_at)}: ${plural(total(scan), 'problem')} (${counts})`
}
