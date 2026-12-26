import type { Counts, Level } from '../api.ts'
import { LEVELS, LEVEL_NAMES } from '../format.ts'

/** A different shape for each level, so that they can be told apart without colour. */
export function SeverityIcon({ level }: { level: Level }) {
  return (
    <svg className={`severity-icon ${level}`} viewBox="0 0 12 12" width="12" height="12" aria-hidden="true">
      {level === 'high' && <path d="M6 0.5 11.5 6 6 11.5 0.5 6Z" />}
      {level === 'medium' && <path d="M6 1 11.5 11H0.5Z" />}
      {level === 'low' && <circle cx="6" cy="6" r="4.5" />}
    </svg>
  )
}

export function SeverityCounts({ counts }: { counts: Counts }) {
  const found = LEVELS.filter((level) => counts[level] > 0)
  if (found.length === 0) return <span className="quiet">No problems</span>
  return (
    <span className="severity-counts">
      {found.map((level) => (
        <span key={level}>
          <SeverityIcon level={level} />
          {counts[level]} {LEVEL_NAMES[level].toLowerCase()}
        </span>
      ))}
    </span>
  )
}
