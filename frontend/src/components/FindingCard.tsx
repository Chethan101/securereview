import type { Finding } from '../api.ts'
import { LEVEL_NAMES } from '../format.ts'
import { Code } from './Code.tsx'
import { SeverityIcon } from './Severity.tsx'

/** A line of code with a review comment attached to it. */
export function FindingCard({ finding }: { finding: Finding }) {
  const cweNumber = finding.cwe.replace('CWE-', '')
  if (finding.in_test_code) {
    return (
      <article className="finding test-code">
        <Code code={finding.snippet} firstLine={finding.line} />
        <div className="comment">
          <h3>{finding.title}</h3>
          <p>
            <Message text={finding.message} />
          </p>
        </div>
      </article>
    )
  }
  return (
    <article className={`finding ${finding.severity}`}>
      <Code code={finding.snippet} firstLine={finding.line} />
      <div className="comment">
        <h3>
          <SeverityIcon level={finding.severity} />
          {finding.title}
          <span className="quiet">
            {LEVEL_NAMES[finding.severity]} severity, {finding.confidence} confidence
          </span>
        </h3>
        <p>
          <Message text={finding.message} />
          {finding.related_line !== null && ` The string is built on line ${finding.related_line}.`}
        </p>
        <h4>How to fix it</h4>
        <p>{finding.recommendation}</p>
        <Code code={finding.example_fix} />
        <p className="quiet references">
          {finding.owasp},{' '}
          <a href={`https://cwe.mitre.org/data/definitions/${cweNumber}.html`} rel="noreferrer">
            {finding.cwe}
          </a>
          , rule {finding.rule_id}
        </p>
      </div>
    </article>
  )
}

/** Shows `code` between backticks as code. */
export function Message({ text }: { text: string }) {
  return text
    .split(/`([^`]+)`/)
    .map((part, index) => (index % 2 === 1 ? <code key={index}>{part}</code> : part))
}
