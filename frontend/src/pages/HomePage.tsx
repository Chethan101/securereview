import { useQuery } from '@tanstack/react-query'
import { Link, useSearchParams } from 'react-router'
import { api, type ScanDetail } from '../api.ts'
import { Findings } from '../components/Findings.tsx'
import { ScanForm } from '../components/ScanForm.tsx'
import { SeverityCounts } from '../components/Severity.tsx'
import exampleReport from '../example-report.json'
import { timeAgo } from '../format.ts'
import { loginUrl, useMe } from '../me.ts'

export function HomePage() {
  const me = useMe()
  if (me.isPending) return <p className="quiet">Loading…</p>
  if (me.isError) {
    return (
      <p className="error" role="alert">
        {me.error.message}
      </p>
    )
  }
  return (
    <>
      <title>SecureReview</title>
      <h1>Find security problems in Python code</h1>
      <p className="lead">
        Checks for SQL injection, command injection, hardcoded secrets, weak cryptography and unsafe
        deserialization.
      </p>
      {me.data.user ? <Dashboard installUrl={me.data.install_url} /> : <Welcome />}
    </>
  )
}

/** For visitors who are not signed in. */
function Welcome() {
  const loginFailed = useSearchParams()[0].get('login') === 'failed'
  return (
    <>
      {loginFailed && (
        <p className="error" role="alert">
          Signing in did not work. Please try again.
        </p>
      )}
      <ScanForm guest />
      <section className="card pull-requests">
        <div>
          <h2>Save reports and review pull requests</h2>
          <p className="quiet">
            Sign in to keep your reports and to get comments on every pull request. SecureReview only
            learns your GitHub name, picture and account number.
          </p>
        </div>
        <a className="button" href={loginUrl('/')}>
          Sign in with GitHub
        </a>
      </section>

      <h2>Example report</h2>
      <p className="quiet">
        This is what a scan of a small web app finds. It was written with one mistake of each kind.
      </p>
      <Findings scan={exampleReport as unknown as ScanDetail} />
    </>
  )
}

function Dashboard({ installUrl }: { installUrl: string | null }) {
  return (
    <>
      <ScanForm />
      {installUrl && (
        <section className="card pull-requests">
          <div>
            <h2>Review pull requests</h2>
            <p className="quiet">
              Add SecureReview to a repository. It comments on risky lines in every pull request.
            </p>
          </div>
          <a className="button" href={installUrl}>
            Choose repositories
          </a>
        </section>
      )}
      <Projects />
    </>
  )
}

function Projects() {
  const projects = useQuery({ queryKey: ['projects'], queryFn: api.listProjects })
  return (
    <>
      <h2>Projects</h2>
      {projects.isPending && <p className="quiet">Loading…</p>}
      {projects.isError && (
        <p className="error" role="alert">
          {projects.error.message}
        </p>
      )}
      {projects.data?.length === 0 && <p className="quiet">Projects appear here after a scan.</p>}
      {projects.data !== undefined && projects.data.length > 0 && (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Project</th>
                <th>Latest result</th>
                <th className="number">Scans</th>
                <th>Scanned</th>
              </tr>
            </thead>
            <tbody>
              {projects.data.map((project) => (
                <tr key={project.id}>
                  <td className="name">
                    <Link to={`/projects/${project.id}`}>{project.name}</Link>
                  </td>
                  <td>
                    {project.latest_scan ? (
                      <SeverityCounts counts={project.latest_scan} />
                    ) : (
                      <span className="quiet">No finished scan</span>
                    )}
                  </td>
                  <td className="number">{project.scan_count}</td>
                  <td>{project.latest_scan && timeAgo(project.latest_scan.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}
