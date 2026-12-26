import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router'
import { api } from '../api.ts'
import { ScanForm } from '../components/ScanForm.tsx'
import { SeverityCounts } from '../components/Severity.tsx'
import { timeAgo } from '../format.ts'

export function HomePage() {
  const projects = useQuery({ queryKey: ['projects'], queryFn: api.listProjects })

  return (
    <>
      <title>SecureReview</title>
      <h1>Find security problems in Python code</h1>
      <p className="lead">
        Checks for SQL injection, command injection, hardcoded secrets, weak cryptography and unsafe
        deserialization.
      </p>
      <ScanForm />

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
