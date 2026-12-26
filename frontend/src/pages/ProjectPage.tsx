import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useParams } from 'react-router'
import { api, type Scan } from '../api.ts'
import { PageError } from '../components/PageError.tsx'
import { TrendChart } from '../components/TrendChart.tsx'
import { formatDate, plural } from '../format.ts'

const STATUS_NAMES = { queued: 'Waiting', running: 'Running', done: 'Done', failed: 'Failed' }

export function ProjectPage() {
  const projectId = useParams().projectId!
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const project = useQuery({
    queryKey: ['project', projectId],
    queryFn: () => api.getProject(projectId),
  })
  const scans = useQuery({
    queryKey: ['scans', projectId],
    queryFn: () => api.listScans(projectId),
    refetchInterval: ({ state }) =>
      state.data?.items.some((scan) => scan.status === 'queued' || scan.status === 'running')
        ? 2000
        : false,
  })

  const rescan = useMutation({
    mutationFn: (repository: string) => api.scanRepository(repository),
    onSuccess: (scan) => {
      queryClient.invalidateQueries()
      navigate(`/scans/${scan.id}`)
    },
  })
  const remove = useMutation({
    mutationFn: (id: number) => api.deleteProject(id),
    onSuccess: () => {
      navigate('/')
      queryClient.invalidateQueries({ queryKey: ['projects'] })
    },
  })

  const error = project.error ?? scans.error
  if (error) {
    return (
      <PageError title="This project cannot be shown" error={error}>
        <Link to="/">Go to all projects</Link>
      </PageError>
    )
  }
  if (!project.data || !scans.data) return <p className="quiet">Loading…</p>

  const { items, total } = scans.data
  // Pull requests only cover a few lines, so they cannot be compared with whole scans.
  const finished = items.filter((scan) => scan.status === 'done' && scan.source !== 'pull_request')
  const isRepository = items.some((scan) => scan.source === 'github' || scan.source === 'pull_request')
  const { id, name } = project.data

  function confirmDelete() {
    if (window.confirm(`Delete "${name}" and its ${plural(total, 'scan')}? This cannot be undone.`)) {
      remove.mutate(id)
    }
  }

  return (
    <>
      <title>{`${name} - SecureReview`}</title>
      <p className="breadcrumb">
        <Link to="/">All projects</Link>
      </p>
      <div className="title-row">
        <h1>{name}</h1>
        {isRepository && (
          <button
            type="button"
            className="primary"
            disabled={rescan.isPending}
            onClick={() => rescan.mutate(name)}
          >
            {finished.length > 0 ? 'Scan again' : 'Scan the whole repository'}
          </button>
        )}
      </div>
      {(rescan.error ?? remove.error) && (
        <p className="error" role="alert">
          {(rescan.error ?? remove.error)!.message}
        </p>
      )}

      {finished.length >= 2 ? (
        <div className="card">
          <TrendChart scans={finished} />
        </div>
      ) : (
        <p className="quiet">
          {isRepository
            ? 'After two scans of the whole repository, a chart shows how it changes.'
            : 'Scan this project again under the same name to see how it changes.'}
        </p>
      )}

      <h2>Scan history</h2>
      <ScanTable scans={items} />
      {total > items.length && <p className="quiet">Only the newest {items.length} are listed.</p>}

      <button type="button" className="link danger" disabled={remove.isPending} onClick={confirmDelete}>
        Delete this project
      </button>
    </>
  )
}

function ScanTable({ scans }: { scans: Scan[] }) {
  return (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th>Scan</th>
            <th>Scanned</th>
            <th>Status</th>
            <th className="number">High</th>
            <th className="number">Medium</th>
            <th className="number">Low</th>
            <th className="number">Files</th>
          </tr>
        </thead>
        <tbody>
          {scans.map((scan) => (
            <tr key={scan.id}>
              <td>
                <Link to={`/scans/${scan.id}`}>{formatDate(scan.created_at)}</Link>
              </td>
              <td className="name">{scan.label}</td>
              <td>{STATUS_NAMES[scan.status]}</td>
              {[scan.high, scan.medium, scan.low, scan.files_scanned].map((count, index) => (
                <td key={index} className="number">
                  {scan.status === 'done' ? count.toLocaleString('en') : ''}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
