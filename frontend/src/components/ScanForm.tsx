import { useMutation, useQueryClient } from '@tanstack/react-query'
import { type SubmitEvent, useState } from 'react'
import { useNavigate } from 'react-router'
import exampleCode from '../../../examples/vulnerable_app.py?raw'
import { api } from '../api.ts'

const TABS = [
  { id: 'paste', name: 'Paste code', button: 'Scan code' },
  { id: 'upload', name: 'Upload', button: 'Scan file' },
  { id: 'github', name: 'GitHub', button: 'Scan repository' },
] as const

type Tab = (typeof TABS)[number]['id']

export function ScanForm() {
  const [tab, setTab] = useState<Tab>('paste')
  const [code, setCode] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [repository, setRepository] = useState('')
  const [project, setProject] = useState('')
  const navigate = useNavigate()
  const queryClient = useQueryClient()

  const scan = useMutation({
    mutationFn: () => {
      if (tab === 'paste') return api.scanCode(code, project)
      if (tab === 'upload') return api.scanFile(file!, project)
      return api.scanRepository(repository)
    },
    onSuccess: (created) => {
      queryClient.invalidateQueries()
      navigate(`/scans/${created.id}`)
    },
  })

  const isReady = { paste: code.trim() !== '', upload: file !== null, github: repository.trim() !== '' }

  function submit(event: SubmitEvent) {
    event.preventDefault()
    scan.mutate()
  }

  return (
    <form className="card scan-form" onSubmit={submit}>
      <fieldset className="segments">
        <legend className="visually-hidden">What to scan</legend>
        {TABS.map(({ id, name }) => (
          <label key={id}>
            <input
              type="radio"
              name="source"
              checked={tab === id}
              onChange={() => {
                setTab(id)
                scan.reset()
              }}
            />
            {name}
          </label>
        ))}
      </fieldset>

      {tab === 'paste' && (
        <div className="field">
          <div className="field-top">
            <label htmlFor="code">Python code</label>
            <button type="button" className="link" onClick={() => setCode(exampleCode)}>
              Load an example
            </button>
          </div>
          <textarea
            id="code"
            value={code}
            onChange={(event) => setCode(event.target.value)}
            rows={12}
            spellCheck={false}
            autoCapitalize="off"
          />
        </div>
      )}
      {tab === 'upload' && (
        <div className="field">
          <label htmlFor="file">A .py file, or a .zip of your project</label>
          <input
            id="file"
            type="file"
            accept=".py,.pyw,.zip"
            onChange={(event) => setFile(event.target.files?.[0] ?? null)}
          />
        </div>
      )}
      {tab === 'github' && (
        <div className="field">
          <label htmlFor="repository">Public repository</label>
          <input
            id="repository"
            type="text"
            placeholder="owner/name or a github.com link"
            value={repository}
            onChange={(event) => setRepository(event.target.value)}
            spellCheck={false}
            autoCapitalize="off"
          />
        </div>
      )}
      {tab !== 'github' && (
        <div className="field">
          <label htmlFor="project">
            Project name <span className="quiet">(optional, to compare scans over time)</span>
          </label>
          <input
            id="project"
            type="text"
            maxLength={200}
            value={project}
            onChange={(event) => setProject(event.target.value)}
          />
        </div>
      )}

      {scan.isError && (
        <p className="error" role="alert">
          {scan.error.message}
        </p>
      )}
      <div className="form-bottom">
        <button type="submit" className="primary" disabled={!isReady[tab] || scan.isPending}>
          {scan.isPending ? 'Sending…' : TABS.find(({ id }) => id === tab)!.button}
        </button>
        <p className="quiet">
          Your code is never run, and it is deleted after the scan. Only the lines with problems are
          kept, with secrets hidden.
        </p>
      </div>
    </form>
  )
}
