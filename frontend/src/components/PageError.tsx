import type { ReactNode } from 'react'
import { useLocation } from 'react-router'
import { ApiError } from '../api.ts'
import { loginUrl } from '../me.ts'

/** Shown instead of a page that cannot be loaded, or that needs a login. */
export function PageError({ title, error, children }: { title: string; error: Error; children: ReactNode }) {
  const { pathname } = useLocation()
  if (error instanceof ApiError && error.status === 401) {
    return (
      <>
        <h1>Sign in to see this page</h1>
        <p className="lead">Reports are only shown to the person they belong to.</p>
        <a className="button primary" href={loginUrl(pathname)}>
          Sign in with GitHub
        </a>
      </>
    )
  }
  return (
    <>
      <h1>{title}</h1>
      <p className="error">{error.message}</p>
      {children}
    </>
  )
}
