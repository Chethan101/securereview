import { skipToken, useQuery } from '@tanstack/react-query'
import { useEffect, useRef } from 'react'
import { Link } from 'react-router'
import type { Report } from '../api.ts'
import { Results } from '../components/Results.tsx'
import { resultHeadline } from '../format.ts'
import { GUEST_REPORT, loginUrl } from '../me.ts'

export function GuestReportPage() {
  const { data } = useQuery<Report>({ queryKey: GUEST_REPORT, queryFn: skipToken })
  const heading = useRef<HTMLHeadingElement>(null)
  // The start page may be scrolled down. This shows the top, and screen readers read the result.
  useEffect(() => heading.current?.focus(), [])

  return (
    <>
      <title>{`${data?.label ?? 'Report'} - SecureReview`}</title>
      {data && (
        <p className="breadcrumb">
          <Link to="/">New scan</Link> / {data.label}
        </p>
      )}
      <h1 ref={heading} tabIndex={-1}>
        {data ? resultHeadline(data) : 'This report is gone'}
      </h1>
      <p className="quiet">
        {data
          ? 'This report is not saved and disappears when you reload the page. '
          : 'Reports are not saved without a login. '}
        <a href={loginUrl('/')}>Sign in</a> to keep reports.
      </p>
      {data ? <Results scan={data} /> : <Link to="/">Start a new scan</Link>}
    </>
  )
}
