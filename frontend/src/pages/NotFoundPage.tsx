import { Link } from 'react-router'

export function NotFoundPage() {
  return (
    <>
      <title>Page not found - SecureReview</title>
      <h1>This page does not exist</h1>
      <Link to="/">Go to the start page</Link>
    </>
  )
}
