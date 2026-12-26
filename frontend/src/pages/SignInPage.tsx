import { useSearchParams } from 'react-router'
import { SignIn } from '../components/SignIn.tsx'

export function SignInPage() {
  const returnTo = useSearchParams()[0].get('next') ?? '/'
  return (
    <>
      <title>Sign in - SecureReview</title>
      <h1>Sign in</h1>
      <p className="lead">Keep your reports and get comments on every pull request.</p>
      <SignIn returnTo={returnTo} />
    </>
  )
}
