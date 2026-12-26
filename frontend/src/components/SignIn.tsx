import { loginUrl } from '../me.ts'

export function SignInFacts() {
  return (
    <p className="quiet">
      Signing in opens github.com. You only enter your password there, never on this site. SecureReview
      learns your GitHub name, picture and account number.
    </p>
  )
}

/** People should know where they are going before they leave for GitHub. */
export function SignIn({ returnTo }: { returnTo: string }) {
  return (
    <>
      <SignInFacts />
      <a className="button primary" href={loginUrl(returnTo)}>
        Sign in with GitHub
      </a>
    </>
  )
}
