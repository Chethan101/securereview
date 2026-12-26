import { Link, Outlet } from 'react-router'
import { Account } from './Account.tsx'

export function Layout() {
  return (
    <>
      <header className="site-header">
        <div className="page-width">
          <Link to="/" className="brand">
            <svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true">
              <rect x="3" y="4" width="14" height="3.4" rx="1" fill="currentColor" />
              <rect x="3" y="10.3" width="18" height="3.4" rx="1" fill="var(--high)" />
              <rect x="3" y="16.6" width="10" height="3.4" rx="1" fill="currentColor" />
            </svg>
            SecureReview
          </Link>
          <nav>
            <a href="/docs">API</a>
            <Account />
          </nav>
        </div>
      </header>
      <main className="page-width">
        <Outlet />
      </main>
      <footer className="site-footer">
        <div className="page-width">
          <p>
            An independent student project by <a href="https://github.com/Chethan101">Chethan V</a>. It is
            not part of GitHub.
          </p>
          <a href="https://github.com/Chethan101/securereview">Source code</a>
        </div>
      </footer>
    </>
  )
}
