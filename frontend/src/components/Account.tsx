import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useLocation, useNavigate } from 'react-router'
import { api } from '../api.ts'
import { loginUrl, useMe } from '../me.ts'

/** The right end of the header: who is signed in. Empty on a site without login. */
export function Account() {
  const { data } = useMe()
  const { pathname } = useLocation()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const logout = useMutation({
    mutationFn: api.logout,
    onSuccess: () => {
      queryClient.setQueryData(['me'], { ...data, user: null })
      navigate('/')
      // The scans of this person must not stay in the memory of the browser.
      queryClient.removeQueries({ predicate: ({ queryKey }) => queryKey[0] !== 'me' })
    },
  })

  if (!data?.login_required) return null
  if (!data.user) return <a href={loginUrl(pathname)}>Sign in</a>
  return (
    <>
      <span className="account">
        {data.user.avatar_url && <img src={data.user.avatar_url} alt={data.user.login} width="24" height="24" />}
        <span className="account-name">{data.user.login}</span>
      </span>
      <button type="button" className="link" disabled={logout.isPending} onClick={() => logout.mutate()}>
        Sign out
      </button>
    </>
  )
}
