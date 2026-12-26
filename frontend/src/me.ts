import { useQuery } from '@tanstack/react-query'
import { api } from './api.ts'

/** Who is signed in. Asked once, and again when the server says that the login has ended. */
export function useMe() {
  return useQuery({ queryKey: ['me'], queryFn: api.getMe, staleTime: Infinity })
}

/** Signing in leaves this site, so this is a normal link and not one for the router. */
export function loginUrl(returnTo: string): string {
  return `/api/auth/login?next=${encodeURIComponent(returnTo)}`
}
