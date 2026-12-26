import { useQuery } from '@tanstack/react-query'
import { api } from './api.ts'

/** Who is signed in. Asked once, and again when the server says that the login has ended. */
export function useMe() {
  return useQuery({ queryKey: ['me'], queryFn: api.getMe, staleTime: Infinity })
}

/** The report of a visitor who is not signed in. Only this browser tab has it. */
export const GUEST_REPORT = ['guest-report']

/** Signing in leaves this site, so this is a normal link and not one for the router. */
export function loginUrl(returnTo: string): string {
  return `/api/auth/login?next=${encodeURIComponent(returnTo)}`
}
