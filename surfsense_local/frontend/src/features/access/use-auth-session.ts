import { createContext, useContext } from "react"

import type { AuthState, AuthUser } from "./auth-api"

export type AuthSessionContextValue = {
  user: AuthUser
  authState: AuthState
  signOut: () => Promise<void>
}

export const AuthSessionContext = createContext<AuthSessionContextValue | null>(
  null
)

export function useAuthSession(): AuthSessionContextValue | null {
  return useContext(AuthSessionContext)
}
