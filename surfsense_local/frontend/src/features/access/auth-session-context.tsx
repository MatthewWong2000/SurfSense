import type { ReactNode } from "react"

import {
  AuthSessionContext,
  type AuthSessionContextValue,
} from "./use-auth-session"

export function AuthSessionProvider({
  value,
  children,
}: {
  value: AuthSessionContextValue
  children: ReactNode
}) {
  return (
    <AuthSessionContext.Provider value={value}>
      {children}
    </AuthSessionContext.Provider>
  )
}
