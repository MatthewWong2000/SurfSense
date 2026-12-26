import { requestJson, requestVoid, type RequestOptions } from "@/lib/api"

export type PublicOidcProvider = {
  id: string
  kind: "adfs" | "entra_id"
  display_name: string
}

export type AuthState = {
  initialized: boolean
  local_enabled: boolean
  oidc_providers: PublicOidcProvider[]
}

export type AuthUser = {
  id: string
  username: string
  email: string | null
  display_name: string | null
  role: "admin" | "member"
  auth_method: string
  is_breakglass_admin: boolean
  has_local_password: boolean
}

export function getAuthState(): Promise<AuthState> {
  return requestJson<AuthState>("/auth/state", undefined, {
    suppressSignedOut: true,
  })
}

export function getCurrentAuthUser(
  options?: RequestOptions
): Promise<AuthUser> {
  return requestJson<AuthUser>("/auth/me", undefined, options)
}

export function setupFirstAdmin(input: {
  username: string
  password: string
  display_name?: string | null
  email?: string | null
}): Promise<AuthUser> {
  return requestJson<AuthUser>("/auth/setup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  })
}

export function loginMultiuser(input: {
  username: string
  password: string
}): Promise<AuthUser> {
  return requestJson<AuthUser>("/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  })
}

export function logoutMultiuser(): Promise<void> {
  return requestVoid(
    "/auth/logout",
    { method: "POST" },
    { suppressSignedOut: true }
  )
}

export function changeMultiuserPassword(input: {
  current_password: string
  new_password: string
}): Promise<void> {
  return requestVoid("/auth/password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  })
}
