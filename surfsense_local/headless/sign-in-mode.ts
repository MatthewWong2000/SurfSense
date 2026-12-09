// How container sign-in runs: single shared password (default), multi-user accounts
// handled by FastAPI (SURFSENSE_AUTH=multiuser), or off behind an external proxy (SURFSENSE_AUTH=none).
type Env = Record<string, string | undefined>

export type AuthMode = "password" | "none" | "multiuser"

export function authMode(env: Env): AuthMode {
  const auth = env.SURFSENSE_AUTH?.trim()
  if (!auth) return "password"
  if (auth === "none" || auth === "multiuser") return auth
  throw new Error(
    `SURFSENSE_AUTH is "${auth}"; leave it empty for sign-in, set "multiuser" for accounts, or set "none" to turn it off`,
  )
}

export function signInOff(env: Env): boolean {
  return authMode(env) === "none"
}
