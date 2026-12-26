import { useQueryClient } from "@tanstack/react-query"
import {
  Fragment,
  useCallback,
  useEffect,
  useState,
  type ReactNode,
} from "react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { ServerOffIcon } from "@/components/ui/icons"
import { intl } from "@/i18n/intl"
import { ApiError, setSignedOutHandler } from "@/lib/api"

import { getAccessState, type AccessState } from "./api"
import {
  getAuthState,
  getCurrentAuthUser,
  logoutMultiuser,
  type AuthState,
  type AuthUser,
} from "./auth-api"
import { AuthSessionProvider } from "./auth-session-context"
import { MultiuserSetupScreen } from "./multiuser-setup-screen"
import { MultiuserSignInScreen } from "./multiuser-sign-in-screen"
import {
  currentSessionEpoch,
  markSignedIn,
  runSessionCleanup,
} from "./session-cleanup"
import { SetupScreen } from "./setup-screen"
import { SignInScreen } from "./sign-in-screen"

type Gate =
  | { kind: "checking" }
  | { kind: "single-open" }
  | { kind: "single-sign-in" }
  | { kind: "single-setup" }
  | { kind: "multiuser-error" }
  | { kind: "multiuser-setup"; authState: AuthState }
  | {
      kind: "multiuser-sign-in"
      authState: AuthState
      logoutUnconfirmed: boolean
    }
  | {
      kind: "multiuser-open"
      authState: AuthState
      user: AuthUser
      epoch: number
    }

function singleGateFor(state: AccessState): Gate {
  if (state.signInOff || state.signedIn) return { kind: "single-open" }
  return state.password
    ? { kind: "single-sign-in" }
    : { kind: "single-setup" }
}

const DEFAULT_AUTH_STATE: AuthState = {
  initialized: true,
  local_enabled: true,
  oidc_providers: [],
}

async function resolveStartupGate(): Promise<Gate> {
  let access: AccessState
  try {
    access = await getAccessState()
  } catch {
    // Single-user access sidecar fallback: the API's own refusals still stand.
    return { kind: "single-open" }
  }

  if (access.authMode !== "multiuser") {
    return singleGateFor(access)
  }

  // Multi-user startup is strictly sequential and fail-closed on network/5xx errors.
  let authState: AuthState
  try {
    authState = await getAuthState()
  } catch {
    return { kind: "multiuser-error" }
  }

  if (!authState.initialized) {
    return { kind: "multiuser-setup", authState }
  }

  try {
    const user = await getCurrentAuthUser({ suppressSignedOut: true })
    return { kind: "multiuser-open", authState, user, epoch: 0 }
  } catch (error: unknown) {
    if (error instanceof ApiError && error.status === 401) {
      return {
        kind: "multiuser-sign-in",
        authState,
        logoutUnconfirmed: false,
      }
    }
    return { kind: "multiuser-error" }
  }
}

function activateGate(next: Gate): Gate {
  if (next.kind === "multiuser-open") {
    const epoch = markSignedIn()
    return { ...next, epoch }
  }
  return next
}

/** Docker only: the app behind its setup and sign-in (ADR 0074). */
export function AccessGate({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [gate, setGate] = useState<Gate>({ kind: "checking" })

  useEffect(() => {
    let active = true
    void resolveStartupGate().then((next) => {
      if (active) setGate(activateGate(next))
    })
    return () => {
      active = false
    }
  }, [])

  useEffect(() => {
    let active = true
    if (gate.kind === "multiuser-open") {
      const currentAuthState = gate.authState
      setSignedOutHandler(() => {
        void runSessionCleanup(queryClient, () => {
          if (active) {
            setGate({
              kind: "multiuser-sign-in",
              authState: currentAuthState,
              logoutUnconfirmed: false,
            })
          }
        })
      })
      return () => {
        active = false
        setSignedOutHandler(null)
      }
    }

    if (
      gate.kind === "single-open" ||
      gate.kind === "single-sign-in" ||
      gate.kind === "single-setup"
    ) {
      setSignedOutHandler(() => {
        void resolveStartupGate().then((next) => {
          if (active) setGate(activateGate(next))
        })
      })
      return () => {
        active = false
        setSignedOutHandler(null)
      }
    }

    setSignedOutHandler(null)
    return () => {
      active = false
      setSignedOutHandler(null)
    }
  }, [gate, queryClient])

  const signOutMultiuser = useCallback(
    async (authState: AuthState) => {
      let serverRevoked = false
      try {
        await logoutMultiuser()
        serverRevoked = true
      } catch {
        serverRevoked = false
      }
      await runSessionCleanup(queryClient, () => {
        setGate({
          kind: "multiuser-sign-in",
          authState,
          logoutUnconfirmed: !serverRevoked,
        })
      })
    },
    [queryClient]
  )

  if (gate.kind === "checking") return null

  if (gate.kind === "single-sign-in") {
    return (
      <SignInScreen onSignedIn={() => setGate({ kind: "single-open" })} />
    )
  }

  if (gate.kind === "single-setup") {
    return <SetupScreen onDone={() => setGate({ kind: "single-open" })} />
  }

  if (gate.kind === "multiuser-error") {
    return (
      <main className="flex h-full items-center justify-center bg-app-shell p-8">
        <Alert variant="destructive" className="max-w-lg">
          <ServerOffIcon />
          <AlertTitle>
            {intl.formatMessage({
              id: "access_multiuser_gate_error_title",
              defaultMessage: "SurfSense couldn’t verify sign-in",
            })}
          </AlertTitle>
          <AlertDescription>
            <p>
              {intl.formatMessage({
                id: "access_multiuser_gate_error_body",
                defaultMessage:
                  "Check that the SurfSense server is reachable, then try again.",
              })}
            </p>
            <Button
              className="mt-3"
              variant="outline"
              onClick={() => {
                setGate({ kind: "checking" })
                void resolveStartupGate().then((next) =>
                  setGate(activateGate(next))
                )
              }}
            >
              {intl.formatMessage({
                id: "access_multiuser_gate_retry_button",
                defaultMessage: "Retry",
              })}
            </Button>
          </AlertDescription>
        </Alert>
      </main>
    )
  }

  if (gate.kind === "multiuser-setup") {
    return (
      <MultiuserSetupScreen
        onDone={(user) => {
          const epoch = markSignedIn()
          setGate({
            kind: "multiuser-open",
            authState: { ...gate.authState, initialized: true },
            user,
            epoch,
          })
        }}
      />
    )
  }

  if (gate.kind === "multiuser-sign-in") {
    return (
      <MultiuserSignInScreen
        authState={gate.authState}
        logoutUnconfirmed={gate.logoutUnconfirmed}
        onSignedIn={(user) => {
          const epoch = markSignedIn()
          setGate({
            kind: "multiuser-open",
            authState: gate.authState,
            user,
            epoch,
          })
        }}
      />
    )
  }

  if (gate.kind === "multiuser-open") {
    const authState = gate.authState ?? DEFAULT_AUTH_STATE
    return (
      <AuthSessionProvider
        value={{
          user: gate.user,
          authState,
          signOut: () => signOutMultiuser(authState),
        }}
      >
        <Fragment key={gate.epoch || currentSessionEpoch()}>
          {children}
        </Fragment>
      </AuthSessionProvider>
    )
  }

  return children
}
