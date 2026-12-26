import { useId, useState, type SubmitEvent } from "react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import {
  Field,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { intl } from "@/i18n/intl"
import { ApiError } from "@/lib/api"

import { AccessScreen } from "./access-screen"
import { loginMultiuser, type AuthState, type AuthUser } from "./auth-api"
import { PasswordField } from "./password-field"

function loginErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 401) {
      return intl.formatMessage({
        id: "access_multiuser_sign_in_invalid_error",
        defaultMessage: "Invalid username or password.",
      })
    }
    if (error.status === 429) {
      return intl.formatMessage(
        {
          id: "access_sign_in_slowed_error",
          defaultMessage:
            "Too many tries. Try again in {seconds, plural, one {# second} other {# seconds}}.",
        },
        { seconds: error.retryAfterSeconds ?? 60 }
      )
    }
  }
  return intl.formatMessage({
    id: "access_sign_in_failed_error",
    defaultMessage: "SurfSense couldn’t sign you in. Try again.",
  })
}

export function MultiuserSignInScreen({
  authState,
  logoutUnconfirmed,
  onSignedIn,
}: {
  authState: AuthState
  logoutUnconfirmed: boolean
  onSignedIn: (user: AuthUser) => void
}) {
  const usernameId = useId()
  const passwordId = useId()
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const submit = async (event: SubmitEvent) => {
    event.preventDefault()
    const trimmedUsername = username.trim()
    if (!trimmedUsername || !password) return
    setBusy(true)
    setError(null)
    try {
      const user = await loginMultiuser({
        username: trimmedUsername,
        password,
      })
      onSignedIn(user)
    } catch (cause: unknown) {
      setError(loginErrorMessage(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AccessScreen
      title={intl.formatMessage({
        id: "access_multiuser_sign_in_title",
        defaultMessage: "Sign in to SurfSense",
      })}
      body={
        authState.local_enabled
          ? intl.formatMessage({
              id: "access_multiuser_sign_in_body",
              defaultMessage: "Enter your username and password to continue.",
            })
          : intl.formatMessage({
              id: "access_multiuser_sign_in_breakglass_only_body",
              defaultMessage:
                "Password sign-in is restricted to the break-glass administrator account.",
            })
      }
      onSubmit={(event) => void submit(event)}
    >
      {logoutUnconfirmed ? (
        <Alert variant="secondary">
          <AlertTitle>
            {intl.formatMessage({
              id: "access_multiuser_sign_in_logout_unconfirmed_title",
              defaultMessage: "Local session cleared",
            })}
          </AlertTitle>
          <AlertDescription>
            {intl.formatMessage({
              id: "access_multiuser_sign_in_logout_unconfirmed_body",
              defaultMessage:
                "This browser’s cached data was cleared, but SurfSense couldn’t confirm that the server revoked the session.",
            })}
          </AlertDescription>
        </Alert>
      ) : null}
      {/* Reserved slot for Stage 5 OIDC identity providers (AD FS / Microsoft Entra ID). */}
      {authState.oidc_providers.length > 0 ? (
        <div
          data-slot="oidc-providers"
          className="hidden"
          aria-hidden="true"
        />
      ) : null}
      <FieldGroup>
        <Field>
          <FieldLabel htmlFor={usernameId}>
            {intl.formatMessage({
              id: "access_multiuser_sign_in_username_label",
              defaultMessage: "Username",
            })}
          </FieldLabel>
          <Input
            id={usernameId}
            autoComplete="username"
            autoFocus
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            disabled={busy}
          />
        </Field>
        <Field data-invalid={error ? true : undefined}>
          <FieldLabel htmlFor={passwordId}>
            {intl.formatMessage({
              id: "access_multiuser_sign_in_password_label",
              defaultMessage: "Password",
            })}
          </FieldLabel>
          <PasswordField
            id={passwordId}
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            disabled={busy}
            aria-invalid={error ? true : undefined}
          />
          {error ? <FieldError>{error}</FieldError> : null}
        </Field>
      </FieldGroup>
      <Button
        type="submit"
        disabled={busy || !username.trim() || !password}
      >
        {busy ? <Spinner data-icon="inline-start" /> : null}
        {intl.formatMessage({
          id: "access_multiuser_sign_in_submit_button",
          defaultMessage: "Sign in",
        })}
      </Button>
    </AccessScreen>
  )
}
