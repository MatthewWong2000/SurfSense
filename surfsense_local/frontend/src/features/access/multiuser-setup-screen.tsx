import { useId, useState, type SubmitEvent } from "react"

import { Button } from "@/components/ui/button"
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { intl } from "@/i18n/intl"
import { ApiError } from "@/lib/api"

import { AccessScreen } from "./access-screen"
import { MIN_PASSWORD_LENGTH } from "./api"
import { setupFirstAdmin, type AuthUser } from "./auth-api"
import { PasswordField } from "./password-field"

function setupErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 409) {
      return intl.formatMessage({
        id: "access_multiuser_setup_conflict_error",
        defaultMessage:
          "An administrator account has already been created. Refresh to sign in.",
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
    if (error.status === 422) {
      return intl.formatMessage({
        id: "access_multiuser_setup_invalid_error",
        defaultMessage:
          "Check the username and password requirements, then try again.",
      })
    }
  }
  return intl.formatMessage({
    id: "access_multiuser_setup_failed_error",
    defaultMessage:
      "SurfSense couldn’t create the administrator account. Try again.",
  })
}

export function MultiuserSetupScreen({
  onDone,
}: {
  onDone: (user: AuthUser) => void
}) {
  const usernameId = useId()
  const displayNameId = useId()
  const passwordId = useId()
  const hintId = useId()
  const [username, setUsername] = useState("")
  const [displayName, setDisplayName] = useState("")
  const [password, setPassword] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const submit = async (event: SubmitEvent) => {
    event.preventDefault()
    setError(null)
    const trimmedUsername = username.trim()
    if (!trimmedUsername) return
    if (password.length < MIN_PASSWORD_LENGTH) {
      setError(
        intl.formatMessage(
          {
            id: "access_setup_too_short_error",
            defaultMessage: "Use at least {count, number} characters.",
          },
          { count: MIN_PASSWORD_LENGTH }
        )
      )
      return
    }
    setBusy(true)
    try {
      const created = await setupFirstAdmin({
        username: trimmedUsername,
        password,
        display_name: displayName.trim() || null,
      })
      onDone(created)
    } catch (cause: unknown) {
      setError(setupErrorMessage(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AccessScreen
      title={intl.formatMessage({
        id: "access_multiuser_setup_title",
        defaultMessage: "Create administrator account",
      })}
      body={intl.formatMessage({
        id: "access_multiuser_setup_body",
        defaultMessage:
          "Set up the first administrator account for this SurfSense server.",
      })}
      onSubmit={(event) => void submit(event)}
    >
      <FieldGroup>
        <Field>
          <FieldLabel htmlFor={usernameId}>
            {intl.formatMessage({
              id: "access_multiuser_setup_username_label",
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
        <Field>
          <FieldLabel htmlFor={displayNameId}>
            {intl.formatMessage({
              id: "access_multiuser_setup_display_name_label",
              defaultMessage: "Display name (optional)",
            })}
          </FieldLabel>
          <Input
            id={displayNameId}
            autoComplete="name"
            value={displayName}
            onChange={(event) => setDisplayName(event.target.value)}
            disabled={busy}
          />
        </Field>
        <Field data-invalid={error ? true : undefined}>
          <FieldLabel htmlFor={passwordId}>
            {intl.formatMessage({
              id: "access_multiuser_setup_password_label",
              defaultMessage: "Password",
            })}
          </FieldLabel>
          <PasswordField
            id={passwordId}
            autoComplete="new-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            disabled={busy}
            aria-invalid={error ? true : undefined}
            aria-describedby={hintId}
          />
          <FieldDescription id={hintId}>
            {intl.formatMessage(
              {
                id: "access_multiuser_setup_password_hint_body",
                defaultMessage: "At least {count, number} characters.",
              },
              { count: MIN_PASSWORD_LENGTH }
            )}
          </FieldDescription>
          {error ? <FieldError>{error}</FieldError> : null}
        </Field>
      </FieldGroup>
      <Button
        type="submit"
        disabled={busy || !username.trim() || !password}
      >
        {busy ? <Spinner data-icon="inline-start" /> : null}
        {intl.formatMessage({
          id: "access_multiuser_setup_submit_button",
          defaultMessage: "Create administrator",
        })}
      </Button>
    </AccessScreen>
  )
}
