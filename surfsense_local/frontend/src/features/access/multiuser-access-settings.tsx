import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useId, useState, type SubmitEvent } from "react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Field,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { Spinner } from "@/components/ui/spinner"
import { SettingsSection } from "@/features/settings/settings-section"
import { intl } from "@/i18n/intl"
import { ApiError } from "@/lib/api"

import { MIN_PASSWORD_LENGTH } from "./api"
import {
  changeMultiuserPassword,
  getCurrentAuthUser,
  logoutMultiuser,
} from "./auth-api"
import { PasswordField } from "./password-field"
import { runSessionCleanup } from "./session-cleanup"
import { useAuthSession } from "./use-auth-session"

const AUTH_ME_KEY = ["auth-me"]

function passwordErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 401) {
      return intl.formatMessage({
        id: "access_settings_wrong_current_error",
        defaultMessage: "The current password isn’t right.",
      })
    }
    if (error.status === 429) {
      return intl.formatMessage({
        id: "access_settings_slowed_error",
        defaultMessage: "Too many tries. Wait a minute, then try again.",
      })
    }
    if (error.status === 422) {
      return intl.formatMessage(
        {
          id: "access_settings_too_short_error",
          defaultMessage: "Use at least {count, number} characters.",
        },
        { count: MIN_PASSWORD_LENGTH }
      )
    }
  }
  return intl.formatMessage({
    id: "access_settings_failed_error",
    defaultMessage: "SurfSense couldn’t save the password. Try again.",
  })
}

function MultiuserPasswordForm() {
  const currentId = useId()
  const newId = useId()
  const [currentPassword, setCurrentPassword] = useState("")
  const [newPassword, setNewPassword] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  const submit = async (event: SubmitEvent) => {
    event.preventDefault()
    setError(null)
    setSaved(false)
    if (newPassword.length < MIN_PASSWORD_LENGTH) {
      setError(
        intl.formatMessage(
          {
            id: "access_settings_too_short_error",
            defaultMessage: "Use at least {count, number} characters.",
          },
          { count: MIN_PASSWORD_LENGTH }
        )
      )
      return
    }
    setBusy(true)
    try {
      await changeMultiuserPassword({
        current_password: currentPassword,
        new_password: newPassword,
      })
      setCurrentPassword("")
      setNewPassword("")
      setSaved(true)
    } catch (cause: unknown) {
      setError(passwordErrorMessage(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(event) => void submit(event)}
    >
      <h3 className="text-sm font-medium">
        {intl.formatMessage({
          id: "access_multiuser_settings_password_section_title",
          defaultMessage: "Change password",
        })}
      </h3>
      <FieldGroup>
        <Field>
          <FieldLabel htmlFor={currentId}>
            {intl.formatMessage({
              id: "access_settings_current_label",
              defaultMessage: "Current password",
            })}
          </FieldLabel>
          <PasswordField
            id={currentId}
            autoComplete="current-password"
            value={currentPassword}
            onChange={(event) => setCurrentPassword(event.target.value)}
            disabled={busy}
          />
        </Field>
        <Field data-invalid={error ? true : undefined}>
          <FieldLabel htmlFor={newId}>
            {intl.formatMessage({
              id: "access_settings_new_label",
              defaultMessage: "New password",
            })}
          </FieldLabel>
          <PasswordField
            id={newId}
            autoComplete="new-password"
            value={newPassword}
            onChange={(event) => setNewPassword(event.target.value)}
            disabled={busy}
            aria-invalid={error ? true : undefined}
          />
          {error ? <FieldError>{error}</FieldError> : null}
        </Field>
      </FieldGroup>
      {saved ? (
        <p role="status" className="text-sm text-muted-foreground">
          {intl.formatMessage({
            id: "access_settings_changed_status",
            defaultMessage:
              "Password changed. Other devices must sign in again.",
          })}
        </p>
      ) : null}
      <Button
        type="submit"
        className="w-fit"
        disabled={busy || !currentPassword || !newPassword}
      >
        {busy ? <Spinner data-icon="inline-start" /> : null}
        {intl.formatMessage({
          id: "access_settings_change_button",
          defaultMessage: "Change password",
        })}
      </Button>
    </form>
  )
}

export function MultiuserAccessSettings() {
  const session = useAuthSession()
  const queryClient = useQueryClient()
  const fallbackMe = useQuery({
    queryKey: AUTH_ME_KEY,
    queryFn: () => getCurrentAuthUser(),
    enabled: session === null,
  })
  const user = session?.user ?? fallbackMe.data ?? null
  const [signingOut, setSigningOut] = useState(false)

  const leave = async () => {
    setSigningOut(true)
    if (session) {
      await session.signOut()
      return
    }
    await logoutMultiuser().catch(() => undefined)
    await runSessionCleanup(queryClient)
  }

  return (
    <SettingsSection
      title={intl.formatMessage({
        id: "access_settings_title",
        defaultMessage: "Access",
      })}
      description={intl.formatMessage({
        id: "access_multiuser_settings_body",
        defaultMessage:
          "Manage your account password and active browser session.",
      })}
    >
      {user ? (
        <div className="flex flex-col gap-8">
          <div className="flex flex-col gap-2 rounded-lg border bg-muted/30 p-3.5">
            <div className="flex items-center justify-between gap-3">
              <span className="text-xs font-medium text-muted-foreground">
                {intl.formatMessage({
                  id: "access_multiuser_settings_account_title",
                  defaultMessage: "Signed-in account",
                })}
              </span>
              <Badge variant="secondary">
                {user.role === "admin"
                  ? intl.formatMessage({
                      id: "access_multiuser_settings_role_admin_status",
                      defaultMessage: "Administrator",
                    })
                  : intl.formatMessage({
                      id: "access_multiuser_settings_role_member_status",
                      defaultMessage: "Member",
                    })}
              </Badge>
            </div>
            <div className="flex flex-col gap-0.5">
              {user.display_name ? (
                <p className="text-sm font-medium">{user.display_name}</p>
              ) : null}
              <p className="font-mono text-xs text-muted-foreground">
                @{user.username}
              </p>
            </div>
          </div>

          {user.has_local_password ? <MultiuserPasswordForm /> : null}

          <div className="flex flex-col gap-1">
            <h3 className="text-sm font-medium">
              {intl.formatMessage({
                id: "access_settings_sign_out_title",
                defaultMessage: "Sign out",
              })}
            </h3>
            <p className="text-sm text-pretty text-muted-foreground">
              {intl.formatMessage({
                id: "access_settings_sign_out_body",
                defaultMessage:
                  "Sign this browser out. Other devices stay signed in.",
              })}
            </p>
            <Button
              type="button"
              variant="outline"
              className="mt-2 w-fit"
              disabled={signingOut}
              onClick={() => void leave()}
            >
              {intl.formatMessage({
                id: "access_settings_sign_out_button",
                defaultMessage: "Sign out",
              })}
            </Button>
          </div>
        </div>
      ) : null}
    </SettingsSection>
  )
}
