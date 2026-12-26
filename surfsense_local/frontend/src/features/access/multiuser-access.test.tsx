import { useQueryClient, type QueryClient } from "@tanstack/react-query"
import { act, cleanup, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { useEffect } from "react"
import { afterEach, describe, expect, it, vi } from "vitest"

import { beginRun } from "@/features/chat/runs/run-store"
import { ClaudeOption } from "@/features/models/remote/connections/claude/claude-option"
import { ServerVoices } from "@/features/models/remote/voices/server-voices"
import { retainInstallFeed } from "@/features/models/local/installs/feed"
import { useOfficeStatus } from "@/features/office-support/use-office-status"
import { PluginsSettings } from "@/features/plugins/plugins-settings"
import type { ArtifactDetail } from "@/features/studio/api"
import { HtmlViewer } from "@/features/studio/viewers/html-viewer"
import { subscribeToWorkspaceChanges } from "@/features/workspaces/workspace-changes"
import { request, requestApiUrl } from "@/lib/api"
import { render } from "@/test-utils"

import { AccessGate } from "./access-gate"
import { AccessSettings } from "./access-settings"
import type { AuthState, AuthUser } from "./auth-api"
import { resetSessionCleanupForTests } from "./session-cleanup"

const ADMIN_PASS = "correct-horse-admin" // pragma: allowlist secret

const BREAKGLASS_USER: AuthUser = {
  id: "u-admin-1",
  username: "admin",
  email: "admin@example.com",
  display_name: "Root Admin",
  role: "admin",
  auth_method: "local",
  is_breakglass_admin: true,
  has_local_password: true,
}

function multiuserAccessState() {
  return {
    password: false,
    signedIn: false,
    host: false,
    source: null,
    signInOff: false,
    authMode: "multiuser" as const,
  }
}

afterEach(() => {
  cleanup()
  resetSessionCleanupForTests()
  localStorage.clear()
  delete window.surfsense
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe("multi-user access gate, settings, and session cleanup in Docker", { tags: ["docker"] }, () => {
  it("fails closed with a retry screen when /auth/state or initial /auth/me errors, never opening Setup", async () => {
    let authStateHealthy = false
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const path = String(input)
      if (path === "/access/state") return Response.json(multiuserAccessState())
      if (path === "/api/auth/state") {
        if (!authStateHealthy) {
          return Response.json({ detail: "db offline" }, { status: 503 })
        }
        return Response.json({
          initialized: false,
          local_enabled: true,
          oidc_providers: [],
        } satisfies AuthState)
      }
      return new Response(null, { status: 404 })
    })
    vi.stubGlobal("fetch", fetchMock)

    const user = userEvent.setup()
    render(<AccessGate>protected dashboard</AccessGate>)

    expect(
      await screen.findByText("SurfSense couldn’t verify sign-in")
    ).toBeTruthy()
    expect(screen.queryByText("protected dashboard")).toBeNull()
    expect(
      screen.queryByRole("heading", { name: "Create administrator account" })
    ).toBeNull()

    authStateHealthy = true
    await user.click(screen.getByRole("button", { name: "Retry" }))
    expect(
      await screen.findByRole("heading", {
        name: "Create administrator account",
      })
    ).toBeTruthy()
  })

  it("runs sequential Setup when uninitialized without calling /auth/me, then signs in", async () => {
    const seenPaths: string[] = []
    let initialized = false
    let signedInUser: AuthUser | null = null

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input)
        seenPaths.push(`${init?.method ?? "GET"} ${path}`)
        if (path === "/access/state") return Response.json(multiuserAccessState())
        if (path === "/api/auth/state") {
          return Response.json({
            initialized,
            local_enabled: true,
            oidc_providers: [],
          } satisfies AuthState)
        }
        if (path === "/api/auth/setup" && init?.method === "POST") {
          const body = JSON.parse(String(init.body)) as {
            username: string
            display_name?: string
          }
          initialized = true
          signedInUser = {
            ...BREAKGLASS_USER,
            username: body.username,
            display_name: body.display_name ?? null,
          }
          return Response.json(signedInUser, { status: 201 })
        }
        if (path === "/api/auth/me") {
          return signedInUser
            ? Response.json(signedInUser)
            : Response.json({ detail: "unauthenticated" }, { status: 401 })
        }
        return new Response(null, { status: 404 })
      })
    )

    const user = userEvent.setup()
    render(<AccessGate>protected dashboard</AccessGate>)

    expect(
      await screen.findByRole("heading", {
        name: "Create administrator account",
      })
    ).toBeTruthy()
    expect(seenPaths).not.toContain("GET /api/auth/me")

    await user.type(screen.getByLabelText("Username"), "admin")
    await user.type(
      screen.getByLabelText("Display name (optional)"),
      "Root Admin"
    )
    await user.type(screen.getByLabelText("Password"), ADMIN_PASS)
    await user.click(
      screen.getByRole("button", { name: "Create administrator" })
    )

    expect(await screen.findByText("protected dashboard")).toBeTruthy()
  })

  it("keeps 401 on /auth/login and /auth/password local to the form without signing out", async () => {
    let signedIn = false
    let currentPassword = ADMIN_PASS

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input)
        if (path === "/access/state") return Response.json(multiuserAccessState())
        if (path === "/api/auth/state") {
          return Response.json({
            initialized: true,
            local_enabled: true,
            oidc_providers: [],
          } satisfies AuthState)
        }
        if (path === "/api/auth/me") {
          return signedIn
            ? Response.json(BREAKGLASS_USER)
            : Response.json({ detail: "unauthenticated" }, { status: 401 })
        }
        if (path === "/api/auth/login" && init?.method === "POST") {
          const body = JSON.parse(String(init.body)) as {
            username: string
            password: string
          }
          if (body.username === "admin" && body.password === currentPassword) {
            signedIn = true
            return Response.json(BREAKGLASS_USER)
          }
          return Response.json(
            { detail: { message: "Invalid username or password." } },
            { status: 401 }
          )
        }
        if (path === "/api/auth/password" && init?.method === "POST") {
          const body = JSON.parse(String(init.body)) as {
            current_password: string
            new_password: string
          }
          if (body.current_password !== currentPassword) {
            return Response.json(
              { detail: { message: "Current password is incorrect." } },
              { status: 401 }
            )
          }
          currentPassword = body.new_password
          return new Response(null, { status: 204 })
        }
        return new Response(null, { status: 404 })
      })
    )

    const user = userEvent.setup()
    render(
      <AccessGate>
        <AccessSettings />
      </AccessGate>
    )

    expect(
      await screen.findByRole("heading", { name: "Sign in to SurfSense" })
    ).toBeTruthy()

    await user.type(screen.getByLabelText("Username"), "admin")
    await user.type(screen.getByLabelText("Password"), "wrong-pass-1")
    await user.click(screen.getByRole("button", { name: "Sign in" }))
    expect(
      await screen.findByText("Invalid username or password.")
    ).toBeTruthy()

    await user.clear(screen.getByLabelText("Password"))
    await user.type(screen.getByLabelText("Password"), ADMIN_PASS)
    await user.click(screen.getByRole("button", { name: "Sign in" }))

    expect(await screen.findByText("@admin")).toBeTruthy()

    // Wrong current password returns 401 -> shows inline error, NEVER signs out!
    await user.type(
      screen.getByLabelText("Current password"),
      "wrong-current-pw"
    )
    await user.type(
      screen.getByLabelText("New password"),
      "updated-admin-password"
    )
    await user.click(screen.getByRole("button", { name: "Change password" }))

    expect(
      await screen.findByText("The current password isn’t right.")
    ).toBeTruthy()
    expect(screen.getByText("@admin")).toBeTruthy()

    await user.clear(screen.getByLabelText("Current password"))
    await user.type(screen.getByLabelText("Current password"), ADMIN_PASS)
    await user.click(screen.getByRole("button", { name: "Change password" }))
    expect(
      await screen.findByText(
        "Password changed. Other devices must sign in again."
      )
    ).toBeTruthy()
  })

  it("aborts all 4 streams (including useOfficeStatus), clears queryClient and 9 user keys, preserves device keys, and resets cleanupPromise across sign-ins", async () => {
    let signedIn = true
    const streamSignals: Record<string, AbortSignal> = {}
    let officeStreamCalls = 0

    const htmlArtifact = {
      id: 7,
      title: "Report",
      generation: 1,
      files: [{ role: "primary" }],
    } as unknown as ArtifactDetail

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input)
        if (path === "/access/state") return Response.json(multiuserAccessState())
        if (path === "/api/auth/state") {
          return Response.json({
            initialized: true,
            local_enabled: true,
            oidc_providers: [],
          } satisfies AuthState)
        }
        if (path === "/api/auth/me") {
          return signedIn
            ? Response.json(BREAKGLASS_USER)
            : Response.json({ detail: "expired" }, { status: 401 })
        }
        if (path === "/api/auth/login" && init?.method === "POST") {
          signedIn = true
          return Response.json(BREAKGLASS_USER)
        }
        if (path === "/api/runtime-packs/office") {
          return Response.json({ status: "not_installed", offer_dismissed: false })
        }
        if (path === "/api/runtime-packs/office/events") {
          officeStreamCalls += 1
          if (init?.signal) streamSignals.office = init.signal
          return new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () =>
              reject(new DOMException("Aborted", "AbortError"))
            )
          })
        }
        if (path === "/api/workspaces/1/events") {
          if (init?.signal) streamSignals.workspace = init.signal
          return new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () =>
              reject(new DOMException("Aborted", "AbortError"))
            )
          })
        }
        if (path === "/api/llm/installs/events") {
          if (init?.signal) streamSignals.installs = init.signal
          return new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () =>
              reject(new DOMException("Aborted", "AbortError"))
            )
          })
        }
        if (path === "/api/chat/threads/9/run") {
          if (init?.signal) streamSignals.chatRun = init.signal
          return new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () =>
              reject(new DOMException("Aborted", "AbortError"))
            )
          })
        }
        if (path.startsWith("/api/artifacts/7/files/primary")) {
          if (!signedIn) {
            return Response.json({ detail: "expired" }, { status: 401 })
          }
          return new Response("<p>secret artifact</p>")
        }
        if (path === "/api/workspaces") {
          return Response.json({ detail: "expired" }, { status: 401 })
        }
        return new Response(null, { status: 404 })
      })
    )

    const captured: { queryClient: QueryClient | null } = { queryClient: null }

    function ActiveDashboardProbe() {
      const queryClient = useQueryClient()
      captured.queryClient = queryClient
      useOfficeStatus()

      useEffect(() => {
        queryClient.setQueryData(["workspaces"], [{ id: 1, name: "Secret WS" }])
        const unsubWs = subscribeToWorkspaceChanges(1, "documents", () => {})
        const releaseFeed = retainInstallFeed(queryClient)
        streamSignals.chatRun = beginRun(9, { workspaceId: 1 })
        return () => {
          unsubWs()
          releaseFeed()
        }
      }, [queryClient])

      return (
        <div>
          <span>dashboard mounted</span>
          <HtmlViewer artifact={htmlArtifact} />
        </div>
      )
    }

    // Seed all 9 user/workspace localStorage keys and 5 device-level preferences.
    localStorage.setItem("surfsense:last-workspace:v1", "1")
    localStorage.setItem("surfsense:last-thread:1:v1", "9")
    localStorage.setItem("surfsense:unread-replies:1:v1", "[9]")
    localStorage.setItem("surfsense:source-preview:v1", '{"1":4}')
    localStorage.setItem("surfsense:expanded-folders:v1", '{"1":[2]}')
    localStorage.setItem("surfsense:source-ticks:v1", '{"1":{"documents":[4]}}')
    localStorage.setItem("surfsense:artifact-filter:1:v1", '"report"')
    localStorage.setItem("surfsense:next-new-chat-mode:v1", "agentic")
    localStorage.setItem("surfsense:startup-dashboard:v1", "1")

    localStorage.setItem("surfsense:theme:v1", "dark")
    localStorage.setItem("surfsense:locale:v1", "ja")
    localStorage.setItem("surfsense:reduce-motion:v1", "on")
    localStorage.setItem("surfsense:sidebar:v1", "open")
    localStorage.setItem("surfsense:chat-thinking:v1", "on")

    const user = userEvent.setup()
    render(
      <AccessGate>
        <ActiveDashboardProbe />
      </AccessGate>
    )

    expect(await screen.findByText("dashboard mounted")).toBeTruthy()
    await waitFor(() => {
      const frame = document.querySelector("iframe")
      expect(frame?.getAttribute("sandbox")).toBe("allow-scripts")
      expect(streamSignals.office).toBeDefined()
      expect(streamSignals.workspace).toBeDefined()
      expect(streamSignals.installs).toBeDefined()
      expect(streamSignals.chatRun).toBeDefined()
    })

    // Expire session and fire concurrent 401s (including protected API & HtmlViewer refetch).
    signedIn = false
    await act(async () => {
      await Promise.allSettled([
        request("/workspaces"),
        request("/workspaces"),
        request("/artifacts/7/files/primary?generation=1"),
      ])
    })

    expect(
      await screen.findByRole("heading", { name: "Sign in to SurfSense" })
    ).toBeTruthy()
    expect(streamSignals.office.aborted).toBe(true)
    expect(streamSignals.workspace.aborted).toBe(true)
    expect(streamSignals.installs.aborted).toBe(true)
    expect(streamSignals.chatRun.aborted).toBe(true)
    expect(officeStreamCalls).toBe(1)
    expect(captured.queryClient?.getQueryData(["workspaces"])).toBeUndefined()

    // All 9 user-scoped keys removed:
    for (const removed of [
      "surfsense:last-workspace:v1",
      "surfsense:last-thread:1:v1",
      "surfsense:unread-replies:1:v1",
      "surfsense:source-preview:v1",
      "surfsense:expanded-folders:v1",
      "surfsense:source-ticks:v1",
      "surfsense:artifact-filter:1:v1",
      "surfsense:next-new-chat-mode:v1",
      "surfsense:startup-dashboard:v1",
    ]) {
      expect(localStorage.getItem(removed)).toBeNull()
    }
    // All 5 device-level preferences preserved:
    expect(localStorage.getItem("surfsense:theme:v1")).toBe("dark")
    expect(localStorage.getItem("surfsense:locale:v1")).toBe("ja")
    expect(localStorage.getItem("surfsense:reduce-motion:v1")).toBe("on")
    expect(localStorage.getItem("surfsense:sidebar:v1")).toBe("open")
    expect(localStorage.getItem("surfsense:chat-thinking:v1")).toBe("on")

    // Sign back in -> markSignedIn() must reset cleanupPromise so a 2nd 401 cleans up again!
    await user.type(screen.getByLabelText("Username"), "admin")
    await user.type(screen.getByLabelText("Password"), ADMIN_PASS)
    await user.click(screen.getByRole("button", { name: "Sign in" }))
    expect(await screen.findByText("dashboard mounted")).toBeTruthy()

    localStorage.setItem("surfsense:last-workspace:v1", "99")
    signedIn = false
    await act(async () => {
      await request("/workspaces").catch(() => undefined)
    })
    expect(
      await screen.findByRole("heading", { name: "Sign in to SurfSense" })
    ).toBeTruthy()
    expect(localStorage.getItem("surfsense:last-workspace:v1")).toBeNull()
  })

  it("clears local state on logout network failure while warning that server revocation was not confirmed", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input)
        if (path === "/access/state") return Response.json(multiuserAccessState())
        if (path === "/api/auth/state") {
          return Response.json({
            initialized: true,
            local_enabled: true,
            oidc_providers: [],
          } satisfies AuthState)
        }
        if (path === "/api/auth/me") return Response.json(BREAKGLASS_USER)
        if (path === "/api/auth/logout" && init?.method === "POST") {
          throw new TypeError("Failed to fetch")
        }
        return new Response(null, { status: 404 })
      })
    )

    localStorage.setItem("surfsense:last-workspace:v1", "7")
    const user = userEvent.setup()
    render(
      <AccessGate>
        <AccessSettings />
      </AccessGate>
    )

    await user.click(await screen.findByRole("button", { name: "Sign out" }))

    expect(
      await screen.findByRole("heading", { name: "Sign in to SurfSense" })
    ).toBeTruthy()
    expect(screen.getByText("Local session cleared")).toBeTruthy()
    expect(localStorage.getItem("surfsense:last-workspace:v1")).toBeNull()
  })

  it("restricts requestApiUrl() to configured container /api prefix or Electron API origin", async () => {
    const fetchMock = vi.fn(async () => new Response("pdf-bytes"))
    vi.stubGlobal("fetch", fetchMock)

    const okRes = await requestApiUrl("/api/workspaces/1/documents/2/original")
    expect(await okRes.text()).toBe("pdf-bytes")
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/workspaces/1/documents/2/original",
      undefined
    )

    await expect(
      requestApiUrl("https://evil.example/steal.pdf")
    ).rejects.toThrow(/requestApiUrl/)
    await expect(requestApiUrl("//evil.example/steal.pdf")).rejects.toThrow(
      /requestApiUrl/
    )
    await expect(requestApiUrl("/outside/file.pdf")).rejects.toThrow(
      /requestApiUrl/
    )

    window.surfsense = {
      apiUrl: "http://127.0.0.1:43111",
    } as Window["surfsense"]
    await requestApiUrl("http://127.0.0.1:43111/workspaces/1/documents/2/original")
    await expect(
      requestApiUrl("http://127.0.0.1:59999/workspaces/1/documents/2/original")
    ).rejects.toThrow(/requestApiUrl/)
  })

  it("degrades gracefully without crashing or signing out when Stage 2 disabled GET endpoints return 503", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const path = String(input)
        if (path === "/access/state") return Response.json(multiuserAccessState())
        if (path === "/api/auth/state") {
          return Response.json({
            initialized: true,
            local_enabled: true,
            oidc_providers: [],
          } satisfies AuthState)
        }
        if (path === "/api/auth/me") return Response.json(BREAKGLASS_USER)
        if (path === "/api/plugins") return Response.json([])
        if (path === "/api/plugins/first-party") return Response.json([])
        if (path === "/api/plugins/third-party") {
          return Response.json({ allowed: true })
        }
        if (path === "/api/llm/connections") return Response.json([])
        if (path === "/api/llm/connections/claude") {
          return Response.json({ serves: ["text_gen"], hosts: [] })
        }
        if (
          path === "/api/plugins/registry" ||
          path === "/api/llm/connections/claude/status" ||
          path === "/api/llm/selection/audio_gen/voices"
        ) {
          return Response.json(
            {
              detail: {
                code: "stage2_feature_disabled",
                message: "Disabled in Stage 2",
              },
            },
            { status: 503 }
          )
        }
        return Response.json({ detail: "not found" }, { status: 404 })
      })
    )

    render(
      <AccessGate>
        <div>
          <span>still authenticated</span>
          <PluginsSettings start="browse" />
          <ClaudeOption modelType="text_gen" onConnected={() => {}} />
          <ServerVoices />
        </div>
      </AccessGate>
    )

    expect(await screen.findByText("still authenticated")).toBeTruthy()
    expect(await screen.findByText("Plugins")).toBeTruthy()
    expect(
      screen.queryByRole("heading", { name: "Sign in to SurfSense" })
    ).toBeNull()
  })
})
