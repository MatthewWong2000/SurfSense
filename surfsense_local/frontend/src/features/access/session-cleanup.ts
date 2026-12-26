import type { QueryClient } from "@tanstack/react-query"

import { resetChatRuns } from "@/features/chat/runs/run-store"
import { stopInstallFeed } from "@/features/models/local/installs/feed"
import { closeAllWorkspaceChanges } from "@/features/workspaces/workspace-changes"

const USER_SCOPED_KEYS = [
  "surfsense:last-workspace:v1",
  "surfsense:source-preview:v1",
  "surfsense:expanded-folders:v1",
  "surfsense:source-ticks:v1",
  "surfsense:next-new-chat-mode:v1",
  "surfsense:startup-dashboard:v1",
] as const

const USER_SCOPED_PREFIXES = [
  "surfsense:last-thread:",
  "surfsense:unread-replies:",
  "surfsense:artifact-filter:",
] as const

let isSignedIn = false
let cleanupPromise: Promise<void> | null = null
let sessionEpoch = 0

export function clearUserScopedStorage(): void {
  try {
    for (const key of USER_SCOPED_KEYS) {
      localStorage.removeItem(key)
    }
    const prefixedKeys: string[] = []
    for (let index = 0; index < localStorage.length; index += 1) {
      const key = localStorage.key(index)
      if (
        key &&
        USER_SCOPED_PREFIXES.some((prefix) => key.startsWith(prefix))
      ) {
        prefixedKeys.push(key)
      }
    }
    for (const key of prefixedKeys) {
      localStorage.removeItem(key)
    }
  } catch {
    // Storage access may be restricted in private browsing contexts.
  }
}

export function currentSessionEpoch(): number {
  return sessionEpoch
}

export function markSignedIn(): number {
  isSignedIn = true
  cleanupPromise = null
  sessionEpoch += 1
  return sessionEpoch
}

export function runSessionCleanup(
  queryClient: QueryClient,
  onEpochAdvanced?: (nextEpoch: number) => void
): Promise<void> {
  if (cleanupPromise !== null) return cleanupPromise
  if (!isSignedIn) return Promise.resolve()

  isSignedIn = false
  sessionEpoch += 1
  const nextEpoch = sessionEpoch
  onEpochAdvanced?.(nextEpoch)

  cleanupPromise = (async () => {
    closeAllWorkspaceChanges()
    stopInstallFeed(queryClient)
    resetChatRuns()
    await queryClient.cancelQueries()
    queryClient.clear()
    clearUserScopedStorage()
  })()

  return cleanupPromise
}

export function resetSessionCleanupForTests(): void {
  isSignedIn = false
  cleanupPromise = null
  sessionEpoch = 0
}
