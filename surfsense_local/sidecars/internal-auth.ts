/**
 * Domain-separated HKDF-SHA256 internal service key matching backend/modules/auth/internal_auth.py.
 */
import { hkdfSync } from "node:crypto"

export const INTERNAL_AUTH_HEADER = "X-SurfSense-Internal-Key"

const HKDF_SALT = Buffer.from("surfsense-local-hkdf-v1", "utf8")
const HKDF_INFO = Buffer.from("surfsense-internal-api-key-v1", "utf8")
const HKDF_LEN = 32

function trimAsciiSecret(raw: string): string {
  return raw.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "")
}

export function deriveInternalApiKey(secret: string): string {
  const cleaned = trimAsciiSecret(secret)
  if (!cleaned) {
    throw new Error("Install secret must not be empty")
  }
  const derived = hkdfSync(
    "sha256",
    Buffer.from(cleaned, "utf8"),
    HKDF_SALT,
    HKDF_INFO,
    HKDF_LEN,
  )
  return Buffer.from(derived).toString("base64url")
}

export function internalAuthHeaders(secret: string | undefined): Record<string, string> {
  const cleaned = secret ? trimAsciiSecret(secret) : ""
  if (!cleaned) return {}
  return { [INTERNAL_AUTH_HEADER]: deriveInternalApiKey(cleaned) }
}
