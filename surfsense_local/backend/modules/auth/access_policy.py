"""Stage 2 default-deny request classification and canonical path validation."""

import re
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import unquote_to_bytes

STAGE2_ALLOWED_LOCAL_PROVIDERS: frozenset[str] = frozenset(
    {"llamacpp", "sdcpp", "audiocpp"}
)
STAGE2_ALLOWED_CHAT_PROVIDERS: frozenset[str] = frozenset({"llamacpp"})

_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")
_UNRESERVED_ASCII = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_~"
)
_FORBIDDEN_DECODED_ESCAPES = frozenset({ord("/"), ord("\\"), ord(".")})


class AccessCategory(StrEnum):
    """Mutually exclusive access gates enforced by MultiuserSecurityGuard."""

    PUBLIC = "public"
    INTERNAL_SERVICE = "internal_service"
    DUAL_USER_OR_INTERNAL = "dual_user_or_internal"
    AUTHENTICATED_SELF = "authenticated_self"
    STAGE2_BREAKGLASS_ALLOWLIST = "stage2_breakglass_allowlist"
    STAGE2_DISABLED_503 = "stage2_disabled_503"


@dataclass(frozen=True)
class ExplicitAccessRule:
    method: str
    pattern: re.Pattern[str]
    category: AccessCategory


def _rule(method: str, regex: str, category: AccessCategory) -> ExplicitAccessRule:
    return ExplicitAccessRule(
        method=method,
        pattern=re.compile(regex),
        category=category,
    )


_EXPLICIT_RULES: tuple[ExplicitAccessRule, ...] = (
    # --- PUBLIC ---
    _rule("GET", r"^/health$", AccessCategory.PUBLIC),
    _rule("HEAD", r"^/health$", AccessCategory.PUBLIC),
    _rule("GET", r"^/auth/state$", AccessCategory.PUBLIC),
    _rule("POST", r"^/auth/setup$", AccessCategory.PUBLIC),
    _rule("POST", r"^/auth/login$", AccessCategory.PUBLIC),
    _rule("POST", r"^/auth/logout$", AccessCategory.PUBLIC),
    # --- AUTHENTICATED_SELF ---
    _rule("GET", r"^/auth/me$", AccessCategory.AUTHENTICATED_SELF),
    _rule("POST", r"^/auth/password$", AccessCategory.AUTHENTICATED_SELF),
    # --- INTERNAL_SERVICE (loopback TCP peer + HKDF X-SurfSense-Internal-Key) ---
    _rule("POST", r"^/internal/events$", AccessCategory.INTERNAL_SERVICE),
    _rule(
        "POST", r"^/internal/transcription/windows$", AccessCategory.INTERNAL_SERVICE
    ),
    _rule("POST", r"^/internal/models/text/generate$", AccessCategory.INTERNAL_SERVICE),
    _rule("POST", r"^/internal/models/text/window$", AccessCategory.INTERNAL_SERVICE),
    _rule("POST", r"^/internal/models/text/yield$", AccessCategory.INTERNAL_SERVICE),
    _rule("GET", r"^/llm/image/local/runtime$", AccessCategory.INTERNAL_SERVICE),
    # --- DUAL_USER_OR_INTERNAL ---
    _rule("GET", r"^/llm/transcription/status$", AccessCategory.DUAL_USER_OR_INTERNAL),
    # --- STAGE2_BREAKGLASS_ALLOWLIST (verified free of SSRF / arbitrary code execution) ---
    _rule("GET", r"^/llm/onboarding$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("POST", r"^/llm/onboarding$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/llm/system$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/llm/pictures-in$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/llm/providers$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule(
        "GET",
        r"^/llm/providers/[^/]+/models$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule("GET", r"^/llm/catalog/local$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/llm/catalog/remote$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule(
        "GET",
        r"^/llm/catalog/remote/providers/[^/]+$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule("GET", r"^/llm/connections$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule(
        "GET", r"^/llm/connections/claude$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST
    ),
    _rule(
        "GET", r"^/llm/connections/chatgpt$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST
    ),
    _rule(
        "GET",
        r"^/llm/connections/elevenlabs$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule("GET", r"^/llm/installs$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/llm/installs/events$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule(
        "GET",
        r"^/llm/installs/(?!events$)[^/]+$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET", r"^/llm/image/local/state$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST
    ),
    _rule(
        "GET",
        r"^/llm/selection/speech_to_text/language$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule("GET", r"^/llm/selection/[^/]+$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("PUT", r"^/llm/selection/[^/]+$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/embedding/index$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/egress$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/license/status$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule(
        "GET", r"^/runtime-packs/office$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST
    ),
    _rule(
        "GET",
        r"^/runtime-packs/office/events$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule("GET", r"^/plugins$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/plugins/first-party$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule(
        "GET",
        r"^/plugins/first-party/icons/[^/]+$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule("GET", r"^/plugins/third-party$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/job-packs$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/web-search/server$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/system/usage$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/workspaces$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("POST", r"^/workspaces$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("GET", r"^/workspaces/[^/]+$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule("PATCH", r"^/workspaces/[^/]+$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule(
        "GET",
        r"^/workspaces/[^/]+/events$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET",
        r"^/workspaces/[^/]+/folders$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "POST",
        r"^/workspaces/[^/]+/folders$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "PATCH",
        r"^/workspaces/[^/]+/folders/[^/]+$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET",
        r"^/workspaces/[^/]+/folders/[^/]+/summary$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET",
        r"^/workspaces/[^/]+/documents$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "POST",
        r"^/workspaces/[^/]+/documents$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "POST",
        r"^/workspaces/[^/]+/documents/upload$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "POST",
        r"^/workspaces/[^/]+/documents/move$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET",
        r"^/workspaces/[^/]+/documents/by-chunk/[^/]+$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET",
        r"^/workspaces/[^/]+/documents/[^/]+$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "PATCH",
        r"^/workspaces/[^/]+/documents/[^/]+$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET",
        r"^/workspaces/[^/]+/documents/[^/]+/original$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "POST",
        r"^/workspaces/[^/]+/source-scope/resolve$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET",
        r"^/workspaces/[^/]+/chat/threads$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "POST",
        r"^/workspaces/[^/]+/chat/threads$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "PATCH",
        r"^/chat/threads/[^/]+$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "DELETE",
        r"^/chat/threads/[^/]+$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET",
        r"^/chat/threads/[^/]+/messages$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "POST",
        r"^/chat/threads/[^/]+/messages$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET",
        r"^/chat/threads/[^/]+/messages/[^/]+/images/[^/]+$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET",
        r"^/chat/threads/[^/]+/run$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "POST",
        r"^/chat/threads/[^/]+/run/stop$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET",
        r"^/chat/threads/[^/]+/source-scope$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "PUT",
        r"^/chat/threads/[^/]+/source-scope$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET",
        r"^/workspaces/[^/]+/studio/formats$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule(
        "GET",
        r"^/workspaces/[^/]+/artifacts$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
    _rule("GET", r"^/artifacts/[^/]+$", AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST),
    _rule(
        "GET",
        r"^/artifacts/[^/]+/files/[^/]+$",
        AccessCategory.STAGE2_BREAKGLASS_ALLOWLIST,
    ),
)


def is_ambiguous_path(raw_path: bytes | None, path: str) -> bool:
    """Detect non-canonical slashes, dot segments, control bytes, or encoded path/ASCII escapes."""
    if not path.startswith("/") or "//" in path or "\\" in path:
        return True
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        return True
    if any(segment in (".", "..") for segment in path.split("/")[1:]):
        return True

    if raw_path is None or raw_path == b"":
        return False

    raw_target = raw_path.split(b"?", 1)[0]
    if not raw_target.startswith(b"/") or b"//" in raw_target or b"\\" in raw_target:
        return True
    if any(byte < 0x20 or byte == 0x7F for byte in raw_target):
        return True
    if any(segment in (b".", b"..") for segment in raw_target.split(b"/")[1:]):
        return True

    idx = 0
    length = len(raw_target)
    while idx < length:
        if raw_target[idx] == ord("%"):
            if idx + 2 >= length:
                return True
            h1, h2 = raw_target[idx + 1], raw_target[idx + 2]
            if h1 not in _HEX_DIGITS or h2 not in _HEX_DIGITS:
                return True
            decoded = int(raw_target[idx + 1 : idx + 3], 16)
            if (
                decoded < 0x20
                or decoded == 0x7F
                or decoded in _FORBIDDEN_DECODED_ESCAPES
                or decoded in _UNRESERVED_ASCII
            ):
                return True
            idx += 3
        else:
            idx += 1

    try:
        unquoted = unquote_to_bytes(raw_target).decode("utf-8")
    except UnicodeDecodeError:
        return True
    return unquoted != path


def matching_explicit_rules(method: str, path: str) -> list[ExplicitAccessRule]:
    """Return all explicit rules matching (method, path); tests enforce at most one match."""
    upper_method = method.upper()
    return [
        rule
        for rule in _EXPLICIT_RULES
        if rule.method == upper_method and rule.pattern.fullmatch(path) is not None
    ]


def classify_request(method: str, path: str) -> AccessCategory:
    """Classify a canonical (method, path) pair; anything unlisted defaults to STAGE2_DISABLED_503."""
    matches = matching_explicit_rules(method, path)
    if len(matches) == 1:
        return matches[0].category
    return AccessCategory.STAGE2_DISABLED_503
