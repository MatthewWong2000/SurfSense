"""ASGI default-deny, Origin CSRF, HKDF internal service, and Stage 2 break-glass gate."""

from fastapi import status
from fastapi.responses import JSONResponse
from starlette.requests import cookie_parser
from starlette.types import ASGIApp, Receive, Scope, Send

from modules.auth.access_policy import (
    AccessCategory,
    classify_request,
    is_ambiguous_path,
)
from modules.auth.config import SESSION_COOKIE_NAME, multiuser_enabled
from modules.auth.internal_auth import INTERNAL_AUTH_HEADER, verify_internal_request
from modules.auth.sessions import authenticate_session
from modules.auth.trusted_proxy import is_loopback_peer, verify_same_origin

_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_SINGLETON_SECURITY_HEADERS = frozenset(
    {
        "host",
        "origin",
        "x-forwarded-proto",
        INTERNAL_AUTH_HEADER.lower(),
    }
)


def _decode_scope_headers(
    raw_headers: list[tuple[bytes, bytes]],
) -> tuple[dict[str, str], bool]:
    """Decode ASGI headers, collapsing Cookie lines and flagging duplicate security headers."""
    headers: dict[str, str] = {}
    cookies: list[str] = []
    duplicate_security_header = False

    for raw_name, raw_value in raw_headers:
        name = raw_name.decode("latin1").lower()
        value = raw_value.decode("latin1")
        if name == "cookie":
            cookies.append(value)
            continue
        if name in _SINGLETON_SECURITY_HEADERS and name in headers:
            if headers[name] != value:
                duplicate_security_header = True
            continue
        if name == "x-forwarded-for" and name in headers:
            headers[name] = f"{headers[name]}, {value}"
            continue
        headers[name] = value

    if cookies:
        headers["cookie"] = "; ".join(cookies)
    return headers, duplicate_security_header


def _json_error(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        {"detail": {"code": code, "message": message}},
        status_code=status_code,
    )


class MultiuserSecurityGuard:
    """Enforces Stage 2 authentication, Origin CSRF, internal service HKDF, and break-glass policy."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not multiuser_enabled():
            await self.app(scope, receive, send)
            return

        scope_type = scope["type"]
        if scope_type == "websocket":
            await send({"type": "websocket.close", "code": 1013})
            return
        if scope_type != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        raw_path: bytes | None = scope.get("raw_path")
        if is_ambiguous_path(raw_path, path):
            response = _json_error(
                status.HTTP_400_BAD_REQUEST,
                "invalid_request_path",
                "Malformed or non-canonical request path.",
            )
            await response(scope, receive, send)
            return

        method = str(scope.get("method", "")).upper()
        client = scope.get("client")
        raw_peer: str | None = client[0] if client else None
        url_scheme = str(scope.get("scheme", "http"))
        headers, has_duplicate_security_header = _decode_scope_headers(
            list(scope.get("headers", []))
        )

        category = classify_request(method, path)
        internal_header = headers.get(INTERNAL_AUTH_HEADER.lower())

        if category == AccessCategory.INTERNAL_SERVICE:
            if not is_loopback_peer(raw_peer):
                response = _json_error(
                    status.HTTP_403_FORBIDDEN,
                    "internal_loopback_only",
                    "Internal service endpoints only accept local process traffic.",
                )
                await response(scope, receive, send)
                return
            if has_duplicate_security_header or not verify_internal_request(
                raw_peer=raw_peer, header_value=internal_header
            ):
                response = _json_error(
                    status.HTTP_401_UNAUTHORIZED,
                    "invalid_internal_key",
                    "Valid internal service authentication is required.",
                )
                await response(scope, receive, send)
                return
            await self.app(scope, receive, send)
            return

        if (
            category == AccessCategory.DUAL_USER_OR_INTERNAL
            and is_loopback_peer(raw_peer)
            and internal_header is not None
            and not has_duplicate_security_header
            and verify_internal_request(raw_peer=raw_peer, header_value=internal_header)
        ):
            await self.app(scope, receive, send)
            return

        if method in _STATE_CHANGING_METHODS and (
            has_duplicate_security_header
            or not verify_same_origin(
                raw_peer=raw_peer,
                url_scheme=url_scheme,
                headers=headers,
            )
        ):
            response = _json_error(
                status.HTTP_403_FORBIDDEN,
                "invalid_origin",
                "Cross-origin or missing Origin header is not permitted.",
            )
            await response(scope, receive, send)
            return

        if category == AccessCategory.PUBLIC:
            await self.app(scope, receive, send)
            return

        cookies = cookie_parser(headers.get("cookie", ""))
        raw_token = cookies.get(SESSION_COOKIE_NAME)
        fastapi_app = scope.get("app")
        session_factory = (
            getattr(fastapi_app.state, "session_factory", None)
            if fastapi_app is not None
            else None
        )
        if session_factory is None:
            response = _json_error(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "database_not_ready",
                "Authentication store is not initialized.",
            )
            await response(scope, receive, send)
            return

        principal = await authenticate_session(session_factory, raw_token)
        if principal is None:
            response = _json_error(
                status.HTTP_401_UNAUTHORIZED,
                "authentication_required",
                "Sign-in is required.",
            )
            await response(scope, receive, send)
            return

        scope.setdefault("state", {})["principal"] = principal

        if category == AccessCategory.AUTHENTICATED_SELF:
            await self.app(scope, receive, send)
            return

        if not principal.is_breakglass_admin:
            response = _json_error(
                status.HTTP_403_FORBIDDEN,
                "breakglass_admin_required",
                "Workspace authorization lands in Stage 3; only the break-glass administrator may access Stage 2 preview endpoints.",
            )
            await response(scope, receive, send)
            return

        if category == AccessCategory.STAGE2_DISABLED_503:
            response = _json_error(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "stage2_feature_disabled",
                "This endpoint is disabled in Stage 2 multi-user mode until sandboxing and workspace RBAC are active.",
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)
