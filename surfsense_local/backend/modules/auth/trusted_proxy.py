"""Raw TCP socket peer trust boundary and full RFC 6454 Origin verification."""

import ipaddress
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from fastapi import Request

_VALID_SCHEMES = {"http", "https"}


@dataclass(frozen=True)
class TrustedRequestContext:
    raw_peer: str | None
    client_ip: str
    scheme: str
    host: str

    @property
    def is_https(self) -> bool:
        return self.scheme == "https"


def is_loopback_peer(raw_peer: str | None) -> bool:
    if not raw_peer:
        return False
    try:
        addr = ipaddress.ip_address(raw_peer)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


def resolve_trusted_request(
    *,
    raw_peer: str | None,
    url_scheme: str,
    headers: Mapping[str, str],
) -> TrustedRequestContext:
    lower_headers = {k.lower(): v for k, v in headers.items()}
    host = lower_headers.get("host", "").strip()
    base_scheme = url_scheme.strip().lower()
    if base_scheme not in _VALID_SCHEMES:
        base_scheme = "http"

    if not is_loopback_peer(raw_peer):
        return TrustedRequestContext(
            raw_peer=raw_peer,
            client_ip=raw_peer or "unknown",
            scheme=base_scheme,
            host=host,
        )

    xff = lower_headers.get("x-forwarded-for", "")
    last_hop = xff.rpartition(",")[2].strip() if xff else ""
    client_ip = last_hop or (raw_peer or "127.0.0.1")

    xfp = lower_headers.get("x-forwarded-proto", "").strip().lower()
    scheme = xfp if xfp in _VALID_SCHEMES else base_scheme
    return TrustedRequestContext(
        raw_peer=raw_peer,
        client_ip=client_ip,
        scheme=scheme,
        host=host,
    )


def resolve_fastapi_request(request: Request) -> TrustedRequestContext:
    raw_peer = request.client.host if request.client is not None else None
    return resolve_trusted_request(
        raw_peer=raw_peer,
        url_scheme=request.url.scheme,
        headers=request.headers,
    )


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _parse_host_header(host_header: str, scheme: str) -> tuple[str, int] | None:
    if not host_header or any(ch.isspace() or ch in "/?#@\\" for ch in host_header):
        return None
    try:
        parsed = urlsplit(f"{scheme}://{host_header}")
        port = parsed.port
    except ValueError:
        return None
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        return None
    resolved_port = port if port is not None else _default_port(scheme)
    if not (1 <= resolved_port <= 65535):
        return None
    return parsed.hostname.lower(), resolved_port


def _parse_origin_header(origin: str) -> tuple[str, str, int] | None:
    if not origin or any(ch.isspace() for ch in origin):
        return None
    if origin.lower() == "null":
        return None
    try:
        parsed = urlsplit(origin)
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if (
        scheme not in _VALID_SCHEMES
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        return None
    resolved_port = port if port is not None else _default_port(scheme)
    if not (1 <= resolved_port <= 65535):
        return None
    return scheme, parsed.hostname.lower(), resolved_port


def verify_same_origin(
    *,
    raw_peer: str | None,
    url_scheme: str,
    headers: Mapping[str, str],
) -> bool:
    """Reject missing, null, malformed, or cross-origin Origin headers on state-changing requests."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    if is_loopback_peer(raw_peer):
        raw_xfp = lower_headers.get("x-forwarded-proto")
        if raw_xfp is not None and raw_xfp.strip().lower() not in _VALID_SCHEMES:
            return False

    ctx = resolve_trusted_request(
        raw_peer=raw_peer, url_scheme=url_scheme, headers=lower_headers
    )
    origin_tuple = _parse_origin_header(lower_headers.get("origin", ""))
    expected_host_port = _parse_host_header(ctx.host, ctx.scheme)
    if origin_tuple is None or expected_host_port is None:
        return False
    expected = (ctx.scheme, expected_host_port[0], expected_host_port[1])
    return origin_tuple == expected
