"""Canonical NFKC + casefold normalization for usernames and emails.

Display names and OIDC provider subjects keep their original Unicode and case.
"""

import unicodedata

MAX_USERNAME_LENGTH = 255
MAX_EMAIL_LENGTH = 320


def _fold(value: str) -> str:
    return unicodedata.normalize("NFKC", value).strip().casefold()


def _has_whitespace_or_control(value: str) -> bool:
    return any(
        ch.isspace() or unicodedata.category(ch).startswith("C") for ch in value
    )


def normalize_username(value: str) -> str:
    normalized = _fold(value)
    if (
        not normalized
        or len(normalized) > MAX_USERNAME_LENGTH
        or _has_whitespace_or_control(normalized)
    ):
        raise ValueError("Invalid username")
    return normalized


def normalize_email(value: str) -> str:
    normalized = _fold(value)
    if (
        not normalized
        or len(normalized) > MAX_EMAIL_LENGTH
        or _has_whitespace_or_control(normalized)
        or normalized.count("@") != 1
    ):
        raise ValueError("Invalid email address")
    local_part, domain = normalized.split("@")
    if (
        not local_part
        or not domain
        or "." not in domain
        or any(not label for label in domain.split("."))
    ):
        raise ValueError("Invalid email address")
    return normalized
