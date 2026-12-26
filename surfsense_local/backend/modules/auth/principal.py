"""Immutable authenticated user context released from SQLite locks before route execution."""

from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status

from modules.auth.models import UserRole


@dataclass(frozen=True)
class Principal:
    """Verified caller identity and session metadata for the current HTTP request."""

    id: str
    username: str
    email: str | None
    display_name: str | None
    role: UserRole
    is_breakglass_admin: bool
    has_local_password: bool
    session_id: str
    auth_method: str


def get_current_principal(request: Request) -> Principal:
    principal: Principal | None = getattr(request.state, "principal", None)
    if principal is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return principal


PrincipalDep = Annotated[Principal, Depends(get_current_principal)]
