"""FastAPI HTTP endpoints for multi-user setup, local sign-in, session inspection, and password rotation."""

from collections.abc import Awaitable, Callable

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from modules.auth.config import (
    SESSION_COOKIE_NAME,
    get_auth_settings,
    multiuser_enabled,
)
from modules.auth.principal import PrincipalDep
from modules.auth.rate_limit import AuthRateLimitError
from modules.auth.schemas import (
    AuthStateRead,
    AuthUserRead,
    LoginRequest,
    PasswordChangeRequest,
    SetupRequest,
)
from modules.auth.scrypt_limiter import ScryptOverloadedError
from modules.auth.service import (
    AuthConflictError,
    AuthCredentialsError,
    AuthForbiddenError,
    AuthService,
    AuthValidationError,
)
from modules.auth.sessions import clear_session_cookie, set_session_cookie
from modules.auth.trusted_proxy import resolve_fastapi_request


def _require_multiuser_mode() -> None:
    if not multiuser_enabled():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Multi-user authentication is not enabled.",
        )


def _auth_service(request: Request) -> AuthService:
    settings = get_auth_settings()
    return AuthService(
        session_factory=request.app.state.session_factory,
        scrypt_limiter=request.app.state.auth_scrypt_limiter,
        rate_limiter=request.app.state.auth_rate_limiter,
        session_ttl_seconds=settings.auth_session_ttl_seconds,
        local_enabled_override=settings.auth_local_enabled,
        providers_file=settings.auth_providers_file,
    )


async def _translate_auth_errors[T](call: Callable[[], Awaitable[T]]) -> T:
    try:
        return await call()
    except AuthRateLimitError as error:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"code": "rate_limited", "message": str(error)},
            headers={"Retry-After": str(error.retry_after)},
        ) from error
    except ScryptOverloadedError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "auth_overloaded", "message": str(error)},
            headers={"Retry-After": str(error.retry_after)},
        ) from error
    except AuthCredentialsError as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_credentials", "message": str(error)},
        ) from error
    except AuthForbiddenError as error:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "forbidden", "message": str(error)},
        ) from error
    except AuthConflictError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "auth_conflict", "message": str(error)},
        ) from error
    except AuthValidationError as error:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"code": "validation_error", "message": str(error)},
        ) from error


router = APIRouter(
    prefix="/auth",
    tags=["auth"],
    dependencies=[Depends(_require_multiuser_mode)],
)


@router.get(
    "/state",
    response_model=AuthStateRead,
    summary="Read multi-user initialization and sign-in provider metadata",
)
async def read_auth_state(request: Request) -> AuthStateRead:
    service = _auth_service(request)
    return await service.read_state()


@router.post(
    "/setup",
    response_model=AuthUserRead,
    status_code=status.HTTP_201_CREATED,
    summary="Initialize the first break-glass administrator account",
)
async def setup_first_admin(
    payload: SetupRequest, request: Request, response: Response
) -> AuthUserRead:
    service = _auth_service(request)
    ctx = resolve_fastapi_request(request)
    user_read, raw_token = await _translate_auth_errors(
        lambda: service.setup_first_admin(
            username=payload.username,
            password=payload.password,
            email=payload.email,
            display_name=payload.display_name,
            client_ip=ctx.client_ip,
            user_agent=request.headers.get("user-agent"),
        )
    )
    set_session_cookie(
        response,
        raw_token,
        max_age=service.session_ttl_seconds,
        secure=ctx.is_https,
    )
    return user_read


@router.post(
    "/login",
    response_model=AuthUserRead,
    summary="Sign in with a local username and password",
)
async def login(
    payload: LoginRequest, request: Request, response: Response
) -> AuthUserRead:
    service = _auth_service(request)
    ctx = resolve_fastapi_request(request)
    user_read, raw_token = await _translate_auth_errors(
        lambda: service.login(
            username=payload.username,
            password=payload.password,
            client_ip=ctx.client_ip,
            user_agent=request.headers.get("user-agent"),
        )
    )
    set_session_cookie(
        response,
        raw_token,
        max_age=service.session_ttl_seconds,
        secure=ctx.is_https,
    )
    return user_read


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke the active session and clear the session cookie",
)
async def logout(request: Request) -> Response:
    service = _auth_service(request)
    ctx = resolve_fastapi_request(request)
    await service.logout(request.cookies.get(SESSION_COOKIE_NAME))
    res = Response(status_code=status.HTTP_204_NO_CONTENT)
    clear_session_cookie(res, secure=ctx.is_https)
    return res


@router.get(
    "/me",
    response_model=AuthUserRead,
    summary="Read the currently authenticated user",
)
async def read_current_user(principal: PrincipalDep) -> AuthUserRead:
    return AuthUserRead.from_principal(principal)


@router.post(
    "/password",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Change the current user's local password and rotate sessions",
)
async def change_password(
    payload: PasswordChangeRequest,
    principal: PrincipalDep,
    request: Request,
) -> Response:
    service = _auth_service(request)
    ctx = resolve_fastapi_request(request)
    new_raw_token = await _translate_auth_errors(
        lambda: service.change_password(
            principal=principal,
            current_password=payload.current_password,
            new_password=payload.new_password,
            client_ip=ctx.client_ip,
            user_agent=request.headers.get("user-agent"),
        )
    )
    res = Response(status_code=status.HTTP_204_NO_CONTENT)
    set_session_cookie(
        res,
        new_raw_token,
        max_age=service.session_ttl_seconds,
        secure=ctx.is_https,
    )
    return res
