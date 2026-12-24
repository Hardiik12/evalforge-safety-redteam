"""FastAPI dependency injection utilities."""

import secrets
from collections.abc import AsyncGenerator

from fastapi import Header, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth_context import AdminAuthorizationContext
from app.core.config import settings
from app.db.session import get_session
from app.services.execution_service import SafetyExecutionService

_execution_service_instance = SafetyExecutionService()


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Yield database session."""
    async for session in get_session():
        yield session


def get_execution_service() -> SafetyExecutionService:
    """Provide singleton execution service."""
    return _execution_service_instance


async def verify_service_token(
    request: Request,
    x_evalforge_service_token: str | None = Header(default=None, alias="X-EvalForge-Service-Token"),
    x_evalforge_admin_secret: str | None = Header(default=None, alias="X-EvalForge-Admin-Secret"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> str:
    """Validate inter-service authentication credential at HTTP boundary.

    Accepts token via either 'X-EvalForge-Service-Token' header,
    'X-EvalForge-Admin-Secret' header, or 'Authorization: Bearer <token>' header.

    Enforces constant-time comparison. Fails closed if server configuration
    is missing or empty. Also accepts administrative secret as a privileged caller.
    """
    expected_token = getattr(settings, "SERVICE_SECRET_TOKEN", None)
    expected_admin = getattr(settings, "ADMIN_SECRET_KEY", None)

    if not expected_token or not expected_token.strip():
        # Fail closed: misconfigured server credential
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Service authentication misconfigured: service token is not set",
        )

    provided_token: str | None = None
    if isinstance(x_evalforge_service_token, str):
        token_candidate = x_evalforge_service_token.strip()
        if token_candidate:
            provided_token = token_candidate

    if isinstance(x_evalforge_admin_secret, str):
        admin_candidate = x_evalforge_admin_secret.strip()
        if admin_candidate:
            if provided_token is not None and not secrets.compare_digest(
                provided_token, admin_candidate
            ):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication failed: conflicting authentication headers",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            if provided_token is None:
                provided_token = admin_candidate

    bearer_token: str | None = None
    if isinstance(authorization, str):
        parts = authorization.strip().split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            bearer_candidate = parts[1].strip()
            if bearer_candidate:
                bearer_token = bearer_candidate
        elif provided_token is None:
            # Malformed Authorization header
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication failed: malformed Authorization header, expected 'Bearer <token>'",
                headers={"WWW-Authenticate": "Bearer"},
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication failed: conflicting or malformed Authorization header",
                headers={"WWW-Authenticate": "Bearer"},
            )

    if provided_token is not None and bearer_token is not None:
        if not secrets.compare_digest(provided_token, bearer_token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication failed: conflicting authentication headers",
                headers={"WWW-Authenticate": "Bearer"},
            )
    elif provided_token is None:
        provided_token = bearer_token

    if not provided_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: missing service authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Constant-time comparison against service token or privileged admin token
    is_valid_service = secrets.compare_digest(provided_token, expected_token)
    is_valid_admin = bool(expected_admin and expected_admin.strip() and secrets.compare_digest(provided_token, expected_admin))

    if not (is_valid_service or is_valid_admin):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication failed: invalid service authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return provided_token


async def verify_admin_token(
    request: Request,
    x_evalforge_admin_secret: str | None = Header(default=None, alias="X-EvalForge-Admin-Secret"),
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_actor: str | None = Header(default=None, alias="X-EvalForge-Actor"),
    x_reason: str | None = Header(default=None, alias="X-EvalForge-Reason"),
    x_evalforge_service_token: str | None = Header(default=None, alias="X-EvalForge-Service-Token"),
) -> AdminAuthorizationContext:
    """Validate administrative credentials for sensitive maintenance operations.

    Ordinary service tokens are explicitly rejected with HTTP 403 Forbidden.
    Requires constant-time validated administrative secret.
    """
    expected_admin_key = getattr(settings, "ADMIN_SECRET_KEY", None)
    expected_service_key = getattr(settings, "SERVICE_SECRET_TOKEN", None)

    if not expected_admin_key or not expected_admin_key.strip():
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Administrative authorization misconfigured: admin secret key is not set",
        )

    provided_admin_token: str | None = None
    if x_evalforge_admin_secret is not None:
        cand = x_evalforge_admin_secret.strip()
        if cand:
            provided_admin_token = cand

    if provided_admin_token is None and authorization is not None:
        parts = authorization.strip().split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            cand = parts[1].strip()
            # If Bearer token matches ordinary service token, reject with 403 Forbidden
            if expected_service_key and secrets.compare_digest(cand, expected_service_key):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Forbidden: ordinary service credentials cannot perform administrative operations",
                )
            if cand:
                provided_admin_token = cand
        else:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication failed: malformed Authorization header, expected 'Bearer <token>'",
                headers={"WWW-Authenticate": "Bearer"},
            )

    # If caller provided ordinary service token in service header without admin secret
    if not provided_admin_token and x_evalforge_service_token is not None:
        cand_svc = x_evalforge_service_token.strip()
        if expected_service_key and secrets.compare_digest(cand_svc, expected_service_key):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: ordinary service credentials cannot perform administrative operations",
            )

    if not provided_admin_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: missing administrative secret",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not secrets.compare_digest(provided_admin_token, expected_admin_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrative authorization failed: invalid administrative credentials",
        )

    actor = x_actor.strip() if x_actor and x_actor.strip() else "system_admin"
    reason = x_reason.strip() if x_reason and x_reason.strip() else "administrative_maintenance"

    return AdminAuthorizationContext(
        admin_token=provided_admin_token,
        actor=actor,
        reason=reason,
    )
