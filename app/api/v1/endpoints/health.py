"""Health and readiness check endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db
from app.core.config import settings

router = APIRouter(tags=["Health"])


@router.get("/health")
async def health_check() -> dict[str, Any]:
    """Public basic liveness probe.

    Unauthenticated by design to allow container runtimes, Kubernetes kubelet,
    and load balancers to verify process health without holding API secrets.
    Does not expose sensitive evaluation evidence or configuration secrets.
    """
    return {
        "status": "ok",
        "service": settings.SERVICE_NAME,
        "version": settings.SERVICE_VERSION,
        "port": settings.PORT,
    }


@router.get("/ready")
async def readiness_check(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Public readiness probe checking database connectivity.

    Unauthenticated by design to allow load balancers to route traffic.
    Performs a minimal database health check ('SELECT 1') and returns HTTP 200
    when ready, or HTTP 503 when the database is unreachable.
    Does not expose evaluation evidence, user payloads, or secrets.
    """
    try:
        await db.execute(text("SELECT 1"))
        return {
            "status": "ready",
            "service": settings.SERVICE_NAME,
            "database": "connected",
        }
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Service not ready: Database check failed: {exc}",
        ) from exc
