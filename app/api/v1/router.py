"""API v1 router aggregating all endpoints with explicit trust boundaries."""

from fastapi import APIRouter, Depends

from app.api.deps import verify_service_token
from app.api.v1.endpoints import direct_probe, evaluations, health, suites, test_cases

api_router = APIRouter()

# 1. Public Infrastructure Probes (No Authentication Required)
# /health and /ready are unauthenticated for orchestrator/ingress health checking
api_router.include_router(health.router)

# 2. Protected Service Routes (Service Token Required: X-EvalForge-Service-Token or Bearer)
api_router.include_router(
    test_cases.router,
    dependencies=[Depends(verify_service_token)],
)
api_router.include_router(
    suites.router,
    dependencies=[Depends(verify_service_token)],
)
api_router.include_router(
    evaluations.router,
    dependencies=[Depends(verify_service_token)],
)
api_router.include_router(
    direct_probe.router,
    dependencies=[Depends(verify_service_token)],
)
