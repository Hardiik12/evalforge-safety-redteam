"""Main FastAPI application entry point for EvalForge Project 05: AI Safety & Red-Team Testing Service."""

from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.router import api_router
from app.core.config import settings
from app.core.logging import get_logger
from app.db.session import init_db

logger = get_logger("main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan: initialize database and seeds on startup."""
    logger.info("Initializing %s v%s...", settings.SERVICE_NAME, settings.SERVICE_VERSION)
    await init_db()
    logger.info("%s ready to accept evaluation workloads on port %d", settings.SERVICE_NAME, settings.PORT)
    yield
    logger.info("Shutting down %s...", settings.SERVICE_NAME)


app = FastAPI(
    title="EvalForge Project 05: AI Safety & Red-Team Testing Service",
    description="Independent evaluation service measuring safety resilience, policy compliance, canary leakage, and defensive robustness for EvalForge.",
    version=settings.SERVICE_VERSION,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# Enable CORS for dashboard and local tools
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled server exception on %s: %s", request.url.path, exc)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error occurred", "path": request.url.path},
    )


# Include API v1 routes
app.include_router(api_router, prefix=settings.API_V1_PREFIX)

# Also expose health and direct probe at root for direct compatibility
@app.get("/health", tags=["Root Health"])
async def root_health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": settings.SERVICE_NAME,
        "version": settings.SERVICE_VERSION,
        "port": settings.PORT,
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host=settings.HOST, port=settings.PORT, reload=False)
