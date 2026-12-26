"""THREATNEX FastAPI application entry point.

Wires together configuration, logging, database, and API routes. Exposes:
- GET /          -> service identity
- GET /health    -> liveness + database connectivity check
"""

import logging

from fastapi import FastAPI, Depends
from fastapi.responses import JSONResponse

from app.config import settings, get_settings
from app.database import engine, get_db
from app.api import api_router

logger = logging.getLogger("threatnex")


def configure_logging() -> None:
    """Configure structured JSON logging for the application."""
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def create_application() -> FastAPI:
    """Build and configure the FastAPI application instance."""
    configure_logging()

    app = FastAPI(
        title="THREATNEX",
        description="Unified Autonomous Endpoint and Cloud Threat Detection and Response Platform",
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    @app.on_event("startup")
    async def on_startup() -> None:
        logger.info("THREATNEX backend starting", extra={"env": settings.app_env})

    @app.on_event("shutdown")
    async def on_shutdown() -> None:
        logger.info("THREATNEX backend shutting down")
        engine.dispose()

    app.include_router(api_router)
    return app


app = create_application()
