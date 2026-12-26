"""THREATNEX API route registry.

Assembles versioned API routers. Phase 1 registers only the root and health
routes; Phase 2 adds agent enrollment and file event ingestion.
"""

from fastapi import APIRouter

from app.api.routes import analysis, enrollment, events, health, root

api_router = APIRouter()

api_router.include_router(root.router, tags=["root"])
api_router.include_router(health.router, tags=["health"])
api_router.include_router(enrollment.router, tags=["agent-enrollment"])
api_router.include_router(events.router, tags=["file-events"])
api_router.include_router(analysis.router, tags=["file-analysis"])
