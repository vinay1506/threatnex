"""Root API endpoint."""

from fastapi import APIRouter

from app.config import settings

router = APIRouter()


@router.get("/", summary="Service identity", tags=["root"])
async def root():
    """Return service identity information. No sensitive configuration exposed."""
    return {
        "service": settings.app_name,
        "version": "1.0.0",
        "status": "running",
    }
