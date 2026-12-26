"""Health API endpoint."""

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.database import get_db

router = APIRouter()


@router.get("/health", summary="Health check", tags=["health"])
async def health(db: Session = Depends(get_db)):
    """Liveness and database connectivity check.

    Returns HTTP 200 when the application and database are reachable.
    Returns HTTP 503 if a required dependency is unavailable.
    No credentials or internal exception details are ever returned.
    """
    try:
        db.execute(text("SELECT 1"))
        db_status = "healthy"
    except Exception:  # pragma: no cover - defensive path
        db_status = "unhealthy"

    if db_status != "healthy":
        return JSONResponse(
            status_code=503,
            content={
                "status": "unhealthy",
                "database": db_status,
            },
        )

    return {
        "status": "healthy",
        "database": db_status,
    }
