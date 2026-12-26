"""THREATNEX — file event ingestion API.

POST /api/v1/events/file.detected

Receives file.detected.v1 events from enrolled endpoint agents, validates them
with Pydantic, authenticates the agent via Bearer token, enforces idempotency
on event_id, and persists the event to the file_events (+ file_hashes) tables.

Security notes:
- Agent authenticated via Authorization: Bearer <agent_token> (SEC-11).
- All event fields validated with Pydantic before persistence (SEC-12).
- event_id uniqueness enforced at the DB level; duplicates return 200, not 201.
- File paths are never passed to a shell (SEC-7).
- No credentials or internal DB details are ever returned in responses.
"""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.schemas.events import (
    EventIngestionResponse,
    FileDetectedEvent,
)
from app.config import settings
from app.database import get_db
from app.models import Endpoint, EndpointAgent, FileEvent, FileHash

router = APIRouter(prefix="/api/v1/events", tags=["file-events"])

# Maximum length for a truncated file_path included in error messages.
_MAX_ERROR_PATH_LEN = 120


def _resolve_agent(
    db: Session,
    agent_token: str,
) -> EndpointAgent:
    """Resolve a Bearer agent_token to an active EndpointAgent.

    Raises HTTPException(401) if the token is missing, invalid, or inactive.
    The token value is never logged.
    """
    stmt = select(EndpointAgent).where(
        EndpointAgent.agent_token == agent_token,
        EndpointAgent.is_active.is_(True),
    )
    agent = db.execute(stmt).scalar_one_or_none()
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or inactive agent token",
        )
    return agent


def _safe_path_display(path: str) -> str:
    """Truncate a file path for inclusion in error messages (no full paths leaked)."""
    if len(path) > _MAX_ERROR_PATH_LEN:
        return path[: _MAX_ERROR_PATH_LEN - 3] + "..."
    return path


@router.post(
    "/file.detected",
    response_model=EventIngestionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a file.detected.v1 event from an endpoint agent",
)
def ingest_file_detected(
    event: FileDetectedEvent,
    authorization: str | None = Header(
        default=None,
        description="Bearer <agent_token>",
        examples=["Bearer eyJhbGci..."],
    ),
    db: Session = Depends(get_db),
) -> EventIngestionResponse:
    """Ingest a file.detected.v1 event.

    Steps:
    1. Authenticate the agent via the Bearer token.
    2. Cross-check the event's endpoint_id/agent_id against the authenticated agent.
    3. Enforce event_id uniqueness (idempotency).
    4. Persist the file_events row (+ file_hashes if sha256 present).
    5. Return accepted / duplicate / rejected.
    """
    # 1. Authenticate agent.
    if authorization is None or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header (expected Bearer <agent_token>)",
        )
    agent_token = authorization[len("Bearer ") :].strip()
    agent = _resolve_agent(db, agent_token)

    # 2. Resolve the endpoint owned by this agent.
    endpoint = db.get(Endpoint, agent.endpoint_id)
    if endpoint is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Agent is not associated with a known endpoint",
        )

    # 3. Cross-check event identity fields against the authenticated agent.
    #    The event's agent_id field must match the token used for auth.
    if event.agent_id != agent_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Event agent_id does not match authenticated agent token",
        )
    # The event's endpoint_id must match the endpoint's UUID identity.
    if endpoint.agent_id is not None and event.endpoint_id != endpoint.agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Event endpoint_id does not match authenticated endpoint",
        )

    # 4. Persist. event_id is unique at the DB level (idempotency).
    # Check first to avoid IntegrityError / rollback complexity with the
    # shared test-session transaction; the DB unique index is the backstop
    # for concurrent submissions.
    existing = db.execute(
        select(FileEvent).where(FileEvent.event_id == event.event_id)
    ).scalar_one_or_none()
    if existing is not None:
        # Idempotent duplicate submission — no new row created.
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "duplicate",
                "event_id": event.event_id,
                "message": "Event already accepted; no duplicate record created.",
                "endpoint_id": endpoint.agent_id,
            },
        )

    file_event = FileEvent(
        endpoint_id=endpoint.id,
        agent_id=agent.id,
        event_id=event.event_id,
        file_path=event.file_path,
        file_name=event.file_name,
        file_size=event.file_size,
        sha256=event.sha256,
        file_type=event.file_type,
        created_at=datetime.now(timezone.utc),
        status="pending",
    )
    db.add(file_event)
    db.flush()

    # 5. If sha256 provided, upsert into file_hashes (reputation store).
    if event.sha256 is not None:
        _upsert_file_hash(db, event.sha256)

    # 6. Update agent last_seen and endpoint status.
    agent.installed_at = agent.installed_at or datetime.now(timezone.utc)
    endpoint.last_seen_at = datetime.now(timezone.utc)
    endpoint.status = "online"
    db.commit()

    return EventIngestionResponse(
        status="accepted",
        event_id=event.event_id,
        message="File detection event accepted and persisted.",
        endpoint_id=endpoint.agent_id,
    )


def _upsert_file_hash(db: Session, sha256: str) -> None:
    """Insert or update a file_hashes row for the given SHA-256.

    Uses a plain INSERT ... ON CONFLICT to avoid ORM relationship complexity
    between file_hashes and file_events (no DB-level FK connects them).
    """
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    now = datetime.now(timezone.utc)
    stmt = (
        pg_insert(FileHash)
        .values(
            sha256=sha256,
            first_seen_at=now,
            last_seen_at=now,
            total_seen=1,
            reputation="unknown",
            source="local",
        )
        .on_conflict_do_update(
            constraint="pk_file_hashes",
            set_={
                "last_seen_at": now,
                "total_seen": FileHash.total_seen + 1,
            },
        )
    )
    db.execute(stmt)
