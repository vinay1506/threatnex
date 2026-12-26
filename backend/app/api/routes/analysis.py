"""THREATNEX Backend — file analysis API routes (Phase 3).

Endpoints:
- POST   /api/v1/analysis/submit     — submit structured analysis features
- GET    /api/v1/analysis/{analysis_id} — retrieve an analysis by id
- GET    /api/v1/analysis/hash/{sha256} — retrieve analysis history for a hash

All endpoints require the agent's Bearer token. The backend performs
authoritative rule evaluation and never trusts endpoint-provided risk scores.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db

# analysis_results.id is an autoincrement integer (see app/models/analysis_result.py),
# not a UUID.
from app.models import AnalysisResult, Endpoint, EndpointAgent, FileEvent
from app.schemas.analysis import (
    AnalysisSubmitRequest,
    AnalysisResultOut,
)
from app.services.analysis_service import AnalysisService, AnalysisServiceError
from app.services.detector import RULE_BY_ID

router = APIRouter(prefix="/api/v1/analysis", tags=["file-analysis"])


def _indicators_for_rule_ids(rule_ids: list[str]) -> list[dict]:
    """Build backend-evaluated indicator dicts carrying real rule metadata."""
    indicators = []
    for rid in rule_ids:
        rule = RULE_BY_ID.get(rid)
        if rule is None:
            continue
        indicators.append(
            {
                "rule_id": rule.rule_id,
                "name": rule.name,
                "description": rule.description,
                "severity": rule.severity,
                "score_contribution": rule.score_contribution,
                "source": "backend",
            }
        )
    return indicators


def _resolve_agent(
    db: Session,
    agent_token: str,
) -> EndpointAgent:
    """Resolve a Bearer agent_token to an active EndpointAgent."""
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


def _analysis_to_out(row: AnalysisResult) -> AnalysisResultOut:
    """Convert a persisted AnalysisResult row to the output schema."""
    meta = row.pe_metadata or {}
    return AnalysisResultOut(
        analysis_id=str(row.id),
        event_id=str(FileEvent.event_id) if False else "",
        endpoint_id=str(Endpoint.agent_id) if False else "",
        sha256=row.sha256,
        status="completed",
        file_type=meta.get("file_type"),
        file_type_category=meta.get("file_type_category"),
        overall_risk=row.overall_risk,
        score=int(meta.get("score", 0)),
        indicators=_indicators_for_rule_ids(meta.get("rule_ids", [])),
        rule_ids=meta.get("rule_ids", []),
        explanation=meta.get("explanation", ""),
        created_at=row.created_at,
    )


@router.post(
    "/submit",
    response_model=AnalysisResultOut,
    status_code=status.HTTP_201_CREATED,
    summary="Submit structured analysis features for a file event",
)
def submit_analysis(
    request: AnalysisSubmitRequest,
    authorization: str | None = Header(
        default=None,
        description="Bearer <agent_token>",
        examples=["Bearer eyJhbGci..."],
    ),
    db: Session = Depends(get_db),
) -> AnalysisResultOut:
    """Submit analysis features for an existing file.detected.v1 event.

    The backend authenticates the agent, validates that the referenced file
    event belongs to the agent's endpoint, validates the SHA-256 match,
    recomputes detection rules server-side, and persists the result.
    Idempotent: one analysis per file event.
    """
    if authorization is None or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header (expected Bearer <agent_token>)",
        )
    agent_token = authorization[len("Bearer ") :].strip()

    try:
        service = AnalysisService(db)
        outcome = service.submit_analysis(agent_token, request)
    except AnalysisServiceError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=str(exc),
        )

    # After commit, the analysis row exists. Fetch it to return the full shape.
    stmt = select(FileEvent).where(FileEvent.event_id == request.event_id)
    file_event = db.execute(stmt).scalar_one_or_none()
    if file_event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="File event not found",
        )
    stmt = select(AnalysisResult).where(
        AnalysisResult.file_event_id == file_event.id
    )
    row = db.execute(stmt).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Analysis was not persisted",
        )

    # Resolve endpoint_id from the file event.
    stmt = select(Endpoint).where(Endpoint.id == file_event.endpoint_id)
    endpoint = db.execute(stmt).scalar_one_or_none()
    endpoint_id = endpoint.agent_id if endpoint else ""

    meta = row.pe_metadata or {}
    return AnalysisResultOut(
        analysis_id=str(row.id),
        event_id=request.event_id,
        endpoint_id=endpoint_id,
        sha256=row.sha256,
        status="completed",
        file_type=meta.get("file_type"),
        file_type_category=meta.get("file_type_category"),
        overall_risk=row.overall_risk,
        score=int(meta.get("score", 0)),
        indicators=_indicators_for_rule_ids(meta.get("rule_ids", [])),
        rule_ids=meta.get("rule_ids", []),
        explanation=meta.get("explanation", ""),
        created_at=row.created_at,
    )


@router.get(
    "/{analysis_id}",
    response_model=AnalysisResultOut,
    summary="Retrieve an analysis result by analysis id",
)
def get_analysis(
    analysis_id: str,
    authorization: str | None = Header(
        default=None,
        description="Bearer <agent_token>",
    ),
    db: Session = Depends(get_db),
) -> AnalysisResultOut:
    """Retrieve a single analysis result by its analysis id.

    The caller must own the endpoint that produced the referenced file event.
    """
    if authorization is None or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header",
        )
    agent_token = authorization[len("Bearer ") :].strip()
    agent = _resolve_agent(db, agent_token)

    # analysis_results.id is an autoincrement integer (see model), not a UUID.
    try:
        analysis_id_int = int(analysis_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="analysis_id must be an integer",
        )

    row = db.get(AnalysisResult, analysis_id_int)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis not found",
        )

    # Authorization: ensure the agent's endpoint owns the referenced file event.
    stmt = select(FileEvent).where(FileEvent.id == row.file_event_id)
    file_event = db.execute(stmt).scalar_one_or_none()
    if file_event is None or file_event.endpoint_id != agent.endpoint_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to view this analysis",
        )

    stmt = select(Endpoint).where(Endpoint.id == file_event.endpoint_id)
    endpoint = db.execute(stmt).scalar_one_or_none()
    endpoint_id = endpoint.agent_id if endpoint else ""

    meta = row.pe_metadata or {}
    return AnalysisResultOut(
        analysis_id=str(row.id),
        event_id=file_event.event_id,
        endpoint_id=endpoint_id,
        sha256=row.sha256,
        status="completed",
        file_type=meta.get("file_type"),
        file_type_category=meta.get("file_type_category"),
        overall_risk=row.overall_risk,
        score=int(meta.get("score", 0)),
        indicators=_indicators_for_rule_ids(meta.get("rule_ids", [])),
        rule_ids=meta.get("rule_ids", []),
        explanation=meta.get("explanation", ""),
        created_at=row.created_at,
    )


@router.get(
    "/hash/{sha256}",
    response_model=list[AnalysisResultOut],
    summary="Retrieve analysis history for a file hash",
)
def get_analysis_by_hash(
    sha256: str,
    authorization: str | None = Header(
        default=None,
        description="Bearer <agent_token>",
    ),
    db: Session = Depends(get_db),
) -> list[AnalysisResultOut]:
    """Retrieve all analyses for a given SHA-256 hash.

    Results are limited to analyses owned by the caller's endpoint.
    """
    if authorization is None or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header",
        )
    agent_token = authorization[len("Bearer ") :].strip()
    agent = _resolve_agent(db, agent_token)

    import re
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="sha256 must be 64 hex characters",
        )
    sha256 = sha256.lower()

    # Analyses owned by this agent's endpoint, joined through file_events.
    stmt = (
        select(AnalysisResult, FileEvent)
        .join(FileEvent, FileEvent.id == AnalysisResult.file_event_id)
        .where(
            AnalysisResult.sha256 == sha256,
            FileEvent.endpoint_id == agent.endpoint_id,
        )
        .order_by(AnalysisResult.created_at.desc())
    )
    rows = db.execute(stmt).all()

    # Resolve the endpoint's public agent_id for response payloads.
    stmt = select(Endpoint).where(Endpoint.id == agent.endpoint_id)
    endpoint = db.execute(stmt).scalar_one_or_none()
    endpoint_id = endpoint.agent_id if endpoint else ""
    results = []
    for row, file_event in rows:
        meta = row.pe_metadata or {}
        results.append(
            AnalysisResultOut(
                analysis_id=str(row.id),
                event_id=file_event.event_id,
                endpoint_id=endpoint_id,
                sha256=row.sha256,
                status="completed",
                file_type=meta.get("file_type"),
                file_type_category=meta.get("file_type_category"),
                overall_risk=row.overall_risk,
                score=int(meta.get("score", 0)),
                indicators=_indicators_for_rule_ids(meta.get("rule_ids", [])),
                rule_ids=meta.get("rule_ids", []),
                explanation=meta.get("explanation", ""),
                created_at=row.created_at,
            )
        )
    return results
