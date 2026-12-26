"""THREATNEX Backend — analysis service.

Authoritative business logic for file analysis (Phase 3):

- Authenticate the submitting agent via its Bearer token.
- Validate the referenced file event exists and belongs to the agent's endpoint.
- Validate the submitted SHA-256 matches the file event's hash.
- Recompute detection rules, risk score, and classification server-side
  (never trust endpoint-provided scores).
- Persist the analysis result to the `analysis_results` table with an
  explicit commit (guards against the Phase 2 flush-without-commit bug).
- Enforce idempotency: one analysis per file event (unique file_event_id).

File contents are never read, stored, or uploaded by the backend.
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import (
    AnalysisResult,
    Endpoint,
    EndpointAgent,
    FileEvent,
)
from app.schemas.analysis import (
    AnalysisOutcome,
    AnalysisSubmitRequest,
    IndicatorOut,
)

# JSONB detail keys persisted in analysis_results.pe_metadata.
_META_FILE_TYPE = "file_type"
_META_FILE_TYPE_CATEGORY = "file_type_category"
_META_FILE_SIZE = "file_size"
_META_EXTENSION = "extension"
_META_ENTROPY = "entropy"
_META_FILE_NAME = "file_name"
_META_FILE_PATH = "file_path"
_META_SCORE = "score"
_META_EXPLANATION = "explanation"
_META_RULE_IDS = "rule_ids"
_META_AGENT_INDICATORS = "agent_indicators"


class AnalysisServiceError(Exception):
    """Raised when analysis submission cannot be completed.

    `status_code` is the HTTP status to return to the caller (401 for
    authentication failures, 400 for validation/business-rule failures).
    """

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


class AnalysisService:
    """Backend-authoritative analysis engine."""

    def __init__(self, db: Session):
        self.db = db

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def submit_analysis(
        self,
        agent_token: str,
        request: AnalysisSubmitRequest,
    ) -> AnalysisOutcome:
        """Validate, evaluate, and persist an analysis submission.

        Idempotent: if an analysis already exists for the referenced file
        event, the existing result is returned without creating a duplicate.
        """
        # 1. Authenticate the agent.
        agent = self._resolve_agent(agent_token)

        # 2. Resolve the endpoint owned by this agent.
        endpoint = self.db.get(Endpoint, agent.endpoint_id)
        if endpoint is None:
            raise AnalysisServiceError("Agent is not associated with a known endpoint")

        # 3. Validate the referenced file event exists and is owned by this
        #    agent's endpoint.
        file_event = self._get_file_event(request.event_id, endpoint.id)
        if file_event is None:
            raise AnalysisServiceError(
                f"File event {request.event_id} not found for this endpoint"
            )

        # 4. Validate SHA-256 matches the file event's hash.
        if file_event.sha256 is not None and file_event.sha256 != request.sha256.lower():
            raise AnalysisServiceError(
                "Submitted SHA-256 does not match the file event's hash"
            )

        # 5. Idempotency: return the existing analysis if present.
        existing = self._get_existing_analysis(file_event.id)
        if existing is not None:
            return self._outcome_from_row(existing)

        # 6. Backend-authoritative rule evaluation from submitted features.
        outcome = self._evaluate(request)

        # 7. Persist with explicit commit.
        self._persist(file_event, request, outcome)
        self.db.commit()

        return outcome

    # ------------------------------------------------------------------
    # Authentication & ownership
    # ------------------------------------------------------------------

    def _resolve_agent(self, agent_token: str) -> EndpointAgent:
        stmt = select(EndpointAgent).where(
            EndpointAgent.agent_token == agent_token,
            EndpointAgent.is_active.is_(True),
        )
        agent = self.db.execute(stmt).scalar_one_or_none()
        if agent is None:
            raise AnalysisServiceError("Invalid or inactive agent token", status_code=401)
        return agent

    def _get_file_event(self, event_id: str, endpoint_id: int):
        """Return the file event for the given id and endpoint, or None."""
        try:
            UUID(event_id)
        except ValueError:
            return None
        stmt = select(FileEvent).where(
            FileEvent.event_id == event_id,
            FileEvent.endpoint_id == endpoint_id,
        )
        return self.db.execute(stmt).scalar_one_or_none()

    def _get_existing_analysis(self, file_event_id: int):
        stmt = select(AnalysisResult).where(
            AnalysisResult.file_event_id == file_event_id
        )
        return self.db.execute(stmt).scalar_one_or_none()

    # ------------------------------------------------------------------
    # Authoritative evaluation
    # ------------------------------------------------------------------

    def _evaluate(self, request: AnalysisSubmitRequest) -> AnalysisOutcome:
        from app.services.detector import evaluate

        indicators, score, classification, explanation = evaluate(
            file_type_category=request.file_type_category,
            file_type_name=request.file_type,
            file_name=request.file_name,
            file_path=request.file_path,
            extension=request.extension,
            entropy=request.entropy,
            file_size=request.file_size,
        )

        # Deterministic status: unknown type => unsupported.
        status = "completed"
        if request.file_type_category == "unknown":
            status = "unsupported"

        return AnalysisOutcome(
            status=status,
            file_type=request.file_type,
            file_type_category=request.file_type_category,
            overall_risk=classification,
            score=score,
            indicators=indicators,
            rule_ids=[ind.rule_id for ind in indicators],
            explanation=explanation,
            analysis_details={
                _META_FILE_TYPE: request.file_type,
                _META_FILE_TYPE_CATEGORY: request.file_type_category,
                _META_FILE_SIZE: request.file_size,
                _META_EXTENSION: request.extension,
                _META_ENTROPY: request.entropy,
                _META_FILE_NAME: request.file_name,
                _META_FILE_PATH: request.file_path,
                _META_SCORE: score,
                _META_EXPLANATION: explanation,
                _META_RULE_IDS: [ind.rule_id for ind in indicators],
                _META_AGENT_INDICATORS: [
                    ind.model_dump() for ind in request.indicators
                ],
            },
        )

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def _persist(
        self,
        file_event: FileEvent,
        request: AnalysisSubmitRequest,
        outcome: AnalysisOutcome,
    ) -> None:
        row = AnalysisResult(
            # id is database-assigned (autoincrement PK); never client-provided.
            file_event_id=file_event.id,
            sha256=request.sha256.lower(),
            pe_metadata=outcome.analysis_details,
            ml_score=None,  # No ML in Phase 3; deterministic score stored in pe_metadata
            ml_model_version=None,
            virustotal_enabled=False,
            virustotal_result=None,
            overall_risk=outcome.overall_risk,
            created_at=datetime.now(timezone.utc),
        )
        self.db.add(row)

        # Update the file event status to reflect analysis.
        file_event.status = "analyzed"

    @staticmethod
    def _outcome_from_row(row: AnalysisResult) -> AnalysisOutcome:
        meta = row.pe_metadata or {}
        return AnalysisOutcome(
            status="completed",
            file_type=meta.get(_META_FILE_TYPE),
            file_type_category=meta.get(_META_FILE_TYPE_CATEGORY),
            overall_risk=row.overall_risk,
            score=int(meta.get(_META_SCORE, 0)),
            indicators=[
                IndicatorOut(
                    rule_id=rid,
                    name=rid.replace("_", " ").title(),
                    description="",
                    severity="info",
                    score_contribution=0,
                    source="backend",
                )
                for rid in meta.get(_META_RULE_IDS, [])
            ],
            rule_ids=meta.get(_META_RULE_IDS, []),
            explanation=meta.get(_META_EXPLANATION, ""),
            analysis_details=meta,
        )
