"""THREATNEX — endpoint agent enrollment API.

POST /api/v1/agents/enroll

An endpoint agent enrolls with a shared enrollment secret and its persistent
UUID-based identity. The backend validates the secret, creates (or retrieves)
the endpoint and agent records, and issues a unique agent_token used to
authenticate subsequent event submissions.

Security notes (THREAT_MODEL.md, PROJEC_REQUIREMENTS.md SEC-11/SEC-12):
- Enrollment requires a shared secret (AGENT_ENROLLMENT_SECRET) to prevent
  unauthorized endpoint registration.
- The agent_token is issued once per enrollment and returned in the response
  body; it is never logged by the backend.
- Endpoint identity is UUID-based; hostname alone is never used as an ID.
- All inputs are validated with Pydantic before touching the database.
"""

import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.schemas.events import EnrollRequest, EnrollResponse
from app.config import settings
from app.database import get_db
from app.models import Endpoint, EndpointAgent, User

router = APIRouter(prefix="/api/v1/agents", tags=["agent-enrollment"])


def _get_or_create_system_user(db: Session) -> int:
    """Return the id of a system user used to own agent-registered endpoints.

    Phase 2 has no user-management UI, so a single system user owns all
    agent-registered endpoints. This is a placeholder until RBAC is added in a
    later phase. The user has no usable password (never used for login).
    """
    stmt = select(User).where(User.username == "system")
    user = db.execute(stmt).scalar_one_or_none()
    if user is None:
        user = User(
            username="system",
            email="system@threatnex.local",
            password_hash="!system-user-no-login!",
            role="viewer",
            is_active=True,
            created_at=datetime.now(timezone.utc),
        )
        db.add(user)
        db.flush()
    return user.id


@router.post(
    "/enroll",
    response_model=EnrollResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Enroll an endpoint agent",
)
def enroll_agent(
    request: EnrollRequest,
    db: Session = Depends(get_db),
) -> EnrollResponse:
    """Enroll an endpoint agent and issue an agent_token.

    - Validates the shared enrollment secret.
    - Looks up an existing endpoint by its UUID identity; if found, returns the
      existing active agent token (re-enrollment after restart).
    - Otherwise creates a new endpoint and agent record with a fresh token.
    """
    # 1. Validate enrollment secret (constant-time compare not required here
    #    because the secret is low-throughput; use simple equality).
    if request.enrollment_secret != settings.agent_enrollment_secret:
        # Do not reveal whether the secret exists; generic failure.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid enrollment secret",
        )

    # 2. Look up existing endpoint by UUID identity (endpoints.agent_id).
    stmt = select(Endpoint).where(Endpoint.agent_id == request.endpoint_id)
    endpoint = db.execute(stmt).scalar_one_or_none()

    if endpoint is not None:
        # Re-enrollment: return the existing active agent token.
        agent_stmt = select(EndpointAgent).where(
            EndpointAgent.endpoint_id == endpoint.id,
            EndpointAgent.is_active.is_(True),
        )
        agent = db.execute(agent_stmt).scalar_one_or_none()
        if agent is None:
            # Endpoint exists but no active agent — issue a new token.
            agent_token = secrets.token_urlsafe(32)
            agent = EndpointAgent(
                endpoint_id=endpoint.id,
                agent_token=agent_token,
                version=None,
                installed_at=datetime.now(timezone.utc),
                is_active=True,
            )
            db.add(agent)
            db.flush()
        # Update last_seen / status.
        endpoint.status = "online"
        endpoint.last_seen_at = datetime.now(timezone.utc)
        db.flush()
        return EnrollResponse(agent_token=agent.agent_token, endpoint_id=endpoint.agent_id or "")

    # 3. New enrollment: create endpoint + agent with a fresh token.
    system_user_id = _get_or_create_system_user(db)

    endpoint = Endpoint(
        user_id=system_user_id,
        hostname=request.hostname,
        os=request.os,
        os_version=request.os_version,
        agent_id=request.endpoint_id,
        last_seen_at=datetime.now(timezone.utc),
        status="online",
        created_at=datetime.now(timezone.utc),
    )
    db.add(endpoint)
    db.flush()  # assign endpoint.id

    agent_token = secrets.token_urlsafe(32)
    agent = EndpointAgent(
        endpoint_id=endpoint.id,
        agent_token=agent_token,
        version=None,
        installed_at=datetime.now(timezone.utc),
        is_active=True,
    )
    db.add(agent)
    db.flush()

    db.commit()

    return EnrollResponse(agent_token=agent_token, endpoint_id=request.endpoint_id)
