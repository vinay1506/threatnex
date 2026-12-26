# THREATNEX — Implementation Roadmap

**Status:** Phase 0 (planned). Nothing is implemented yet.  
This roadmap sequences implementation into phases. Each phase has a definition of done in `docs/PHASE_ACCEPTANCE_CRITERIA.md`. One phase at a time; never start the next without completing and verifying the current.

## Phase 0 — Discovery, requirements, and architecture (current)

**Goal:** Establish requirements, architecture, database design, event schemas, threat model, roadmap, and acceptance criteria.

**Deliverables:**
- README.md
- docs/PROJECT_REQUIREMENTS.md
- docs/SYSTEM_ARCHITECTURE.md
- docs/DATABASE_DESIGN.md
- docs/EVENT_SCHEMAS.md
- docs/THREAT_MODEL.md
- docs/IMPLEMENTATION_ROADMAP.md
- docs/PHASE_ACCEPTANCE_CRITERIA.md

**Dependencies:** None.

**Tests required:** None (documentation only).

**Definition of done:** All eight documents exist, are internally consistent, use the THREATNEX name, and cover the mandatory development rules and security requirements.

**Next action:** Await approval before starting Phase 1.

---

## Phase 1 — Project scaffolding and backend foundation

**Goal:** Create the repository structure, configuration, database, and a minimal FastAPI backend with health check and a single API endpoint.

**Deliverables:**
- Repository root with `.env.example`, `docker-compose.yml` (PostgreSQL), `requirements.txt`
- `backend/` package: FastAPI app, SQLAlchemy models, database connection, Alembic migrations (initial schema from `docs/DATABASE_DESIGN.md`)
- `tests/` directory with backend unit tests
- Health endpoint `GET /health`
- Root API endpoint `GET /`
- Structured logging configuration
- `.env` handling (no secrets in code)

**Dependencies:** Python 3.11+, FastAPI, SQLAlchemy, psycopg2/asyncpg, Pydantic, Alembic, pytest, Docker/PostgreSQL.

**Tests required:** Database connectivity test, health endpoint test, model import/test.

**Definition of done:** `docker-compose up` starts PostgreSQL; backend starts; `GET /health` returns healthy; migrations apply cleanly; `pytest` passes; `.env.example` present with no real secrets.

---

## Phase 2 — Endpoint agent core (file detection + hashing)

**Goal:** A Python endpoint agent using watchdog that monitors configured directories, computes SHA-256 hashes, and reports `file.detected.v1` events to the backend.

**Deliverables:**
- `endpoint_agent/` package: watchdog monitor, SHA-256 hasher, event emitter
- Agent configuration (watched directories, backend URL, agent token) via env vars
- `POST /api/v1/events/file.detected` backend endpoint with Pydantic validation
- Persistence of `file_events` and `file_hashes`
- Unit tests for hashing and event construction (harmless test files only)
- Integration test: agent → backend event flow

**Dependencies:** Python, watchdog, hashlib, requests/httpx, FastAPI, Pydantic.

**Tests required:** SHA-256 correctness on known content; watchdog detection on a temp directory (harmless file); event schema validation; rejected malformed events.

**Definition of done:** Agent detects a new harmless file in a watched dir and the backend stores the `file_events` row; tests pass; no shell execution of file paths.

---

## Phase 3 — File analysis engine (metadata, PE, ML, reputation)

**Goal:** Analyze detected files: metadata, pefile PE metadata, local hash reputation, scikit-learn ML score, optional VirusTotal enrichment (feature-flagged, off by default).

**Deliverables:**
- `analysis_engine/` package: metadata extraction, pefile wrapper, local reputation DB queries, scikit-learn classifier (stub/trained lightweight model), optional VirusTotal client behind flag
- `POST /api/v1/analysis` backend endpoint / internal analysis task
- `analysis_results` and `threat_indicators` tables populated
- `file.analyzed.v1` event emission
- Unit tests for metadata/PE extraction and ML scoring using harmless PE and non-PE files
- Documented VirusTotal as optional enrichment, disabled in MVP

**Dependencies:** pefile, scikit-learn, requests (optional VT), Pydantic.

**Tests required:** PE metadata extraction on harmless sample; ML score within [0,1]; reputation lookup; VirusTotal flag off by default (test asserts no outbound call when disabled).

**Definition of done:** A detected file produces an `analysis_results` row with overall_risk; harmless test files used only; no malware samples on host.

---

## Phase 4 — Threat intelligence and endpoint response

**Goal:** Share malicious indicators across endpoints and apply safe quarantine/restore responses.

**Deliverables:**
- Threat intelligence service: mark hashes malicious, expose to agents, indicator sharing
- Endpoint response engine: quarantine to isolated store, restore to original path (never auto-delete)
- `quarantine_records` table; `file.quarantined.v1`, `file.restored.v1`, `response.action.result.v1` events
- Backend API: quarantine/restore commands; agent polls/receives commands
- Tests using harmless test files only: quarantine isolates file, restore returns it, no deletion
- Access controls on quarantine store; audit records for every action

**Dependencies:** None new beyond prior phases.

**Tests required:** Quarantine/restore round-trip on harmless file; file not deleted; audit record created; indicator shared to second endpoint recognized.

**Definition of done:** Safe quarantine and restore verified with harmless files; no auto-delete; indicators shared across agents; tests pass.

---

## Phase 5 — AWS cloud security collector (read-only)

**Goal:** Read-only Boto3 inspection of S3 bucket configuration, IAM permissions, and selected CloudTrail events; emit cloud findings.

**Deliverables:**
- `cloud_collector/` package: boto3 clients with read-only IAM policy; S3, IAM, CloudTrail inspection
- `aws_accounts`, `cloud_resources`, `cloud_security_findings`, `cloudtrail_events` tables
- `cloud.resource.finding.v1`, `cloud.iam.finding.v1`, `cloudtrail.security.event.v1` events
- Credentials in environment variables only; never logged or frontend-exposed
- Tests with mocked boto3 (no real AWS calls); assert read-only calls only

**Dependencies:** boto3, moto (mock AWS) for tests.

**Tests required:** Mocked S3 bucket exposure finding; mocked IAM risky policy finding; mocked CloudTrail event; assert no write/mutating AWS calls; credentials not in logs.

**Definition of done:** Collector produces cloud findings from mocked AWS; no destructive calls; read-only IAM policy enforced in code/review.

---

## Phase 6 — Cloud risk analysis and unified correlation

**Goal:** Assign risk levels to cloud findings; correlate endpoint and cloud events into unified security incidents.

**Deliverables:**
- Cloud risk analysis engine: severity assignment for cloud findings
- Unified event correlation engine: link endpoint + cloud events into incidents
- `security_incidents` table; `security.incident.v1` event
- Incident severity/status lifecycle

**Dependencies:** Prior phases.

**Tests required:** Correlation of a `malware.suspected` event and a related cloud finding into one incident; severity assignment.

**Definition of done:** Incidents created and viewable; endpoint-cloud correlation verified in tests.

---

## Phase 7 — Incident management service and dashboard

**Goal:** Incident CRUD, severity/status management, and React + TypeScript dashboard with charts.

**Deliverables:**
- Incident management API: list/get/update incidents, link events
- `frontend/`: React, TypeScript, component library, charting
- Dashboard views: endpoint events timeline, cloud findings, incidents, security statistics charts
- Audit log API and dashboard view

**Dependencies:** Backend API from prior phases; frontend build tooling.

**Tests required:** Frontend component tests (lightweight); API tests for incident CRUD.

**Definition of done:** Dashboard displays real data from backend; charts render; incident lifecycle works end-to-end.

---

## Phase 8 — Hardening, testing, and documentation review

**Goal:** Final verification, security review, threat model re-check, and operational documentation.

**Deliverables:**
- Full test suite run (backend + agent + frontend lightweight tests)
- Threat model re-review (`docs/THREAT_MODEL.md`) against implemented features
- Security requirements checklist (SEC-1…SEC-12) verified
- Final README/runbook with commands to run and verify
- Known limitations documented honestly

**Dependencies:** All prior phases complete.

**Tests required:** Entire `pytest` suite passes; security checklist signed off.

**Definition of done:** Phase 8 acceptance criteria met; ready for demonstration; no fake functionality; limitations documented.

---

## Phase ordering rule

Do not start Phase N+1 until Phase N is complete, tested, and its acceptance criteria are met (see `docs/PHASE_ACCEPTANCE_CRITERIA.md`).
