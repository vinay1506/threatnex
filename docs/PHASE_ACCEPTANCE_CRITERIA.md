# THREATNEX — Phase Acceptance Criteria

**Status:** Phase 0 complete (documentation approved); Phase 1 complete — implemented and verified (24/24 tests pass, `GET /` and `GET /health` return 200, Alembic initial migration applied, no secrets committed); Phase 2 complete — implemented and verified (55/55 agent tests pass, detection→persistence→idempotency verified live against a running backend).  
Each phase below lists deliverables, expected files/modules, dependencies, tests, verification, and conditions that must be met before proceeding. Verification is mandatory — code generation alone is never sufficient to claim a phase complete.

---

## Phase 0 — Discovery, requirements, and architecture

**Deliverables:**
- README.md
- docs/PROJECT_REQUIREMENTS.md
- docs/SYSTEM_ARCHITECTURE.md
- docs/DATABASE_DESIGN.md
- docs/EVENT_SCHEMAS.md
- docs/THREAT_MODEL.md
- docs/IMPLEMENTATION_ROADMAP.md
- docs/PHASE_ACCEPTANCE_CRITERIA.md

**Expected files/modules:** All eight documents under `/` and `docs/`.

**Dependencies:** None.

**Tests required:** None (documentation only).

**How success is verified:** All documents exist, are internally consistent, use the THREATNEX name consistently (no "NEXUS SENTINEL"), cover all 12 components and 11 event types, reflect the mandatory development rules and security requirements, and state planned vs. implemented status accurately.

**Conditions before proceeding:** User approval to begin Phase 1.

---

## Phase 1 — Project scaffolding and backend foundation

**Deliverables:**
- Repository root: `.env.example`, `docker-compose.yml` (PostgreSQL), `requirements.txt`
- `backend/` package: FastAPI app, SQLAlchemy models, DB connection, Alembic initial migration
- `tests/` directory
- `GET /health` and `GET /` endpoints
- Structured logging

**Expected files/modules:** `backend/main.py`, `backend/database.py`, `backend/models/`, `alembic/`, `tests/test_health.py`, `docker-compose.yml`, `.env.example`

**Dependencies:** Python 3.11+, FastAPI, SQLAlchemy, Pydantic, Alembic, psycopg2/asyncpg, pytest, Docker/PostgreSQL.

**Tests required:** `tests/test_health.py` (health returns healthy), database connectivity test, Alembic migration applies cleanly.

**Verification (Phase 1 — COMPLETE):** `docker-compose up -d` starts PostgreSQL on host port 5433; backend starts with `uvicorn app.main:app`; `GET /health` returns HTTP 200 `{"status":"healthy","database":"healthy"}`; `GET /` returns service identity with no credentials; `python3 -m pytest` passes 8/8; `.env.example` present with placeholder values only, no real secrets/keys; `.env` is git-ignored and not committed; Alembic initial migration `a3a444518140 initial_schema` created and `upgrade head` applied cleanly to both `threatnex` and `threatnex_test`; schema matches `docs/DATABASE_DESIGN.md` (15 tables).

**Conditions before proceeding:** MET — all tests pass; no secrets committed; database schema matches `docs/DATABASE_DESIGN.md`. Proceeded to Phase 2; see below.

---

## Phase 2 — Endpoint agent core (file detection + hashing) — COMPLETE

**Deliverables:**
- `agent/` package (realized as `agent/` rather than `endpoint_agent/`): watchdog directory monitor, streaming SHA-256 hasher with stability check, file metadata collector (never executes files), Pydantic-validated `file.detected.v1` event builder, debounced watchdog handler with exclusion and symlink-boundary rules, SQLite persistent bounded event queue, httpx API client with retries and Bearer auth, enrollment + monitor orchestration (`app/main.py`), structured logging (secrets redacted), endpoint identity and agent token stored locally at 0600.
- Agent config via env vars (`BACKEND_URL`, `WATCHED_DIRS`, `ENROLLMENT_SECRET`, etc.) through Pydantic Settings.
- Backend `POST /api/v1/agents/enroll` (enrollment-secret validation, `agent_token` issuance, endpoint + EndpointAgent records, re-enrollment returns existing token) and `POST /api/v1/events/file.detected` (Bearer agent auth, endpoint/agent cross-check, idempotent `event_id` handling returning 200 for duplicates, `file_events` + `file_hashes` persistence with `db.commit()`).
- `file_events` and `file_hashes` persistence via the existing Alembic initial migration — no new migrations added.

**Expected files/modules:** `agent/app/{__init__,config,logger,identity,file_hasher,metadata,event_builder,event_handler,monitor,api_client,queue,main}.py`, `agent/requirements.txt`, `agent/.env.example`, `agent/tests/` (55 tests: 53 unit + 2 integration), `backend/app/api/routes/{enrollment,events}.py`, `backend/tests/test_enrollment.py` (6 tests), `backend/tests/test_events.py` (11 tests including the commit-regression test).

**Dependencies:** Phase 1 complete; watchdog, httpx, pydantic-settings.

**Tests required:** SHA-256 correctness on known content; watchdog detects new harmless file in temp dir; event schema valid; malformed events rejected (bad event_type/version/source, non-UUID event_id, path traversal); no shell execution of file paths; enrollment accepted/rejected/re-enrolled; event idempotency (duplicate → 200, one row); queue bounded drop/requeue/ack; monitor start/stop.

**Verification (Phase 2 — COMPLETE):** Backend `python3 -m pytest` passes 24/24 (health 3, database 5, enrollment 6, events 10); agent `python3 -m pytest` passes 55/55. Live end-to-end verification against a running backend: enrolled an agent through the API, created a harmless file, submitted `file.detected.v1`, confirmed the `file_events` row committed in PostgreSQL with matching SHA-256 and the `file_hashes` upsert; resubmitted the same `event_id` → HTTP 200 `duplicate`, row count stays 1. A regression test (`test_event_submission_is_committed_not_just_flushed`) guards the `db.commit()` fix — it fails without the commit (201 with zero persisted rows) and passes with it. SEC-7 confirmed in review: no shell commands are constructed from filenames anywhere; `file_path`/`file_name` are validated for traversal (`..`) and control characters before any use.

**Conditions before proceeding:** MET — detection→persistence flow verified live with harmless files only; all backend and agent tests pass; SEC-7 confirmed. No Phase 3+ features (quarantine, AWS collection, ML analysis, dashboard) implemented.

---

## Phase 3 — File analysis and threat detection engine — COMPLETE

**Scope decision:** Phase 3 was implemented as a lightweight, dependency-free static analysis engine rather than the originally planned `analysis_engine/` package (pefile / scikit-learn / VirusTotal). No ML classifier, pefile parser, or VirusTotal client exists in Phase 3: those are deferred to later phases (no Phase 4+ work started). `file.analyzed.v1` event emission is likewise deferred; analysis results are submitted and retrieved through REST endpoints instead (see `docs/EVENT_SCHEMAS.md`, section 2.2 implementation note).

**Deliverables:**
- `agent/app/analysis/`: static analysis subsystem — `file_type.py` (magic-byte identification: PE, ELF, Mach-O, PDF, ZIP, images, scripts, text from first 64 bytes), `entropy.py` (bounded Shannon entropy, 64 KB sample cap, clamped 0.0–8.0), `indicators.py` (5 deterministic rules: EXTENSION_MISMATCH +35, DOUBLE_EXTENSION +25, HIGH_ENTROPY_EXECUTABLE +20, SUSPICIOUS_LOCATION +15, SCRIPT_IN_UNUSUAL_LOCATION +10), `scoring.py` (0–100 score, LOW/MEDIUM/HIGH/CRITICAL bands, capping at 100, "unknown" for insufficient evidence), `feature_extractor.py`, `analyzer.py` (`StaticAnalyzer`)
- `agent/app/api_client.py`: `submit_analysis()` — POST `/api/v1/analysis/submit` with Bearer auth, retries, never raises; structured features only, never file contents
- `agent/app/main.py`: `StaticAnalyzer` wired into the event pipeline; analysis runs per detected file when `analysis_enabled`; analysis failure never blocks detection event delivery (Phase 2 behavior preserved)
- Config: `analysis_enabled` (bool, default True), `analysis_entropy_limit` (int, default 65536)
- Backend `POST /api/v1/analysis/submit` (Bearer agent token): authoritative rule evaluation via `backend/app/services/detector.py` — agent score/classification never trusted; validates event ownership and SHA-256 against persisted `file_events` row; idempotent (one analysis per `file_event_id`); persists `analysis_results` with explicit `db.commit()`
- Backend `GET /api/v1/analysis/{analysis_id}`, `GET /api/v1/analysis/hash/{sha256}`
- `backend/app/services/analysis_service.py`: `AnalysisService` (authenticate agent, validate event ownership/hash, idempotency, authoritative evaluation, explicit commit)

**Expected files/modules:**
`agent/app/analysis/{__init__,models,file_type,entropy,indicators,scoring,feature_extractor,analyzer}.py`,
`agent/app/api_client.py`, `agent/app/main.py`, `agent/app/config.py`,
`backend/app/api/routes/analysis.py`, `backend/app/schemas/analysis.py`,
`backend/app/services/{__init__,detector,analysis_service}.py`,
`backend/tests/test_analysis.py`,
`agent/tests/test_analysis_{file_type,entropy,indicators,scoring,api_client,feature_extractor,analyzer,integration}.py`,
`scripts/verify_phase3_live_e2e.py`,
`docs/FILE_ANALYSIS_ENGINE.md`

**Dependencies:** Phase 2 complete; watchdog, httpx, pydantic-settings. No new Alembic migration — `analysis_results` and `threat_indicators` already exist in the initial migration.

**Tests required:** Magic-byte identification for PE/ELF/Mach-O/PDF/ZIP/images/scripts/text/unknown and bounded header reads; Shannon entropy bounds and 64 KB sample limit; all 5 detection rules deterministic (incl. macOS /tmp symlink path handling); score bands 0–19/20–49/50–79/80–100 and capping at 100; unknown classification for insufficient evidence; submit_analysis accepted/invalid/auth-failure/server-error/network-error handling (never raises); feature extraction respects entropy limit and never executes files; StaticAnalyzer analyze() with no network I/O and no execution; end-to-end analyze→submit with mocked backend.

**Verification (Phase 3 — COMPLETE):**
- Backend `python3 -m pytest` — **47 passing** (incl. 12 analysis tests: valid submission, agent score not trusted, unknown event, SHA-256 mismatch, cross-endpoint isolation, missing/invalid auth, idempotency, GET by id, GET by hash, commit-regression, detector rule + scoring unit tests)
- Agent `python3 -m pytest` — **140 passing** (incl. 8 new analysis test modules)
- Live end-to-end against a running backend: enrolled agent → harmless file detected → analysis submitted → `analysis_results` row committed in PostgreSQL with correct sha256/score/risk → duplicate submission returns the same analysis (idempotency confirmed at DB level via `psql`, 3 rows)
- SEC-1/SEC-2 confirmed: no file execution anywhere in the analysis path; harmless test files only; no malware samples on host
- SEC-7 confirmed: no shell commands constructed from filenames
- SEC-11/SEC-12 confirmed: secrets via env vars only; all analysis submission inputs validated (UUID event_id, 64-hex sha256, path traversal/control-character rejection)

**Conditions before proceeding:** MET — analysis produces a backend-computed risk score persisted to `analysis_results`; no reliance on ML alone (no ML implemented); all backend and agent tests pass; live e2e verified against a running backend; docs updated (`docs/FILE_ANALYSIS_ENGINE.md`, `docs/EVENT_SCHEMAS.md`, `docs/DATABASE_DESIGN.md`, `docs/THREAT_MODEL.md`, README.md, agent/README.md). Do not start Phase 4.

---

## Phase 4 — Threat intelligence and endpoint response

**Deliverables:**
- Threat intelligence service: mark hashes malicious, share indicators to agents
- Endpoint response engine: quarantine to isolated store, restore to original path
- `quarantine_records` table; `file.quarantined.v1`, `file.restored.v1`, `response.action.result.v1`
- Backend quarantine/restore API; agent command handling

**Expected files/modules:** `endpoint_agent/response.py`, `backend/api/quarantine.py`, `backend/api/indicators.py`, `tests/test_quarantine_restore.py`

**Dependencies:** Phase 3 complete.

**Tests required:** Quarantine/restore round-trip on a harmless test file; file not deleted; quarantine store access-controlled; audit record created for every action; indicator shared to a second endpoint and recognized.

**Verification:** Harmless file quarantined → isolated → restored to original path; no auto-delete; `response.action.result.v1` emitted; tests pass.

**Conditions before proceeding:** SEC-4/SEC-5/SEC-6 (safe quarantine, harmless-file testing, no auto-delete) confirmed; quarantine/restore tested with harmless files only.

---

## Phase 5 — AWS cloud security collector (read-only)

**Deliverables:**
- `cloud_collector/` package: boto3 read-only S3, IAM, CloudTrail inspection
- `aws_accounts`, `cloud_resources`, `cloud_security_findings`, `cloudtrail_events` tables
- `cloud.resource.finding.v1`, `cloud.iam.finding.v1`, `cloudtrail.security.event.v1` emissions

**Expected files/modules:** `cloud_collector/s3.py`, `cloud_collector/iam.py`, `cloud_collector/cloudtrail.py`, `tests/test_cloud_collector.py` (moto-mocked)

**Dependencies:** Phase 1 (database); boto3, moto for tests.

**Tests required:** Mocked S3 exposed-bucket finding; mocked IAM risky-policy finding; mocked CloudTrail event; assert only read-only AWS calls are made; credentials not logged.

**Verification:** Collector produces cloud findings from mocked AWS; no write/mutating AWS calls anywhere in code; read-only IAM policy enforced.

**Conditions before proceeding:** SEC-8/SEC-9/SEC-10 (read-only AWS, no key exposure, no destructive remediation) confirmed in code review.

---

## Phase 6 — Cloud risk analysis and unified correlation

**Deliverables:**
- Cloud risk analysis engine: severity assignment
- Unified correlation engine: link endpoint + cloud events into incidents
- `security_incidents` table; `security.incident.v1` emission

**Expected files/modules:** `cloud_risk.py`, `correlation_engine.py`, `backend/api/incidents.py`, `tests/test_correlation.py`

**Dependencies:** Phases 3–5 complete.

**Tests required:** Correlate a `malware.suspected` event and related cloud finding into one incident; severity assignment correct; incident lifecycle (open→investigating→resolved/dismissed).

**Verification: Incidents created from correlated events; dashboard-ready incident data; tests pass.

**Conditions before proceeding:** Incident creation verified end-to-end with both endpoint and cloud sources.

---

## Phase 7 — Incident management service and dashboard

**Deliverables:**
- Incident management API: list/get/update incidents, link events
- `frontend/`: React, TypeScript, component library, charts
- Dashboard views: endpoint timeline, cloud findings, incidents, statistics charts
- Audit log API and view

**Expected files/modules:** `backend/api/incidents.py`, `backend/api/audit.py`, `frontend/src/`, `tests/test_incidents.py`

**Dependencies:** Phases 1–6 complete.

**Tests required:** Incident CRUD API tests; lightweight frontend component tests; audit log write/read.

**Verification:** Dashboard displays real backend data; charts render; incident lifecycle works end-to-end; no fake/mocked dashboard data presented as real.

**Conditions before proceeding:** Dashboard backed by real API data; no placeholder functionality presented as complete.

---

## Phase 8 — Hardening, testing, and documentation review

**Deliverables:**
- Full test suite (backend + agent + frontend lightweight)
- Re-reviewed `docs/THREAT_MODEL.md` against implemented features
- Security requirements checklist SEC-1…SEC-12 verified
- Final README/runbook with run/verify commands
- Honest known-limitations documentation

**Expected files/modules:** `tests/` full suite, `README.md` runbook section, updated threat model.

**Dependencies:** All prior phases complete.

**Tests required:** Entire `pytest` suite passes; security checklist signed off.

**Verification:** All acceptance criteria for Phases 1–7 met; no fake functionality; limitations documented honestly.

**Conditions before proceeding:** Project ready for demonstration; Phase 0–8 complete; await further instruction.

---

## General rules applied to every phase

1. One phase at a time; never start the next without completing and verifying the current.
2. Tests must pass before a phase is marked complete.
3. No secrets, credentials, or tokens in source code (`.env.example` only).
4. No fake functionality presented as complete.
5. No important function left as TODO while claiming the phase complete.
6. Known limitations documented honestly.
7. Documentation updated whenever architecture or implementation changes.
8. Security requirements SEC-1…SEC-12 respected in every phase.