# THREATNEX — Unified Autonomous Endpoint and Cloud Threat Detection and Response Platform

> **B.Tech Computer Science (Cyber Security) major project.**
>
> THREATNEX is a centralized cybersecurity platform that monitors endpoint devices and selected AWS cloud resources. It detects newly introduced files on endpoints, analyzes them using hashing, metadata, threat intelligence, and ML, applies safe policy-driven responses, and monitors selected AWS security configurations (S3 buckets, IAM permissions, CloudTrail events) — all presented through a centralized dashboard.

## Project naming rule

Use `THREATNEX` consistently throughout the project — documentation, architecture diagrams, repository metadata, application titles, and logs. Do **not** use "NEXUS SENTINEL" or any alternative project name.

## Proposed technology stack

| Layer | Technology |
|-------|------------|
| Backend API | Python, FastAPI, Pydantic |
| Database | SQLAlchemy (ORM) + PostgreSQL |
| Endpoint agent | Python, watchdog (filesystem monitoring), SHA-256 hashing |
| Malware analysis | pefile (PE metadata), scikit-learn (ML classification), local hash reputation database |
| Threat intelligence | Local hash reputation DB; VirusTotal as an optional enrichment provider |
| Cloud security | Boto3 (AWS SDK) — S3, IAM, CloudTrail inspection; read-only permissions initially |
| Frontend | React, TypeScript, component library, charts for security statistics |
| Infrastructure | Docker Compose where practical; PostgreSQL; Redis only when a concrete need arises |

## Project status

**Phase 0 — Discovery, requirements, and architecture (documentation). COMPLETE.**  
Eight documents under `docs/` plus `README.md`: requirements, architecture, database design, event schemas, threat model, roadmap, and phase acceptance criteria. See `docs/`.

**Phase 1 — Project scaffolding and backend foundation. COMPLETE (implemented and verified).**  
- Repository root: `.env.example`, `.gitignore`, `docker-compose.yml` (PostgreSQL 15 on host port 5433), `requirements.txt`
- `backend/`: FastAPI app, SQLAlchemy 2.0 models (15 tables), Pydantic Settings config, database session dependency, Alembic initial migration (`versions/a3a444518140_initial_schema.py`)
- `backend/tests/`: pytest suite — health/root endpoints, database connectivity, model importability, migration metadata, Alembic `upgrade head`, enrollment (6 tests), events (11 tests incl. commit-regression) — **24 tests passing**
- `GET /` and `GET /health` endpoints verified against a running server (200, no credentials exposed)
- Structured JSON logging configured

**Phase 2 — Endpoint agent core (file detection + hashing). COMPLETE (implemented and verified).**
- `agent/`: Python endpoint agent — watchdog directory monitor, streaming SHA-256 hasher with stability check, file metadata collection (never executes files), `file.detected.v1` event builder, debounced handler with exclusion/symlink-boundary rules, SQLite persistent bounded queue, httpx client with retries + Bearer auth, enrollment, identity/token storage at 0600, structured logging
- Backend: `POST /api/v1/agents/enroll`, `POST /api/v1/events/file.detected`; `file_events` + `file_hashes` persistence with idempotent `event_id` handling
- Agent tests: **55 passing** (53 unit + 2 integration, incl. end-to-end enroll→detect→hash→deliver→idempotency)
- Live end-to-end verified against a running backend: detection → committed `file_events` row with matching SHA-256 → duplicate submission returns HTTP 200 with a single row
- Phase 4+ features (quarantine, AWS collection, dashboard) are deliberately NOT implemented.

**Phase 3 — File analysis and threat detection engine. COMPLETE (implemented and verified).**
- `agent/app/analysis/`: static analysis subsystem — magic-byte file type identification (PE, ELF, Mach-O, PDF, ZIP, images, scripts, text), bounded Shannon entropy sampling (64 KB cap), five deterministic detection rules (extension mismatch, double extension, high-entropy executable, suspicious location, script in unusual location), 0–100 risk scoring with LOW/MEDIUM/HIGH/CRITICAL bands, `StaticAnalyzer` orchestrating extraction into `AnalysisFeatures`
- `agent/app/api_client.py`: new `submit_analysis()` — POST `/api/v1/analysis/submit` with Bearer auth, retries, never raises; sends structured features only, never file contents
- `agent/app/main.py`: `StaticAnalyzer` wired into the event pipeline — analysis runs on every detected file and is submitted to the backend; analysis failure never blocks detection event delivery
- Backend `POST /api/v1/analysis/submit` (Bearer agent token): authoritative rule evaluation — the backend recomputes indicators, score, and classification itself and never trusts agent-supplied scores; validates event ownership and SHA-256 against the persisted `file_events` row; idempotent (one analysis per file event); persists `analysis_results` with explicit `db.commit()`
- Backend `GET /api/v1/analysis/{analysis_id}` and `GET /api/v1/analysis/hash/{sha256}` retrieval endpoints
- `backend/app/services/detector.py`: backend mirror of the agent rules engine (`evaluate()`)
- `backend/app/services/analysis_service.py`: `AnalysisService` orchestrating authentication, ownership validation, authoritative evaluation, and persistence
- Backend tests: **47 passing** (incl. 12 analysis tests: valid submission, agent score not trusted, unknown event, SHA mismatch, cross-endpoint isolation, auth failures, idempotency, GET by id/hash, commit regression, rule + scoring units)
- Agent tests: **140 passing** (incl. 8 new analysis test modules: file type, entropy, indicators, scoring, API client, feature extractor, analyzer, integration)
- Live end-to-end verified against a running backend: analysis submission → committed `analysis_results` row in PostgreSQL with correct score/risk → duplicate submission returns existing analysis (idempotency confirmed at DB level)

See `docs/PHASE_ACCEPTANCE_CRITERIA.md` for the per-phase status table and `docs/FILE_ANALYSIS_ENGINE.md` for the Phase 3 design.

## Actual directory structure

```
threatnex/
├── README.md
├── .env.example          # placeholder values only; copied locally to .env (git-ignored)
├ .env                    # real values — git-ignored, never committed
├── .gitignore
├── docker-compose.yml    # postgres:15-alpine, host port 5433 -> container 5432
├── requirements.txt
├── docs/
│   ├── PROJECT_REQUIREMENTS.md
│   ├── SYSTEM_ARCHITECTURE.md
│   ├── DATABASE_DESIGN.md
│   ├── EVENT_SCHEMAS.md
│   ├── THREAT_MODEL.md
│   ├── IMPLEMENTATION_ROADMAP.md
│   └── PHASE_ACCEPTANCE_CRITERIA.md
├── backend/
│   ├── alembic.ini
│   ├── alembic/
│   │   ├── env.py
│   │   └── script.py.mako
│   ├── versions/         # Alembic migration files
│   │   └── a3a444518140_initial_schema.py
│   ├── app/
│   │   ├── __init__.py
│   │   ├── config.py         # Pydantic Settings (env_file = repo .env)
│   │   ├── database.py       # engine, SessionLocal, get_db() dependency
│   │   ├── main.py           # FastAPI app, / and /health via api_router
│   │   ├── api/
│   │   │   ├── __init__.py
│   │   │   └── routes/
│   │   │       ├── __init__.py
│   │   │       ├── health.py # GET /health
│   │   │       ├── root.py   # GET /
│   │   │       └── analysis.py # Phase 3: POST /api/v1/analysis/submit, GET /api/v1/analysis/{id}, GET /api/v1/analysis/hash/{sha256}
│   │   ├── models/
│   │   │   ├── __init__.py
│   │   │   ├── base.py       # DeclarativeBase + naming convention
│   │   │   ├── user.py, endpoint.py, endpoint_agent.py, file_event.py,
│   │   │   ├── file_hash.py, analysis_result.py, threat_indicator.py,
│   │   │   ├── quarantine_record.py, aws_account.py, cloud_resource.py,
│   │   │   ├── cloud_security_finding.py, cloudtrail_event.py,
│   │   │   ├── security_incident.py, response_action.py, audit_log.py
│   │   └── schemas/
│   │       ├── __init__.py
│   │       └── analysis.py   # Phase 3: submit/retrieval schemas
│   │   └── services/
│   │       ├── __init__.py
│   │       ├── detector.py     # Phase 3: authoritative detection rules engine
│   │       └── analysis_service.py # Phase 3: authoritative analysis service
│   ├── tests/
│   │   ├── __init__.py
│   │   ├── conftest.py       # test DB engine, schema create/drop, TestClient
│   │   ├── test_health.py
│   │   ├── test_database.py
│   │   ├── test_enrollment.py
│   │   ├── test_events.py
│   │   └── test_analysis.py  # Phase 3: 12 analysis tests
│   └── .venv/              # git-ignored virtual environment
├── agent/                  # Phases 2–3 endpoint agent (COMPLETE)
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py         # agent entry point (enroll → monitor → deliver → analyze)
│   │   ├── config.py       # Pydantic Settings from env (adds analysis_enabled, analysis_entropy_limit)
│   │   ├── identity.py     # persistent UUID endpoint identity, 0600
│   │   ├── file_hasher.py  # streaming SHA-256 + stability check
│   │   ├── metadata.py     # file metadata collection (never executes)
│   │   ├── event_builder.py# file.detected.v1 event builder
│   │   ├── event_handler.py# watchdog handler: debounce, exclude, symlink boundary
│   │   ├── monitor.py      # watchdog Observer wrapper (start/stop)
│   │   ├── api_client.py   # httpx client, retries, Bearer auth (+ submit_analysis)
│   │   └── queue.py        # SQLite persistent bounded event queue
│   ├── app/analysis/       # Phase 3: static analysis engine
│   │   ├── __init__.py
│   │   ├── models.py       # Pydantic models: Indicator, FileTypeResult, AnalysisFeatures
│   │   ├── file_type.py    # magic-byte identification (first 64 bytes)
│   │   ├── entropy.py      # bounded Shannon entropy (64 KB sample)
│   │   ├── indicators.py   # DetectionRule dataclass, 5 rules, evaluate_indicators()
│   │   ├── scoring.py      # calculate_score(), score_to_classification(), apply_scoring()
│   │   ├── feature_extractor.py # FeatureExtractor: type + entropy + indicators + scoring
│   │   └── analyzer.py     # StaticAnalyzer: coordinates extraction into AnalysisFeatures
│   ├── tests/              # 140 tests passing (incl. 8 analysis test modules)
│   ├── requirements.txt
│   ├── .env.example        # placeholder values only
│   └── README.md
├── scripts/
│   └── verify_phase3_live_e2e.py  # Phase 3: live end-to-end verification against running backend
├── analysis_engine/        # Phase 4+ (not implemented — do not start Phase 4)├── analysis_engine/        # Phase 4+ (not implemented)
├── cloud_collector/        # Phase 5+ (not implemented)
└── frontend/               # Phase 7+ (not implemented)
```

## Security principles (mandatory)

- Secrets, credentials, and tokens are kept out of source code (environment variables + `.env.example`).
- `.env` contains real values and is git-ignored; never commit it.
- Database connection strings are never exposed in API responses.
- AWS integration uses **read-only** permissions in the initial implementation; no destructive cloud remediation.
- AWS access keys are never exposed in logs or frontend code.
- No automatic deletion of user files; quarantine uses safe file handling, access controls, and audit records.
- Never execute unknown or suspicious downloaded files; never run malware samples on the host; never disable OS security controls.
- Input validation, structured logging, and error handling throughout.
- Phase 1 intentionally implements NO endpoint quarantine, NO AWS collection, and no destructive operations.

## Getting started

### Prerequisites

- Python 3.15 (PEP 668: use a virtual environment — `pip install` to system Python is blocked)
- Docker + Docker Compose (for PostgreSQL)
- `psql` client (optional, for manual DB inspection)

### 1. Environment

```bash
cp .env.example .env
# edit .env with local values (POSTGRES_PORT=5433 to match docker-compose.yml)
```

### 2. Start PostgreSQL

```bash
docker-compose up -d
```

The container maps host port `5433` to container port `5432` because a local PostgreSQL already occupies `5432`.

Verify connectivity:

```bash
PGPASSWORD=changeme_in_production psql -h 127.0.0.1 -p 5433 -U threatnex -d threatnex -c "SELECT 1;"
```

### 3. Backend setup

```bash
cd backend
python3 -m venv .venv
. .venv/bin/activate
pip install -r ../requirements.txt
```

### 4. Database migrations

Generate a new migration after model changes:

```bash
cd backend
DATABASE_URL="postgresql+psycopg2://threatnex:changeme_in_production@127.0.0.1:5433/threatnex" \
  python3 -m alembic revision --autogenerate -m "describe_changes"
```

Apply migrations to the development database:

```bash
DATABASE_URL="postgresql+psycopg2://threatnex:changeme_in_production@127.0.0.1:5433/threatnex" \
  python3 -m alembic upgrade head
```

### 5. Run the backend

```bash
cd backend
. .venv/bin/activate
DATABASE_URL="postgresql+psycopg2://threatnex:changeme_in_production@127.0.0.1:5433/threatnex" \
  python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The API is then available at `http://127.0.0.1:8000`.

### 6. Run tests

```bash
cd backend
. .venv/bin/activate
python3 -m pytest
```

### 7. Endpoint agent (Phase 2)

```bash
cd agent
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # edit: BACKEND_URL, WATCHED_DIRS, ENROLLMENT_SECRET
python3 -m pytest          # 55 tests pass
. .venv/bin/activate
python3 -m app.main        # enrolls with the backend, then watches WATCHED_DIRS
```

The agent requires the Phase 1 backend to be running (POST /api/v1/agents/enroll, POST /api/v1/events/file.detected on http://127.0.0.1:8000 by default).

### 8. Verify endpoints

```bash
curl http://127.0.0.1:8000/          # service identity, no credentials
curl http://127.0.0.1:8000/health   # {"status":"healthy","database":"healthy"}
```

## License

Educational project — B.Tech major project. Not for production security use without independent review.
