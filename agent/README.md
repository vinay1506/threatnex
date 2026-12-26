# THREATNEX — Endpoint Agent (Phases 2–3)

Python endpoint agent that monitors configured directories using [watchdog],
computes SHA-256 hashes, runs static file analysis, and reports
`file.detected.v1` events and analysis results to the THREATNEX central
backend over HTTP.

## Directory structure

```
agent/
├── app/
│   ├── __init__.py
│   ├── main.py          # agent entry point (enroll → monitor → deliver → analyze)
│   ├── config.py        # Pydantic Settings from env (adds analysis_enabled, analysis_entropy_limit)
│   ├── logger.py        # structured logging (no secrets in logs)
│   ├── identity.py      # persistent UUID endpoint identity
│   ├── file_hasher.py   # streaming SHA-256 with stability check
│   ├── metadata.py      # file metadata collection (never executes files)
│   ├── event_builder.py # Pydantic-validated file.detected.v1 events
│   ├── event_handler.py # watchdog handler: debounce, exclude, stability
│   ├── monitor.py       # watchdog Observer wrapper (graceful start/stop)
│   ├── api_client.py    # HTTPX client with retries + Bearer auth (+ submit_analysis)
│   └── queue.py         # SQLite persistent bounded event queue
├── app/analysis/        # Phase 3: static analysis engine
│   ├── __init__.py
│   ├── models.py        # Pydantic models: Indicator, FileTypeResult, AnalysisFeatures
│   ├── file_type.py     # magic-byte identification (first 64 bytes)
│   ├── entropy.py       # bounded Shannon entropy (64 KB sample)
│   ├── indicators.py    # DetectionRule dataclass, 5 rules, evaluate_indicators()
│   ├── scoring.py       # calculate_score(), score_to_classification(), apply_scoring()
│   ├── feature_extractor.py # FeatureExtractor: type + entropy + indicators + scoring
│   └── analyzer.py      # StaticAnalyzer: coordinates extraction into AnalysisFeatures
├── tests/               # pytest suite (140 passing, incl. 8 Phase 3 analysis test modules)
├── requirements.txt
├── .env.example         # placeholder values (copy to .env)
└── README.md
```

## Security properties

- Endpoint identity is UUID-based, persisted locally, reused across restarts.
- Agent authenticates to the backend via a per-agent token issued at enrollment.
- Enrollment requires a shared secret (`ENROLLMENT_SECRET`).
- Tokens are stored with `0600` permissions; never logged.
- Files are never executed. File contents are never collected.
- File paths are validated (no traversal, no control characters).
- No shell commands are ever constructed from filenames (SEC-7).
- Local event queue is bounded; corrupted entries are discarded.

## Getting started

### 1. Install dependencies

```bash
cd agent
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure

```bash
cp .env.example .env
# Edit .env: set WATCHED_DIRS, ENROLLMENT_SECRET (match backend), BACKEND_URL
```

### 3. Start the backend

The THREATNEX backend (Phase 1) must be running with PostgreSQL:

```bash
cd ../backend
. .venv/bin/activate
DATABASE_URL="postgresql+psycopg2://threatnex:changeme_in_production@127.0.0.1:5433/threatnex" \
  python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### 4. Run the agent

```bash
cd agent
. .venv/bin/activate
python3 -m app.main
```

The agent will enroll with the backend (obtaining an agent token), then begin
monitoring the configured directories.

**Test results:** `python3 -m pytest` — **140 passing** (incl. 8 Phase 3 analysis test modules). The integration test verifies enroll → create a harmless file in a watched directory → detect → hash → deliver → persist in PostgreSQL → submit again → verify no duplicate.

## Running tests

```bash
cd agent
. .venv/bin/activate
python3 -m pytest
```

## Integration test

An integration test (`tests/test_integration.py`) verifies the full flow:
enroll → create a harmless file in a watched directory → detect → hash → deliver
→ persist in PostgreSQL → submit again → verify no duplicate.

## Phase 3 — Static analysis and threat detection

The agent now runs static analysis on every detected file and submits the
structured features to the backend for authoritative evaluation:

- `app/analysis/file_type.py` — magic-byte identification (PE, ELF, Mach-O,
  PDF, ZIP, images, scripts, text) from the first 64 bytes; never reads file
  contents beyond the bounded header sample.
- `app/analysis/entropy.py` — bounded Shannon entropy over a 64 KB sample
  (clamped to 0.0–8.0); high entropy is an indicator only, never proof of
  malice.
- `app/analysis/indicators.py` — five deterministic detection rules:
  `EXTENSION_MISMATCH` (+35), `DOUBLE_EXTENSION` (+25),
  `HIGH_ENTROPY_EXECUTABLE` (+20), `SUSPICIOUS_LOCATION` (+15),
  `SCRIPT_IN_UNUSUAL_LOCATION` (+10).
- `app/analysis/scoring.py` — 0–100 risk score with LOW (<20), MEDIUM
  (20–49), HIGH (50–79), CRITICAL (80–100) bands.
- `app/analysis/feature_extractor.py` / `app/analysis/analyzer.py` — orchestrate
  extraction into `AnalysisFeatures`; no file execution, no network I/O.
- `app/api_client.py` — `submit_analysis()` POSTs structured features to
  `POST /api/v1/analysis/submit` with Bearer auth, retries, and never raises.
- `app/main.py` — `StaticAnalyzer` wired into the event pipeline; analysis
  runs on every detected file (when `analysis_enabled`) and its failure never
  blocks detection event delivery.

Backend behavior (Phase 3): the backend recomputes indicators, score, and
classification authoritatively and never trusts agent-supplied scores. It
validates event ownership and SHA-256 against the persisted `file_events`
row, enforces idempotency (one analysis per file event), and persists
`analysis_results` with an explicit `db.commit()`.

Security properties preserved:
- Files are never executed; file contents are never collected or uploaded.
- No shell commands are constructed from filenames (SEC-7).
- All analysis inputs are validated on the backend (SEC-12).
- Analysis is best-effort: failures are logged, never raised.
