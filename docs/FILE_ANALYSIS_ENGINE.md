# THREATNEX — File Analysis Engine (Phase 3)

**Status:** COMPLETE — implemented, tested, and live end-to-end verified against a running backend.

This document describes the Phase 3 static file analysis and threat detection
engine: what it does, how data flows, the detection rules and scoring model,
security properties, and verification results.

## 1. Overview

The analysis engine is a **static, dependency-free** file analyzer running in
the endpoint agent (`agent/app/analysis/`), with a **backend-authoritative**
evaluation service (`backend/app/services/`) that re-derives indicators, score,
and classification from the features the agent submits.

Design principles carried from the project's security requirements:

- **Never execute files** (SEC-1, SEC-2): only metadata, magic bytes, and a
  bounded content sample are inspected. File contents are never collected or
  uploaded.
- **No shell from filenames** (SEC-7): no shell command is ever built from a
  file path or name.
- **Backend never trusts the agent**: agent-supplied indicators and score are
  advisory only; the backend recomputes everything from validated features
  (SEC-12 input validation on all submission inputs).
- **Secrets via env only** (SEC-11): agent token and backend URL come from
  environment variables; nothing is hardcoded.
- **Analysis is best-effort**: analysis failures are logged and never block
  detection event delivery (Phase 2 behavior preserved).
- **Harmless test files only**: no malware samples are introduced to the host.

## 2. Data flow

```
file appears in watched dir
        |
        v
watchdog event -> metadata + SHA-256 (agent) -> file.detected.v1 -> backend
                                                    |
                                                    v (Phase 3, best-effort)
                                              StaticAnalyzer.analyze()
                                              (file type + entropy + indicators + scoring)
                                                    |
                                                    v
                                            agent submits features (never file contents)
                                            POST /api/v1/analysis/submit  [Bearer auth]
                                                    |
                                                    v
                                    backend authenticates agent + validates event ownership
                                    backend validates SHA-256 vs persisted file_events row
                                                    |
                                                    v
                              backend recomputes rules authoritatively (detector.evaluate())
                                                    |
                                                    v
                              AnalysisResult persisted (one per file_event_id)
                              GET /api/v1/analysis/{id} | GET /api/v1/analysis/hash/{sha256}
```

## 3. Agent-side modules (`agent/app/analysis/`)

| Module | Responsibility |
|--------|----------------|
| `models.py` | Pydantic models: `Indicator`, `FileTypeResult`, `AnalysisFeatures` |
| `file_type.py` | Magic-byte identification from the first 64 bytes: PE ("MZ"), ELF ("\x7fELF"), Mach-O variants, PDF ("%PDF"), ZIP ("PK"), images, scripts, text, unknown |
| `entropy.py` | Bounded Shannon entropy over a 64 KB sample; clamped to 0.0–8.0 |
| `indicators.py` | `DetectionRule` dataclass + 5 rules + `evaluate_indicators()` |
| `scoring.py` | `calculate_score()`, `score_to_classification()`, `assign_classification()`, `apply_scoring()` |
| `feature_extractor.py` | `FeatureExtractor`: orchestrates type + entropy + indicators + scoring |
| `analyzer.py` | `StaticAnalyzer`: coordinates extraction into `AnalysisFeatures` |

Configuration (Pydantic Settings, env-backed):

- `analysis_enabled` (bool, default `True`) — run analysis on detected files.
- `analysis_entropy_limit` (int, default `65536`) — entropy sample byte cap.

`submit_analysis()` on `ApiClient` posts features to
`POST /api/v1/analysis/submit` with Bearer auth, retries with backoff, and
never raises (network/server errors are swallowed and logged).

## 4. Detection rules (agent and backend mirrors)

The backend `detector.evaluate()` mirrors the agent rules so local advisory
scoring and backend authoritative scoring are consistent; the backend's result
is the one persisted.

| Rule id | Name | Trigger | Contribution |
|---------|------|---------|-------------|
| `EXTENSION_MISMATCH` | Executable content with misleading document extension | Magic bytes say executable; declared extension is not exe/dll/sys/bin/com | +35 |
| `DOUBLE_EXTENSION` | Double extension disguising executable type | `name.doc.exe` style (document/image penultimate + executable/script last) | +25 |
| `HIGH_ENTROPY_EXECUTABLE` | High entropy in an executable file | Executable with bounded-sample entropy > 7.0 | +20 |
| `SUSPICIOUS_LOCATION` | Executable or script in a suspicious location | Executable/script under /tmp, /var/tmp, /dev/shm (raw + resolved path; macOS /tmp symlink handled) | +15 |
| `SCRIPT_IN_UNUSUAL_LOCATION` | Script in an unusual location | Script in a temp/world-writable directory | +10 |

Path checks use both the raw path and `Path.resolve()` so macOS (`/tmp` →
`/private/tmp` symlink) matches correctly.

## 5. Risk scoring

Score = sum of matched rule contributions, clamped to [0, 100].

| Band | Score | Label |
|------|-------|-------|
| LOW | 0–19 | low |
| MEDIUM | 20–49 | medium |
| HIGH | 50–79 | high |
| CRITICAL | 80–100 | critical |

With no indicators and no usable file-type evidence (`unknown` type),
classification is `"unknown"` (insufficient evidence). A file with no
indicators but a known type falls through to `score_to_classification(score)`.

## 6. Backend endpoints (all require Bearer agent token)

- `POST /api/v1/analysis/submit` — structured feature submission. The service
  authenticates the agent, validates that the referenced `file_events` row
  belongs to the agent's endpoint and that the submitted SHA-256 matches the
  persisted hash, enforces idempotency (one analysis per `file_event_id`),
  runs `detector.evaluate()` authoritatively, and persists `analysis_results`
  with an explicit `db.commit()`.
- `GET /api/v1/analysis/{analysis_id}` — retrieve one analysis by integer id.
- `GET /api/v1/analysis/hash/{sha256}` — analysis history for a hash.

No new Alembic migration was added: `analysis_results` and
`threat_indicators` already exist in the initial migration
(`a3a444518140 initial_schema`).

## 7. Security properties

- SEC-1/SEC-2: files are never executed; no malware on host; tests use
  harmless files only.
- SEC-7: no shell commands from filenames anywhere in the analysis path.
- SEC-11: tokens/URLs via env vars only.
- SEC-12: all `/api/v1/analysis/submit` inputs validated (UUID `event_id`,
  64-hex lowercase `sha256`, bounded `file_path`/`file_name` with traversal
  and control-character rejection, allowed `file_type_category` values).
- Agent score/classification is advisory only; the backend persists its own
  computed result.
- Analysis failures never prevent `file.detected.v1` delivery.

## 8. Verification

- Backend `python3 -m pytest`: **47 passing**, including 12 analysis tests
  (valid submission, agent score not trusted, unknown event, SHA-256 mismatch,
  cross-endpoint isolation, missing/invalid auth, idempotency, GET by id, GET
  by hash, commit regression, detector rule + scoring unit tests).
- Agent `python3 -m pytest`: **140 passing**, including 8 analysis test
  modules (file type, entropy, indicators, scoring, API client, feature
  extractor, analyzer, integration).
- Live end-to-end (`scripts/verify_phase3_live_e2e.py`): all checks passed
  against a running backend; `analysis_results` row committed in PostgreSQL
  with correct sha256/score/risk; idempotency confirmed at DB level via `psql`.

## 9. Deliberately not in Phase 3

- `analysis_engine/` package, pefile wrapper, scikit-learn ML classifier,
  VirusTotal client, `file.analyzed.v1` event emission, `threat_indicators`
  population, quarantine/response actions, AWS collection, dashboard.
  These belong to later phases (Phase 4+); no Phase 4 work has been started.

## 10. Known limitations

- Deterministic rule-based scoring only; no ML or reputation enrichment.
- Indicators are stored as part of the analysis flow but `threat_indicators`
  table population is deferred.
- Analysis coverage is limited to files in watched directories reported via
  `file.detected.v1`.
- Backend authority requires the agent to reach the backend; when unreachable,
  analysis is skipped (best-effort) and the detection event is queued as usual.