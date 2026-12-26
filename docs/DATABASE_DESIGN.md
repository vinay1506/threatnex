# THREATNEX — Database Design

**Status:** Phases 0–3 implemented (PostgreSQL + SQLAlchemy ORM; Alembic initial migration `a3a444518140` applied; no migrations added in Phase 3 — `analysis_results` and `threat_indicators` already exist in the initial schema). Phases 4–8 not implemented.  
Relational design using PostgreSQL with SQLAlchemy ORM. No unnecessary tables; only the entities required to support the MVP and its audit/security requirements.

## 1. Conventions

- Primary keys: `id` (BIGSERIAL / identity), unless a natural key is clearly better.
- Foreign keys named `<table>_<column>_fk`.
- Timestamps: `created_at` and `updated_at` (timestamptz, default now()).
- Soft deletes are avoided; instead a `status` column records lifecycle state.
- Important indexes support the dashboard's most common queries (by endpoint, by time, by status, by hash).

## 2. Entity relationship diagram (Mermaid)

```mermaid
erDiagram
    users ||--o{ endpoints : owns
    users ||--o{ audit_logs : generates
    endpoints ||--o{ endpoint_agents : hosts
    endpoints ||--o{ file_events : produces
    endpoints ||--o{ security_incidents : involved_in
    endpoint_agents ||--o{ file_events : reports
    endpoint_agents ||--o{ response_actions : executes
    file_events ||--|| file_hashes : has
    file_events ||--o{ analysis_results : generates
    file_events ||--o{ quarantine_records : leads_to
    file_hashes ||--o{ threat_indicators : matched_by
    analysis_results ||--|| threat_indicators : raises
    security_incidents ||--o{ response_actions : triggers
    security_incidents ||--o{ cloud_security_findings : related_to
    aws_accounts ||--o{ cloud_resources : contains
    cloud_resources ||--o{ cloud_security_findings : produces
    cloud_resources ||--o{ cloudtrail_events : logs
```

## 3. Tables

### users
Users of the platform (dashboard operators).

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | |
| username | VARCHAR(128) UNIQUE NOT NULL | |
| email | VARCHAR(254) UNIQUE NOT NULL | |
| password_hash | VARCHAR(255) NOT NULL | bcrypt/argon2; never store plaintext |
| role | VARCHAR(32) NOT NULL DEFAULT 'viewer' | viewer / operator / admin |
| is_active | BOOLEAN NOT NULL DEFAULT true | |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT now() | |
| updated_at | TIMESTAMPTZ | |

Indexes: `users_username_idx` (unique), `users_email_idx` (unique).

### endpoints
Monitored endpoint devices.

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | |
| user_id | BIGINT FK → users.id | owner |
| hostname | VARCHAR(255) NOT NULL | |
| os | VARCHAR(64) NOT NULL | windows / macos / linux |
| os_version | VARCHAR(128) | |
| agent_id | VARCHAR(255) UNIQUE | unique agent identity |
| last_seen_at | TIMESTAMPTZ | |
| status | VARCHAR(32) NOT NULL DEFAULT 'offline' | online / offline / unknown |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT now() | |

Indexes: `endpoints_user_id_idx`, `endpoints_agent_id_idx` (unique), `endpoints_status_idx`.

### endpoint_agents
Agent installation records (distinct from the endpoint device).

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | |
| endpoint_id | BIGINT FK → endpoints.id | |
| agent_token | VARCHAR(255) NOT NULL | authenticate agent→backend |
| version | VARCHAR(64) | agent software version |
| installed_at | TIMESTAMPTZ NOT NULL DEFAULT now() | |
| is_active | BOOLEAN NOT NULL DEFAULT true | |

Indexes: `endpoint_agents_endpoint_id_idx`, `endpoint_agents_agent_token_idx` (unique).

### file_events
Every file detection reported by an agent.

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | |
| endpoint_id | BIGINT FK → endpoints.id | |
| agent_id | BIGINT FK → endpoint_agents.id | |
| event_id | VARCHAR(64) UNIQUE NOT NULL | versioned event ID |
| file_path | TEXT NOT NULL | validated; never executed |
| file_name | VARCHAR(512) NOT NULL | |
| file_size | BIGINT | |
| sha256 | VARCHAR(64) | |
| file_type | VARCHAR(128) | mime/extension |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT now() | detection time |
| status | VARCHAR(32) NOT NULL DEFAULT 'pending' | pending / analyzed / malicious / benign / quarantined / restored |

Indexes: `file_events_endpoint_id_idx`, `file_events_sha256_idx`, `file_events_created_at_idx`, `file_events_status_idx`, `file_events_event_id_idx` (unique).

### file_hashes
Hash store for reputation lookup (one row per distinct SHA-256).

| Column | Type | Notes |
|--------|------|-------|
| sha256 | VARCHAR(64) PK | |
| first_seen_at | TIMESTAMPTZ NOT NULL DEFAULT now() | |
| last_seen_at | TIMESTAMPTZ | |
| total_seen | INTEGER NOT NULL DEFAULT 1 | |
| reputation | VARCHAR(32) NOT NULL DEFAULT 'unknown' | unknown / clean / suspicious / malicious |
| source | VARCHAR(64) NOT NULL DEFAULT 'local' | local / virustotal |

Indexes: `file_hashes_reputation_idx`.

### analysis_results

Result of analyzing a file event. Populated in Phase 3 by the backend's
authoritative analysis service (`backend/app/services/analysis_service.py`),
which recomputes indicators, score, and classification from the agent's
submitted features and never trusts the agent-provided risk score. One row per
file event (idempotency via `file_event_id` UNIQUE); persisted with an
explicit `db.commit()`. `pe_metadata`, `ml_score`, `ml_model_version`,
`virustotal_enabled`, and `virustotal_result` are reserved for later phases
(ML classification / VirusTotal enrichment) and are NULL / false by default in
Phase 3.

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | autoincrement; assigned by the database |
| file_event_id | BIGINT FK → file_events.id UNIQUE | one analysis per event; idempotency key |
| sha256 | VARCHAR(64) | SHA-256 of the analyzed file (validated against the file event) |
| pe_metadata | JSONB | PE headers/sections (nullable; reserved, unused in Phase 3) |
| ml_score | DOUBLE PRECISION | 0.0–1.0 suspicion score (reserved; unused in Phase 3) |
| ml_model_version | VARCHAR(64) | (reserved; unused in Phase 3) |
| virustotal_enabled | BOOLEAN NOT NULL DEFAULT false | VirusTotal enrichment off by default (SEC-8) |
| virustotal_result | JSONB | optional enrichment (unused in Phase 3) |
| overall_risk | VARCHAR(32) NOT NULL | low / medium / high / critical / unknown — backend-computed classification |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT now() | analysis timestamp |

Indexes: `analysis_results_file_event_id_idx` (unique), `analysis_results_overall_risk_idx`, `analysis_results_sha256_idx`.

**Phase 3 risk model (deterministic, backend-computed):** score 0–100, summed from
five detection rule contributions (`EXTENSION_MISMATCH` +35, `DOUBLE_EXTENSION`
+25, `HIGH_ENTROPY_EXECUTABLE` +20, `SUSPICIOUS_LOCATION` +15,
`SCRIPT_IN_UNUSUAL_LOCATION` +10), capped at 100. Bands: 0–19 LOW, 20–49
MEDIUM, 50–79 HIGH, 80–100 CRITICAL. With no indicators and no usable file-type
evidence the classification is "unknown" (insufficient evidence). The agent's
advisory score is never persisted or trusted.


### threat_indicators
Malicious indicators shared across endpoints.

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | |
| sha256 | VARCHAR(64) NOT NULL | |
| file_hash_id | BIGINT FK → file_hashes.id | |
| source | VARCHAR(64) NOT NULL | local_analysis / virustotal / manual |
| confidence | VARCHAR(16) NOT NULL | low / medium / high |
| first_seen_at | TIMESTAMPTZ NOT NULL DEFAULT now() | |
| is_active | BOOLEAN NOT NULL DEFAULT true | |

Indexes: `threat_indicators_sha256_idx`, `threat_indicators_is_active_idx`, `threat_indicators_file_hash_id_idx`.

### quarantine_records
Safe quarantine of flagged files.

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | |
| file_event_id | BIGINT FK → file_events.id | |
| agent_id | BIGINT FK → endpoint_agents.id | |
| original_path | TEXT NOT NULL | |
| quarantine_path | TEXT NOT NULL | isolated store on endpoint |
| sha256 | VARCHAR(64) NOT NULL | |
| action_by | VARCHAR(64) NOT NULL | agent / user / system |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT now() | |
| restored_at | TIMESTAMPTZ | null until restored |
| status | VARCHAR(32) NOT NULL DEFAULT 'quarantined' | quarantined / restored / deleted_remotely (audit only) |

Indexes: `quarantine_records_file_event_id_idx`, `quarantine_records_agent_id_idx`, `quarantine_records_sha256_idx`, `quarantine_records_status_idx`.

### aws_accounts
Registered AWS accounts monitored (read-only).

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | |
| account_id | VARCHAR(32) UNIQUE NOT NULL | AWS account id |
| account_name | VARCHAR(255) | |
| region | VARCHAR(64) NOT NULL | |
| is_active | BOOLEAN NOT NULL DEFAULT true | |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT now() | |

Indexes: `aws_accounts_account_id_idx` (unique).

### cloud_resources
Discovered AWS resources.

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | |
| aws_account_id | BIGINT FK → aws_accounts.id | |
| resource_type | VARCHAR(64) NOT NULL | s3_bucket / iam_user / iam_role / iam_policy |
| resource_id | VARCHAR(255) NOT NULL | bucket name / ARN / id |
| region | VARCHAR(64) | |
| config_snapshot | JSONB | last inspected configuration |
| last_inspected_at | TIMESTAMPTZ | |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT now() | |

Indexes: `cloud_resources_aws_account_id_idx`, `cloud_resources_resource_type_idx`, `cloud_resources_resource_id_idx`.

### cloud_security_findings
Findings from cloud inspection.

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | |
| cloud_resource_id | BIGINT FK → cloud_resources.id | |
| finding_type | VARCHAR(64) NOT NULL | s3_exposed_bucket / iam_risky_policy / cloudtrail_event |
| severity | VARCHAR(16) NOT NULL | low / medium / high / critical |
| title | VARCHAR(255) NOT NULL |
| description | TEXT | |
| evidence | JSONB | raw AWS observation (sanitized) |
| status | VARCHAR(32) NOT NULL DEFAULT 'open' | open / acknowledged / resolved / dismissed |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT now() | |
| resolved_at | TIMESTAMPTZ | |

Indexes: `cloud_security_findings_cloud_resource_id_idx`, `cloud_security_findings_severity_idx`, `cloud_security_findings_status_idx`, `cloud_security_findings_created_at_idx`.

### cloudtrail_events
Selected CloudTrail security events (raw, sanitized).

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | |
| aws_account_id | BIGINT FK → aws_accounts.id | |
| event_id | VARCHAR(255) UNIQUE NOT NULL | CloudTrail event id |
| event_name | VARCHAR(128) NOT NULL | |
| event_source | VARCHAR(128) | |
| event_time | TIMESTAMPTZ NOT NULL | |
| user_identity | JSONB | |
| source_ip | VARCHAR(64) | |
| resources | JSONB | |
| raw_event | JSONB | sanitized CloudTrail record |
| processed | BOOLEAN NOT NULL DEFAULT false | |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT now() | |

Indexes: `cloudtrail_events_aws_account_id_idx`, `cloudtrail_events_event_id_idx` (unique), `cloudtrail_events_event_time_idx`, `cloudtrail_events_processed_idx`.

### security_incidents
Unified endpoint + cloud incidents.

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | |
| incident_id | VARCHAR(64) UNIQUE NOT NULL | versioned incident id |
| title | VARCHAR(255) NOT NULL |
| severity | VARCHAR(16) NOT NULL | low / medium / high / critical |
| status | VARCHAR(32) NOT NULL DEFAULT 'open' | open / investigating / resolved / dismissed |
| source | VARCHAR(32) NOT NULL | endpoint / cloud / correlated |
| endpoint_id | BIGINT FK → endpoints.id | nullable |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT now() | |
| resolved_at | TIMESTAMPTZ | |

Indexes: `security_incidents_incident_id_idx` (unique), `security_incidents_severity_idx`, `security_incidents_status_idx`, `security_incidents_created_at_idx`, `security_incidents_endpoint_id_idx`.

### response_actions
Actions taken in response to incidents/events.

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | |
| security_incident_id | BIGINT FK → security_incidents.id | |
| file_event_id | BIGINT FK → file_events.id | nullable |
| action_type | VARCHAR(64) NOT NULL | quarantine / restore / alert / notify |
| action_by | VARCHAR(64) NOT NULL | agent / user / system |
| result | VARCHAR(32) NOT NULL | success / failed / pending |
| details | JSONB | |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT now() | |

Indexes: `response_actions_security_incident_id_idx`, `response_actions_file_event_id_idx`, `response_actions_created_at_idx`.

### audit_logs
Immutable audit trail of significant actions.

| Column | Type | Notes |
|--------|------|-------|
| id | BIGSERIAL PK | |
| user_id | BIGINT FK → users.id | nullable (system actions) |
| endpoint_id | BIGINT FK → endpoints.id | nullable |
| action | VARCHAR(128) NOT NULL | |
| entity_type | VARCHAR(64) | |
| entity_id | BIGINT | |
| details | JSONB | |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT now() | |

Indexes: `audit_logs_created_at_idx`, `audit_logs_user_id_idx`, `audit_logs_action_idx`.

## 4. Relationship summary

- `users` → `endpoints` (1:N): a user owns monitored endpoints.
- `endpoints` → `endpoint_agents` (1:N): an endpoint hosts agents over time.
- `endpoints`/`agents` → `file_events` (1:N): events are reported by agents on endpoints.
- `file_events` → `file_hashes` (1:1 via sha256), → `analysis_results` (1:1), → `quarantine_records` (0:N), → `response_actions` (0:N).
- `file_hashes` → `threat_indicators` (1:N): indicators are keyed on hashes.
- `aws_accounts` → `cloud_resources` (1:N) → `cloud_security_findings` (1:N); `cloud_resources` → `cloudtrail_events` (1:N).
- `security_incidents` links endpoint and cloud domains; `response_actions` record what was done.

## 5. Important indexes (dashboard/operational queries)

- `file_events(endpoint_id, created_at DESC)` — endpoint timeline.
- `file_events(sha256)` — hash lookup across events.
- `analysis_results(overall_risk, created_at DESC)` — risk dashboard.
- `threat_indicators(sha256, is_active)` — indicator matching on endpoints.
- `cloud_security_findings(severity, status, created_at DESC)` — cloud findings dashboard.
- `security_incidents(status, severity, created_at DESC)` — incident queue.
- `audit_logs(created_at DESC)` — audit review.

## 6. Known limitations (Phase 0)

- No migrations or seed data exist yet; to be created in the backend phase.
- Row-level security / multi-tenant isolation beyond `user_id` ownership is deferred.
- Soft-delete is not used; quarantine `status` covers lifecycle instead of deleting rows.
- No table for scheduled scans (deferred feature).