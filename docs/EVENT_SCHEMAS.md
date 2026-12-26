# THREATNEX — Event Schemas

**Status:** Phase 0 (planned). Nothing is implemented yet.  
Versioned event structures with unique event IDs. All events are JSON. Each event carries a top-level envelope plus a type-specific payload.

## 1. Common event envelope

| Field | Type | Description |
|-------|------|-------------|
| event_id | string (UUID) | Unique event ID, generated at emit time |
| event_type | string | One of the schema types below (e.g. `file.detected.v1`) |
| version | string | Schema version (e.g. `1.0`) |
| timestamp | string (ISO-8601 UTC) | Event emission time |
| source | string | Emitting component (`endpoint_agent`, `analysis_engine`, `cloud_collector`, `backend`, `dashboard`) |
| endpoint_id | string | Optional; endpoint that originated the event |
| correlation_id | string | Optional; links related events into an incident |

### Example envelope

```json
{
  "event_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "event_type": "file.detected.v1",
  "version": "1.0",
  "timestamp": "2026-12-26T12:34:56Z",
  "source": "endpoint_agent",
  "endpoint_id": "ep-42",
  "correlation_id": "inc-7"
}
```

## 2. Event schemas

### 2.1 New file detected — `file.detected.v1`

Emitted by the endpoint agent when watchdog observes a new or modified file in a watched directory.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| event_id | string | yes | unique event ID |
| event_type | string | yes | `file.detected.v1` |
| version | string | yes | `1.0` |
| timestamp | string | yes | ISO-8601 UTC |
| source | string | yes | `endpoint_agent` |
| endpoint_id | string | yes | |
| agent_id | string | yes | |
| file_path | string | yes | validated; never executed |
| file_name | string | yes | |
| file_size | integer | no | bytes |
| file_type | string | no | mime / extension |
| sha256 | string | yes | SHA-256 of file contents |
| created_at | string | no | file creation time (metadata) |
| modified_at | string | no | file modification time (metadata) |
| correlation_id | string | no | |

**Example**

```json
{
  "event_id": "f1e2d3c4-b5a6-7788-9900-aabbccddeeff",
  "event_type": "file.detected.v1",
  "version": "1.0",
  "timestamp": "2026-12-26T12:34:56Z",
  "source": "endpoint_agent",
  "endpoint_id": "ep-42",
  "agent_id": "ag-7",
  "file_path": "C:\\Users\\user\\Downloads\\setup.exe",
  "file_name": "setup.exe",
  "file_size": 1048576,
  "file_type": "application/vnd.microsoft.portable-executable",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb924...",
  "created_at": "2026-12-26T12:34:50Z",
  "modified_at": "2026-12-26T12:34:50Z"
}
```

### 2.2 File analysis completed — `file.analyzed.v1`

Emitted by the analysis engine after metadata, PE, ML, and reputation checks.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| event_id | string | yes | |
| event_type | string | yes | `file.analyzed.v1` |
| version | string | yes | `1.0` |
| timestamp | string | yes | |
| source | string | yes | `analysis_engine` |
| endpoint_id | string | yes | |
| file_event_id | string | yes | references `file.detected.v1` |
| sha256 | string | yes | |
| file_type | string | no | |
| pe_metadata | object | no | PE headers/sections (PE files only) |
| ml_score | number | yes | 0.0–1.0 |
| ml_model_version | string | no | |
| reputation | string | yes | unknown / clean / suspicious / malicious |
| virustotal_enabled | boolean | no | default false |
| virustotal_result | object | no | optional enrichment |
| overall_risk | string | yes | low / medium / high / critical |
| correlation_id | string | no | |

> **Implementation status (Phase 3):** `file.analyzed.v1` event emission is not
> implemented in Phase 3 (no `analysis_engine`, ML classifier, or VirusTotal
> client exist yet — those are deferred to later phases). Phase 3 instead
> implements structured analysis-feature submission over HTTP:
> `POST /api/v1/analysis/submit` (Bearer agent token). The agent sends only
> structured features (file type, category, size, entropy, extension, path,
> name, advisory indicators) — never file contents. The backend performs
> authoritative rule evaluation (`backend/app/services/detector.py`), recomputes
> the score and classification itself (never trusting the agent's score),
> validates event ownership and SHA-256 against the persisted `file_events`
> row, enforces idempotency (one analysis per file event), and persists the
> result to `analysis_results` with an explicit `db.commit()`. Results are
> retrieved via `GET /api/v1/analysis/{analysis_id}` and
> `GET /api/v1/analysis/hash/{sha256}`.

### 2.3 Malware suspected — `malware.suspected.v1`

Emitted by the backend when analysis_result risk or reputation crosses the policy threshold.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| event_id | string | yes | |
| event_type | string | yes | `malware.suspected.v1` |
| version | string | yes | `1.0` |
| timestamp | string | yes | |
| source | string | yes | `backend` |
| endpoint_id | string | yes | |
| file_event_id | string | yes | |
| sha256 | string | yes | |
| overall_risk | string | yes | |
| reputation | string | yes | |
| ml_score | number | no | |
| recommended_action | string | yes | quarantine / alert / notify |
| correlation_id | string | no | |

### 2.4 File quarantined — `file.quarantined.v1`

Emitted by the endpoint response engine when a file is moved to the isolated quarantine store.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| event_id | string | yes | |
| event_type | string | yes | `file.quarantined.v1` |
| version | string | yes | `1.0` |
| timestamp | string | yes | |
| source | string | yes | `endpoint_agent` |
| endpoint_id | string | yes | |
| agent_id | string | yes | |
| file_event_id | string | yes | |
| sha256 | string | yes | |
| original_path | string | yes | |
| quarantine_path | string | yes | isolated store path |
| action_by | string | yes | agent / user / system |
| correlation_id | string | no | |

### 2.5 File restored — `file.restored.v1`

Emitted when a quarantined file is restored to its original location (tested with harmless files only).

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| event_id | string | yes | |
| event_type | string | yes | `file.restored.v1` |
| version | string | yes | `1.0` |
| timestamp | string | yes | |
| source | string | yes | `endpoint_agent` |
| endpoint_id | string | yes | |
| agent_id | string | yes | |
| file_event_id | string | yes | |
| sha256 | string | yes | |
| quarantine_path | string | yes | |
| restored_to | string | yes | |
| action_by | string | yes | user / system |
| correlation_id | string | no | |

### 2.6 Endpoint agent status — `endpoint.status.v1`

Emitted by the agent on startup, heartbeat, and status changes.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| event_id | string | yes | |
| event_type | string | yes | `endpoint.status.v1` |
| version | string | yes | `1.0` |
| timestamp | string | yes | |
| source | string | yes | `endpoint_agent` |
| endpoint_id | string | yes | |
| agent_id | string | yes | |
| status | string | yes | online / offline / unknown |
| os | string | yes | |
| os_version | string | no | |
| agent_version | string | no | |
| watched_directories | array[string] | no | |
| correlation_id | string | no | |

### 2.7 AWS resource configuration finding — `cloud.resource.finding.v1`

Emitted by the AWS cloud security collector (read-only) for misconfigured resources.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| event_id | string | yes | |
| event_type | string | yes | `cloud.resource.finding.v1` |
| version | string | yes | `1.0` |
| timestamp | string | yes | |
| source | string | yes | `cloud_collector` |
| aws_account_id | string | yes | |
| region | string | no | |
| resource_type | string | yes | s3_bucket / iam_user / iam_role / iam_policy |
| resource_id | string | yes | bucket name / ARN / id |
| finding_type | string | yes | e.g. s3_exposed_bucket |
| severity | string | yes | low / medium / high / critical |
| title | string | yes | |
| description | string | no | |
| evidence | object | no | sanitized AWS observation (no secrets) |
| correlation_id | string | no | |

### 2.8 IAM permission finding — `cloud.iam.finding.v1`

Emitted by the cloud collector for risky IAM permissions (read-only inspection).

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| event_id | string | yes | |
| event_type | string | yes | `cloud.iam.finding.v1` |
| version | string | yes | `1.0` |
| timestamp | string | yes | |
| source | string | yes | `cloud_collector` |
| aws_account_id | string | yes | |
| resource_type | string | yes | iam_user / iam_role / iam_policy |
| resource_id | string | yes | |
| finding_type | string | yes | e.g. iam_risky_policy / wildcard_action |
| severity | string | yes | low / medium / high / critical |
| title | string | yes | |
| description | string | no | |
| evidence | object | no | sanitized policy observation |
| correlation_id | string | no | |

### 2.9 CloudTrail security event — `cloudtrail.security.event.v1`

Emitted by the cloud collector for selected CloudTrail events.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| event_id | string | yes | |
| event_type | string | yes | `cloudtrail.security.event.v1` |
| version | string | yes | `1.0` |
| timestamp | string | yes | |
| source | string | yes | `cloud_collector` |
| aws_account_id | string | yes | |
| event_name | string | yes | |
| event_source | string | no | |
| event_time | string | yes | original CloudTrail event time |
| user_identity | object | no | |
| source_ip | string | no | |
| resources | array | no | |
| raw_event | object | no | sanitized CloudTrail record |
| correlation_id | string | no | |

### 2.10 Unified security incident — `security.incident.v1`

Emitted by the unified correlation engine when endpoint and/or cloud events are correlated into an incident.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| event_id | string | yes | |
| event_type | string | yes | `security.incident.v1` |
| version | string | yes | `1.0` |
| timestamp | string | yes | |
| source | string | yes | `backend` |
| incident_id | string | yes | versioned incident ID |
| title | string | yes | |
| severity | string | yes | low / medium / high / critical |
| status | string | yes | open / investigating / resolved / dismissed |
| source_domain | string | yes | endpoint / cloud / correlated |
| endpoint_id | string | no | |
| related_event_ids | array[string] | no | |
| correlation_id | string | no | |

### 2.11 Response action result — `response.action.result.v1`

Emitted when a response action (quarantine/restore/alert/notify) completes.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| event_id | string | yes | |
| event_type | string | yes | `response.action.result.v1` |
| version | string | yes | `1.0` |
| timestamp | string | yes | |
| source | string | yes | `endpoint_agent` or `backend` |
| incident_id | string | no | |
| file_event_id | string | no | |
| action_type | string | yes | quarantine / restore / alert / notify |
| action_by | string | yes | agent / user / system |
| result | string | yes | success / failed / pending |
| details | object | no | |
| correlation_id | string | no | |

## 3. Versioning and uniqueness

- Every event has a unique `event_id` (UUID v4) generated at emit time — never reused.
- Schema versions are declared in the `version` field and reflected in the event_type suffix (`.v1`, `.v2`, …). Breaking changes increment the major version; non-breaking additions increment the minor.
- Consumers must ignore unknown fields to tolerate forward-compatible versions.
- `correlation_id` links related events (e.g., detect → analyze → suspect → quarantine) into a single incident.

## 4. Schema validation

- All inbound events at the backend must be validated with Pydantic models before persistence.
- Malformed events are rejected with a structured error and recorded in the audit log (never silently dropped).
- File paths and names are treated as untrusted: validated for length and illegal characters, never passed to a shell.

## 5. Known limitations (Phase 0)

- No Pydantic models or producer/consumer code exists yet; schemas are a design contract.
- Event transport is HTTP request/response in MVP; no durable message bus (Redis/Kafka) until a concrete need arises.
- Event signing/tamper-evidence is deferred beyond MVP (addressed in the threat model).