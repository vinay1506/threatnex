# THREATNEX — System Architecture

**Status:** Phase 0 (planned). Nothing is implemented yet.  
This document defines the components, their responsibilities, and their communication boundaries.

## 1. Component overview

| # | Component | Responsibility |
|---|-----------|----------------|
| 1 | Central backend / API | FastAPI service. Receives events from agents and collectors, persists data, serves the dashboard, runs analysis coordination, and exposes the quarantine/restore API. |
| 2 | Endpoint monitoring agent | Python watchdog agent installed on each endpoint. Monitors configured directories, computes SHA-256 hashes, reports file events to the backend, and applies local response actions. |
| 3 | File analysis engine | Computes file metadata, PE metadata (pefile), local hash-reputation lookup, ML classification (scikit-learn), optional VirusTotal enrichment. Produces an analysis result with a risk score. |
| 4 | ML classification component | Trains/loads a lightweight scikit-learn classifier that scores a file as suspicious or benign. Runs inside the analysis engine. |
| 5 | Threat intelligence service | Maintains the local hash-reputation database and shares malicious indicators across endpoints. Optional VirusTotal enrichment provider. |
| 6 | Endpoint response engine | Applies safe policy-driven actions on the endpoint (quarantine to isolated store, restore). Never auto-deletes user files. Records audit entries. |
| 7 | AWS cloud security collector | Boto3-based read-only collector. Inspects S3 bucket configuration, IAM permissions, and selected CloudTrail security events. Emits cloud findings. |
| 8 | Cloud risk analysis engine | Analyzes collected cloud findings and assigns risk levels (low/medium/high/critical). |
| 9 | Unified event correlation engine | Correlates endpoint events and cloud findings into unified security incidents. |
| 10 | Incident management service | Creates, updates, and tracks security incidents; assigns severity and status; links related events. |
| 11 | React dashboard | React + TypeScript frontend with charts. Displays endpoint events, cloud findings, incidents, and statistics. |
| 12 | Database and event communication | PostgreSQL (via SQLAlchemy) stores all entities. Event communication is request/response over HTTP between agents/collectors and the backend; Redis only if a concrete caching/distribution need arises. |

## 2. Communication boundaries

```
+---------------------+      HTTPS (JSON)      +-----------------------------+
|   Endpoint agent    |----------------------->|   Central backend (API)     |
|  (watchdog agent)   | file events, hashes,   |  FastAPI + SQLAlchemy       |
|  per endpoint       | response results       |  PostgreSQL                   |
+---------------------+                        +-----------------------------+
                                                  |      |      |
                                                  |      |      |
              +----------------+      +----------------+      +----------------+
              | Threat intel   |      | Analysis       |      | Cloud          |
              | service        |      | engine (ML,    |      | collector      |
              | (local rep DB) |      |  pefile, VT)   |      | (Boto3, read-  |
              +----------------+      +----------------+      | only AWS)      |
                                                             +----------------+ 
                                                                         |
                                                                      AWS API (read-only)
                                                                         |
+---------------------+                        +----------------+      +----------------+
|   React dashboard   |<---------------------->| Incident         |      | Cloud risk   |
|  (frontend)         |   API reads            | management       |      | analysis     |
+---------------------+                        +----------------+      +----------------+
```

- **Agent → backend:** HTTPS JSON POST of file events and analysis/response results. Agent authenticates via an agent token. Backend never initiates a connection to an agent (agents poll / receive commands via the API).
- **Backend → AWS:** Read-only Boto3 calls to S3, IAM, CloudTrail. Credentials live only on the backend host (environment variables), never in the frontend or logs.
- **Dashboard → backend:** HTTPS JSON reads only. The dashboard never talks to agents or AWS directly.
- **No direct central→endpoint control:** All endpoint enforcement happens via the locally installed agent, which only acts on commands it fetches through the API.

## 3. Data flow (endpoint path)

1. Watchdog agent detects a new/modified file in a watched directory.
2. Agent computes SHA-256 and sends a `file.detected` event to the backend.
3. Backend persists the event and triggers the analysis engine.
4. Analysis engine computes metadata, PE metadata, local reputation, ML score, optional VirusTotal; produces `file.analyzed`.
5. If score/reputation exceeds threshold, backend emits `malware.suspected` and creates/links an incident.
6. Response engine (on the agent, directed via API) quarantines or restores per policy; emits `file.quarantined` / `response.action.result`.
7. Threat intelligence service stores the malicious indicator and pushes it to other endpoints.
8. Dashboard displays the incident and events.

## 4. Data flow (cloud path)

1. Cloud collector calls AWS read-only APIs (S3 bucket ACLs/policy, IAM policies, CloudTrail events) on a schedule.
2. Collector emits `cloud.resource.finding`, `cloud.iam.finding`, `cloudtrail.security.event`.
3. Cloud risk analysis engine assigns risk levels.
4. Unified correlation engine links related cloud/endpoint events into incidents.
5. Dashboard displays cloud findings and incidents.

## 5. Trust boundaries

- **Endpoint ↔ backend:** Untrusted network. All agent input validated; agent tokens required; events signed/validated where feasible.
- **Backend ↔ AWS:** Credentials stored only on backend host; read-only IAM policy; keys never logged or sent to frontend.
- **Frontend ↔ backend:** Browser-originated; treated as untrusted; all authorization enforced server-side.

## 6. Technologies per component (summary)

- Central backend: Python, FastAPI, Pydantic, SQLAlchemy, PostgreSQL.
- Endpoint agent: Python, watchdog, hashlib (SHA-256).
- Analysis engine: pefile, scikit-learn, local SQLite/PostgreSQL reputation table, optional `requests` to VirusTotal.
- Cloud collector: boto3.
- Dashboard: React, TypeScript, component library, charting library.
- Infrastructure: Docker Compose (backend + PostgreSQL); Redis only if a concrete need arises.

## 7. Known limitations (Phase 0)

- No implementation exists yet; this is a design document.
- Real-time event distribution (WebSocket/pub-sub) is not in MVP; HTTP polling/request-response is used.
- Redis is intentionally absent until a concrete caching/distribution requirement appears.
- VirusTotal enrichment is optional and behind a feature flag; not part of MVP.