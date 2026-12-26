# THREATNEX — Project Requirements

**Status:** Phase 0 (planned). Nothing is implemented yet.  
This document separates what is planned from what is implemented. All items below are **planned** unless explicitly marked **implemented**.

## 1. Functional requirements

### FR-1 Endpoint file detection
The endpoint agent shall monitor configured directories and detect newly created or modified files in near real time using filesystem events.

- **Status:** Planned.
- **Owner:** Endpoint agent component.

### FR-2 File analysis
Each detected file shall be analyzed for: SHA-256 hash, file metadata (size, type, timestamps), PE metadata (for Windows executables via pefile), local hash-reputation lookup, ML classification score, and optional VirusTotal enrichment.

- **Status:** Planned.
- **Owner:** File analysis engine.

### FR-3 Malware suspicion and alerting
Files with a ML score, reputation hit, or VirusTotal enrichment above policy thresholds shall be flagged as potentially malicious and generate a security event.

- **Status:** Planned.
- **Owner:** File analysis engine / incident management.

### FR-4 Safe endpoint response
Policy-driven response actions (e.g., quarantine to an isolated store, restore from quarantine) shall be applied to flagged files. No automatic deletion of user files.

- **Status:** Planned.
- **Owner:** Endpoint response engine.

### FR-5 Indicator sharing
Malicious file indicators (hashes, metadata) shall be shared across monitored endpoints so other agents can recognize and act on the same threat.

- **Status:** Planned.
- **Owner:** Central backend / threat intelligence service.

### FR-6 AWS cloud security monitoring
The platform shall inspect selected AWS resources using read-only Boto3 calls: S3 bucket exposure, IAM permission risk, and selected CloudTrail security events.

- **Status:** Planned.
- **Owner:** AWS cloud security collector.

### FR-7 Cloud risk analysis
Collected cloud findings shall be analyzed and assigned risk levels (low/medium/high/critical).

- **Status:** Planned.
- **Owner:** Cloud risk analysis engine.

### FR-8 Unified incident correlation
Endpoint and cloud security incidents shall be correlated into unified security incidents for centralized handling.

- **Status:** Planned.
- **Owner:** Unified event correlation engine.

### FR-9 Centralized dashboard
A React/TypeScript dashboard shall present endpoint events, cloud findings, incidents, and security statistics with charts.

- **Status:** Planned.
- **Owner:** React dashboard.

### FR-10 Audit logging
All significant actions (detections, responses, quarantine/restore, configuration changes) shall be recorded in an audit log.

- **Status:** Planned.
- **Owner:** All components, persisted by backend.

### Implemented functional requirements

None (Phase 0 is documentation only).

---

## 2. Non-functional requirements

| ID | Requirement | Target |
|----|-------------|--------|
| NFR-1 | Performance | Endpoint file detection within seconds of creation; API p95 < 200 ms for dashboard reads |
| NFR-2 | Reliability | Agent reconnects and backfills after temporary central-server outage |
| NFR-3 | Resource usage | Lightweight local architecture; suitable for limited-RAM development hardware; Redis only when a concrete need exists |
| NFR-4 | Maintainability | Meaningful module separation; no monolithic file; documented commands to run and verify |
| NFR-5 | Observability | Structured logging and error handling in all components |
| NFR-6 | Security | Secrets in environment variables only; AWS read-only initially; no AWS keys in logs/frontend |
| NFR-7 | Portability | Windows-first endpoint agent with macOS development compatibility where practical |

### Implemented non-functional requirements

None.

---

## 3. Security requirements

| ID | Requirement |
|----|-------------|
| SEC-1 | Never execute unknown or suspicious downloaded files. |
| SEC-2 | Never run malware samples on the host machine. |
| SEC-3 | Never disable operating system security controls. |
| SEC-4 | Quarantine must use safe file handling, access controls, and audit records. |
| SEC-5 | Quarantine and restoration tested using harmless test files only. |
| SEC-6 | Never automatically delete user files. |
| SEC-7 | Do not execute shell commands derived from untrusted filenames or event data. |
| SEC-8 | AWS integration must use read-only permissions in the initial implementation. |
| SEC-9 | Never expose AWS access keys in logs or frontend code. |
| SEC-10 | Destructive cloud remediation must not be implemented in the initial project. |
| SEC-11 | Secrets, credentials, and tokens kept out of source code; use environment variables + `.env.example`. |
| SEC-12 | Input validation on all API and agent inputs. |

### Implemented security requirements

None.

---

## 4. Research requirements

| ID | Requirement | Notes |
|----|-------------|-------|
| RES-1 | Evaluate scikit-learn models for file classification accuracy vs. resource cost | Keep lightweight for limited-RAM hardware |
| RES-2 | Evaluate pefile PE metadata features useful for ML classification | Windows PE focus |
| RES-3 | Evaluate VirusTotal API integration as optional enrichment | Optional, not required for MVP |
| RES-4 | Evaluate Boto3 read-only S3/IAM/CloudTrail data available without elevated perms | Read-only scope |

### Implemented research requirements

None.

---

## 5. MVP requirements

The MVP delivers the minimum end-to-end path: detect a new file on an endpoint → analyze it → flag if malicious → quarantine option → show in dashboard. Cloud monitoring is read-only observation in MVP.

**MVP scope:**
1. Central FastAPI backend + PostgreSQL.
2. Endpoint agent (watchdog) + local SHA-256 + local hash reputation.
3. File analysis (metadata + pefile + ML score).
4. Quarantine/restore (safe, tested with harmless files).
5. Dashboard showing endpoint events and incidents.
6. AWS read-only collector + cloud risk findings (observation only).

**MVP out of scope:** VirusTotal enrichment (optional), destructive remediation, automatic deletion, multi-tenant organization support, Redis unless required.

### Implemented MVP requirements

None.

---

## 6. Deferred features

- VirusTotal integration (optional enrichment — behind feature flag).
- Automated cloud remediation (never in initial project).
- Scheduled endpoint scans (real-time watchdog only in MVP).
- Multi-organization / multi-user RBAC beyond basic auth.
- Redis caching or event distribution (only if a concrete need arises).
- Mobile agent platforms beyond Windows/macOS.
- File integrity monitoring of system directories beyond configured watch paths.

---

## How requirements are used

Each future phase references the requirements it satisfies. Before a phase is marked complete, its acceptance criteria (see `docs/PHASE_ACCEPTANCE_CRITERIA.md`) must be met and its tests must pass. Verification is mandatory — code generation alone is never sufficient to claim a requirement is met.