# THREATNEX — Threat Model

**Status:** Phase 0 (planned). Nothing is implemented yet.  
This threat model identifies assets, trust boundaries, attackers, attack surfaces, risks, failure scenarios, abuse cases, and mitigations. It is a living document to be reviewed before each implementation phase.

## 1. Assets

| Asset | Why it matters |
|-------|----------------|
| Endpoint file data (user files being monitored) | Must not be read, modified, or deleted by unauthorized actors. |
| Quarantine store (isolated flagged files) | Must remain isolated; restore must go only to intended location. |
| Analysis results & ML scores | Drive response decisions; tampering could hide malware or flag benign files. |
| Threat indicators (hash reputation DB) | Shared across endpoints; poisoning would cause false positives/negatives. |
| Agent tokens & credentials | Used for agent→backend authentication; theft enables forged events/commands. |
| AWS access keys (read-only) | Used for S3/IAM/CloudTrail inspection; must never leak to frontend or logs. |
| Dashboard data & incidents | Security decisions rely on this; integrity and confidentiality required. |
| Audit logs | Must be immutable enough to support investigation. |
| Host OS integrity | Security controls must not be disabled by the platform or malware. |

## 2. Trust boundaries

| Boundary | Direction | Trust assumption |
|----------|-----------|------------------|
| Endpoint agent ↔ backend (HTTPS) | bidirectional | Network untrusted; agent tokens authenticate agent; all agent input validated server-side. |
| Backend ↔ AWS API (read-only) | outbound | Credentials stored only on backend host; least-privilege read-only IAM policy; keys never logged or sent to frontend. |
| Dashboard ↔ backend (HTTPS) | inbound | Browser origin treated as untrusted; all authorization enforced server-side. |
| Endpoint agent ↔ local OS / filesystem | local | Agent runs with user-level privileges where possible; never disables OS security controls. |
| Analysis engine ↔ local reputation DB / optional VirusTotal | outbound | External enrichment treated as untrusted input; validated before use. |

## 3. Potential attackers

| Attacker | Motivation | Capability |
|----------|------------|------------|
| Malware on an endpoint | Persist, evade detection, spread | Executes on host; can tamper with local files and agent state. |
| Compromised endpoint agent | Forge events, suppress detections, trigger unauthorized quarantine | Holds agent token; can call backend API. |
| Network attacker | Intercept or inject traffic | Can read/modify unencrypted traffic; mitigated by TLS. |
| Insider / dashboard user | Escalate privileges, view or alter incidents, delete data | Legitimate backend credentials. |
| AWS credential thief | Read cloud config (initial scope is read-only) | Uses leaked access keys; limited to read-only IAM policy. |
| Malicious file author | Evade ML/hash detection | Crafts files to score benign or collide hashes. |

## 4. Attack surfaces

- Agent→backend HTTP API (event ingestion, command polling).
- Backend REST API used by dashboard (incidents, quarantine, config).
- Local filesystem watched by watchdog (new/malicious files placed in watched dirs).
- Quarantine restore path (restoring to wrong/arbitrary location).
- ML model input (adversarial files designed to score benign).
- Local hash reputation DB (poisoning via false reports).
- AWS credentials on backend host (if exfiltrated, read-only cloud access).
- Audit log (tampering to hide actions).

## 5. Security risks and mitigations

| # | Risk | Likelihood | Impact | Mitigation |
|---|------|------------|--------|------------|
| R-1 | Compromised endpoint agent forges `file.detected` or suppression events | Medium | High | Agent tokens; validate all fields server-side; rate-limit per agent; correlate events; anomaly detection on unusual volumes. |
| R-2 | Unauthorized quarantine command issued to an agent | Medium | High | Authorize only trusted principals; require user/system action context; audit every quarantine/restore; restore only to original path. |
| R-3 | Malicious file executed during analysis or handling | Low | Critical | Never execute files; analyze metadata/hash/PE only; run analysis in a non-privileged context; test quarantine/restore with harmless files only. |
| R-4 | Stolen AWS credentials used beyond read-only scope | Medium | High | Least-privilege read-only IAM policy; credentials in environment variables only; never log or frontend-expose keys; rotate credentials. |
| R-5 | Forged/tampered events between agent and backend | Medium | Medium | TLS for all traffic; validate schema with Pydantic; reject malformed events; audit rejections. |
| R-6 | Threat indicator poisoning (false malicious hash) | Low | High | Multiple evidence sources required before marking malicious; manual review option; indicators can be deactivated. |
| R-7 | Adversarial ML evasion (file scored benign) | Medium | Medium | Combine ML score with hash reputation and PE metadata; don't rely on ML alone; retrain periodically. |
| R-8 | Shell injection via untrusted filename/event data | Low | Critical | Never pass filenames/event data to a shell; use safe APIs (e.g., shutil, os.rename with validated paths); validate path length/characters. |
| R-9 | Automatic deletion of user files | Low | Critical | Explicit policy: never auto-delete; quarantine only; restore tested with harmless files. |
| R-10 | Disabling OS security controls by agent/malware | Low | Critical | Agent never attempts to disable OS controls; platform documents this as a hard requirement. |
| R-11 | Compromised agent forges analysis indicators/score to inflate or suppress risk | Medium | High | Backend is authoritative: agent-supplied indicators and score are advisory only; backend recomputes rules from validated features (`SEC-12`) and persists its own result; agent score is never trusted or persisted as-is. |
| R-12 | File contents exfiltrated or executed under cover of analysis | Low | Critical | Agent sends structured features only (type, size, entropy, path, extension) — never file contents; files are never executed or uploaded (SEC-1, SEC-2); backend validates all submission inputs and rejects traversal/control characters. |

## 6. Failure scenarios

| Scenario | Effect | Handling |
|----------|--------|----------|
| Backend unreachable | Agent cannot report events or receive commands | Agent caches events locally and backfills on reconnect; continues local monitoring; status set to offline. |
| Agent crash/restart | Monitoring gap | Watchdog restarts; on startup, agent re-emits `endpoint.status.v1` and re-scans recently modified files where practical. |
| Corrupted/malformed event ingested | Bad data in DB | Pydantic validation rejects before persistence; rejection audited. |
| Quarantine disk full | Cannot quarantine new files | Response returns failure; alert raised; no silent data loss. |
| AWS read-only call throttled/failed | Cloud findings delayed | Collector retries with backoff; findings marked pending; dashboard shows last-known state. |
| ML model unavailable | Analysis falls back | Reputation + metadata still used; overall_risk computed from available signals; model absence logged. |

## 7. Abuse cases

| Abuse case | Description | Prevention |
|------------|-------------|------------|
| AC-1 | Attacker compromises agent and floods backend with fake `file.detected` events | Per-agent rate limiting; schema validation; volume anomaly detection; token revocation. |
| AC-2 | Attacker sends `file.quarantined.v1` for a benign file to cause denial of service | Quarantine only on verified `malware.suspected` or explicit authorized action; audit every quarantine. |
| AC-3 | Attacker restores a quarantined malicious file to a sensitive path | Restore only to recorded `original_path`; validate path is within allowed user directories; require user/system authorization. |
| AC-4 | Attacker with AWS read-only keys enumerates cloud config for further attack | Keys are read-only and backend-only; rotate on suspicion; minimize account surface in scope. |
| AC-5 | Insider alters audit logs to hide quarantine/deletion | Append-only audit design; store action + actor + timestamp; restrict delete on audit_logs. |
| AC-6 | Compromised agent floods or forges analysis submissions to skew endpoint risk | Per-agent rate limiting; schema validation on `/api/v1/analysis/submit`; one analysis per `file_event_id` (idempotency); backend-authoritative scoring ignores agent-supplied scores. |

## 8. Security requirements addressed

The following mandatory security requirements from `docs/PROJECT_REQUIREMENTS.md` map directly to this threat model:

- SEC-1: never execute unknown/suspicious downloaded files (R-3, R-8).
- SEC-2: never run malware samples on the host (R-3).
- SEC-3: never disable OS security controls (R-10).
- SEC-4: quarantine uses safe file handling, access controls, audit records (R-2, R-3, AC-2, AC-3).
- SEC-5: quarantine/restore tested with harmless test files only (R-3).
- SEC-6: never auto-delete user files (R-9).
- SEC-7: no shell commands from untrusted filenames/event data (R-8).
- SEC-8: AWS read-only permissions initially (R-4, AC-4).
- SEC-9: never expose AWS access keys in logs or frontend (R-4, AC-4).
- SEC-10: no destructive cloud remediation in initial project (R-4).
- SEC-11: secrets in environment variables + `.env.example` (R-4).
- SEC-12: input validation on all API/agent inputs (R-1, R-5, R-5).

## 9. Review cadence

Revisit this threat model before Phase 1 begins and again before any phase that introduces: VirusTotal enrichment, scheduled scans, additional AWS services, authentication/RBAC changes, or a message bus (Redis).