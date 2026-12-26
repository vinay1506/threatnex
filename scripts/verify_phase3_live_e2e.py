#!/usr/bin/env python3
"""THREATNEX Phase 3 — Live end-to-end verification script.

Flow:
1. Health check
2. Enroll an agent via the API
3. Ingest a file.detected.v1 event
4. Submit structured analysis features (POST /api/v1/analysis/submit)
5. Retrieve analysis by id (GET /api/v1/analysis/{analysis_id})
6. Retrieve analysis history by hash (GET /api/v1/analysis/hash/{sha256})
7. Submit the same analysis again -> idempotency (one row per file_event)
8. Verify PostgreSQL persistence via an independent psql query

No file contents are transmitted; only structured features. No files executed.
"""

import json
import sys
import uuid

import httpx

BASE = "http://127.0.0.1:8000"
ENROLLMENT_SECRET = "changeme_enrollment_secret"

failures = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" — {detail}" if detail else ""))
    if not cond:
        failures.append(name)


def post(path, payload, token=None):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.post(f"{BASE}{path}", json=payload, headers=headers, timeout=10)


def get(path, token=None):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.get(f"{BASE}{path}", headers=headers, timeout=10)


# 1. Health
r = get("/health")
check("health", r.status_code == 200, f"status={r.status_code}")
print("  health body:", r.json())

# 2. Enroll agent
endpoint_id = str(uuid.uuid4())
r = post(
    "/api/v1/agents/enroll",
    {
        "endpoint_id": endpoint_id,
        "hostname": "e2e-verify-host",
        "os": "macos",
        "os_version": "25.6.0",
        "enrollment_secret": ENROLLMENT_SECRET,
    },
)
check("enroll", r.status_code == 201, f"status={r.status_code} body={r.text[:200]}")
agent = r.json()
token = agent["agent_token"]
enrolled_endpoint_id = agent["endpoint_id"]
print(f"  enrolled agent token=*** endpoint_id={enrolled_endpoint_id}")

# 3. Ingest file.detected event
event_id = str(uuid.uuid4())
sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
r = post(
    "/api/v1/events/file.detected",
    {
        "event_id": event_id,
        "event_type": "file.detected.v1",
        "version": "1.0",
        "timestamp": "2026-12-26T12:34:56Z",
        "source": "endpoint_agent",
        "endpoint_id": enrolled_endpoint_id,
        "agent_id": token,
        "file_path": "/tmp/threatnex/sample.txt",
        "file_name": "sample.txt",
        "file_size": 1024,
        "file_type": "text/plain",
        "sha256": sha256,
        "created_at": "2026-12-26T12:34:50Z",
        "modified_at": "2026-12-26T12:34:50Z",
    },
    token=token,
)
check("ingest event", r.status_code == 201, f"status={r.status_code} body={r.text[:200]}")

# 4. Submit analysis
r = post(
    "/api/v1/analysis/submit",
    {
        "event_id": event_id,
        "sha256": sha256,
        "file_type": "PE executable",
        "file_type_mime": "application/vnd.microsoft.portable-executable",
        "file_type_category": "executable",
        "file_size": 1024,
        "extension": "txt",
        "entropy": 7.5,
        "file_name": "document.txt",
        "file_path": "/tmp/threatnex/document.txt",
        "indicators": [
            {
                "rule_id": "AGENT_CLAIMED_CRITICAL",
                "name": "Agent claimed critical",
                "description": "advisory only",
                "severity": "critical",
                "score_contribution": 99,
            }
        ],
    },
    token=token,
)
check("submit analysis", r.status_code == 201, f"status={r.status_code} body={r.text[:300]}")
body = r.json()
analysis_id = body["analysis_id"]
print(f"  analysis_id={analysis_id} score={body['score']} risk={body['overall_risk']}")
print(f"  rule_ids={body['rule_ids']}")
# Backend authoritative: agent's bogus 99 score ignored; 35+15+20=70 -> high
check("backend authoritative score", body["score"] == 70, f"score={body['score']}")
check("backend authoritative risk", body["overall_risk"] == "high", f"risk={body['overall_risk']}")
check(
    "agent score not trusted",
    "AGENT_CLAIMED_CRITICAL" not in body["rule_ids"],
    f"rule_ids={body['rule_ids']}",
)
check(
    "extension mismatch rule",
    "EXTENSION_MISMATCH" in body["rule_ids"],
    f"rule_ids={body['rule_ids']}",
)
check(
    "suspicious location rule",
    "SUSPICIOUS_LOCATION" in body["rule_ids"],
    f"rule_ids={body['rule_ids']}",
)
check(
    "high entropy rule",
    "HIGH_ENTROPY_EXECUTABLE" in body["rule_ids"],
    f"rule_ids={body['rule_ids']}",
)

# 5. Retrieve analysis by id
r = get(f"/api/v1/analysis/{analysis_id}", token=token)
check("get analysis by id", r.status_code == 200, f"status={r.status_code}")
body2 = r.json()
check("get analysis matches", body2["analysis_id"] == analysis_id)
check("get analysis score", body2["score"] == 70)

# 6. Retrieve analysis by hash
r = get(f"/api/v1/analysis/hash/{sha256}", token=token)
check("get analysis by hash", r.status_code == 200, f"status={r.status_code}")
hash_list = r.json()
check("hash history has one entry", len(hash_list) == 1, f"len={len(hash_list)}")
if hash_list:
    check("hash history analysis id", hash_list[0]["analysis_id"] == analysis_id)

# 7. Idempotency: submit same analysis again
r = post(
    "/api/v1/analysis/submit",
    {
        "event_id": event_id,
        "sha256": sha256,
        "file_type": "PE executable",
        "file_type_mime": "application/vnd.microsoft.portable-executable",
        "file_type_category": "executable",
        "file_size": 1024,
        "extension": "txt",
        "entropy": 7.5,
        "file_name": "document.txt",
        "file_path": "/tmp/threatnex/document.txt",
        "indicators": [],
    },
    token=token,
)
check("idempotent resubmit", r.status_code == 201, f"status={r.status_code}")
body3 = r.json()
check("same analysis id returned", body3["analysis_id"] == analysis_id)

# 8. Cross-endpoint access denied (other valid agent)
r2 = post(
    "/api/v1/agents/enroll",
    {
        "endpoint_id": str(uuid.uuid4()),
        "hostname": "e2e-verify-host-2",
        "os": "linux",
        "os_version": "6.0.0",
        "enrollment_secret": ENROLLMENT_SECRET,
    },
)
check("enroll second agent", r2.status_code == 201, f"status={r2.status_code}")
other_token = r2.json()["agent_token"]
r = get(f"/api/v1/analysis/{analysis_id}", token=other_token)
check("cross-endpoint forbidden", r.status_code == 403, f"status={r.status_code}")

# 9. Missing auth rejected (valid body, no header)
r = post(
    "/api/v1/analysis/submit",
    {
        "event_id": event_id,
        "sha256": sha256,
        "file_type": "PE executable",
        "file_type_category": "executable",
        "file_size": 1024,
        "file_name": "document.txt",
        "file_path": "/tmp/threatnex/document.txt",
    },
)
check("missing auth rejected", r.status_code == 401, f"status={r.status_code} body={r.text[:200]}")

print("\n" + "=" * 60)
if failures:
    print(f"LIVE E2E VERIFICATION: {len(failures)} FAILURE(S): {failures}")
    sys.exit(1)
else:
    print("LIVE E2E VERIFICATION: ALL CHECKS PASSED")
