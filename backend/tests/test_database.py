"""THREATNEX — database model and migration tests.

Verifies:
- Database connectivity.
- All SQLAlchemy models import without error.
- Migration metadata includes all 15 documented tables.
- Tables exist in the live test database.
- Alembic migration can be applied successfully (via subprocess).
"""

import subprocess
import sys

import pytest
from sqlalchemy import inspect, text

from app.database import engine
from app.models.base import Base
from app.models import (
    AnalysisResult,
    AuditLog,
    AwsAccount,
    CloudResource,
    CloudSecurityFinding,
    CloudTrailEvent,
    Endpoint,
    EndpointAgent,
    FileEvent,
    FileHash,
    QuarantineRecord,
    ResponseAction,
    SecurityIncident,
    ThreatIndicator,
    User,
)

# The documented schema contains 15 tables (see docs/DATABASE_DESIGN.md).
EXPECTED_TABLES = {
    "users",
    "endpoints",
    "endpoint_agents",
    "file_events",
    "file_hashes",
    "analysis_results",
    "threat_indicators",
    "quarantine_records",
    "aws_accounts",
    "cloud_resources",
    "cloud_security_findings",
    "cloudtrail_events",
    "security_incidents",
    "response_actions",
    "audit_logs",
}


def test_database_connectivity():
    """The application can open a connection and run a trivial query."""
    with engine.connect() as connection:
        result = connection.execute(text("SELECT 1"))
        assert result.scalar() == 1


def test_models_importable():
    """All documented models can be imported (no circular imports)."""
    assert User is not None
    assert Endpoint is not None
    assert EndpointAgent is not None
    assert FileEvent is not None
    assert FileHash is not None
    assert AnalysisResult is not None
    assert ThreatIndicator is not None
    assert QuarantineRecord is not None
    assert AwsAccount is not None
    assert CloudResource is not None
    assert CloudSecurityFinding is not None
    assert CloudTrailEvent is not None
    assert SecurityIncident is not None
    assert ResponseAction is not None
    assert AuditLog is not None


def test_migration_metadata_includes_all_tables():
    """SQLAlchemy metadata (used by Alembic autogeneration) covers all tables."""
    table_names = set(Base.metadata.tables.keys())
    missing = EXPECTED_TABLES - table_names
    assert not missing, f"Missing tables in metadata: {sorted(missing)}"
    assert len(table_names) == len(EXPECTED_TABLES)


def test_tables_exist_in_test_database(db_session):
    """All expected tables exist in the live test database."""
    inspector = inspect(db_session.get_bind())
    actual = set(inspector.get_table_names())
    missing = EXPECTED_TABLES - actual
    assert not missing, f"Missing tables in database: {sorted(missing)}"


def test_alembic_migration_applies_successfully():
    """Alembic `upgrade head` applies cleanly against the configured database."""
    backend_dir = "/Users/vinay/projects/threatnex/backend"
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=backend_dir,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, (
        f"Alembic upgrade failed:\nstdout: {result.stdout}\nstderr: {result.stderr}"
    )
