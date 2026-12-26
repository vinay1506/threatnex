"""THREATNEX — Pytest configuration and fixtures.

Provides:
- A SQLAlchemy engine/session bound to a test database.
- A FastAPI TestClient with the `get_db` dependency overridden to use the test
  session (no real credentials are ever used in tests).
- Creation/drop of all SQLAlchemy metadata tables for each test session.

Tests run against an isolated test database, never production data.
"""

import os
from typing import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.main import app
from app.database import get_db
from app.models.base import Base

TEST_DATABASE_URL = os.getenv(
    "THREATNEX_TEST_DATABASE_URL",
    "postgresql+psycopg2://threatnex:changeme_in_production@127.0.0.1:5433/threatnex_test",
)

test_engine = create_engine(TEST_DATABASE_URL, pool_pre_ping=True)
TestingSessionLocal = sessionmaker(bind=test_engine, autocommit=False, autoflush=False)


@pytest.fixture(scope="session", autouse=True)
def create_test_schema() -> Generator:
    """Create all documented tables once per test session, drop at the end."""
    Base.metadata.create_all(bind=test_engine)
    yield
    Base.metadata.drop_all(bind=test_engine)


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """Provide a transaction-scoped SQLAlchemy session for a single test."""
    connection = test_engine.connect()
    transaction = connection.begin()
    session = TestingSessionLocal(bind=connection)
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


@pytest.fixture
def client(db_session: Session) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient whose DB dependency uses the test session."""

    def override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
