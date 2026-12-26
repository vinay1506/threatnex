"""THREATNEX — agent identity tests.

Verifies EndpointIdentity and AgentToken persistence with 0600 permissions.
"""

import os
import stat
import uuid
from pathlib import Path

import pytest

from app.identity import AgentToken, EndpointIdentity


def test_identity_save_and_load(identity_path):
    """Saved identity can be loaded back."""
    ident = EndpointIdentity(identity_path)
    assert ident.load() is None  # not yet saved

    eid = str(uuid.uuid4())
    ident.save(eid)
    loaded = ident.load()
    assert loaded == eid


def test_identity_save_sets_0600_permissions(identity_path):
    """Identity file is written with owner-only permissions."""
    ident = EndpointIdentity(identity_path)
    ident.save(str(uuid.uuid4()))
    mode = stat.S_IMODE(os.stat(identity_path).st_mode)
    assert mode == 0o600, f"expected 0600, got {oct(mode)}"


def test_identity_load_invalid_uuid(identity_path):
    """Loading a file with non-UUID content returns None."""
    identity_path.write_text("not-a-uuid\n", encoding="utf-8")
    ident = EndpointIdentity(identity_path)
    assert ident.load() is None


def test_identity_generate_is_uuid():
    """generate() returns a valid UUID v4 string."""
    ident = EndpointIdentity(Path("/tmp/nonexistent"))
    eid = ident.generate()
    uuid.UUID(eid)  # validates


def test_token_save_and_load(token_path):
    """Saved token can be loaded back."""
    tok = AgentToken(token_path)
    assert tok.load() is None  # not yet saved

    token = "agent-token-test-abc123"
    tok.save(token)
    assert tok.load() == token


def test_token_save_sets_0600_permissions(token_path):
    """Token file is written with owner-only permissions."""
    tok = AgentToken(token_path)
    tok.save("some-token-value")
    mode = stat.S_IMODE(os.stat(token_path).st_mode)
    assert mode == 0o600, f"expected 0600, got {oct(mode)}"


def test_token_clear(token_path):
    """clear() removes the persisted token file."""
    tok = AgentToken(token_path)
    tok.save("some-token-value")
    assert tok.load() is not None
    tok.clear()
    assert tok.load() is None
