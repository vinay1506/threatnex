"""THREATNEX Endpoint Agent — feature extraction tests.

The FeatureExtractor reads only bounded portions of a file (header for magic
bytes, sample for entropy), never executes it, and never loads it fully into
memory. Output is a validated AnalysisFeatures instance.
"""

from pathlib import Path

import pytest

from app.analysis.feature_extractor import FeatureExtractor
from app.analysis.models import FileTypeResult


def _write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


def test_extract_clean_text_file(tmp_path):
    path = _write(tmp_path / "readme.txt", b"Hello, world\n" * 10)
    features = FeatureExtractor().extract(
        path=path,
        event_id="11111111-1111-1111-1111-111111111111",
    )
    assert features.file_type_category == "text"
    assert features.file_name == "readme.txt"
    assert features.extension == "txt"
    assert isinstance(features.entropy, float)
    assert 0.0 <= features.entropy <= 8.0
    assert features.file_size == len(b"Hello, world\n" * 10)
    assert features.score == 0
    assert features.classification in ("low", "unknown")
    assert features.event_id == "11111111-1111-1111-1111-111111111111"
    assert features.file_path == str(path)


def test_extract_pe_executable_with_misleading_extension(tmp_path):
    # Magic bytes say PE, extension says .txt -> EXTENSION_MISMATCH expected.
    path = _write(
        tmp_path / "document.txt", b"\x4d\x5a\x90\x00\x03" + b"\x00" * 200
    )
    features = FeatureExtractor().extract(
        path=path,
        event_id="11111111-1111-1111-1111-111111111111",
        sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        file_size=207,
    )
    assert features.file_type_category == "executable"
    assert features.extension == "txt"
    assert any(ind.rule_id == "EXTENSION_MISMATCH" for ind in features.indicators)
    assert features.score == 35
    # score 35 falls in the 20-49 MEDIUM band
    assert features.classification == "medium"


def test_extract_double_extension(tmp_path):
    path = _write(
        tmp_path / "report.pdf.exe", b"\x4d\x5a\x90\x00\x03" + b"\x00" * 200
    )
    features = FeatureExtractor().extract(
        path=path,
        event_id="11111111-1111-1111-1111-111111111111",
    )
    rule_ids = [ind.rule_id for ind in features.indicators]
    assert "DOUBLE_EXTENSION" in rule_ids
    assert features.score == 25


def test_extract_script_in_tmp(tmp_path):
    # macOS /tmp symlink to /private/tmp must still be caught.
    path = _write(tmp_path / "payload.py", b"#!/bin/bash\necho hi\n" + b"\x00" * 200)
    # Force the path under /tmp regardless of tmp_path location.
    features = FeatureExtractor().extract(
        path=Path("/tmp/threatnex_payload_test.py"),
        event_id="11111111-1111-1111-1111-111111111111",
    ) if Path("/tmp/threatnex_payload_test.py").exists() else None
    # Create at the real path instead.
    real = Path("/tmp/threatnex_payload_test.py")
    real.write_bytes(b"#!/bin/bash\necho hi\n")
    try:
        features = FeatureExtractor().extract(
            path=real,
            event_id="11111111-1111-1111-1111-111111111111",
        )
        rule_ids = [ind.rule_id for ind in features.indicators]
        assert "SUSPICIOUS_LOCATION" in rule_ids
        assert "SCRIPT_IN_UNUSUAL_LOCATION" in rule_ids
        assert features.score == 25
    finally:
        real.unlink(missing_ok=True)


def test_extract_nonexistent_file_uses_zero_size(tmp_path):
    path = tmp_path / "missing.bin"
    features = FeatureExtractor().extract(
        path=path,
        event_id="11111111-1111-1111-1111-111111111111",
    )
    assert features.file_size == 0
    assert features.file_type_category == "unknown"
    assert features.score == 0


def test_extract_entropy_limit_respected(tmp_path):
    # First 16 bytes are zeros; rest is 0xFF. With a 16-byte entropy limit the
    # entropy must be 0.0, proving only the bounded sample is read.
    data = b"\x00" * 16 + b"\xff" * 10000
    path = _write(tmp_path / "bounded.bin", data)
    features = FeatureExtractor(entropy_limit=16).extract(
        path=path,
        event_id="11111111-1111-1111-1111-111111111111",
    )
    assert features.entropy == 0.0

    features_full = FeatureExtractor(entropy_limit=100000).extract(
        path=path,
        event_id="11111111-1111-1111-1111-111111111111",
    )
    assert features_full.entropy > 0.0


def test_extract_output_is_validated_model(tmp_path):
    path = _write(tmp_path / "x.txt", b"data")
    features = FeatureExtractor().extract(
        path=path,
        event_id="11111111-1111-1111-1111-111111111111",
    )
    from app.analysis.models import AnalysisFeatures

    assert isinstance(features, AnalysisFeatures)
    # Round-trip through JSON (what the agent submits to the backend).
    payload = features.model_dump()
    assert payload["event_id"] == "11111111-1111-1111-1111-111111111111"
    assert "sha256" in payload
    assert "indicators" in payload


def test_extract_never_executes_file(tmp_path):
    """Extraction only reads bytes; an executable bit is irrelevant and no
    subprocess is involved."""
    path = _write(tmp_path / "tool.exe", b"\x7f\x45\x4c\x46\x02\x01\x01" + b"\x00" * 60)
    path.chmod(0o755)
    features = FeatureExtractor().extract(
        path=path,
        event_id="11111111-1111-1111-1111-111111111111",
    )
    assert features.file_type_category == "executable"
    assert features.extension == "exe"
    # Clean ELF with a proper executable extension in a normal dir: no flags.
    assert features.score == 0
    assert features.classification in ("low", "unknown")
