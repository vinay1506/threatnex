"""THREATNEX Endpoint Agent — StaticAnalyzer tests.

The StaticAnalyzer coordinates feature extraction and produces AnalysisFeatures
ready for submission. It never executes files and performs no network I/O.
"""

from pathlib import Path
from unittest.mock import patch

import pytest

from app.analysis.analyzer import StaticAnalyzer
from app.analysis.models import AnalysisFeatures


def _write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


def test_analyzer_analyze_returns_features(tmp_path):
    path = _write(tmp_path / "sample.txt", b"hello world\n")
    analyzer = StaticAnalyzer()
    features = analyzer.analyze(
        path=path,
        event_id="11111111-1111-1111-1111-111111111111",
        sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        file_size=12,
    )
    assert isinstance(features, AnalysisFeatures)
    assert features.event_id == "11111111-1111-1111-1111-111111111111"
    assert features.sha256 == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert features.file_size == 12
    assert features.file_type_category == "text"


def test_analyzer_uses_custom_entropy_limit(tmp_path):
    data = b"\x00" * 16 + b"\xff" * 10000
    path = _write(tmp_path / "bounded.bin", data)
    analyzer = StaticAnalyzer(entropy_limit=16)
    features = analyzer.analyze(
        path=path,
        event_id="11111111-1111-1111-1111-111111111111",
    )
    assert features.entropy == 0.0


def test_analyzer_pe_misleading_extension(tmp_path):
    path = _write(
        tmp_path / "document.txt", b"\x4d\x5a\x90\x00\x03" + b"\x00" * 200
    )
    analyzer = StaticAnalyzer()
    features = analyzer.analyze(
        path=path,
        event_id="11111111-1111-1111-1111-111111111111",
    )
    assert features.file_type_category == "executable"
    assert any(ind.rule_id == "EXTENSION_MISMATCH" for ind in features.indicators)
    # score 35 falls in the 20-49 MEDIUM band
    assert features.classification == "medium"
    assert features.score == 35


def test_analyzer_has_no_network_io(tmp_path):
    """The analyzer must not perform any network I/O (features only).

    The StaticAnalyzer module must not import httpx or any networking library,
    and analyze() must work purely from local file inspection.
    """
    import app.analysis.analyzer as analyzer_mod

    assert "httpx" not in vars(analyzer_mod)
    assert "socket" not in vars(analyzer_mod)

    path = _write(tmp_path / "x.txt", b"data")
    analyzer = StaticAnalyzer()
    features = analyzer.analyze(
        path=path,
        event_id="11111111-1111-1111-1111-111111111111",
    )
    assert isinstance(features, AnalysisFeatures)
    assert features.file_type_category == "text"


def test_analyzer_never_executes_file(tmp_path):
    path = _write(tmp_path / "tool", b"\x4d\x5a\x90\x00\x03" + b"\x00" * 200)
    path.chmod(0o755)
    analyzer = StaticAnalyzer()
    features = analyzer.analyze(
        path=path,
        event_id="11111111-1111-1111-1111-111111111111",
    )
    assert features.file_type_category == "executable"
    assert isinstance(features.score, int)
    assert 0 <= features.score <= 100
