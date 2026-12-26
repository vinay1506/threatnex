"""THREATNEX Endpoint Agent — bounded Shannon entropy tests.

Entropy is computed over a bounded sample only; high entropy never stands
alone as a malicious verdict.
"""

import math
import os
from pathlib import Path

import pytest

from app.analysis.entropy import ENTROPY_SAMPLE_LIMIT, entropy_of_file, shannon_entropy


def test_empty_input_zero_entropy():
    assert shannon_entropy(b"") == 0.0


def test_single_byte_value_zero_entropy():
    assert shannon_entropy(b"\x42") == 0.0
    assert shannon_entropy(b"\x00" * 10000) == 0.0


def test_two_distinct_bytes_is_one_bit():
    # Half zeros, half ones -> entropy exactly 1.0 bit/byte.
    data = b"\x00" * 500 + b"\xff" * 500
    assert shannon_entropy(data) == pytest.approx(1.0, abs=1e-9)


def test_uniform_bytes_max_entropy():
    data = bytes(range(256))
    assert shannon_entropy(data) == pytest.approx(8.0, abs=1e-9)
    # Clamped at 8.0 even if floating point drifts slightly above.
    assert shannon_entropy(data) <= 8.0


def test_known_entropy_value():
    data = b"abc"  # three symbols, equiprobable -> log2(3)
    assert shannon_entropy(data) == pytest.approx(math.log2(3), abs=1e-9)


def test_entropy_is_clamped_to_zero_to_eight():
    assert 0.0 <= shannon_entropy(os.urandom(1024)) <= 8.0  # noqa: S311 (test entropy only)


def test_entropy_of_file_nonexistent_returns_none(tmp_path):
    assert entropy_of_file(tmp_path / "missing.bin") is None


def test_entropy_of_small_file_uses_whole_file(tmp_path):
    path = tmp_path / "small.bin"
    path.write_bytes(b"\x00" * 100 + b"\xff" * 100)
    assert entropy_of_file(path) == pytest.approx(1.0, abs=1e-9)


def test_entropy_of_large_file_is_bounded_to_sample_limit(tmp_path):
    """Only the first ENTROPY_SAMPLE_LIMIT bytes are read.

    First 64 KB are zeros, the rest is 0xFF; bounded entropy must be 0.0,
    proving the whole file is not loaded.
    """
    size = ENTROPY_SAMPLE_LIMIT + 1024
    path = tmp_path / "large.bin"
    with path.open("wb") as f:
        f.write(b"\x00" * ENTROPY_SAMPLE_LIMIT)
        f.write(b"\xff" * 1024)
    assert entropy_of_file(path) == 0.0


def test_entropy_of_file_respects_custom_limit(tmp_path):
    limit = 16
    path = tmp_path / "custom.bin"
    path.write_bytes(b"\x00" * limit + b"\xff" * 1024)
    assert entropy_of_file(path, limit=limit) == 0.0
    # With a limit spanning both regions, entropy > 0.
    assert entropy_of_file(path, limit=limit + 1024) > 0.0


def test_entropy_return_type_is_float(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"\x00\xff" * 50)
    result = entropy_of_file(path)
    assert isinstance(result, float)
