"""THREATNEX Endpoint Agent — magic-byte file type identification tests.

Covers PE, ELF, Mach-O, PDF, ZIP, images, scripts, text, and unknown files.
Only the header is inspected; files are never executed.
"""

import os
from pathlib import Path

import pytest

from app.analysis.file_type import (
    identify_file_type,
    is_executable_category,
    is_script_category,
    _MAGIC_BYTE_LIMIT,
)


def _write_bytes(temp_dir: Path, name: str, data: bytes) -> Path:
    path = temp_dir / name
    path.write_bytes(data)
    return path


def test_pe_executable_identified(temp_dir):
    path = _write_bytes(temp_dir, "program.exe", b"\x4d\x5a\x90\x00\x03" + b"\x00" * 60)
    result = identify_file_type(path)
    assert result.name == "PE executable"
    assert result.category == "executable"
    assert result.mime_type == "application/vnd.microsoft.portable-executable"
    assert result.confidence == "high"


def test_elf_executable_identified(temp_dir):
    path = _write_bytes(temp_dir, "tool", b"\x7f\x45\x4c\x46\x02\x01\x01" + b"\x00" * 57)
    result = identify_file_type(path)
    assert result.name == "ELF executable"
    assert result.category == "executable"
    assert result.confidence == "high"


def test_macho_executables_identified(temp_dir):
    variants = [
        ("m64_le", b"\xfe\xed\xfa\xcf"),
        ("m64_be", b"\xcf\xfa\xed\xfe"),
        ("m32_le", b"\xfe\xed\xfa\xce"),
        ("m32_be", b"\xce\xfa\xed\xfe"),
    ]
    for name, magic in variants:
        path = _write_bytes(temp_dir, name, magic + b"\x00" * 60)
        result = identify_file_type(path)
        assert result.name.startswith("Mach-O"), (name, result)
        assert result.category == "executable"
        assert result.confidence == "high"


def test_pdf_identified(temp_dir):
    path = _write_bytes(temp_dir, "doc.pdf", b"\x25\x50\x44\x46\x2d\x31\x2e\x35" + b"\x00" * 56)
    result = identify_file_type(path)
    assert result.name == "PDF document"
    assert result.category == "document"
    assert result.mime_type == "application/pdf"


def test_zip_identified(temp_dir):
    path = _write_bytes(temp_dir, "archive.zip", b"\x50\x4b\x03\x04\x14\x00" + b"\x00" * 58)
    result = identify_file_type(path)
    assert result.name == "ZIP archive"
    assert result.category == "archive"
    assert result.mime_type == "application/zip"


def test_images_identified(temp_dir):
    cases = [
        ("photo.jpg", b"\xff\xd8\xff", "JPEG image", "image/jpeg"),
        ("screenshot.png", b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a", "PNG image", "image/png"),
        ("anim.gif", b"\x47\x49\x46\x38\x39\x61", "GIF image", "image/gif"),
    ]
    for name, magic, expected_name, expected_mime in cases:
        result = identify_file_type(_write_bytes(temp_dir, name, magic + b"\x00" * 60))
        assert result.name == expected_name, name
        assert result.category == "image", name
        assert result.mime_type == expected_mime, name


def test_shebang_script_identified(temp_dir):
    path = _write_bytes(temp_dir, "payload.py", b"#!/usr/bin/env python3\nimport os\n" + b"\x00" * 50)
    result = identify_file_type(path)
    assert result.name == "script"
    assert result.category == "script"
    assert result.confidence == "high"


def test_text_file_identified(temp_dir):
    path = _write_bytes(
        temp_dir, "readme.txt", b"This is a plain text file with readable content."
    )
    result = identify_file_type(path)
    assert result.name == "text file"
    assert result.category == "text"
    assert result.mime_type == "text/plain"
    assert result.confidence == "medium"


def test_unknown_binary(temp_dir):
    path = _write_bytes(temp_dir, "blob", bytes(range(1, 255))[:64])
    result = identify_file_type(path)
    assert result.category == "unknown"
    assert result.confidence == "low"


def test_empty_file_is_unknown(temp_dir):
    path = _write_bytes(temp_dir, "empty", b"")
    result = identify_file_type(path)
    assert result.category == "unknown"
    assert result.confidence == "low"
    assert result.mime_type is None


def test_nonexistent_file_is_unknown(temp_dir):
    result = identify_file_type(temp_dir / "does_not_exist.bin")
    assert result.category == "unknown"
    assert result.confidence == "low"


def test_only_header_is_read(temp_dir):
    """Bytes beyond the 64-byte header must not influence identification.

    A file whose magic signature starts at byte 70 must be treated as unknown
    because only the first _MAGIC_BYTE_LIMIT bytes are read.
    """
    data = b"\x00" * 70 + b"\x4d\x5a\x90\x00"
    path = _write_bytes(temp_dir, "late_mz.bin", data)
    result = identify_file_type(path)
    assert result.category == "unknown", result


def test_header_read_bounded_by_magic_byte_limit(temp_dir):
    """identify_file_type reads only the first _MAGIC_BYTE_LIMIT bytes.

    Verified by monkeypatching builtins.open and counting the bytes requested
    on the read call for a specially-named probe file.
    """
    reads = []

    class _TrackingFile:
        def __init__(self, path, mode):
            self._f = real_open(path, mode)

        def read(self, n=-1):
            if n != -1:
                reads.append(n)
            return self._f.read(n)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._f.close()
            return False

    import builtins
    real_open = builtins.open

    def fake_open(path, mode="rb", *args, **kwargs):
        if isinstance(path, (str, os.PathLike)) and "limit_check" in str(path):
            return _TrackingFile(path, mode)
        return real_open(path, mode, *args, **kwargs)

    path = _write_bytes(temp_dir, "limit_check_probe.bin", b"\x4d\x5a\x90\x00" + b"\x00" * 60)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(builtins, "open", fake_open)
        identify_file_type(path)
    assert reads, "expected at least one read"
    assert all(n <= _MAGIC_BYTE_LIMIT for n in reads), reads


def test_category_helpers():
    assert is_executable_category("executable") is True
    assert is_executable_category("script") is False
    assert is_executable_category("unknown") is False
    assert is_script_category("script") is True
    assert is_script_category("executable") is False
    assert is_script_category("text") is False
