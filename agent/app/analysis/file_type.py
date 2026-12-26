"""THREATNEX Endpoint Agent — magic-byte file type identification.

Identifies the *actual* file type from file signatures (magic bytes), never
from the filename extension alone. Files are never executed or loaded fully
into memory — only the first few bytes are read.

Supported initial formats:
- PE executables (Windows .exe/.dll) — "MZ" signature
- ELF executables (Linux) — "\x7fELF" signature
- Mach-O executables (macOS) — several endianness variants
- PDF documents — "%PDF" signature
- ZIP-based archives/documents — "PK" signature
- Common images (JPEG, PNG, GIF)
- Scripts (shebang "#!" line)
- Text files (printable ASCII/UTF-8)
- Unknown / unsupported
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional, Tuple

from app.analysis.models import FileTypeResult

# Maximum number of leading bytes to read for magic-byte identification.
# Reading only the header keeps memory bounded and avoids touching file data.
_MAGIC_BYTE_LIMIT = 64

# (magic_bytes, offset, name, mime_type, category, confidence)
# Ordered so more specific/longer signatures are checked first where needed.
_MAGIC_SIGNATURES: list[Tuple[bytes, int, str, str, str, str]] = [
    # Mach-O executables (macOS) — multiple endianness / bitness variants.
    (b"\xfe\xed\xfa\xcf", 0, "Mach-O 64-bit executable", "application/x-mach-o", "executable", "high"),
    (b"\xcf\xfa\xed\xfe", 0, "Mach-O 64-bit executable", "application/x-mach-o", "executable", "high"),
    (b"\xfe\xed\xfa\xce", 0, "Mach-O executable", "application/x-mach-o", "executable", "high"),
    (b"\xce\xfa\xed\xfe", 0, "Mach-O executable", "application/x-mach-o", "executable", "high"),
    # PE executable (Windows .exe/.dll/.sys) — "MZ" signature.
    (b"\x4d\x5a", 0, "PE executable", "application/vnd.microsoft.portable-executable", "executable", "high"),
    # ELF executable (Linux/Unix) — "\x7fELF".
    (b"\x7f\x45\x4c\x46", 0, "ELF executable", "application/x-executable", "executable", "high"),
    # PDF document.
    (b"\x25\x50\x44\x46", 0, "PDF document", "application/pdf", "document", "high"),
    # ZIP-based archive (also .docx/.xlsx/.jar start with this).
    (b"\x50\x4b\x03\x04", 0, "ZIP archive", "application/zip", "archive", "high"),
    # JPEG image.
    (b"\xff\xd8\xff", 0, "JPEG image", "image/jpeg", "image", "high"),
    # PNG image.
    (b"\x89\x50\x4e\x47", 0, "PNG image", "image/png", "image", "high"),
    # GIF image.
    (b"\x47\x49\x46\x38", 0, "GIF image", "image/gif", "image", "high"),
]


def _looks_like_text(data: bytes) -> bool:
    """Heuristic: a small header is likely text if it is mostly printable."""
    if not data:
        return False
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(data) >= 0.9


def identify_file_type(path: Path) -> FileTypeResult:
    """Identify the actual file type from magic bytes.

    Reads only the first ``_MAGIC_BYTE_LIMIT`` bytes of the file. Falls back
    to extension-based hints for text/script files when no magic signature
    matches. Never executes the file.

    Falls back to ``unknown`` with low confidence when the file cannot be read
    or no signature matches.
    """
    header: Optional[bytes] = None
    try:
        with open(path, "rb") as f:
            header = f.read(_MAGIC_BYTE_LIMIT)
    except (FileNotFoundError, PermissionError, OSError):
        return FileTypeResult(
            name="unknown",
            mime_type=None,
            category="unknown",
            confidence="low",
        )

    if header is None:
        return FileTypeResult(
            name="unknown",
            mime_type=None,
            category="unknown",
            confidence="low",
        )

    # 1. Magic-byte signature match (high confidence).
    for magic, offset, name, mime, category, confidence in _MAGIC_SIGNATURES:
        if header[offset : offset + len(magic)] == magic:
            return FileTypeResult(
                name=name,
                mime_type=mime,
                category=category,
                confidence=confidence,
            )

    # 2. Shebang script detection (e.g. #!/bin/bash, #!/usr/bin/env python).
    if header.startswith(b"#!"):
        return FileTypeResult(
            name="script",
            mime_type=None,
            category="script",
            confidence="high",
        )

    # 3. Text heuristic — only when the header is mostly printable.
    if _looks_like_text(header):
        return FileTypeResult(
            name="text file",
            mime_type="text/plain",
            category="text",
            confidence="medium",
        )

    # 4. No signature matched — unknown binary.
    return FileTypeResult(
        name="unknown binary",
        mime_type=None,
        category="unknown",
        confidence="low",
    )


def is_executable_category(category: str) -> bool:
    """Return True if the file type category is an executable format."""
    return category == "executable"


def is_script_category(category: str) -> bool:
    """Return True if the file type category is a script."""
    return category == "script"
