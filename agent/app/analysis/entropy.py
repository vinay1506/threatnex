"""THREATNEX Endpoint Agent — bounded Shannon entropy calculation.

Computes Shannon entropy over a bounded sample of a file (first N bytes, or
the whole file if smaller). Used as one indicator of packed, compressed, or
obfuscated content.

Important limitations:
- High entropy does NOT prove malware (encrypted documents, installers).
- Low entropy does NOT prove safety.
- Entropy must never independently produce a malicious verdict.
"""

from __future__ import annotations

import math
from pathlib import Path

# Maximum bytes to read for entropy calculation. Bounded to avoid loading
# arbitrarily large files into memory.
ENTROPY_SAMPLE_LIMIT = 64 * 1024  # 64 KB


def shannon_entropy(data: bytes) -> float:
    """Return the Shannon entropy (in bits per byte, 0.0-8.0) of ``data``.

    Returns 0.0 for empty input.
    """
    if not data:
        return 0.0

    # Count byte frequencies.
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1

    length = len(data)
    entropy = 0.0
    for count in counts:
        if count == 0:
            continue
        probability = count / length
        entropy -= probability * math.log2(probability)

    # Clamp to [0.0, 8.0] to guard against floating point drift.
    return max(0.0, min(8.0, entropy))


def entropy_of_file(path: Path, limit: int = ENTROPY_SAMPLE_LIMIT) -> Optional[float]:
    """Compute Shannon entropy over a bounded sample of the file.

    Reads at most ``limit`` bytes (the first ``limit`` bytes). Returns None if
    the file cannot be read. Never reads the entire file into memory when it is
    larger than the limit.
    """
    try:
        with open(path, "rb") as f:
            sample = f.read(limit)
    except (FileNotFoundError, PermissionError, OSError):
        return None

    return shannon_entropy(sample)
