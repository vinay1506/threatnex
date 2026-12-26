"""THREATNEX Endpoint Agent — suspicious indicators.

Defines a small, explainable set of static-analysis detection rules. Each rule
has a unique id, name, description, severity, and score contribution. Rules are
deliberately conservative: no single rule produces a malicious verdict on its
own.

Rules do NOT treat every script, executable, or archive as malicious. They
flag specific, explainable suspicious characteristics.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from app.analysis.file_type import FileTypeResult, is_executable_category, is_script_category
from app.analysis.models import Indicator

# Directories considered suspicious locations for executables/scripts.
_SUSPICIOUS_DIRS = ("/tmp", "/var/tmp", "/dev/shm")

# Double-extension pattern: <name>.<doc-ext>.exe or similar where a document
# or image extension appears immediately before an executable extension.
_DOUBLE_EXTENSION_DOC_EXTS = ("doc", "docx", "pdf", "xls", "xlsx", "ppt", "pptx", "txt", "rtf")
_DOUBLE_EXTENSION_IMG_EXTS = ("jpg", "jpeg", "png", "gif", "bmp")
_DOUBLE_EXTENSION_EXE_EXTS = ("exe", "dll", "sys", "bin", "com", "bat", "cmd", "ps1", "sh", "py", "rb", "pl")


@dataclass(frozen=True)
class DetectionRule:
    """A single explainable detection rule."""

    rule_id: str
    name: str
    description: str
    severity: str
    score_contribution: int

    def to_indicator(self) -> Indicator:
        return Indicator(
            rule_id=self.rule_id,
            name=self.name,
            description=self.description,
            severity=self.severity,
            score_contribution=self.score_contribution,
        )


# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------

RULE_EXTENSION_MISMATCH = DetectionRule(
    rule_id="EXTENSION_MISMATCH",
    name="Executable content with misleading document extension",
    description=(
        "The file's actual format (magic bytes) is an executable, but its "
        "declared extension suggests a document, image, or other non-executable "
        "file type."
    ),
    severity="high",
    score_contribution=35,
)

RULE_DOUBLE_EXTENSION = DetectionRule(
    rule_id="DOUBLE_EXTENSION",
    name="Double extension disguising executable type",
    description=(
        "The filename uses a double extension (e.g. report.pdf.exe) where a "
        "document/image extension appears immediately before an executable or "
        "script extension, a common social-engineering tactic."
    ),
    severity="high",
    score_contribution=25,
)

RULE_SUSPICIOUS_LOCATION = DetectionRule(
    rule_id="SUSPICIOUS_LOCATION",
    name="Executable or script in a suspicious location",
    description=(
        "An executable or script was detected in a temporary or world-writable "
        "directory (e.g. /tmp, /var/tmp, /dev/shm), which is unusual for "
        "legitimate user programs."
    ),
    severity="medium",
    score_contribution=15,
)

RULE_HIGH_ENTROPY_EXECUTABLE = DetectionRule(
    rule_id="HIGH_ENTROPY_EXECUTABLE",
    name="High entropy in an executable file",
    description=(
        "The executable file shows high Shannon entropy over a bounded sample, "
        "which may indicate packing, compression, or obfuscation. Entropy alone "
        "does not prove maliciousness."
    ),
    severity="medium",
    score_contribution=20,
)

RULE_SCRIPT_IN_UNUSUAL_LOCATION = DetectionRule(
    rule_id="SCRIPT_IN_UNUSUAL_LOCATION",
    name="Script in an unusual location",
    description=(
        "A script file was detected in a temporary or unusual location."
    ),
    severity="low",
    score_contribution=10,
)

# Ordered registry: higher-severity / more specific rules first for
# deterministic evaluation.
ALL_RULES = [
    RULE_EXTENSION_MISMATCH,
    RULE_DOUBLE_EXTENSION,
    RULE_HIGH_ENTROPY_EXECUTABLE,
    RULE_SUSPICIOUS_LOCATION,
    RULE_SCRIPT_IN_UNUSUAL_LOCATION,
]

RULE_BY_ID = {rule.rule_id: rule for rule in ALL_RULES}


def _split_extensions(file_name: str) -> list[str]:
    """Return all dot-separated extensions of a filename, lowercase, without dots.

    e.g. "report.pdf.exe" -> ["pdf", "exe"]; "setup.exe" -> ["exe"]; "README" -> []
    """
    parts = file_name.split(".")
    if len(parts) <= 1:
        return []
    return [p.lower() for p in parts[1:] if p]


def _has_suspicious_path(file_path: str) -> bool:
    """Return True if the file path resides under a suspicious directory.

    Checks both the raw path and the resolved path: on macOS, /tmp is a symlink
    to /private/tmp, so resolving /tmp/foo yields /private/tmp/foo which would
    otherwise not match the literal "/tmp" prefix.
    """
    try:
        from pathlib import Path

        resolved = Path(file_path).resolve()
    except (OSError, ValueError):
        resolved = None
    candidates = [file_path]
    if resolved is not None:
        candidates.append(str(resolved))
    for suspicious in _SUSPICIOUS_DIRS:
        for candidate in candidates:
            if candidate == suspicious or candidate.startswith(suspicious + "/"):
                return True
    return False


def evaluate_indicators(
    *,
    file_type: FileTypeResult,
    file_name: str,
    file_path: str,
    extension: str,
    entropy: Optional[float],
    file_size: int,
) -> list[Indicator]:
    """Evaluate all detection rules against the extracted features.

    Returns the list of indicators triggered. The same features evaluated
    twice produce the same indicators (deterministic).

    No single rule produces a malicious verdict; scoring aggregates them.
    """
    indicators: list[Indicator] = []
    all_extensions = _split_extensions(file_name)
    last_ext = all_extensions[-1] if all_extensions else ""
    is_executable = is_executable_category(file_type.category)
    is_script = is_script_category(file_type.category)

    # Rule 1: Extension mismatch — executable content with a non-executable
    # declared extension.
    if is_executable and last_ext not in ("exe", "dll", "sys", "bin", "com"):
        indicators.append(RULE_EXTENSION_MISMATCH.to_indicator())

    # Rule 2: Double extension disguising an executable.
    if len(all_extensions) >= 2:
        penultimate = all_extensions[-2]
        if (
            penultimate in _DOUBLE_EXTENSION_DOC_EXTS
            or penultimate in _DOUBLE_EXTENSION_IMG_EXTS
        ) and last_ext in _DOUBLE_EXTENSION_EXE_EXTS:
            indicators.append(RULE_DOUBLE_EXTENSION.to_indicator())

    # Rule 3: High entropy in an executable.
    if is_executable and entropy is not None and entropy > 7.0:
        indicators.append(RULE_HIGH_ENTROPY_EXECUTABLE.to_indicator())

    # Rule 4: Executable/script in a suspicious location.
    if (is_executable or is_script) and _has_suspicious_path(file_path):
        indicators.append(RULE_SUSPICIOUS_LOCATION.to_indicator())

    # Rule 5: Script in an unusual location (lower severity variant).
    if is_script and _has_suspicious_path(file_path):
        indicators.append(RULE_SCRIPT_IN_UNUSUAL_LOCATION.to_indicator())

    return indicators
