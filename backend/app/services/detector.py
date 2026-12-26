"""THREATNEX Backend — authoritative detection rules engine.

Recomputes suspicious indicators and a deterministic risk score from the
structured features submitted by an endpoint agent. The backend is
authoritative: it never trusts the agent's score or classification.

Rules mirror the agent's local analysis (agent/app/analysis/indicators.py) so
that local advisory scoring and backend authoritative scoring are consistent,
but the backend's evaluation is the one that is persisted.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from app.schemas.analysis import IndicatorOut

# Directories considered suspicious for executables/scripts.
_SUSPICIOUS_DIRS = ("/tmp", "/var/tmp", "/dev/shm")

_DOUBLE_EXTENSION_DOC_EXTS = ("doc", "docx", "pdf", "xls", "xlsx", "ppt", "pptx", "txt", "rtf")
_DOUBLE_EXTENSION_IMG_EXTS = ("jpg", "jpeg", "png", "gif", "bmp")
_DOUBLE_EXTENSION_EXE_EXTS = (
    "exe", "dll", "sys", "bin", "com", "bat", "cmd", "ps1", "sh", "py", "rb", "pl",
)

# Entropy threshold above which an executable is flagged as possibly
# packed/obfuscated.
_HIGH_ENTROPY_THRESHOLD = 7.0


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    name: str
    description: str
    severity: str
    score_contribution: int

    def to_indicator_out(self, source: str = "backend") -> IndicatorOut:
        return IndicatorOut(
            rule_id=self.rule_id,
            name=self.name,
            description=self.description,
            severity=self.severity,
            score_contribution=self.score_contribution,
            source=source,
        )


RULE_EXTENSION_MISMATCH = DetectionRule(
    rule_id="EXTENSION_MISMATCH",
    name="Executable content with misleading document extension",
    description=(
        "The file's actual format (magic bytes) is an executable, but its "
        "declared extension suggests a non-executable type."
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
        "script extension."
    ),
    severity="high",
    score_contribution=25,
)

RULE_HIGH_ENTROPY_EXECUTABLE = DetectionRule(
    rule_id="HIGH_ENTROPY_EXECUTABLE",
    name="High entropy in an executable file",
    description=(
        "The executable shows high Shannon entropy over a bounded sample, "
        "which may indicate packing, compression, or obfuscation. Entropy "
        "alone does not prove maliciousness."
    ),
    severity="medium",
    score_contribution=20,
)

RULE_SUSPICIOUS_LOCATION = DetectionRule(
    rule_id="SUSPICIOUS_LOCATION",
    name="Executable or script in a suspicious location",
    description=(
        "An executable or script was detected in a temporary or world-writable "
        "directory (e.g. /tmp, /var/tmp, /dev/shm)."
    ),
    severity="medium",
    score_contribution=15,
)

RULE_SCRIPT_IN_UNUSUAL_LOCATION = DetectionRule(
    rule_id="SCRIPT_IN_UNUSUAL_LOCATION",
    name="Script in an unusual location",
    description="A script file was detected in a temporary or unusual location.",
    severity="low",
    score_contribution=10,
)

ALL_RULES = [
    RULE_EXTENSION_MISMATCH,
    RULE_DOUBLE_EXTENSION,
    RULE_HIGH_ENTROPY_EXECUTABLE,
    RULE_SUSPICIOUS_LOCATION,
    RULE_SCRIPT_IN_UNUSUAL_LOCATION,
]

RULE_BY_ID = {rule.rule_id: rule for rule in ALL_RULES}

# Score -> classification boundaries.
_SCORE_CRITICAL = 80
_SCORE_HIGH = 50
_SCORE_MEDIUM = 20


def score_to_classification(score: int) -> str:
    if score >= _SCORE_CRITICAL:
        return "critical"
    if score >= _SCORE_HIGH:
        return "high"
    if score >= _SCORE_MEDIUM:
        return "medium"
    return "low"


def _split_extensions(file_name: str) -> list[str]:
    parts = file_name.split(".")
    if len(parts) <= 1:
        return []
    return [p.lower() for p in parts[1:] if p]


def _has_suspicious_path(file_path: str) -> bool:
    """True if the path lives in a temporary/world-writable directory.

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


def evaluate(
    *,
    file_type_category: str,
    file_type_name: str,
    file_name: str,
    file_path: str,
    extension: str,
    entropy: Optional[float],
    file_size: int,
) -> tuple[list[IndicatorOut], int, str, str]:
    """Run the authoritative detection rules.

    Returns:
        (indicators, score, classification, explanation)

    The score is deterministic and bounded [0, 100]. A file with no indicators
    and analyzable evidence is "low"; a file with no indicators and no usable
    evidence is "unknown".
    """
    indicators: list[IndicatorOut] = []
    all_extensions = _split_extensions(file_name)
    last_ext = all_extensions[-1] if all_extensions else ""
    is_executable = file_type_category == "executable"
    is_script = file_type_category == "script"

    # Rule 1: extension mismatch.
    if is_executable and last_ext not in ("exe", "dll", "sys", "bin", "com"):
        indicators.append(RULE_EXTENSION_MISMATCH.to_indicator_out())

    # Rule 2: double extension.
    if len(all_extensions) >= 2:
        penultimate = all_extensions[-2]
        if (
            penultimate in _DOUBLE_EXTENSION_DOC_EXTS
            or penultimate in _DOUBLE_EXTENSION_IMG_EXTS
        ) and last_ext in _DOUBLE_EXTENSION_EXE_EXTS:
            indicators.append(RULE_DOUBLE_EXTENSION.to_indicator_out())

    # Rule 3: high entropy executable.
    if is_executable and entropy is not None and entropy > _HIGH_ENTROPY_THRESHOLD:
        indicators.append(RULE_HIGH_ENTROPY_EXECUTABLE.to_indicator_out())

    # Rule 4: executable/script in suspicious location.
    if (is_executable or is_script) and _has_suspicious_path(file_path):
        indicators.append(RULE_SUSPICIOUS_LOCATION.to_indicator_out())

    # Rule 5: script in unusual location.
    if is_script and _has_suspicious_path(file_path):
        indicators.append(RULE_SCRIPT_IN_UNUSUAL_LOCATION.to_indicator_out())

    # Deterministic scoring.
    score = max(0, min(100, sum(ind.score_contribution for ind in indicators)))
    has_indicators = len(indicators) > 0
    has_evidence = file_type_category != "unknown"

    if not has_indicators:
        classification = "unknown" if not has_evidence else score_to_classification(score)
    else:
        classification = score_to_classification(score)

    explanation_parts = [
        f"{classification} risk (score {score}/100) based on "
        f"{len(indicators)} indicator(s):"
    ] if indicators else [
        f"No suspicious indicators detected for {file_type_name}; "
        "insufficient evidence to assign a risk level." if not has_evidence
        else f"No suspicious indicators detected; {classification} risk."
    ]
    for indicator in indicators:
        explanation_parts.append(
            f"  - {indicator.name} ({indicator.severity}, +{indicator.score_contribution}): "
            f"{indicator.description}"
        )
    explanation = "\n".join(explanation_parts)

    return indicators, score, classification, explanation
