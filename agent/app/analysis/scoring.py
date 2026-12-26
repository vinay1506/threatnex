"""THREATNEX Endpoint Agent — deterministic risk scoring.

Aggregates detected indicators into a bounded risk score (0-100) and assigns a
threat classification. The score is deterministic and explainable: every point
can be traced to the indicators that contributed it.

Scoring scale:
| Score | Classification |
|-------|----------------|
| 0-19  | LOW            |
| 20-49 | MEDIUM         |
| 50-79 | HIGH           |
| 80-100| CRITICAL       |

Files with no indicators and supported types receive "unknown" (insufficient
evidence), not "low", to avoid implying safety where none was established.
"""

from typing import Optional

from app.analysis.models import AnalysisFeatures, Indicator


def score_to_classification(score: int) -> str:
    """Convert a numeric risk score (0-100) to a threat classification."""
    if score >= 80:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def calculate_score(
    indicators: list[Indicator],
    *,
    has_evidence: bool = True,
) -> int:
    """Calculate a bounded deterministic risk score (0-100) from indicators.

    The score is the sum of indicator contributions, capped at 100. Identical
    indicators are not double-counted because callers pass a deduplicated list.

    Args:
        indicators: The detected indicators (should already be deduplicated).
        has_evidence: Whether the file yielded analyzable evidence. When False
            (unsupported/unknown type), the score is forced to 0 and the caller
            should assign "unknown" classification.

    Returns:
        An integer score in the range [0, 100].
    """
    if not has_evidence:
        return 0

    total = sum(indicator.score_contribution for indicator in indicators)
    return max(0, min(100, total))


def build_explanation(
    indicators: list[Indicator],
    score: int,
    classification: str,
    file_type_name: str,
) -> str:
    """Build a human-readable explanation of the analysis result."""
    if not indicators:
        if classification == "unknown":
            return (
                f"No suspicious indicators detected for {file_type_name}; "
                "insufficient evidence to assign a risk level."
            )
        return f"No suspicious indicators detected; {classification} risk."

    parts = [
        f"{classification} risk (score {score}/100) based on "
        f"{len(indicators)} indicator(s):"
    ]
    for indicator in indicators:
        parts.append(
            f"  - {indicator.name} ({indicator.severity}, +{indicator.score_contribution}): "
            f"{indicator.description}"
        )
    return "\n".join(parts)


def assign_classification(score: int, has_indicators: bool) -> str:
    """Assign a threat classification from a score and indicator presence.

    A score of 0 with no indicators returns "unknown" (not "low") to avoid
    implying safety.
    """
    if not has_indicators:
        return "unknown"
    return score_to_classification(score)


def apply_scoring(
    indicators: list[Indicator],
    *,
    file_type_name: str,
    has_evidence: bool = True,
) -> tuple[int, str, str]:
    """Apply scoring and return (score, classification, explanation).

    Convenience wrapper combining scoring, classification, and explanation
    generation.
    """
    score = calculate_score(indicators, has_evidence=has_evidence)
    has_indicators = len(indicators) > 0
    classification = assign_classification(score, has_indicators)
    explanation = build_explanation(indicators, score, classification, file_type_name)
    return score, classification, explanation
