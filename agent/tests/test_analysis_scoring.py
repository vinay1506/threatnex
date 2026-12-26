"""THREATNEX Endpoint Agent — deterministic risk scoring tests.

Scoring scale: 0-19 low, 20-49 medium, 50-79 high, 80-100 critical.
"""

from app.analysis.indicators import DetectionRule
from app.analysis.models import Indicator
from app.analysis.scoring import (
    apply_scoring,
    assign_classification,
    build_explanation,
    calculate_score,
    score_to_classification,
)


def _ind(rule_id: str, contribution: int, severity: str = "low") -> Indicator:
    return Indicator(
        rule_id=rule_id,
        name=f"{rule_id} name",
        description=f"{rule_id} description",
        severity=severity,
        score_contribution=contribution,
    )


def test_score_to_classification_boundaries():
    assert score_to_classification(0) == "low"
    assert score_to_classification(19) == "low"
    assert score_to_classification(20) == "medium"
    assert score_to_classification(49) == "medium"
    assert score_to_classification(50) == "high"
    assert score_to_classification(79) == "high"
    assert score_to_classification(80) == "critical"
    assert score_to_classification(100) == "critical"


def test_calculate_score_sums_contributions():
    inds = [_ind("R1", 10), _ind("R2", 25)]
    assert calculate_score(inds) == 35


def test_calculate_score_capped_at_100():
    inds = [_ind("R1", 60), _ind("R2", 60)]
    assert calculate_score(inds) == 100


def test_calculate_score_empty_is_zero():
    assert calculate_score([]) == 0


def test_calculate_score_no_evidence_forced_zero():
    inds = [_ind("R1", 90)]
    assert calculate_score(inds, has_evidence=False) == 0


def test_assign_classification_no_indicators_is_unknown():
    assert assign_classification(0, has_indicators=False) == "unknown"
    assert assign_classification(90, has_indicators=False) == "unknown"


def test_assign_classification_with_indicators_uses_score():
    assert assign_classification(10, has_indicators=True) == "low"
    assert assign_classification(60, has_indicators=True) == "high"


def test_apply_scoring_integration():
    inds = [
        Indicator(
            rule_id="EXTENSION_MISMATCH",
            name="Ext mismatch",
            description="desc",
            severity="high",
            score_contribution=35,
        ),
        Indicator(
            rule_id="SUSPICIOUS_LOCATION",
            name="Bad location",
            description="desc",
            severity="medium",
            score_contribution=15,
        ),
    ]
    score, classification, explanation = apply_scoring(
        inds, file_type_name="PE executable", has_evidence=True
    )
    assert score == 50
    assert classification == "high"
    assert "score 50/100" in explanation
    assert "Ext mismatch" in explanation
    assert "Bad location" in explanation


def test_apply_scoring_no_indicators_unknown():
    score, classification, explanation = apply_scoring(
        [], file_type_name="unknown binary", has_evidence=False
    )
    assert score == 0
    assert classification == "unknown"
    assert "insufficient evidence" in explanation


def test_build_explanation_no_indicators_known_type():
    explanation = build_explanation([], 0, "low", "PDF document")
    assert "No suspicious indicators detected" in explanation
    assert "low risk" in explanation


def test_build_explanation_no_indicators_unknown_type():
    explanation = build_explanation([], 0, "unknown", "unknown binary")
    assert "No suspicious indicators detected for unknown binary" in explanation
    assert "insufficient evidence" in explanation


def test_detection_rule_score_contribution_range():
    for rule in [
        DetectionRule("R1", "n", "d", "low", 0),
        DetectionRule("R2", "n", "d", "critical", 100),
    ]:
        assert 0 <= rule.score_contribution <= 100
