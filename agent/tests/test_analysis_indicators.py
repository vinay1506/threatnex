"""THREATNEX Endpoint Agent — detection rules and indicator tests.

Rules are conservative and explainable: no single rule implies malware.
"""

from pathlib import Path

from app.analysis.file_type import FileTypeResult
from app.analysis.indicators import (
    RULE_BY_ID,
    DetectionRule,
    evaluate_indicators,
)
from app.analysis.models import Indicator


def _ft(category: str, name: str = "PE executable") -> FileTypeResult:
    return FileTypeResult(
        name=name, mime_type=None, category=category, confidence="high"
    )


def _indicators(**kwargs) -> list[Indicator]:
    defaults = dict(
        file_type=_ft("executable"),
        file_name="sample.exe",
        file_path="/opt/app/sample.exe",
        extension="exe",
        entropy=None,
        file_size=1000,
    )
    defaults.update(kwargs)
    return evaluate_indicators(**defaults)


def test_clean_executable_no_indicators():
    inds = _indicators()
    assert inds == []


def test_extension_mismatch_flagged():
    inds = _indicators(file_name="document.txt", extension="txt")
    assert len(inds) == 1
    assert inds[0].rule_id == "EXTENSION_MISMATCH"
    assert inds[0].score_contribution == 35
    assert inds[0].severity == "high"


def test_double_extension_flagged():
    inds = _indicators(file_name="report.pdf.exe", extension="exe")
    rule_ids = [i.rule_id for i in inds]
    assert rule_ids == ["DOUBLE_EXTENSION"], rule_ids
    assert inds[0].score_contribution == 25


def test_double_extension_image_exe():
    inds = _indicators(file_name="photo.jpg.exe", extension="exe")
    assert [i.rule_id for i in inds] == ["DOUBLE_EXTENSION"]


def test_double_extension_not_flagged_for_single_extension():
    inds = _indicators(file_name="setup.exe", extension="exe")
    assert all(i.rule_id != "DOUBLE_EXTENSION" for i in inds)


def test_double_extension_not_flagged_when_penultimate_is_not_doc_or_img():
    inds = _indicators(file_name="data.bin.exe", extension="exe")
    assert all(i.rule_id != "DOUBLE_EXTENSION" for i in inds)


def test_high_entropy_executable_flagged():
    inds = _indicators(entropy=7.8)
    assert [i.rule_id for i in inds] == ["HIGH_ENTROPY_EXECUTABLE"]
    assert inds[0].score_contribution == 20
    assert inds[0].severity == "medium"


def test_entropy_at_threshold_not_flagged():
    # Rule triggers strictly above 7.0.
    inds = _indicators(entropy=7.0)
    assert all(i.rule_id != "HIGH_ENTROPY_EXECUTABLE" for i in inds)


def test_high_entropy_not_flagged_without_entropy_value():
    inds = _indicators(entropy=None)
    assert all(i.rule_id != "HIGH_ENTROPY_EXECUTABLE" for i in inds)


def test_high_entropy_nonexecutable_not_flagged():
    inds = evaluate_indicators(
        file_type=_ft("document"),
        file_name="report.pdf",
        file_path="/opt/app/report.pdf",
        extension="pdf",
        entropy=7.9,
        file_size=1000,
    )
    assert all(i.rule_id != "HIGH_ENTROPY_EXECUTABLE" for i in inds)


def test_executable_in_tmp_flagged(tmp_path):
    # macOS resolves /tmp to /private/tmp; the raw-path check must still catch it.
    inds = _indicators(file_path="/tmp/threatnex/evil.exe")
    assert "SUSPICIOUS_LOCATION" in [i.rule_id for i in inds]


def test_executable_in_var_tmp_flagged():
    inds = _indicators(file_path="/var/tmp/evil.exe")
    assert "SUSPICIOUS_LOCATION" in [i.rule_id for i in inds]


def test_executable_in_dev_shm_flagged():
    inds = _indicators(file_path="/dev/shm/evil.exe")
    assert "SUSPICIOUS_LOCATION" in [i.rule_id for i in inds]


def test_executable_in_normal_dir_not_flagged():
    inds = _indicators(file_path="/opt/app/evil.exe")
    assert "SUSPICIOUS_LOCATION" not in [i.rule_id for i in inds]


def test_document_in_tmp_not_flagged():
    inds = evaluate_indicators(
        file_type=_ft("document"),
        file_name="report.pdf",
        file_path="/tmp/report.pdf",
        extension="pdf",
        entropy=None,
        file_size=1000,
    )
    assert inds == []


def test_script_in_tmp_gets_both_location_rules():
    inds = evaluate_indicators(
        file_type=_ft("script", "Python script"),
        file_name="payload.py",
        file_path="/var/tmp/payload.py",
        extension="py",
        entropy=None,
        file_size=1000,
    )
    rule_ids = [i.rule_id for i in inds]
    assert "SUSPICIOUS_LOCATION" in rule_ids
    assert "SCRIPT_IN_UNUSUAL_LOCATION" in rule_ids
    assert sum(i.score_contribution for i in inds) == 25


def test_text_in_tmp_not_flagged():
    inds = evaluate_indicators(
        file_type=_ft("text", "text file"),
        file_name="notes.txt",
        file_path="/tmp/notes.txt",
        extension="txt",
        entropy=None,
        file_size=1000,
    )
    assert inds == []


def test_all_rules_combined_score():
    inds = _indicators(
        file_name="document.txt",
        file_path="/tmp/document.txt",
        entropy=7.5,
    )
    rule_ids = sorted(i.rule_id for i in inds)
    assert rule_ids == [
        "EXTENSION_MISMATCH",
        "HIGH_ENTROPY_EXECUTABLE",
        "SUSPICIOUS_LOCATION",
    ]
    assert sum(i.score_contribution for i in inds) == 70


def test_evaluation_is_deterministic():
    kwargs = dict(
        file_type=_ft("executable"),
        file_name="report.txt",
        file_path="/tmp/report.txt",
        extension="txt",
        entropy=7.5,
        file_size=123456,
    )
    first = evaluate_indicators(**kwargs)
    second = evaluate_indicators(**kwargs)
    assert [(i.rule_id, i.score_contribution, i.severity) for i in first] == [
        (i.rule_id, i.score_contribution, i.severity) for i in second
    ]


def test_indicator_model_validation():
    import pytest

    ind = Indicator(
        rule_id="TEST_RULE",
        name="Test",
        description="A test indicator",
        severity="low",
        score_contribution=5,
    )
    assert ind.score_contribution == 5

    with pytest.raises(Exception):
        Indicator(
            rule_id="X",
            name="Y",
            description="Z",
            severity="bogus",
            score_contribution=5,
        )


def test_detection_rule_to_indicator():
    rule = DetectionRule(
        rule_id="R1",
        name="Rule One",
        description="desc",
        severity="medium",
        score_contribution=7,
    )
    ind = rule.to_indicator()
    assert ind.rule_id == "R1"
    assert ind.score_contribution == 7


def test_all_rules_have_unique_ids():
    ids = [r.rule_id for r in RULE_BY_ID.values()]  # RULE_BY_ID keys
    assert len(ids) == len(set(ids))
    assert set(ids) == {
        "EXTENSION_MISMATCH",
        "DOUBLE_EXTENSION",
        "HIGH_ENTROPY_EXECUTABLE",
        "SUSPICIOUS_LOCATION",
        "SCRIPT_IN_UNUSUAL_LOCATION",
    }
