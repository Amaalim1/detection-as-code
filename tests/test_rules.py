"""Run with `pytest`. Checks lint, conversion and every rule's true/false-positive cases."""
import pytest
from dac.common import rule_files, load_yaml, case_file_for
from dac.matcher import event_matches
from dac.validate import validate_all
from dac.convert import build_all


def test_repo_lint_is_clean():
    assert validate_all() == []


def test_all_rules_convert_to_kql():
    assert len(build_all()) == len(rule_files())


@pytest.mark.parametrize("path", rule_files(), ids=lambda p: p.name)
def test_rule_cases(path):
    detection = load_yaml(path)["detection"]
    cases = load_yaml(case_file_for(path))
    assert cases.get("true_positives"), "add at least one true positive"
    assert cases.get("false_positives"), "add at least one false positive"
    for c in cases["true_positives"]:
        assert event_matches(detection, c["event"]), f"MISSED: {c['description']}"
    for c in cases["false_positives"]:
        assert not event_matches(detection, c["event"]), f"FALSE ALERT: {c['description']}"
