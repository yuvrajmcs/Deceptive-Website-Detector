import pytest

from modules.detection_engine import DETECTORS, detect_patterns
from tests.test_cases import TEST_CASES
from tests.validate_dataset import validate
from modules.report_generator import build_report


def test_dataset_is_well_formed():
    assert validate() == []


@pytest.mark.parametrize("case", TEST_CASES, ids=lambda c: c["id"])
def test_dataset_case(case):
    output = detect_patterns(case["website_data"])
    assert output["errors"] == []
    found = {f["pattern"] for f in output["patterns_detected"]}
    assert found == set(case["expected_patterns"])


@pytest.mark.parametrize("data", [None, {}, {"buttons": None, "inputs": "junk"},
                                  {"page_text": None, "links": [None, 3, {}]}])
@pytest.mark.parametrize("name", DETECTORS)
def test_missing_or_broken_data_does_not_crash(name, data):
    assert DETECTORS[name](data) == []


def test_finding_format():
    case = next(c for c in TEST_CASES if c["id"] == "D01")
    found = detect_patterns(case["website_data"])["patterns_detected"][0]
    assert {"id", "pattern", "status", "evidence", "explanation", "confidence",
            "selector"} <= found.keys()
    assert found["status"] in ("potential", "needs_verification")
    assert 0 <= found["confidence"] <= 1


@pytest.mark.parametrize("name, text", [
    ("false_urgency", "Store opens at 9:00 daily"),
    ("scarcity", "We have 3 offices"),
    ("hidden_costs", "No service fee, ever"),
    ("obstruction", "To cancel, click the button in your account."),
])
def test_near_misses_are_not_flagged(name, text):
    assert DETECTORS[name]({"page_text": text}) == []


def test_one_broken_detector_does_not_stop_the_rest(monkeypatch):
    def broken(_):
        raise RuntimeError("boom")

    monkeypatch.setitem(DETECTORS, "scarcity", broken)
    output = detect_patterns({"page_text": "Hurry, sale ends tonight"})
    assert output["errors"][0]["pattern"] == "scarcity"
    assert output["patterns_detected"][0]["pattern"] == "false_urgency"


def test_report_lists_what_was_extracted():
    data = {"buttons": [{"text": "Buy", "visible": True, "selector": "b"},
                        {"text": "Hidden", "visible": False, "selector": "h"}],
            "inputs": [{"label": "Add insurance", "checked": True, "visible": True, "selector": "i"}]}
    report = build_report(data, {"patterns_detected": []}, {"verification_results": []})
    assert report["extracted"] == {"buttons": ["Buy"], "links": [],
                                   "choices": [{"label": "Add insurance", "checked": True}]}
