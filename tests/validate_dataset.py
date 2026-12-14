"""Check the structure of the synthetic dataset (not the detectors).

Run:  python tests/validate_dataset.py
"""
import sys
from collections import Counter

try:
    from tests.test_cases import TEST_CASES
except ImportError:  # run directly as a script
    from test_cases import TEST_CASES

CASE_FIELDS = {"id", "category", "description", "website_data", "expected_patterns",
               "requires_verification"}
DATA_FIELDS = {"url", "title", "page_text", "buttons", "links", "forms", "screenshots",
               "metadata"}
COUNTS = {"deceptive": 6, "normal": 5, "borderline": 4}


def validate(cases=TEST_CASES):
    """Return a list of problems; an empty list means the dataset is well formed."""
    problems = []
    if len(cases) != 15:
        problems.append(f"expected 15 cases, found {len(cases)}")
    duplicates = [i for i, n in Counter(c.get("id") for c in cases).items() if n > 1]
    if duplicates:
        problems.append(f"duplicate ids: {duplicates}")
    found = Counter(c.get("category") for c in cases)
    if dict(found) != COUNTS:
        problems.append(f"category counts {dict(found)} differ from {COUNTS}")
    for case in cases:
        name = case.get("id", "?")
        missing = CASE_FIELDS - case.keys()
        if missing:
            problems.append(f"{name}: missing fields {sorted(missing)}")
            continue
        missing = DATA_FIELDS - case["website_data"].keys()
        if missing:
            problems.append(f"{name}: website_data missing {sorted(missing)}")
        if case["category"] == "normal" and case["expected_patterns"]:
            problems.append(f"{name}: normal cases must expect no patterns")
        if case["category"] == "borderline" and not case["requires_verification"]:
            problems.append(f"{name}: borderline cases must require verification")
    return problems


if __name__ == "__main__":
    issues = validate()
    for issue in issues:
        print("PROBLEM:", issue)
    print("Dataset OK: 15 cases" if not issues else f"{len(issues)} problem(s)")
    sys.exit(1 if issues else 0)
