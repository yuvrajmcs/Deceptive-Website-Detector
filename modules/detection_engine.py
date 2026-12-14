"""Module 2: run every detector over website_data."""
from detectors.common import normalise
from detectors.confirmshaming_detector import detect_confirmshaming
from detectors.hidden_costs_detector import detect_hidden_costs
from detectors.obstruction_detector import detect_obstruction
from detectors.preselection_detector import detect_preselection
from detectors.scarcity_detector import detect_scarcity
from detectors.urgency_detector import detect_false_urgency
from detectors.visual_interference_detector import detect_visual_interference

DETECTORS = {
    "preselection": detect_preselection,
    "confirmshaming": detect_confirmshaming,
    "false_urgency": detect_false_urgency,
    "scarcity": detect_scarcity,
    "visual_interference": detect_visual_interference,
    "hidden_costs": detect_hidden_costs,
    "obstruction": detect_obstruction,
}


def detect_patterns(website_data):
    """Return {"patterns_detected": [...], "errors": [...]}.

    A crash in one detector is reported, not hidden, and does not stop the others.
    """
    detected, errors = [], []
    seen = set()
    for name, detector in DETECTORS.items():
        try:
            for entry in detector(website_data):
                key = (entry.get("pattern"), normalise(entry.get("evidence")).lower())
                if key not in seen:
                    seen.add(key)
                    detected.append(entry)
        except Exception as error:  # keep the other six running
            errors.append({"pattern": name, "error": f"{type(error).__name__}: {error}"})
    for number, entry in enumerate(detected, 1):
        entry["id"] = f"F{number}"
    return {"patterns_detected": detected, "errors": errors}
