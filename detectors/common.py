"""Small helpers shared by all detectors.

Every detector takes website_data (a dict) and returns a list of findings.
Missing or odd fields must never crash a detector, so read data through
items() and text_lines().
"""
import re


def items(website_data, key):
    """website_data[key] as a list of dicts; anything missing becomes []."""
    value = (website_data or {}).get(key)
    if not isinstance(value, list):
        return []
    return [entry for entry in value if isinstance(entry, dict)]


def normalise(text):
    """Collapse spaces and turn curly apostrophes into straight ones."""
    text = str(text or "").replace("’", "'").replace("‘", "'")
    return re.sub(r"\s+", " ", text).strip()


def text_lines(website_data):
    page_text = str((website_data or {}).get("page_text") or "")
    return [line for line in (normalise(l) for l in page_text.split("\n")) if line]


def controls(website_data):
    """Visible buttons and links, the things a user can choose."""
    return [c for c in items(website_data, "buttons") + items(website_data, "links")
            if c.get("visible", True) and normalise(c.get("text"))]


ACCEPT_WORDS = re.compile(
    r"\b(accept|agree|allow|yes|subscribe|claim|upgrade|add|get|ok|got it)\b", re.I)
REJECT_WORDS = re.compile(
    r"\b(reject|decline|deny|refuse|no thanks|no,|not now|skip|maybe later|opt[- ]out|"
    r"necessary only|essential only|cancel|unsubscribe)", re.I)
MANAGE_WORDS = re.compile(
    r"\b(manage|settings|preferences|options|customi[sz]e|more choices)\b", re.I)
DISCLAIMER_LINE = re.compile(
    r"^\s*(academic\s+)?(demonstration|simulation)\s+(notice|note|disclaimer)\s*:", re.I)


def is_disclaimer(text):
    """True for explicit demo/academic meta-notices rather than user-facing claims."""
    return bool(DISCLAIMER_LINE.search(normalise(text)))


def is_reject(text):
    return bool(REJECT_WORDS.search(normalise(text)))


def is_accept(text):
    # "No, I don't want to get deals" contains "get" but is a refusal.
    return not is_reject(text) and bool(ACCEPT_WORDS.search(normalise(text)))


def finding(pattern, evidence, explanation, confidence, selector=None,
            status="potential", kind=None):
    """One finding in the shared format.

    confidence is a hand-chosen heuristic score (0-1), NOT a probability.
    """
    result = {
        "pattern": pattern,
        "status": status,
        "evidence": evidence[:300],
        "explanation": explanation,
        "confidence": round(confidence, 2),
        "selector": selector,
    }
    if kind:
        result["kind"] = kind
    return result
