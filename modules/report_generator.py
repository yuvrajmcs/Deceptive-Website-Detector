"""Module 4: combine extraction, detection and verification into one report."""
from datetime import datetime, timezone
import uuid

from detectors.common import normalise
from modules.detection_engine import DETECTORS

TITLES = {
    "preselection": "Preselection",
    "confirmshaming": "Confirmshaming",
    "false_urgency": "False urgency",
    "scarcity": "Scarcity claims",
    "visual_interference": "Visual interference",
    "hidden_costs": "Hidden costs",
    "obstruction": "Obstruction",
}

LIMITATIONS = [
    "Findings are indicators from a limited set of rules. They are not proof of intent, "
    "illegality or fraud.",
    "Only the submitted page (and at most one linked next stage) was inspected.",
    "Confidence values are hand-chosen heuristic scores, not measured probabilities.",
    "Only English wording is recognised. Text inside images, iframes and shadow DOM is "
    "not analysed.",
    "Websites can behave differently by region, account, device or time, and may block "
    "automated browsers.",
    "For safety the scanner blocks all requests that send data, so some behaviour could "
    "not be observed.",
]


def _boxes(website_data):
    """selector -> where that element sits on the screenshot."""
    boxes = {}
    for control in website_data.get("buttons", []) + website_data.get("links", []):
        if control.get("visible") and "x" in control:
            boxes[control["selector"]] = {k: control[k] for k in ("x", "y", "width", "height")}
    for box in website_data.get("inputs", []):
        if box.get("visible") and box.get("box"):
            boxes[box["selector"]] = box["box"]
    return boxes


def _extracted(website_data):
    """The visible controls that were read, so a user can see what was inspected."""
    def texts(key):
        return [c["text"] for c in website_data.get(key, [])
                if c.get("visible") and c.get("text")][:40]
    return {
        "buttons": texts("buttons"),
        "links": texts("links"),
        "choices": [{"label": c.get("label", ""), "checked": bool(c.get("checked"))}
                    for c in website_data.get("inputs", []) if c.get("visible")][:40],
    }


def build_report(website_data, detection, verification):
    boxes = _boxes(website_data)
    results = verification.get("verification_results", [])
    raw_findings = detection.get("patterns_detected", []) + verification.get("new_findings", [])
    findings, seen_findings = [], set()
    for entry in raw_findings:
        key = (entry.get("pattern"), normalise(entry.get("evidence")).lower())
        if key not in seen_findings:
            seen_findings.add(key)
            findings.append(entry)

    rows = []
    for entry in findings:
        check = next((r for r in results if r.get("finding_id") == entry["id"]), None)
        rows.append(dict(entry, title=TITLES[entry["pattern"]],
                         box=boxes.get(entry.get("selector")), verification=check or {
            "status": "not_tested", "observed_outcome": "No test was run for this finding",
            "expected_action": "", "evidence": ""}))

    extra_checks = [dict(r, title=TITLES[r["pattern"]]) for r in results
                    if not r.get("finding_id")]
    failed = {e["pattern"] for e in detection.get("errors", [])}
    categories = []
    for name in DETECTORS:
        count = sum(1 for r in rows if r["pattern"] == name)
        statuses = sorted({r["status"] for r in results
                           if r["pattern"] == name and r["status"] != "not_tested"})
        categories.append({
            "pattern": name, "title": TITLES[name], "findings": count,
            "checked": "detector failed" if name in failed else "page rules applied",
            "tests": ", ".join(statuses) or "not_tested"})

    all_checks = [r["verification"] for r in rows] + extra_checks
    verified = sum(1 for c in all_checks if c["status"] == "verified_discrepancy")
    no_discrepancy = sum(1 for c in all_checks if c["status"] == "no_discrepancy_observed")
    inconclusive = sum(1 for c in all_checks if c["status"] == "inconclusive")
    not_tested = sum(1 for c in all_checks if c["status"] == "not_tested")
    verification_summary = {
        "potential_indicators": len(rows),
        "verified_discrepancy": verified,
        "no_discrepancy_observed": no_discrepancy,
        "inconclusive": inconclusive,
        "not_tested": not_tested,
    }

    metadata = website_data.get("metadata", {})
    warning = metadata.get("warning")
    browser_errors = metadata.get("browser_errors", [])
    if browser_errors and not warning:
        warning = f"Browser reported {len(browser_errors)} script error(s) while loading the page."
    if failed and not warning:
        warning = (
            f"{len(failed)} detector(s) failed during inspection ({', '.join(sorted(failed))}); "
            "coverage is incomplete."
        )

    if rows or verified or no_discrepancy or inconclusive:
        summary = (
            f"{len(rows)} potential indicator(s) flagged; behaviour checks recorded "
            f"{verified} verified discrepancy/discrepancies, {no_discrepancy} with no discrepancy "
            f"observed, {inconclusive} inconclusive, and {not_tested} not tested. "
            "Potential indicators are heuristic signals, not proof of deceptive intent."
        )
    elif warning:
        summary = (
            "No indicators were extracted, but the scan completed with warnings. "
            "Do not treat this result as evidence that the website is free of deceptive design."
        )
    else:
        summary = (
            "No indicators were found by the rules used. This does not show that the "
            "website is free of deceptive design."
        )

    return {
        "id": uuid.uuid4().hex,
        "url": website_data.get("url"),
        "final_url": metadata.get("final_url"),
        "title": website_data.get("title"),
        "scanned_at": metadata.get("collected_at"),
        "scan_status": "completed_with_warnings" if warning or failed else "completed",
        "warning": warning,
        "summary": summary,
        "verification_summary": verification_summary,
        "detector_errors": detection.get("errors", []),
        "findings": rows,
        "other_checks": extra_checks,
        "categories": categories,
        "collected": {key: len(website_data.get(key, []))
                      for key in ("buttons", "links", "inputs", "forms")},
        "extracted": _extracted(website_data),
        "blocked_requests": metadata.get("blocked_requests", []),
        "proxy_events": metadata.get("proxy_events", []),
        "has_screenshot": bool(website_data.get("screenshots")),
        "limitations": LIMITATIONS,
    }


def build_failed_report(url, error, scanned_at=None):
    """Build a structured report when website extraction fails completely."""
    reason = str(error)
    category = getattr(error, "category", "extraction_error")
    source = getattr(error, "source", "scanner")
    http_status = getattr(error, "http_status", None)
    details = getattr(error, "details", {}) or {}
    timestamp = scanned_at or datetime.now(timezone.utc).isoformat(timespec="seconds")

    categories = [
        {
            "pattern": name,
            "title": TITLES[name],
            "findings": 0,
            "checked": "not run (extraction failed)",
            "tests": "not_tested",
        }
        for name in DETECTORS
    ]

    return {
        "id": uuid.uuid4().hex,
        "url": url,
        "final_url": details.get("url") or url,
        "title": None,
        "scanned_at": timestamp,
        "scan_status": "failed",
        "warning": reason,
        "failure": {
            "category": category,
            "source": source,
            "http_status": http_status,
            "reason": reason,
            "details": details,
        },
        "summary": (
            f"Scan failed before the page could be inspected ({reason}). "
            "No deceptive-design rules or behaviour tests were run, so this website "
            "must NOT be considered safe or free of deceptive patterns."
        ),
        "verification_summary": {
            "potential_indicators": 0,
            "verified_discrepancy": 0,
            "no_discrepancy_observed": 0,
            "inconclusive": 0,
            "not_tested": 0,
        },
        "detector_errors": [],
        "findings": [],
        "other_checks": [],
        "categories": categories,
        "collected": {"buttons": 0, "links": 0, "inputs": 0, "forms": 0},
        "extracted": {"buttons": [], "links": [], "choices": []},
        "blocked_requests": [],
        "proxy_events": [details] if source == "proxy" and details else [],
        "has_screenshot": False,
        "limitations": LIMITATIONS,
    }
