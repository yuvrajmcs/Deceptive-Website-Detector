"""The end-to-end pipeline: extract -> detect -> verify -> report."""
from pathlib import Path

from modules.detection_engine import detect_patterns
from modules.net_safety import SafetyPolicy
from modules.report_generator import build_failed_report, build_report
from modules.verification_engine import verify_findings
from modules.website_extractor import BrowserSession, ExtractionError, extract_website


def scan(url, policy=None, screenshot_dir=None, progress=None, *, raise_on_failure=True):
    """Scan one URL.  Raises ExtractionError if the page cannot be inspected
    unless raise_on_failure is False (which returns a failed-scan report for
    runtime extraction failures, while still rejecting unsafe input URLs).

    progress(stage, **details) is called as each real step starts, so the web
    page can show what the scanner is doing.
    """
    notify = progress or (lambda stage, **details: None)
    notify("open")
    temporary = Path(screenshot_dir) / "pending.png" if screenshot_dir else None
    try:
        with BrowserSession(policy or SafetyPolicy()) as session:
            website_data = extract_website(session, url, temporary)
            notify("detect")
            detection = detect_patterns(website_data)
            notify("verify", found=[f["pattern"] for f in detection["patterns_detected"]])
            verification = verify_findings(
                session, website_data, detection["patterns_detected"],
                lambda pattern: notify("test", pattern=pattern))
        notify("report")
        report = build_report(website_data, detection, verification)
        if temporary and temporary.exists():
            temporary.replace(temporary.with_name(f"{report['id']}.png"))
        return report
    except ExtractionError as error:
        if raise_on_failure or getattr(error, "category", None) == "policy_rejected_input":
            raise
        notify("report")
        return build_failed_report(url, error)
    finally:
        if temporary and temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                pass
