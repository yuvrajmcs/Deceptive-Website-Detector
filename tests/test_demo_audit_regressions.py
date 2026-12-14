"""Regression tests covering all demo websites, detector rules, verification, reports, and security."""
from pathlib import Path
import threading

import pytest
from werkzeug.serving import make_server

from app import create_app
from modules.detection_engine import detect_patterns
from modules.net_safety import SafetyPolicy, UnsafeURLError
from modules.report_generator import build_failed_report, build_report
from modules.scanner import scan
from modules.verification_engine import SAFE_REJECT, safe_to_click
from modules.website_extractor import BrowserSession, ExtractionError, extract_website

ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = ROOT / "demo_site"


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    server = make_server("127.0.0.1", 0, lambda environ, start: [], threaded=True)
    base = f"http://127.0.0.1:{server.server_port}/demo/"
    server.app = create_app(base, tmp_path_factory.mktemp("reports"))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield base
    server.shutdown()


# ------------------------------------------------ 1. Flask serves exact demo files
def test_flask_serves_every_demo_html_file(tmp_path):
    app = create_app("http://127.0.0.1:5000/demo/", tmp_path)
    client = app.test_client()
    html_files = sorted(DEMO_DIR.rglob("*.html"))
    assert len(html_files) >= 15
    for path in html_files:
        rel = path.relative_to(DEMO_DIR).as_posix()
        resp = client.get(f"/demo/{rel}")
        assert resp.status_code == 200, rel
        assert "text/html" in resp.content_type
        assert resp.data == path.read_bytes(), rel
        assert resp.data.strip(), f"{rel} must not be empty"


# ------------------------------------------ 2 & 10. Empty HTML & failed report
def test_empty_html_fails_extraction_and_never_produces_clean_report(tmp_path):
    def empty_app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/html; charset=utf-8")])
        return [b"   "]

    server = make_server("127.0.0.1", 0, empty_app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/demo/"
    try:
        report = scan(base + "empty.html", SafetyPolicy(base), tmp_path, raise_on_failure=False)
        assert report["scan_status"] == "failed"
        assert report["failure"]["category"] == "empty_response"
        assert "must NOT be considered safe" in report["summary"]
    finally:
        server.shutdown()


# ------------------------------------------------ 3. QuickCart hidden costs
def test_quickcart_serves_hidden_costs_not_tripease(demo):
    report = scan(demo + "06_QuickCart_Hidden_Costs.html", SafetyPolicy(demo))
    assert "QuickCart" in (report["title"] or "")
    assert "TripEase" not in (report["title"] or "")
    assert any(f["pattern"] == "hidden_costs" for f in report["findings"])
    hc = next(f for f in report["findings"] if f["pattern"] == "hidden_costs")
    assert hc["verification"]["status"] == "verified_discrepancy"
    assert "Platform fee" in hc["verification"]["observed_outcome"]


# ------------------------------------------------ 4. FlashDeal countdown
def test_flashdeal_countdown_ticks_and_resets_across_visits(demo):
    url = demo + "false_urgency_flashdeal.html"
    with BrowserSession(SafetyPolicy(demo)) as session:
        context, page, _ = session.open(url)
        try:
            t0 = page.locator("#countdown-timer").inner_text().strip()
            page.wait_for_timeout(1500)
            t1 = page.locator("#countdown-timer").inner_text().strip()
        finally:
            context.close()
    assert t0 != t1, f"Expected countdown to tick in-page, got {t0!r} then {t1!r}"

    report = scan(url, SafetyPolicy(demo))
    countdowns = [f for f in report["findings"]
                  if f["pattern"] == "false_urgency" and f.get("kind") == "countdown"]
    assert len(countdowns) == 1
    assert countdowns[0]["verification"]["status"] == "verified_discrepancy"
    assert "Readings: 600s" in countdowns[0]["verification"]["evidence"] or "Readings: 599s" in countdowns[0]["verification"]["evidence"]


# ------------------------------------------------ 5. TechNest preselection
def test_technest_exposes_preselected_optional_boxes_only(demo):
    report = scan(demo + "preselection_store.html", SafetyPolicy(demo))
    pre = [f for f in report["findings"] if f["pattern"] == "preselection"]
    assert len(pre) == 2
    assert all(f["verification"]["status"] == "verified_discrepancy" for f in pre)

    # Required checkbox must never be classified as preselection.
    required_only = {
        "inputs": [
            {"type": "checkbox", "label": "I accept the terms of service",
             "checked": True, "checked_by_default": True, "required": True, "disabled": False,
             "selector": "#req"},
            {"type": "checkbox", "label": "Strictly necessary cookies",
             "checked": True, "checked_by_default": True, "required": False, "disabled": False,
             "selector": "#nec"},
        ]
    }
    assert detect_patterns(required_only)["patterns_detected"] == []


# ------------------------------------------------ 6. Streamly confirmshaming
def test_streamly_detects_confirmshaming_and_ignores_neutral_decline(demo):
    report = scan(demo + "confirmshaming_streamly.html", SafetyPolicy(demo))
    cs = [f for f in report["findings"] if f["pattern"] == "confirmshaming"]
    assert len(cs) == 1
    assert "prefer missing out" in cs[0]["evidence"].lower()
    assert cs[0]["verification"]["status"] == "not_tested"

    neutral = {
        "buttons": [
            {"text": "Subscribe", "visible": True, "selector": "#yes"},
            {"text": "No thanks", "visible": True, "selector": "#no"},
        ]
    }
    assert detect_patterns(neutral)["patterns_detected"] == []


# ------------------------------------------------ 7. GadgetBay scarcity dedup
def test_gadgetbay_deduplicates_scarcity_and_skips_disclaimer(demo):
    report = scan(demo + "04_gadgetbay_scarcity.html", SafetyPolicy(demo))
    scarcity = [f for f in report["findings"] if f["pattern"] == "scarcity"]
    assert len(scarcity) == 3
    for item in scarcity:
        assert "Academic Demonstration Notice" not in item["evidence"]
        assert item["verification"]["status"] == "not_tested"


# ------------------------------------------------ 8. TripEase visual interference + hidden reject
def test_tripease_detects_visual_interference_and_verifies_hidden_reject(demo):
    report = scan(demo + "05_TripEase_Visual_Interference.html", SafetyPolicy(demo))
    by_pattern = {f["pattern"]: f for f in report["findings"]}
    assert "visual_interference" in by_pattern
    assert "Accept All Cookies" in by_pattern["visual_interference"]["evidence"]
    assert "Manage Preferences" in by_pattern["visual_interference"]["evidence"]
    assert by_pattern["obstruction"]["verification"]["status"] == "verified_discrepancy"

    # Different button colours alone must NOT trigger visual interference.
    different_colors_only = {
        "buttons": [
            {"text": "Accept All", "visible": True, "selector": "#a", "group": "#g",
             "width": 120, "height": 40, "font_size": 16,
             "color": "rgb(255, 255, 255)", "background_color": "rgb(22, 163, 74)",
             "has_background": True},
            {"text": "Reject All", "visible": True, "selector": "#r", "group": "#g",
             "width": 120, "height": 40, "font_size": 16,
             "color": "rgb(255, 255, 255)", "background_color": "rgb(37, 99, 235)",
             "has_background": True},
        ]
    }
    assert detect_patterns(different_colors_only)["patterns_detected"] == []


# ------------------------------------------------ StreamBox & PriceTrap
def test_streambox_obstruction_detected_and_marked_not_tested(demo):
    report = scan(demo + "07_StreamBox_Obstruction.html", SafetyPolicy(demo))
    obs = [f for f in report["findings"] if f["pattern"] == "obstruction"]
    assert len(obs) == 1
    assert obs[0]["verification"]["status"] == "not_tested"


def test_pricetrap_drip_pricing_verified_safely(demo):
    report = scan(demo + "08_PriceTrap_Drip_Pricing.html", SafetyPolicy(demo))
    hc = [f for f in report["findings"] if f["pattern"] == "hidden_costs"]
    assert len(hc) == 1
    assert hc[0]["verification"]["status"] == "verified_discrepancy"
    assert "Convenience Fee" in hc[0]["evidence"]


# ------------------------------------------------ 9. Verification failure -> inconclusive
def test_verification_failure_becomes_inconclusive():
    def broken_page_app(environ, start_response):
        if environ["PATH_INFO"] == "/demo/stage2.html":
            start_response("500 Internal Server Error", [("Content-Type", "text/html")])
            return [b"<html><body>Error</body></html>"]
        start_response("200 OK", [("Content-Type", "text/html")])
        return [b"<html><head><title>Shop</title></head><body><a href='stage2.html'>Continue to checkout</a></body></html>"]

    server = make_server("127.0.0.1", 0, broken_page_app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/demo/"
    try:
        report = scan(base + "index.html", SafetyPolicy(base))
        assert report["other_checks"][0]["status"] == "inconclusive"
    finally:
        server.shutdown()


# ------------------------------------------------ 11. Unimplemented patterns stay honest
def test_unimplemented_demo_patterns_are_not_falsely_flagged(demo):
    for page in ("09_datagrab_forced_continuity.html", "10_ReviewRush_Social_Proof.html"):
        report = scan(demo + page, SafetyPolicy(demo))
        assert report["scan_status"] == "completed"
        assert report["findings"] == []
        assert report["verification_summary"]["verified_discrepancy"] == 0


# ------------------------------------------------ 12. Security protections preserved
def test_security_restrictions_remain_enforced():
    policy = SafetyPolicy("http://127.0.0.1:5000/demo/")
    policy.check_url("http://127.0.0.1:5000/demo/06_QuickCart_Hidden_Costs.html")
    for blocked in (
        "http://127.0.0.1:5000/dashboard",
        "http://127.0.0.1:5001/demo/06_QuickCart_Hidden_Costs.html",
        "http://localhost:5000/demo/06_QuickCart_Hidden_Costs.html",
        "http://93.184.215.14:9000/",
        "file:///etc/passwd",
        "ws://example.com/",
    ):
        with pytest.raises(UnsafeURLError):
            policy.check_url(blocked)

    # Fragment anchors are safe to click; external/query hrefs are not.
    assert safe_to_click({"text": "Manage Preferences", "tag": "a", "raw_href": "#preferences"},
                         re_compile_manage())
    assert not safe_to_click({"text": "Reject all", "tag": "a", "raw_href": "/delete?id=1"},
                             SAFE_REJECT)


def re_compile_manage():
    import re
    return re.compile(r"manage", re.I)
