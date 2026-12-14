"""Unit tests for the decision rules, plus real-browser tests on the demo pages."""
import json
import threading
import time

import pytest
from werkzeug.serving import make_server

from app import create_app, history
from modules.net_safety import SafetyPolicy, UnsafeURLError
from modules.scanner import scan
from modules.verification_engine import (judge_rejection, judge_timer, safe_to_click,
                                         SAFE_REJECT, timer_seconds)
from modules.website_extractor import ExtractionError


# ------------------------------------------------------------------ pure rules
@pytest.mark.parametrize("line, seconds", [("ends in 10:00", 600), ("1:02:03 left", 3723),
                                           ("5 minutes left", 300), ("soon", None)])
def test_timer_seconds(line, seconds):
    assert timer_seconds(line) == seconds


def test_timer_judgement():
    assert judge_timer(600, 600, 6)[0] == "verified_discrepancy"
    assert judge_timer(600, 594, 6)[0] == "no_discrepancy_observed"
    assert judge_timer(600, 100, 6)[0] == "inconclusive"


def test_rejection_judgement():
    assert judge_rejection('consent={"analytics":true}', {}, {})[0] == "verified_discrepancy"
    assert judge_rejection('consent={"analytics":false}', {}, {})[0] == "no_discrepancy_observed"
    assert judge_rejection("", {"a": False}, {"a": True})[0] == "verified_discrepancy"
    assert judge_rejection("", {}, {})[0] == "inconclusive"
    assert judge_rejection("", {"a": True}, {"a": True})[0] == "inconclusive"


@pytest.mark.parametrize("control, allowed", [
    ({"text": "Reject all", "tag": "button"}, True),
    ({"text": "Reject all", "tag": "button", "in_form": True}, False),
    ({"text": "Reject order", "tag": "button"}, False),
    ({"text": "Reject all", "tag": "a", "raw_href": "/opt-out?user=1"}, False),
    ({"text": "Buy now", "tag": "button"}, False),
])
def test_only_harmless_controls_are_clicked(control, allowed):
    assert safe_to_click(control, SAFE_REJECT) is allowed


# ---------------------------------------------------------------- URL safety
@pytest.mark.parametrize("url", [
    "", "ftp://example.com", "file:///etc/passwd", "javascript:alert(1)",
    "http://127.0.0.1/", "http://localhost/", "http://10.0.0.1/", "http://192.168.1.1/",
    "http://169.254.169.254/latest/meta-data", "http://[::1]/", "http://[::ffff:127.0.0.1]/",
    "http://2130706433/", "http://0.0.0.0/", "http://user:pw@93.184.215.14/",
    "http://93.184.215.14:22/",
])
def test_unsafe_urls_are_rejected(url):
    with pytest.raises(UnsafeURLError):
        SafetyPolicy().check_url(url)


def test_demo_prefix_is_the_only_local_exception():
    policy = SafetyPolicy("http://127.0.0.1:5000/demo/")
    policy.check_url("http://127.0.0.1:5000/demo/honest.html")
    for url in ("http://127.0.0.1:5000/", "http://127.0.0.1:5000/demo/../report",
                "http://127.0.0.1:5000/demo/%2e%2e/report", "http://127.0.0.1:5001/demo/x"):
        with pytest.raises(UnsafeURLError):
            policy.check_url(url)


# ------------------------------------------------------------- real browser
@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    server = make_server("127.0.0.1", 0, lambda environ, start: [], threaded=True)
    base = f"http://127.0.0.1:{server.server_port}/demo/"
    server.app = create_app(base, tmp_path_factory.mktemp("reports"))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield base
    server.shutdown()


def run(demo, page):
    return scan(demo + page, SafetyPolicy(demo))


def statuses(report):
    rows = {f["pattern"]: f["verification"]["status"] for f in report["findings"]}
    checks = {c.get("kind"): c["status"] for c in report["other_checks"]}
    return rows, checks


def test_deceptive_page(demo):
    rows, checks = statuses(run(demo, "deceptive.html"))
    assert rows.keys() == {"preselection", "confirmshaming", "false_urgency", "scarcity",
                           "visual_interference", "hidden_costs", "obstruction"}
    assert rows["preselection"] == "verified_discrepancy"
    assert rows["false_urgency"] == "verified_discrepancy"
    assert rows["hidden_costs"] == "verified_discrepancy"
    assert checks["consent_rejection"] == "verified_discrepancy"


def test_honest_page(demo):
    report = run(demo, "honest.html")
    assert report["findings"] == []
    assert statuses(report)[1]["consent_rejection"] == "no_discrepancy_observed"


def test_borderline_page(demo):
    rows, _ = statuses(run(demo, "borderline.html"))
    assert rows["false_urgency"] == "no_discrepancy_observed"
    assert rows["scarcity"] == "not_tested"
    assert rows["obstruction"] == "verified_discrepancy"


def test_redirect_to_local_address_is_blocked():
    """A permitted page that redirects elsewhere on this machine must not get there."""
    reached = []

    def app(environ, start_response):
        if environ["PATH_INFO"].startswith("/demo/"):
            start_response("302 Found", [("Location", "/secret")])
        else:
            reached.append(environ["PATH_INFO"])
            start_response("200 OK", [("Content-Type", "text/html")])
        return [b""]

    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/demo/"
    try:
        with pytest.raises(ExtractionError):
            scan(base + "page.html", SafetyPolicy(base))
    finally:
        server.shutdown()
    assert reached == []


def test_web_form_rejects_bad_input(tmp_path):
    client = create_app(None, tmp_path).test_client()
    assert client.post("/scan", data={"url": "example.com"}).status_code == 400  # no token
    client.get("/")
    with client.session_transaction() as state:
        token = state["csrf"]
    response = client.post("/scan", data={"url": "http://127.0.0.1/", "csrf": token})
    assert response.status_code == 400
    assert b"private or reserved" in response.data
    assert client.get("/demo/honest.html").status_code == 404
    assert client.get("/report/../app.py").status_code == 404


def test_background_scan_reports_progress(tmp_path):
    client = create_app(None, tmp_path).test_client()
    client.get("/")
    with client.session_transaction() as state:
        token = state["csrf"]
    started = client.post("/scan", data={"url": "http://127.0.0.1/", "csrf": token},
                          headers={"Accept": "application/json"})
    assert started.status_code == 202
    job = f"/progress/{started.get_json()['job']}"
    for _ in range(100):
        state = client.get(job).get_json()
        if state["done"]:
            break
        time.sleep(0.2)
    assert state["done"] and "private or reserved" in state["error"]
    assert state["report"] is None
    assert client.get("/progress/unknown").status_code == 404


def test_history_report_and_other_pages_render(tmp_path):
    report_id = "a" * 32
    (tmp_path / "bad.json").write_text("not json", encoding="utf-8")
    (tmp_path / f"{report_id}.json").write_text(json.dumps({
        "id": report_id, "url": "https://shop.example", "title": "<b>Shop</b>",
        "scanned_at": "2026-01-01T00:00:00", "scan_status": "completed", "warning": None,
        "summary": "s", "has_screenshot": False, "blocked_requests": [], "limitations": ["x"],
        "collected": {"buttons": 1, "links": 0, "inputs": 0, "forms": 0},
        "categories": [{"pattern": "scarcity", "title": "Scarcity", "findings": 1,
                        "checked": "page rules applied", "tests": "not_tested"}],
        "findings": [{"pattern": "scarcity", "title": "Scarcity", "evidence": "<script>x</script>",
                      "explanation": "e", "status": "potential", "confidence": 0.5, "box": None,
                      "verification": {"status": "verified_discrepancy", "observed_outcome": "o",
                                       "expected_action": "", "evidence": ""}}],
        "other_checks": []}), encoding="utf-8")
    assert history(tmp_path)[1] == {"audits": 1, "indicators": 1, "differences": 1}
    client = create_app(None, tmp_path).test_client()
    for path in ("/", "/dashboard", "/history", "/style-guide", f"/report/{report_id}"):
        response = client.get(path)
        assert response.status_code == 200, path
    page = client.get(f"/report/{report_id}").data
    assert b"<script>x</script>" not in page   # text from scanned pages stays text
    assert client.get("/report/" + "b" * 32).status_code == 404
