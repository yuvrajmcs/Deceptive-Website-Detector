"""Tests for network/proxy error diagnosis, failed-scan reports, and summary accuracy."""
import json
import socket
import threading
import time

import pytest
from werkzeug.serving import make_server

from app import create_app, history
from modules.net_safety import DNSResolutionError, SafetyPolicy, UnsafeURLError
from modules.report_generator import build_failed_report, build_report
from modules.scanner import scan
from modules.website_extractor import BrowserSession, ExtractionError, extract_website


def test_dns_error_is_subclass_of_unsafe_url_error():
    with pytest.raises(DNSResolutionError):
        SafetyPolicy().check_url("https://nonexistent.invalid.example")
    with pytest.raises(UnsafeURLError):
        SafetyPolicy().check_url("https://nonexistent.invalid.example")


def test_proxy_block_is_distinguished_from_destination_403():
    """A 403 from FilteringProxy (redirect to local) must report source='proxy', not destination."""
    def app(environ, start_response):
        if environ["PATH_INFO"] == "/demo/start":
            start_response("302 Found", [("Location", "/private")])
            return [b""]
        start_response("200 OK", [("Content-Type", "text/html")])
        return [b"<html><body>secret</body></html>"]

    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/demo/"
    try:
        with BrowserSession(SafetyPolicy(base)) as session:
            with pytest.raises(ExtractionError) as exc:
                extract_website(session, base + "start")
        err = exc.value
        assert err.source == "proxy"
        assert err.category == "policy_blocked"
        assert err.http_status == 403
        assert "safety proxy" in str(err).lower()
    finally:
        server.shutdown()


def test_destination_403_plain_vs_bot_protection():
    """Destination 403s must report source='destination' and distinguish WAF/challenge markers."""
    def app(environ, start_response):
        if environ["PATH_INFO"] == "/demo/plain403":
            start_response("403 Forbidden", [("Content-Type", "text/html")])
            return [b"<html><body>Access forbidden for your region.</body></html>"]
        start_response("403 Forbidden", [("Content-Type", "text/html"), ("Server", "cloudflare")])
        return [b"<html><body>Just a moment... Verify you are human (cf-browser-verification)</body></html>"]

    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/demo/"
    try:
        with BrowserSession(SafetyPolicy(base)) as session:
            with pytest.raises(ExtractionError) as plain_exc:
                extract_website(session, base + "plain403")
            with pytest.raises(ExtractionError) as bot_exc:
                extract_website(session, base + "bot403")

        assert plain_exc.value.source == "destination"
        assert plain_exc.value.category == "destination_forbidden"
        assert plain_exc.value.http_status == 403

        assert bot_exc.value.source == "destination"
        assert bot_exc.value.category == "bot_protection"
        assert bot_exc.value.http_status == 403
    finally:
        server.shutdown()


def test_unsupported_content_type_and_not_found():
    def app(environ, start_response):
        if environ["PATH_INFO"] == "/demo/data.json":
            start_response("200 OK", [("Content-Type", "application/json")])
            return [b'{"ok": true}']
        start_response("404 Not Found", [("Content-Type", "text/html")])
        return [b"<html><body>Missing</body></html>"]

    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/demo/"
    try:
        with BrowserSession(SafetyPolicy(base)) as session:
            with pytest.raises(ExtractionError) as ct_exc:
                extract_website(session, base + "data.json")
            with pytest.raises(ExtractionError) as nf_exc:
                extract_website(session, base + "missing.html")

        assert ct_exc.value.category == "unsupported_content_type"
        assert nf_exc.value.category == "destination_not_found"
        assert nf_exc.value.http_status == 404
    finally:
        server.shutdown()


def test_empty_html_response_raises_extraction_error(tmp_path):
    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/html; charset=utf-8")])
        return [b""]

    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/demo/"
    try:
        with BrowserSession(SafetyPolicy(base)) as session:
            with pytest.raises(ExtractionError) as empty_exc:
                extract_website(session, base + "empty.html")
        assert empty_exc.value.category == "empty_response"
        assert empty_exc.value.source == "destination"

        report = scan(base + "empty.html", SafetyPolicy(base), tmp_path, raise_on_failure=False)
        assert report["scan_status"] == "failed"
        assert report["failure"]["category"] == "empty_response"
    finally:
        server.shutdown()


def test_navigation_timeout_and_connection_timeout(monkeypatch):
    import modules.website_extractor as we

    def slow_app(environ, start_response):
        time.sleep(1.5)
        start_response("200 OK", [("Content-Type", "text/html")])
        return [b"<html><body>Too late</body></html>"]

    server = make_server("127.0.0.1", 0, slow_app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/demo/"
    monkeypatch.setattr(we, "NAVIGATION_TIMEOUT_MS", 300)
    try:
        with BrowserSession(SafetyPolicy(base)) as session:
            with pytest.raises(ExtractionError) as nav_exc:
                extract_website(session, base + "slow.html")
        assert nav_exc.value.category == "navigation_timeout"
        assert nav_exc.value.source == "browser"
    finally:
        server.shutdown()

    # Simulate proxy socket.create_connection timeout
    def timeout_connect(*args, **kwargs):
        raise socket.timeout("timed out")

    import modules.net_safety as ns
    monkeypatch.setattr(ns.socket, "create_connection", timeout_connect)
    with BrowserSession(SafetyPolicy("http://127.0.0.1:59999/demo/")) as session:
        with pytest.raises(ExtractionError) as conn_exc:
            extract_website(session, "http://127.0.0.1:59999/demo/test.html")
    assert conn_exc.value.category == "connection_timeout"
    assert conn_exc.value.source == "network"


def test_failed_scan_report_creation_and_flask_rendering(tmp_path):
    def app_403(environ, start_response):
        start_response("403 Forbidden", [("Content-Type", "text/html")])
        return [b"<html><body>Forbidden</body></html>"]

    server = make_server("127.0.0.1", 0, app_403, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/demo/"
    try:
        report = scan(base + "blocked.html", SafetyPolicy(base), tmp_path, raise_on_failure=False)
        assert report["scan_status"] == "failed"
        assert report["findings"] == []
        assert report["failure"]["category"] == "destination_forbidden"
        assert report["failure"]["source"] == "destination"
        assert report["failure"]["http_status"] == 403
        assert "must NOT be considered safe" in report["summary"]

        flask_app = create_app(base, tmp_path)
        client = flask_app.test_client()
        client.get("/")
        with client.session_transaction() as state:
            token = state["csrf"]

        started = client.post("/scan", data={"url": base + "blocked.html", "csrf": token},
                              headers={"Accept": "application/json"})
        assert started.status_code == 202
        job_url = f"/progress/{started.get_json()['job']}"
        for _ in range(100):
            state = client.get(job_url).get_json()
            if state["done"]:
                break
            time.sleep(0.1)
        assert state["done"] and state["status"] == "failed"
        assert state["report"] and state["error"]

        report_page = client.get(state["report"]).data.decode("utf-8")
        assert "Scan could not be completed" in report_page
        assert "Failure Diagnosis" in report_page
        assert "Nothing flagged" not in report_page
        assert "Kept its promise" not in report_page

        hist_page = client.get("/history").data.decode("utf-8")
        assert "Scan failed" in hist_page
        dash_page = client.get("/dashboard").data.decode("utf-8")
        assert "Scan failed" in dash_page
        assert "Nothing flagged" not in dash_page
    finally:
        server.shutdown()


def test_verification_summary_counts_all_statuses_distinctly():
    website_data = {
        "url": "https://example.test",
        "title": "Example",
        "buttons": [],
        "links": [],
        "inputs": [],
        "forms": [],
        "screenshots": [],
        "metadata": {"collected_at": "2026-01-01T00:00:00+00:00", "final_url": "https://example.test"},
    }
    detection = {
        "patterns_detected": [
            {"id": "F1", "pattern": "preselection", "status": "potential", "evidence": "e1", "explanation": "x1", "confidence": 0.8, "selector": "#a"},
            {"id": "F2", "pattern": "scarcity", "status": "potential", "evidence": "e2", "explanation": "x2", "confidence": 0.5, "selector": None},
            {"id": "F3", "pattern": "false_urgency", "status": "needs_verification", "evidence": "e3", "explanation": "x3", "confidence": 0.65, "selector": None},
        ],
        "errors": [],
    }
    verification = {
        "verification_results": [
            {"pattern": "preselection", "finding_id": "F1", "expected_action": "exp", "observed_outcome": "obs", "status": "verified_discrepancy", "evidence": ""},
            {"pattern": "scarcity", "finding_id": "F2", "expected_action": "exp", "observed_outcome": "not run", "status": "not_tested", "evidence": ""},
            {"pattern": "false_urgency", "finding_id": "F3", "expected_action": "exp", "observed_outcome": "unclear", "status": "inconclusive", "evidence": ""},
            {"pattern": "preselection", "finding_id": None, "expected_action": "exp", "observed_outcome": "ok", "status": "no_discrepancy_observed", "evidence": "", "kind": "consent_rejection"},
        ],
        "new_findings": [],
    }
    report = build_report(website_data, detection, verification)
    assert report["verification_summary"] == {
        "potential_indicators": 3,
        "verified_discrepancy": 1,
        "no_discrepancy_observed": 1,
        "inconclusive": 1,
        "not_tested": 1,
    }
    assert "3 potential indicator(s)" in report["summary"]
    assert "1 verified" in report["summary"]
    assert "1 with no discrepancy observed" in report["summary"]
    assert "1 inconclusive" in report["summary"]
    assert "1 not tested" in report["summary"]
