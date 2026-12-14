"""Flask web application.

    python app.py            normal mode: scan public websites only
    python app.py --demo     also serve and allow scanning the built-in test pages
"""
import argparse
import json
import os
import re
import secrets
import socket
import threading
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from flask import (Flask, abort, jsonify, redirect, render_template, request,
                   send_from_directory, session, url_for)

from modules.net_safety import SafetyPolicy
from modules.scanner import scan
from modules.website_extractor import ExtractionError

ROOT = Path(__file__).parent
REPORTS = ROOT / "reports"
DEMO = ROOT / "demo_site"


def history(reports_dir, limit=50):
    """Recent saved reports, newest first, plus totals across all of them."""
    audits = []
    for path in Path(reports_dir).glob("*.json"):
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
            findings = report.get("findings", [])
            other_checks = report.get("other_checks", [])
            checks = [f["verification"] for f in findings] + other_checks
            audits.append({
                "id": report["id"], "url": report["url"], "when": report["scanned_at"],
                "scan_status": report.get("scan_status", "completed"),
                "failure_reason": (report.get("failure") or {}).get("reason") or report.get("warning"),
                "indicators": len(findings),
                "differences": sum(c["status"] == "verified_discrepancy" for c in checks),
                "patterns": [f.get("pattern") for f in findings],
                "statuses": [c["status"] for c in checks]})
        except (OSError, ValueError, KeyError, TypeError):
            continue  # a damaged or older file must not break the pages
    audits.sort(key=lambda a: a["when"] or "", reverse=True)
    totals = {"audits": len(audits),
              "indicators": sum(a["indicators"] for a in audits),
              "differences": sum(a["differences"] for a in audits)}
    return audits[:limit], totals


def create_app(demo_base=None, reports_dir=REPORTS):
    """demo_base is e.g. 'http://127.0.0.1:5000/demo/' when demo mode is on."""
    app = Flask(__name__)
    app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    app.config["TEMPLATES_AUTO_RELOAD"] = True  # never serve an old page layout
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(exist_ok=True)
    one_scan_at_a_time = threading.Lock()

    jobs = {}  # job id -> progress of a background scan

    @app.context_processor
    def page_data():
        """Values every page needs for its header and command palette."""
        audits, _ = history(reports_dir)
        return {"demo_base": demo_base,
                "notices": [a for a in audits if a["differences"]][:4]}

    def home(error=None, url="", status=200):
        session.setdefault("csrf", secrets.token_hex(16))
        audits, totals = history(reports_dir, limit=None)
        patterns = Counter(p for a in audits for p in a["patterns"])
        statuses = Counter(s for a in audits for s in a["statuses"])
        totals["sites"] = len({urlsplit(a["url"]).netloc for a in audits})
        failed_count = sum(a.get("scan_status") == "failed" for a in audits)
        return render_template("dashboard.html", error=error, url=url, csrf=session["csrf"],
                               totals=totals, failed_count=failed_count,
                               patterns=patterns, statuses=statuses,
                               recent=audits[:6], timeline=audits[:12][::-1],
                               page="dashboard"), status

    @app.get("/dashboard")
    def dashboard():
        return home()

    @app.get("/")
    def index():
        session.setdefault("csrf", secrets.token_hex(16))
        return render_template("landing.html", csrf=session["csrf"], url="", error=None,
                               totals=history(reports_dir)[1])

    @app.get("/history")
    def show_history():
        audits, totals = history(reports_dir)
        failed_count = sum(a.get("scan_status") == "failed" for a in audits)
        return render_template("history.html", audits=audits, totals=totals,
                               failed_count=failed_count, page="history")

    @app.get("/style-guide")
    def style_guide():
        return render_template("styleguide.html", page="style")

    @app.errorhandler(404)
    def not_found(_):
        return render_template("error.html"), 404

    def run_scan(url, progress=None):
        """Scan and save.  Returns (report_id, error_message, http_status)."""
        try:
            report = scan(url, SafetyPolicy(demo_base), reports_dir, progress,
                          raise_on_failure=False)
            (reports_dir / f"{report['id']}.json").write_text(
                json.dumps(report, indent=2), encoding="utf-8")
            if report.get("scan_status") == "failed":
                reason = (report.get("failure") or {}).get("reason") or report.get("warning") or "The scan failed."
                return report["id"], reason, 200
            return report["id"], None, 200
        except ExtractionError as error:
            return None, str(error), 400
        except Exception:
            app.logger.exception("Scan failed")
            return None, "The scan failed unexpectedly. See the terminal for details.", 500
        finally:
            one_scan_at_a_time.release()

    @app.post("/scan")
    def start_scan():
        # The page's script asks for JSON and polls; without scripts the form
        # still works and simply waits for the finished report.
        wants_json = request.accept_mimetypes.best == "application/json"

        def fail(message, url, status):
            if wants_json:
                return jsonify(error=message), status
            return home(message, url, status)

        # Stops other websites from making your browser start scans.
        if not session.get("csrf") or request.form.get("csrf") != session["csrf"]:
            return fail("The form expired. Please reload and try again.", "", 400)
        url = request.form.get("url", "").strip()
        if url and "://" not in url:
            url = "https://" + url
        if not one_scan_at_a_time.acquire(blocking=False):
            return fail("Another scan is running. Please wait a moment.", url, 429)

        if not wants_json:
            report_id, error, status = run_scan(url)
            if report_id:
                return redirect(url_for("show_report", report_id=report_id))
            return home(error, url, status)

        job_id = secrets.token_hex(16)
        job = jobs[job_id] = {"stage": "open", "found": [], "tests": [], "done": False}
        for old in list(jobs)[:-20]:  # keep memory small
            jobs.pop(old, None)

        def progress(stage, found=None, pattern=None):
            job["stage"] = stage
            if found is not None:
                job["found"] = found
            if pattern:
                job["tests"] = job["tests"] + [pattern]

        def work():
            report_id, error, _ = run_scan(url, progress)
            job.update(done=True, error=error,
                       status="failed" if (report_id and error) else ("rejected" if error else "completed"),
                       report=f"/report/{report_id}" if report_id else None)

        threading.Thread(target=work, daemon=True).start()
        return jsonify(job=job_id), 202

    @app.get("/progress/<job_id>")
    def scan_progress(job_id):
        if job_id not in jobs:
            abort(404)
        return jsonify(jobs[job_id])

    def report_file(report_id, extension):
        if not re.fullmatch(r"[0-9a-f]{32}", report_id):
            abort(404)
        path = reports_dir / f"{report_id}.{extension}"
        if not path.is_file():
            abort(404)
        return path

    @app.get("/report/<report_id>")
    def show_report(report_id):
        report = json.loads(report_file(report_id, "json").read_text(encoding="utf-8"))
        recent = list(reversed(history(reports_dir, limit=10)[0]))  # oldest first
        series = {key: [a[key] for a in recent] for key in ("indicators", "differences")}
        return render_template("results.html", report=report, series=series, page="report")

    @app.get("/report/<report_id>/<kind>")
    def download(report_id, kind):
        if kind not in ("json", "png"):
            abort(404)
        path = report_file(report_id, kind)
        return send_from_directory(path.parent, path.name)

    @app.get("/demo/<path:name>")
    def demo(name):
        if not demo_base:
            abort(404)
        return send_from_directory(DEMO, name)

    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Deceptive website design detector")
    parser.add_argument("--demo", action="store_true", help="enable the local test pages")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", 5000)))
    options = parser.parse_args()
    base = f"http://127.0.0.1:{options.port}/demo/" if options.demo else None
    # Two copies on one port can both start on Windows, and the old one keeps
    # answering with old pages.  Refuse to start the second.
    with socket.socket() as probe:
        probe.settimeout(1)
        if probe.connect_ex(("127.0.0.1", options.port)) == 0:
            raise SystemExit(f"Port {options.port} is already in use. Stop the other copy of "
                             "this app (Ctrl+C in its terminal), or pass --port with another number.")
    # Listens on this computer only.
    create_app(base).run(host="127.0.0.1", port=options.port, threaded=True)
