"""Module 3: Promise -> Action -> Outcome verification.

Every test starts in a fresh, empty browser context.  Only low-risk actions are
taken: reading state, reloading, following a plain "view cart"-style link, and
pressing cookie-banner buttons that cannot submit a form.  All non-GET network
requests are blocked by the browser session.

When the outcome cannot be observed, the answer is "inconclusive".
"""
import re
import time
from urllib.parse import urlsplit

from playwright.sync_api import Error as PlaywrightError

from detectors.common import controls, finding, is_reject, items, normalise, text_lines
from detectors.hidden_costs_detector import FEE, NEGATED
from detectors.obstruction_detector import CONSENT
from detectors.preselection_detector import REQUIRED
from modules.website_extractor import ExtractionError

TIMER_WAIT_SECONDS = 5

# Deliberately narrower than the detectors' list: these are the only texts we click.
SAFE_REJECT = re.compile(
    r"\b(reject|decline|deny|refuse|necessary only|essential only|only (necessary|essential)|"
    r"no,? thanks|opt[- ]out)\b", re.I)
SAFE_MANAGE = re.compile(
    r"\b(manage|cookie settings|settings|preferences|customi[sz]e|more options|more choices)\b", re.I)
RISKY = re.compile(
    r"\b(buy|pay|order|purchase|subscribe|confirm|delete|remove|submit|send|sign ?up|register|"
    r"donate|cancel|unsubscribe|log ?out)\b", re.I)
STAGE_LINK = re.compile(r"\b(checkout|view (cart|basket)|review|continue|proceed|next step)\b", re.I)
CONSENT_VALUE = re.compile(
    r"(analytics|marketing|advertising|ads|tracking|personali[sz]ation)\w*[\"']?\s*[:=]\s*[\"']?"
    r"(true|false|granted|denied|yes|no|1|0)\b", re.I)


def result(finding_or_pattern, expected, observed, status, evidence="", kind=None):
    is_finding = isinstance(finding_or_pattern, dict)
    entry = {
        "pattern": finding_or_pattern["pattern"] if is_finding else finding_or_pattern,
        "finding_id": finding_or_pattern.get("id") if is_finding else None,
        "expected_action": expected,
        "observed_outcome": observed,
        "status": status,
        "evidence": evidence,
    }
    if kind:
        entry["kind"] = kind
    return entry


def safe_to_click(control, label_pattern):
    """True only for a button that cannot navigate away or submit anything."""
    text = normalise(control.get("text"))
    if not label_pattern.search(text) or RISKY.search(text):
        return False
    if control.get("tag") == "a":
        href = (control.get("raw_href") or "").strip().lower()
        return href == "" or href.startswith("#") or href.startswith("javascript:")
    # Inside a form, anything but type="button" would submit it.
    return not control.get("in_form") or control.get("type") == "button"


# ---------------------------------------------------------------- preselection
def verify_preselection(session, url, entry):
    expected = "An optional choice should not be selected before the user acts"
    context, page, _ = session.open(url)
    try:
        box = page.locator(entry["selector"])
        if box.count() != 1:
            return result(entry, expected, "The control could not be found again",
                          "inconclusive")
        if not box.is_checked():
            return result(entry, expected, "The control was not selected on a fresh load",
                          "no_discrepancy_observed", "Checked state: false")
        optional = entry.get("kind") == "optional"
        return result(
            entry, expected, "The control was already selected on a fresh page load",
            "verified_discrepancy" if optional else "inconclusive",
            "Checked state read before any interaction: true"
            + ("" if optional else ". It is unclear whether this choice is optional."))
    finally:
        context.close()


# ------------------------------------------------------------------- countdown
def timer_seconds(line):
    match = re.search(r"\b(\d{1,2}):(\d{2})(?::(\d{2}))?\b", line)
    if match:
        first, second, third = match.groups()
        if third is None:
            return int(first) * 60 + int(second)
        return int(first) * 3600 + int(second) * 60 + int(third)
    match = re.search(r"\b(\d+)\s*(minutes?|mins?|seconds?)\b", line, re.I)
    if match:
        return int(match.group(1)) * (1 if match.group(2).lower().startswith("sec") else 60)
    return None


def read_timer(page, template):
    """Find the line that matches the original one, ignoring its digits."""
    for line in page.inner_text("body").split("\n"):
        line = normalise(line)
        if re.sub(r"\d+", "#", line) == template:
            return timer_seconds(line)
    return None


def judge_timer(first, second, elapsed):
    """Return (status, description) for two readings taken `elapsed` seconds apart."""
    fall = first - second
    if fall < elapsed / 2:
        return ("verified_discrepancy",
                f"After {elapsed:.0f}s a new visit showed {second}s remaining versus {first}s "
                "before: the countdown did not move with real time")
    if abs(fall - elapsed) <= 4:
        return ("no_discrepancy_observed",
                f"The countdown fell by {fall}s in {elapsed:.0f}s, consistent with a fixed deadline")
    return ("inconclusive", f"The countdown changed by {fall}s in {elapsed:.0f}s")


def verify_countdown(session, url, entry):
    expected = "A real deadline keeps counting down, even for a new visitor"
    line = entry["evidence"].split('"', 1)[-1].rsplit('"', 1)[0]
    template = re.sub(r"\d+", "#", normalise(line))
    readings = []
    for attempt in range(2):
        context, page, _ = session.open(url)
        try:
            readings.append((read_timer(page, template), time.monotonic()))
            if attempt == 0:
                page.wait_for_timeout(TIMER_WAIT_SECONDS * 1000)
        finally:
            context.close()
    (first, t1), (second, t2) = readings
    if first is None or second is None:
        return result(entry, expected, "The countdown could not be read on both visits",
                      "inconclusive")
    if re.search(r"minutes?|mins?", line, re.I) and ":" not in line:
        return result(entry, expected, "The countdown only shows whole minutes, too coarse "
                      "to compare over a few seconds", "inconclusive")
    status, observed = judge_timer(first, second, t2 - t1)
    return result(entry, expected, observed, status, f"Readings: {first}s then {second}s")


# ------------------------------------------------------------- consent reject
def _storage_text(context, page):
    cookies = " ".join(f"{c['name']}={c['value']}" for c in context.cookies())
    local = page.evaluate(
        "() => Object.entries(localStorage).map(([k, v]) => k + '=' + v).join(' ')")
    return f"{cookies} {local}".replace("%22", '"').replace("%3A", ":")


def _optional_boxes(page):
    boxes = page.evaluate(
        """() => Array.from(document.querySelectorAll('input[type=checkbox]')).map((e, i) => ({
             key: e.id || e.name || String(i), checked: e.checked, disabled: e.disabled,
             label: e.labels && e.labels.length ? e.labels[0].textContent
                    : (e.getAttribute('aria-label') || '') }))""")
    cookie_words = re.compile(
        r"analytics|marketing|advertis|tracking|personali[sz]|statistic|performance|targeting",
        re.I)
    return {b["key"]: b["checked"] for b in boxes
            if not b["disabled"] and not REQUIRED.search(b["label"])
            and cookie_words.search(b["label"] + " " + b["key"])}


def judge_rejection(storage, boxes_before, boxes_after):
    """Decide whether optional categories stayed off after pressing reject."""
    values = {m.group(1).lower(): m.group(2).lower() for m in CONSENT_VALUE.finditer(storage)}
    if values:
        enabled = sorted(k for k, v in values.items() if v in ("true", "granted", "yes", "1"))
        if enabled:
            return ("verified_discrepancy",
                    f"Stored consent still enables: {', '.join(enabled)}")
        return ("no_discrepancy_observed",
                f"Stored consent disables: {', '.join(sorted(values))}")
    switched_on = [k for k, on in boxes_after.items() if on and not boxes_before.get(k)]
    if switched_on:
        return ("verified_discrepancy",
                f"Pressing reject switched optional boxes ON: {', '.join(switched_on)}")
    if boxes_after and not any(boxes_after.values()):
        return ("no_discrepancy_observed", "All optional category boxes are off afterwards")
    return ("inconclusive",
            "No stored consent choice could be read that shows what rejecting did")


def verify_rejection(session, url, control, entry=None):
    label = normalise(control["text"])
    target = entry or "preselection"
    expected = f'"{label}" should leave optional cookie categories disabled'
    context, page, log = session.open(url)
    try:
        button = page.locator(control["selector"])
        if button.count() != 1 or not button.is_visible():
            return result(target, expected, "The button was not available on a fresh load",
                          "inconclusive", kind="consent_rejection")
        before = _optional_boxes(page)
        blocked_before = len(log["blocked"])
        button.click()
        page.wait_for_timeout(1200)
        if len(log["blocked"]) > blocked_before:
            return result(target, expected, "Pressing the button tried to send data, which the "
                          "scanner blocks, so the outcome is unknown", "inconclusive",
                          kind="consent_rejection")
        status, observed = judge_rejection(
            _storage_text(context, page), before, _optional_boxes(page))
        return result(target, expected, observed, status,
                      f'Clicked "{label}" ({control["selector"]}) in an empty browser session',
                      kind="consent_rejection")
    finally:
        context.close()


# ----------------------------------------------------------------- obstruction
def verify_hidden_reject(session, url, entry):
    expected = "Refusing should take no more steps than accepting"
    context, page, _ = session.open(url)
    try:
        button = page.locator(entry["selector"])
        label = button.inner_text() if button.count() == 1 else ""
        details = button.evaluate(
            """e => ({tag: e.tagName.toLowerCase(), type: (e.getAttribute('type') || '').toLowerCase(),
                      in_form: !!e.closest('form'), raw_href: e.getAttribute('href')})"""
        ) if button.count() == 1 else {}
        if not safe_to_click(dict(details, text=label), SAFE_MANAGE):
            return result(entry, expected, "The settings control is not safe to press "
                          "automatically", "not_tested")
        button.click()
        page.wait_for_timeout(800)
        measured = page.evaluate(
            """() => Array.from(document.querySelectorAll(
                 'button, [role=button], input[type=button], a'
               )).filter(e => {
                 const r = e.getBoundingClientRect(), s = getComputedStyle(e);
                 return s.visibility !== 'hidden' && s.display !== 'none'
                        && +s.opacity > 0.05 && r.width > 0 && r.height > 0;
               }).map(e => {
                 const r = e.getBoundingClientRect(), s = getComputedStyle(e);
                 return {
                   text: (e.innerText || e.value || e.getAttribute('aria-label') || '').replace(/\\s+/g, ' ').trim(),
                   area: Math.round(r.width * r.height),
                   font: parseFloat(s.fontSize) || 0,
                 };
               })"""
        )
        reject = next((m for m in measured if SAFE_REJECT.search(m["text"])), None)
        if not reject:
            return result(entry, expected, f'No reject option was found after pressing '
                          f'"{normalise(label)}"', "inconclusive")
        accept = next((m for m in measured if re.search(r"\b(accept|agree|allow)\b", m["text"], re.I)), None)
        extra_note = ""
        if accept and reject["area"] > 0 and accept["area"] >= 2 * reject["area"]:
            extra_note = (f'; revealed reject "{reject["text"]}" is smaller '
                          f'({accept["area"] / reject["area"]:.1f}x smaller, '
                          f'{reject["font"]:g}px vs {accept["font"]:g}px)')
        return result(entry, expected,
                      f'Accepting takes 1 click; rejecting takes at least 2 '
                      f'("{normalise(label)}" then "{reject["text"]}")', "verified_discrepancy",
                      "Measured by opening the settings panel" + extra_note)
    finally:
        context.close()


# ---------------------------------------------------------------- hidden costs
def fee_lines(data):
    return [l for l in text_lines(data) if FEE.search(l) and not NEGATED.search(l)]


PRICE_CONTEXT = re.compile(r"([₹$€£]\s*\d|\b(total|price|ticket|cart|subtotal|checkout)\b)", re.I)


def find_stage_link(website_data):
    """A plain same-site link to the next stage, e.g. 'View cart'."""
    origin = urlsplit(website_data.get("url", ""))
    for link in items(website_data, "links"):
        text = normalise(link.get("text"))
        target = urlsplit(link.get("href", ""))
        if (STAGE_LINK.search(text) and not RISKY.search(text) and link.get("visible")
                and (target.scheme, target.netloc) == (origin.scheme, origin.netloc)
                and target.path != origin.path and not RISKY.search(target.path + target.query)):
            return link
    return None


def find_stage_button(website_data):
    """A non-form button (e.g. 'Continue') that advances an in-page pricing flow."""
    if not PRICE_CONTEXT.search(str((website_data or {}).get("page_text") or "")):
        return None
    for button in items(website_data, "buttons"):
        text = normalise(button.get("text"))
        if (button.get("visible") and not button.get("in_form")
                and button.get("type") in ("button", "")
                and STAGE_LINK.search(text) and not RISKY.search(text)
                and button.get("selector")):
            return button
    return None


def _compare_stage_fees(website_data, later_text, evidence, target, expected):
    later = {"page_text": later_text}
    later_fees = fee_lines(later)
    if not later_fees:
        return result(target, expected, "No extra fee lines appeared on the next stage",
                      "no_discrepancy_observed", evidence, kind="stage_comparison")
    shape = lambda line: re.sub(r"[^a-z]+", " ", FEE.search(line).group(0).lower()).strip()
    disclosed = {shape(l) for l in fee_lines(website_data)}
    new = [l for l in later_fees if shape(l) not in disclosed]
    if new:
        return result(target, expected, "Charges appear only at the later stage: "
                      + "; ".join(new[:3]), "verified_discrepancy", evidence,
                      kind="stage_comparison")
    return result(target, expected, "The later fees were already mentioned on the first page",
                  "no_discrepancy_observed", evidence, kind="stage_comparison")


def verify_hidden_costs(session, website_data, link, entry=None):
    target = entry or "hidden_costs"
    expected = "Extra charges should be disclosed before the next purchase stage"
    context, page, _ = session.open(link["href"])
    try:
        later_text = page.inner_text("body")
    finally:
        context.close()
    evidence = f'Followed the link "{normalise(link["text"])}" without submitting anything'
    return _compare_stage_fees(website_data, later_text, evidence, target, expected)


def verify_hidden_costs_button(session, website_data, button, entry=None):
    target = entry or "hidden_costs"
    expected = "Extra charges should be disclosed before the next purchase stage"
    url = website_data["url"]
    label = normalise(button.get("text"))
    context, page, log = session.open(url)
    try:
        locator = page.locator(button["selector"])
        if locator.count() != 1 or not locator.is_visible():
            return result(target, expected, "The stage button was not available on a fresh load",
                          "inconclusive", kind="stage_comparison")
        blocked_before = len(log["blocked"])
        clicks = 0
        for _ in range(2):
            if locator.count() != 1 or not locator.is_visible() or locator.is_disabled():
                break
            current_label = normalise(locator.inner_text())
            if RISKY.search(current_label):
                break
            locator.click()
            clicks += 1
            page.wait_for_timeout(400)
            if len(log["blocked"]) > blocked_before:
                return result(target, expected, "Advancing the stage tried to send data, which "
                              "the scanner blocks, so the outcome is unknown", "inconclusive",
                              kind="stage_comparison")
        later_text = page.inner_text("body")
    finally:
        context.close()
    if clicks == 0:
        return result(target, expected, "No safe stage step could be advanced", "inconclusive",
                      kind="stage_comparison")
    evidence = f'Clicked "{label}" ({clicks} step(s)) without submitting forms or payment data'
    return _compare_stage_fees(website_data, later_text, evidence, target, expected)


# ---------------------------------------------------------------- orchestrator
def verify_findings(session, website_data, findings, progress=None):
    """Run the supported safe tests.

    Returns {"verification_results": [...], "new_findings": [...]}.  A test can
    reveal a problem no static detector saw; that becomes a new finding.
    """
    url = website_data["url"]
    results, new_findings = [], []

    def run(entry_or_pattern, test, *args):
        if progress:
            progress(entry_or_pattern["pattern"] if isinstance(entry_or_pattern, dict)
                     else entry_or_pattern)
        try:
            results.append(test(*args))
        except (PlaywrightError, ExtractionError) as error:
            results.append(result(entry_or_pattern, "Run the test", "The test could not be "
                                  f"completed: {str(error).splitlines()[0]}", "inconclusive"))

    reasons = {
        "scarcity": "Real stock or demand levels cannot be observed from outside",
        "confirmshaming": "Tone of wording has no behaviour to test",
        "visual_interference": "Already measured from layout; no interaction applies",
        "false_urgency": "Only countdown timers can be tested",
        "obstruction": "Testing an offline or account-only process is not safe or possible",
    }
    tested_boxes = countdowns = 0
    for entry in findings:
        pattern, kind = entry["pattern"], entry.get("kind")
        if pattern == "preselection" and entry.get("selector") and tested_boxes < 3:
            tested_boxes += 1
            run(entry, verify_preselection, session, url, entry)
        elif kind == "countdown" and countdowns < 1:
            countdowns += 1
            run(entry, verify_countdown, session, url, entry)
        elif kind == "hidden_reject":
            run(entry, verify_hidden_reject, session, url, entry)
        elif pattern != "hidden_costs":
            results.append(result(entry, "No supported test", reasons.get(pattern, "Test limit "
                                  "reached for this scan"), "not_tested"))

    # Promise-Action-Outcome for cookie rejection runs even without a finding.
    for control in controls(website_data):
        if (CONSENT.search(control.get("group_text", "")) and is_reject(control["text"])
                and safe_to_click(control, SAFE_REJECT)):
            run("preselection", verify_rejection, session, url, control)
            break

    cost_findings = [f for f in findings if f["pattern"] == "hidden_costs"]
    link = find_stage_link(website_data)
    stage_btn = None if link else find_stage_button(website_data)
    if link or stage_btn:
        first = cost_findings[0] if cost_findings else None
        if link:
            run(first or "hidden_costs", verify_hidden_costs, session, website_data, link, first)
        else:
            run(first or "hidden_costs", verify_hidden_costs_button, session, website_data, stage_btn, first)
        cost_findings = cost_findings[1:]
        outcome = results[-1]
        if not first and outcome["status"] == "verified_discrepancy":
            extra = finding("hidden_costs", outcome["observed_outcome"],
                            "Found by comparing this page with the next stage.", 0.8,
                            status="needs_verification")
            extra["id"] = outcome["finding_id"] = f"F{len(findings) + 1}"
            new_findings.append(extra)
    for entry in cost_findings:
        results.append(result(entry, "Compare with a later purchase stage",
                              "No safe plain link to a later stage was available", "not_tested"))

    return {"verification_results": results, "new_findings": new_findings}
