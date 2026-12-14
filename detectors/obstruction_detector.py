"""Obstruction: refusing or cancelling is made harder than accepting."""
import re

from detectors.common import (MANAGE_WORDS, controls, finding, is_accept,
                              is_reject, items, normalise)

MANAGE = MANAGE_WORDS
CONSENT = re.compile(r"\b(cookie|consent|tracking)", re.I)
HARD_CANCEL = re.compile(
    r"\bto (cancel|unsubscribe|close (your )?account)\b[^.]{0,100}"
    r"\b(call|phone|write to|mail|visit|in person|fax)\b", re.I)
CANCEL_CONTROL = re.compile(
    r"\b(cancel(lation)?|unsubscribe|end membership|close (my )?account)\b", re.I)
HIDDEN_CANCEL_STEP = re.compile(
    r"\b(continue|confirm|proceed|complete|finish)\s+(with\s+)?(cancel(lation)?|unsubscrib)", re.I)


def detect_obstruction(website_data):
    findings = []
    groups = {}
    for control in controls(website_data):
        groups.setdefault(control.get("group"), []).append(control)

    for group, members in groups.items():
        context = " ".join(str(m.get("group_text", "")) for m in members)
        if not group or not CONSENT.search(context):
            continue
        texts = [normalise(m["text"]) for m in members]
        manage = next((m for m in members if MANAGE.search(m["text"])), None)
        if manage and any(map(is_accept, texts)) and not any(map(is_reject, texts)):
            findings.append(finding(
                "obstruction",
                f"Consent banner offers {', '.join(repr(t) for t in texts[:4])} "
                "but no direct reject option",
                "Accepting takes one click, while refusing appears to need extra steps.",
                0.6, manage.get("selector"), status="needs_verification",
                kind="hidden_reject"))

    all_controls = items(website_data, "buttons") + items(website_data, "links")
    visible_cancel = next(
        (c for c in all_controls
         if c.get("visible", True) and CANCEL_CONTROL.search(normalise(c.get("text")))
         and not CONSENT.search(str(c.get("group_text", "")))),
        None,
    )
    hidden_confirm = next(
        (c for c in all_controls
         if not c.get("visible", True) and HIDDEN_CANCEL_STEP.search(normalise(c.get("text")))),
        None,
    )
    if visible_cancel and hidden_confirm:
        findings.append(finding(
            "obstruction",
            f'Cancellation requires extra step: "{normalise(visible_cancel.get("text"))}" '
            f'leads to hidden "{normalise(hidden_confirm.get("text"))}" retention flow',
            "Cancelling is routed through an extra hidden confirmation step rather than "
            "completing directly.",
            0.65, visible_cancel.get("selector"), kind="cancel_obstruction"))

    page_text = normalise((website_data or {}).get("page_text"))
    match = HARD_CANCEL.search(page_text)
    if match:
        findings.append(finding(
            "obstruction", f'Cancellation instruction: "{match.group(0)}"',
            "Cancelling appears to require a slower channel than signing up. A longer "
            "process is not automatically deceptive.",
            0.55, kind="offline_cancel"))
    return findings
