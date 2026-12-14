"""Preselection: optional boxes that are already ticked."""
import re

from detectors.common import finding, items, normalise

OPTIONAL = re.compile(
    r"\b(newsletter|marketing|promot|offers?|insurance|donat|protection|warranty|add|"
    r"partners?|third[- ]part|analytics|advertis|personali[sz]|share|subscribe|"
    r"premium|priority|tips?)", re.I)
REQUIRED = re.compile(r"\b(necessary|essential|required|strictly|terms (of|and)|privacy policy)\b", re.I)
HARMLESS = re.compile(r"\b(remember me|keep me signed in|same as (billing|shipping))\b", re.I)


def detect_preselection(website_data):
    findings = []
    for box in items(website_data, "inputs"):
        label = normalise(box.get("label"))
        checked = box.get("checked_by_default", box.get("checked"))
        if not checked or box.get("disabled") or box.get("required"):
            continue
        if REQUIRED.search(label) or HARMLESS.search(label):
            continue
        optional = bool(OPTIONAL.search(label))
        # A radio group normally has a default; only paid/marketing ones matter.
        if box.get("type") == "radio" and not optional:
            continue
        findings.append(finding(
            "preselection",
            f'{box.get("type", "checkbox")} "{label or "(no label)"}" is selected by default',
            "The option appears optional yet is selected before the user does anything."
            if optional else
            "The option is selected by default. From its label it is unclear whether "
            "it is optional.",
            0.8 if optional else 0.45, box.get("selector"),
            kind="optional" if optional else "unclear"))
    return findings[:10]
