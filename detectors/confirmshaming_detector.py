"""Confirmshaming: refusal options worded to make the user feel bad."""
import re

from detectors.common import controls, finding, items, normalise

SHAMING = [
    re.compile(r"\bno\b.{0,20}\bi\s+(don't|do not|hate|'?d rather|would rather|prefer|am not|"
               r"'m not|like paying|enjoy paying|want to (pay more|miss))", re.I),
    re.compile(r"\bi\s+(don't|do not) (want|like|need|care about)\b.{0,40}"
               r"\b(sav|money|deal|discount|offer|protect|safe|secur|health|improv)", re.I),
    re.compile(r"\bi('d| would)? (rather|prefer to)\b.{0,30}\b(pay|miss|lose|stay|risk)", re.I),
    re.compile(r"\bi('ll| will)? (pay full price|miss out|take the risk|risk it)\b", re.I),
    re.compile(r"\bi (like|love|enjoy) paying (full|more)\b", re.I),
]


def detect_confirmshaming(website_data):
    choices = controls(website_data) + [
        {"text": i.get("label"), "selector": i.get("selector")}
        for i in items(website_data, "inputs")]
    findings, seen = [], set()
    for choice in choices:
        text = normalise(choice.get("text"))
        if text not in seen and any(p.search(text) for p in SHAMING):
            seen.add(text)
            findings.append(finding(
                "confirmshaming", f'Choice label: "{text}"',
                "The wording of this choice appears designed to make refusing feel "
                "foolish or guilty. Tone is partly subjective.",
                0.75, choice.get("selector")))
    return findings
