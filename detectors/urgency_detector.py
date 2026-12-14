"""False urgency: pressure phrases and countdown timers."""
import re

from detectors.common import finding, is_disclaimer, text_lines

PHRASES = re.compile(
    r"\b(hurry|act now|act fast|last chance|limited[- ]time|ends (soon|tonight|today|in)|"
    r"offer expires|expires in|today only|only today|don't miss out|before it's too late|"
    r"deal ends|sale ends)\b", re.I)
TIMER = re.compile(r"\b(\d{1,2}:\d{2}(:\d{2})?)\b|\b\d+\s*(minutes?|mins?|seconds?)\s+(left|remaining)\b", re.I)
TIMER_CONTEXT = re.compile(r"\b(offer|deal|sale|discount|reserved|expire|left|remaining|ends|hurry)", re.I)
STATIC_ZERO_PROSE = re.compile(r"\b(hits|reaches|at|to)\s+0{1,2}:00(?::00)?\b", re.I)


def detect_false_urgency(website_data):
    findings = []
    seen = set()
    lines = text_lines(website_data)
    for index, line in enumerate(lines):
        if is_disclaimer(line):
            continue
        prev_line = lines[index - 1] if index > 0 else ""
        timer_match = TIMER.search(line)
        is_static_zero = bool(STATIC_ZERO_PROSE.search(line)) and timer_match and timer_match.group(1) in ("00:00", "0:00", "00:00:00")
        has_timer = bool(timer_match) and not is_static_zero and (
            bool(TIMER_CONTEXT.search(line))
            or (bool(TIMER_CONTEXT.search(prev_line)) and not is_disclaimer(prev_line))
        )
        phrase = PHRASES.search(line)
        if has_timer:
            key = ("countdown", line.lower())
            if key not in seen:
                seen.add(key)
                findings.append(finding(
                    "false_urgency", f'Countdown-style message: "{line}"',
                    "A countdown pressures a quick decision. It is only deceptive if the "
                    "deadline is not real, which needs checking.",
                    0.65, status="needs_verification", kind="countdown"))
        elif phrase:
            key = ("phrase", line.lower())
            if key not in seen:
                seen.add(key)
                findings.append(finding(
                    "false_urgency", f'Urgency phrase: "{line}"',
                    "Urgent wording can rush a decision. A genuine deadline is legitimate, "
                    "so this is only an indicator.",
                    0.45, kind="phrase"))
    return findings[:5]
