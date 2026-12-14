"""Visual interference: the 'no' choice is made much harder to see than 'yes'."""
import re

from detectors.common import (MANAGE_WORDS, controls, finding, is_accept,
                              is_reject, items, normalise)


def _rgb(value):
    numbers = re.findall(r"[\d.]+", str(value or ""))
    return [float(n) for n in numbers[:3]] if len(numbers) >= 3 else None


def contrast_ratio(foreground, background):
    """WCAG contrast ratio (1 = invisible, 21 = black on white) or None."""
    fg, bg = _rgb(foreground), _rgb(background)
    if fg is None or bg is None:
        return None

    def luminance(rgb):
        channels = [c / 255 for c in rgb]
        channels = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
                    for c in channels]
        return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]

    high, low = sorted((luminance(fg), luminance(bg)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def _differences(accept, reject):
    reasons = []
    accept_area = accept.get("width", 0) * accept.get("height", 0)
    reject_area = reject.get("width", 0) * reject.get("height", 0)
    if accept_area and reject_area and accept_area >= 2 * reject_area:
        reasons.append(f"the accept control is {accept_area / reject_area:.1f}x larger")
    if accept.get("font_size") and reject.get("font_size", 99) <= 0.8 * accept["font_size"]:
        reasons.append(f"refusal text is smaller ({reject['font_size']:g}px vs "
                       f"{accept['font_size']:g}px)")
    accept_contrast = contrast_ratio(accept.get("color"), accept.get("background_color"))
    reject_contrast = contrast_ratio(reject.get("color"), reject.get("background_color"))
    if accept_contrast and reject_contrast and reject_contrast < 3 <= accept_contrast:
        reasons.append(f"refusal text has low contrast ({reject_contrast:.1f}:1 vs "
                       f"{accept_contrast:.1f}:1)")
    if accept.get("has_background") and reject.get("has_background") is False:
        reasons.append("only the accept control is styled as a button")
    return reasons


def detect_visual_interference(website_data):
    groups = {}
    for control in controls(website_data):
        if control.get("group"):
            groups.setdefault(control["group"], []).append(control)

    hidden_reject_groups = {
        c["group"]
        for c in items(website_data, "buttons") + items(website_data, "links")
        if c.get("group") and not c.get("visible", True) and is_reject(c.get("text"))
    }

    findings = []
    for group_id, members in groups.items():
        accept = next((c for c in members if is_accept(c.get("text"))), None)
        if not accept:
            continue
        rejects = [c for c in members if is_reject(c.get("text"))]
        # When direct rejection is hidden in a second panel, compare accept vs the
        # visible settings/preferences control (e.g. "Manage Preferences").
        alternatives = rejects or [
            c for c in members
            if MANAGE_WORDS.search(normalise(c.get("text")))
            and (group_id in hidden_reject_groups or "cookie" in str(c.get("group_text", "")).lower())
        ]
        for alternative in alternatives:
            reasons = _differences(accept, alternative)
            # One small difference is normal design; need two.
            if len(reasons) >= 2:
                note = " (direct rejection is also hidden in a secondary panel)" if (
                    not rejects and group_id in hidden_reject_groups) else ""
                findings.append(finding(
                    "visual_interference",
                    f'"{normalise(accept["text"])}" vs "{normalise(alternative["text"])}": '
                    + "; ".join(reasons) + note,
                    "The two choices are not presented equally, which can steer the "
                    "user. Visual imbalance is an indicator, not proof.",
                    min(0.4 + 0.12 * len(reasons), 0.85), alternative.get("selector")))
    return findings[:5]
