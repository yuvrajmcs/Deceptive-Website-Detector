"""Scarcity: low-stock and high-demand claims."""
import re

from detectors.common import finding, is_disclaimer, normalise, text_lines

CLAIMS = [
    (re.compile(r"\bonly\s+\d+\s+([a-z]+\s+)?(left|remaining)\b", re.I), 0.6),
    (re.compile(r"\b\d+\s+(left in stock|rooms? left|seats? left)\b", re.I), 0.55),
    (re.compile(r"\b\d+\s+(people|others|shoppers|users)\s+(are\s+)?"
                r"(viewing|looking|watching|bought)", re.I), 0.6),
    (re.compile(r"\b(selling (out )?fast|almost (sold out|gone)|in high demand)\b", re.I), 0.5),
    (re.compile(r"\b(low stock|limited (stock|availability|quantity|seats|spots))\b", re.I), 0.4),
]


def detect_scarcity(website_data):
    findings = []
    seen_claims = set()
    for line in text_lines(website_data):
        if is_disclaimer(line):
            continue
        for pattern, confidence in CLAIMS:
            match = pattern.search(line)
            if match:
                claim_key = normalise(match.group(0)).lower()
                if claim_key in seen_claims:
                    break
                seen_claims.add(claim_key)
                findings.append(finding(
                    "scarcity", f'Scarcity claim: "{line}"',
                    "The page says availability is limited or demand is high. This "
                    "scanner cannot see real stock levels, so the claim may be true.",
                    confidence))
                break
    return findings[:5]
