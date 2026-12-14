"""Hidden costs: extra fees that appear beside or after the headline price."""
import re

from detectors.common import finding, text_lines

FEE = re.compile(
    r"\b((service|convenience|processing|booking|handling|platform|facility|resort|"
    r"cancellation|admin(istration)?) (fee|charge)s?|surcharge|"
    r"(fees?|taxes|charges) (are )?(added|calculated|applied) at checkout|"
    r"(additional|extra) (fees|charges))\b", re.I)
NEGATED = re.compile(r"\b(no|zero|without|free of)\b[^.]{0,25}\b(fee|charge|surcharge)", re.I)


def detect_hidden_costs(website_data):
    findings = []
    for line in text_lines(website_data):
        if FEE.search(line) and not NEGATED.search(line):
            findings.append(finding(
                "hidden_costs", f'Additional-cost wording: "{line}"',
                "An extra charge is mentioned. Whether it is hidden depends on when "
                "it is disclosed compared with the advertised price.",
                0.4, status="needs_verification"))
    return findings[:5]
