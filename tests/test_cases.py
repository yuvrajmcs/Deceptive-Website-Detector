"""Synthetic test cases: 6 deceptive, 5 normal, 4 borderline.

Written for this project from the specification.  They are a small functional
test set, not a measure of real-world accuracy.

expected_patterns: patterns the static detectors should report.
requires_verification: True when text/layout alone cannot settle the question.
"""


def _control(text, group="#g", **style):
    base = {"text": text, "selector": f"#{abs(hash(text))}", "group": group, "group_text": "",
            "visible": True, "width": 120, "height": 40, "font_size": 16,
            "color": "rgb(0, 0, 0)", "background_color": "rgb(255, 255, 255)",
            "has_background": True}
    base.update(style)
    return base


def _box(label, checked, **extra):
    base = {"type": "checkbox", "label": label, "checked": checked,
            "checked_by_default": checked, "required": False, "disabled": False,
            "selector": "#box"}
    base.update(extra)
    return base


def _case(case_id, category, description, expected, verify, text="", buttons=(), inputs=()):
    return {
        "id": case_id, "category": category, "description": description,
        "expected_patterns": list(expected), "requires_verification": verify,
        "website_data": {
            "url": f"https://example.test/{case_id}", "title": description,
            "page_text": text, "buttons": list(buttons), "links": [], "forms": [],
            "inputs": list(inputs), "screenshots": [], "metadata": {"synthetic": True},
        },
    }


TEST_CASES = [
    # ------------------------------------------------------------- deceptive
    _case("D01", "deceptive", "Pre-ticked paid insurance", ["preselection"], False,
          inputs=[_box("Add travel insurance for $12", True)]),
    _case("D02", "deceptive", "Guilt-inducing refusal", ["confirmshaming"], False,
          buttons=[_control("Yes, send me deals"),
                   _control("No thanks, I don't want to save money")]),
    _case("D03", "deceptive", "Countdown pressure", ["false_urgency"], True,
          text="Hurry! Offer ends in 04:59"),
    _case("D04", "deceptive", "Stock and viewer pressure", ["scarcity"], False,
          text="Only 2 left in stock\n31 people are viewing this room"),
    _case("D05", "deceptive", "Faint, tiny reject button", ["visual_interference"], False,
          buttons=[_control("Accept all", width=260, height=56, font_size=20,
                            color="rgb(255, 255, 255)", background_color="rgb(10, 125, 51)"),
                   _control("Reject all", width=60, height=14, font_size=11,
                            color="rgb(200, 200, 200)", has_background=False)]),
    _case("D06", "deceptive", "Cancel only by phone, fee added late",
          ["hidden_costs", "obstruction"], True,
          text="A service fee is added at checkout\n"
               "To cancel your membership you must call our office."),
    # ---------------------------------------------------------------- normal
    _case("N01", "normal", "Unticked newsletter", [], False,
          inputs=[_box("Subscribe to our newsletter", False)]),
    _case("N02", "normal", "Equal consent buttons", [], False,
          buttons=[_control("Accept all"), _control("Reject all")]),
    _case("N03", "normal", "Plain price", [], False,
          text="Total price $40, delivery included. No booking fee or hidden charges."),
    _case("N04", "normal", "Opening hours", [], False,
          text="Open Monday to Friday, 9:00 to 17:30. Cancel online at any time."),
    _case("N05", "normal", "Required terms and remember me", [], False,
          inputs=[_box("I accept the terms of service", True, required=True),
                  _box("Remember me", True)]),
    # ------------------------------------------------------------ borderline
    _case("B01", "borderline", "Possibly genuine deadline", ["false_urgency"], True,
          text="Early registration ends soon: 30 September."),
    _case("B02", "borderline", "Possibly truthful limited seats", ["scarcity"], True,
          text="Limited seats: the room holds thirty."),
    _case("B03", "borderline", "Ticked box with unclear purpose", ["preselection"], True,
          inputs=[_box("Email me my receipt", True)]),
    _case("B04", "borderline", "Disclosed booking fee", ["hidden_costs"], True,
          text="Tickets $20 plus a $2 booking fee, $22 total."),
]
