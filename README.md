# Automated Detection of Deceptive Website Designs

A college mini-project. Enter a web address; the tool inspects the page for
"dark patterns", tests some of them safely, and shows a report with evidence.

It is an **inspection aid**. It does not decide whether a website is fraudulent
or breaks any law.

## Setup (Windows, PowerShell)

Needs Python 3.11 or newer and an internet connection for the first setup. Run
these from the project folder.

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m playwright install chromium
```

**Certificate errors?** Some college networks and antivirus tools re-sign HTTPS
traffic. Do not turn certificate checking off. Use the Windows certificate store:

```powershell
.\.venv\Scripts\python -m pip install --use-feature=truststore -r requirements.txt
```

```powershell
$env:NODE_USE_SYSTEM_CA = "1"; .\.venv\Scripts\python -m playwright install chromium
```

## Run

```powershell
.\.venv\Scripts\python app.py --demo
```

Open <http://127.0.0.1:5000>. `--demo` enables the built-in test pages in `demo_site/`
(three of which appear as quick sample buttons in the UI). Without it, only
public websites can be scanned.

## Test

```powershell
.\.venv\Scripts\python tests\validate_dataset.py
```

```powershell
.\.venv\Scripts\python -m pytest -q
```

## How it works

```
URL -> website_extractor -> detection_engine -> verification_engine -> report_generator -> web page
       (Module 1)           (Module 2)          (Module 3)             (Module 4)
```

| File | What it does |
|------|--------------|
| `modules/net_safety.py` | Rejects unsafe addresses; filtering proxy for all browser traffic |
| `modules/website_extractor.py` | Opens the page in Chromium and builds `website_data` |
| `detectors/` | One rule-based detector per pattern |
| `modules/detection_engine.py` | `detect_patterns(website_data)` runs all seven |
| `modules/verification_engine.py` | Promise, Action, Outcome tests |
| `modules/report_generator.py` | Merges everything into the report |
| `modules/scanner.py` | The whole pipeline in one function |
| `app.py`, `templates/`, `static/` | Flask web interface |
| `demo_site/` | Controlled test pages |

### The interface

A soft, modern product UI with light and dark themes. Colour tokens live in
`static/css/tokens.css`; shared pieces (icons, logo, mascot, badges, stat cards,
empty states) are in `templates/_ui.html`.

| Page | Address |
|------|---------|
| Landing page with live demo (with `--demo`), shown first | `/` |
| Dashboard (audit form, charts, recent audits) | `/dashboard` |
| Audit history | `/history` |
| Report | `/report/<id>` |
| Style guide | `/style-guide` |

Press Ctrl+K (Cmd+K) for the command palette. The fonts in `static/fonts/` are
Inter and JetBrains Mono from Google Fonts (SIL Open Font License).

### Behaviour tests

| Test | Action | Discrepancy when |
|------|--------|------------------|
| Cookie rejection | Press "Reject" in an empty session | Stored consent still enables optional categories |
| Preselection | Load the page and read the box | An optional box is already ticked |
| Countdown | Visit twice, a few seconds apart | The timer does not move with real time |
| Hidden costs | Follow a "checkout" style link | Fees appear that the first page did not mention |
| Obstruction | Open "Manage preferences" | Rejecting needs more clicks than accepting |

Scarcity, confirmshaming and visual interference have no behaviour test and are
reported as `not_tested`.

### Statuses

`potential`, `needs_verification` (from detectors), `verified_discrepancy`,
`no_discrepancy_observed`, `inconclusive`, `not_tested` (from tests).

`verified_discrepancy` means the behaviour was observed. It does not prove intent.

### Data contracts

These follow the specification, with these additions:

- `website_data` also has `inputs` (checkboxes and radio buttons). Each button
  and link carries its text, size, colours, `selector` and `group`.
- A finding also has `id`, `selector` and sometimes `kind`.
- A verification result also has `finding_id`.
- The verification engine may return `new_findings`, for problems only visible
  after a test (for example, fees that first appear at checkout).

## Safety

- Only `http` and `https`, on ports 80, 443, 8080 and 8443.
- Local, private and reserved addresses are refused, including after redirects
  and DNS changes, because the proxy connects only to the address it checked.
- Requests that send data (POST and others) and WebSockets are blocked.
- Nothing is typed into any page. Downloads are disabled.
- Only narrowly matched cookie buttons are pressed; never submit, buy or delete.
- Each page load uses a fresh browser context.
- A link followed by GET could still have side effects on a badly built site.
  Scan only sites you own or have permission to test.

The app has no login and listens only on your computer. Do not expose it to a
network or the internet as it stands.

## Limitations

- Rules cover English wording only and will miss things and raise false alarms.
- Confidence scores are hand-chosen, not calibrated probabilities.
- One page is inspected, plus at most one linked next stage.
- Iframes (many real cookie banners), shadow DOM and text in images are not read.
- Sites that block automated browsers cannot be scanned. No bypass is attempted.
- Blocking data-sending requests can leave a test `inconclusive`.
- The 15 synthetic cases were written together with the rules. Passing them shows
  the code behaves as designed, **not** how accurate it is on real websites. To
  measure accuracy, label real pages you have not used while writing the rules.

## Demonstration script

1. Run with `--demo` and open <http://127.0.0.1:5000>. The landing page explains
   the seven patterns; press **Dashboard**.
2. Press the **Deceptive shop** sample. While it runs, point out the live log.
3. In the report: open **Findings** and click one to show its evidence, open
   **Behaviour tests** for cookie rejection, then **Coverage** to show what was
   read from the page and what was not tested.
4. Audit **Fair shop** to show a page that is not flagged.
5. Audit **Borderline event** to show cases that need human judgement: a genuine
   countdown passes its test, scarcity claims stay `not_tested`, and the report
   notes that rejecting cookies takes more clicks than accepting.
6. Return to the dashboard to show the totals and history.

## Technology

Python, Flask, Playwright (Chromium), HTML, CSS, JavaScript and pytest. Reports
are saved as JSON files in `reports/`, so no database is needed. No machine
learning, external API or API key is used.

## Team responsibilities

| Module | Files | Member |
|--------|-------|--------|
| 1. Extraction | `net_safety.py`, `website_extractor.py` | |
| 2. Detection | `detectors/`, `detection_engine.py` | |
| 3. Verification | `verification_engine.py` | |
| 4. Report and dashboard | `report_generator.py`, `app.py`, `templates/`, `static/` | |
