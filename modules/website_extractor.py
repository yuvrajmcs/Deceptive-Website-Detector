"""Module 1: open a page in an isolated, locked-down browser and collect data."""
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
from playwright.sync_api import sync_playwright

from modules.net_safety import (DNSResolutionError, FilteringProxy,
                                SafetyPolicy, UnsafeURLError)

NAVIGATION_TIMEOUT_MS = 20000
MAX_REQUESTS_PER_PAGE = 250
MAX_TEXT = 60000

_BOT_CHALLENGE_BODY = re.compile(
    r"captcha|verify you are (a )?human|cf-browser-verification|challenge-platform|"
    r"just a moment|attention required|bot detection|automated access|ddos protection|"
    r"datadome|perimeterx|imperva|sucuri",
    re.I,
)


class ExtractionError(Exception):
    """A clear, user-facing reason why a page could not be inspected."""

    def __init__(self, message, category="extraction_error", source="scanner",
                 http_status=None, details=None):
        super().__init__(message)
        self.category = category
        self.source = source
        self.http_status = http_status
        self.details = details or {}


def _diagnose_proxy_events(proxy_events, target_url):
    """Return a structured ExtractionError if a proxy event explains the failure."""
    if not proxy_events:
        return None
    target_host = (urlsplit(target_url).hostname or "").lower()
    matching = [e for e in proxy_events if (e.get("host") or "").lower() == target_host]
    candidates = matching or proxy_events
    # Prefer the most informative event (policy block > dns > timeout > connection error).
    priority = {
        "policy_blocked": 0,
        "dns_failure": 1,
        "connection_timeout": 2,
        "connection_error": 3,
        "transfer_limit_exceeded": 4,
        "invalid_request": 5,
    }
    event = min(candidates, key=lambda e: priority.get(e.get("category"), 99))
    cat = event.get("category")
    reason = event.get("reason") or "Request stopped by filtering proxy."
    if cat == "policy_blocked":
        return ExtractionError(
            f"Blocked by scanner safety proxy: {reason}",
            category="policy_blocked", source="proxy", http_status=403, details=event)
    if cat == "dns_failure":
        return ExtractionError(
            f"DNS resolution failed: {reason}",
            category="dns_failure", source="network", details=event)
    if cat == "connection_timeout":
        return ExtractionError(
            f"Connection timeout: {reason}",
            category="connection_timeout", source="network", details=event)
    if cat == "connection_error":
        return ExtractionError(
            f"Connection failed: {reason}",
            category="connection_error", source="network", details=event)
    if cat == "transfer_limit_exceeded":
        return ExtractionError(
            reason, category="transfer_limit_exceeded", source="proxy", details=event)
    return ExtractionError(
        f"Proxy rejected request: {reason}",
        category=cat or "proxy_error", source="proxy", details=event)


def _diagnose_http_error(response, proxy_events):
    """Distinguish proxy-generated HTTP errors from destination server HTTP errors."""
    status = response.status
    headers = {k.lower(): v for k, v in response.headers.items()}
    if headers.get("x-proxy-source") == "filtering-proxy":
        err_code = headers.get("x-proxy-error", "proxy_error")
        reason = headers.get("x-proxy-reason") or "Request stopped by filtering proxy."
        if err_code == "policy_blocked":
            return ExtractionError(
                f"Blocked by scanner safety proxy: {reason}",
                category="policy_blocked", source="proxy", http_status=status,
                details={"url": response.url, "proxy_error": err_code, "proxy_reason": reason})
        if err_code == "dns_failure":
            return ExtractionError(
                f"DNS resolution failed: {reason}",
                category="dns_failure", source="network", http_status=status,
                details={"url": response.url, "proxy_error": err_code})
        if err_code == "connection_timeout":
            return ExtractionError(
                f"Connection timeout: {reason}",
                category="connection_timeout", source="network", http_status=status,
                details={"url": response.url, "proxy_error": err_code})
        if err_code == "connection_error":
            return ExtractionError(
                f"Connection failed: {reason}",
                category="connection_error", source="network", http_status=status,
                details={"url": response.url, "proxy_error": err_code})
        return ExtractionError(
            f"Filtering proxy error: {reason}",
            category=err_code, source="proxy", http_status=status,
            details={"url": response.url, "proxy_error": err_code})

    # Fallback: check whether our proxy recorded blocking this URL even if headers were stripped.
    resp_host = (urlsplit(response.url).hostname or "").lower()
    for event in proxy_events:
        if (event.get("host") or "").lower() == resp_host and event.get("category") == "policy_blocked":
            return ExtractionError(
                f"Blocked by scanner safety proxy: {event.get('reason')}",
                category="policy_blocked", source="proxy", http_status=status, details=event)

    body_snippet = ""
    try:
        body_snippet = response.text()[:4096]
    except Exception:
        body_snippet = ""

    server_hdr = headers.get("server", "").lower()
    if status == 403:
        is_bot_challenge = (
            headers.get("cf-mitigated", "").lower() == "challenge"
            or "x-amzn-waf-action" in headers
            or ("cloudflare" in server_hdr and bool(_BOT_CHALLENGE_BODY.search(body_snippet)))
            or bool(_BOT_CHALLENGE_BODY.search(body_snippet))
        )
        if is_bot_challenge:
            return ExtractionError(
                "Destination website returned HTTP 403 with automated-access or challenge "
                "protection (for example, a WAF or anti-bot screen). No bypass is attempted.",
                category="bot_protection", source="destination", http_status=403,
                details={"url": response.url, "server": headers.get("server", "")})
        return ExtractionError(
            "Destination website returned HTTP 403 Forbidden (the server refused access to "
            "this URL; this may be due to authorization, IP/region rules, or automated-access "
            "filtering; no bypass is attempted).",
            category="destination_forbidden", source="destination", http_status=403,
            details={"url": response.url, "server": headers.get("server", "")})
    if status == 401:
        return ExtractionError(
            "Destination website returned HTTP 401 Unauthorized (authentication is required).",
            category="destination_unauthorized", source="destination", http_status=401,
            details={"url": response.url})
    if status in (404, 410):
        return ExtractionError(
            f"Destination website returned HTTP {status} (page not found).",
            category="destination_not_found", source="destination", http_status=status,
            details={"url": response.url})
    if status == 429:
        return ExtractionError(
            "Destination website returned HTTP 429 Too Many Requests (rate limit exceeded).",
            category="rate_limited", source="destination", http_status=429,
            details={"url": response.url})
    if 500 <= status <= 599:
        return ExtractionError(
            f"Destination website returned a server error (HTTP {status}).",
            category="destination_server_error", source="destination", http_status=status,
            details={"url": response.url})
    return ExtractionError(
        f"Destination website returned HTTP {status}.",
        category="destination_http_error", source="destination", http_status=status,
        details={"url": response.url})


class BrowserSession:
    """One Chromium instance per scan.  Every page gets a fresh, empty context."""

    def __init__(self, policy=None):
        self.policy = policy or SafetyPolicy()

    def __enter__(self):
        self._proxy = FilteringProxy(self.policy)
        self._proxy.__enter__()
        try:
            self._playwright = sync_playwright().start()
            self._browser = self._playwright.chromium.launch(
                headless=True,
                # "<-loopback>" sends even localhost traffic through our filter.
                proxy={"server": self._proxy.address, "bypass": "<-loopback>"},
                args=["--force-webrtc-ip-handling-policy=disable_non_proxied_udp"],
            )
        except Exception as error:
            self.__exit__(None, None, None)
            raise ExtractionError(
                "Could not start the browser. Run: python -m playwright install chromium"
            ) from error
        return self

    def __exit__(self, *exc):
        try:
            if getattr(self, "_browser", None):
                try:
                    self._browser.close()
                except Exception:
                    pass
        finally:
            try:
                if getattr(self, "_playwright", None):
                    try:
                        self._playwright.stop()
                    except Exception:
                        pass
            finally:
                if getattr(self, "_proxy", None):
                    self._proxy.__exit__(None, None, None)

    def open(self, url):
        """Load url in a new isolated context.

        Returns (context, page, log).  log["blocked"] lists requests we stopped,
        which the verification engine needs to know about.
        """
        try:
            self.policy.check_url(url)
        except DNSResolutionError as error:
            raise ExtractionError(
                str(error), category="dns_failure", source="network",
                details={"url": url}) from error
        except UnsafeURLError as error:
            raise ExtractionError(
                str(error), category="policy_rejected_input", source="policy",
                details={"url": url}) from error

        context = self._browser.new_context(
            accept_downloads=False, service_workers="block",
            viewport={"width": 1280, "height": 800})
        context.set_default_timeout(8000)
        log = {"requests": 0, "blocked": [], "proxy_events": [], "browser_errors": []}

        def guard(route):
            request = route.request
            log["requests"] += 1
            # Read-only scanning: nothing that could submit, buy or send.
            if request.method not in ("GET", "HEAD", "OPTIONS"):
                log["blocked"].append(f"{request.method} {request.url[:200]}")
                return route.abort()
            if log["requests"] > MAX_REQUESTS_PER_PAGE:
                return route.abort()
            return route.continue_()

        context.route("**/*", guard)
        context.route_web_socket(re.compile(".*"), lambda socket: socket.close())
        page = context.new_page()
        page.on("popup", lambda popup: popup.close())
        page.on("pageerror", lambda err: log["browser_errors"].append(str(err)[:200]))

        proxy_start = self._proxy.event_count()
        try:
            response = page.goto(url, wait_until="domcontentloaded",
                                 timeout=NAVIGATION_TIMEOUT_MS)
            try:
                page.wait_for_load_state("networkidle", timeout=4000)
            except PlaywrightError:
                pass  # many sites never go fully idle
        except PlaywrightError as error:
            proxy_events = self._proxy.events_since(proxy_start)
            context.close()
            diagnosed = _diagnose_proxy_events(proxy_events, url)
            if diagnosed:
                raise diagnosed from error
            reason = str(error).splitlines()[0]
            if isinstance(error, PlaywrightTimeoutError) or "timeout" in reason.lower():
                raise ExtractionError(
                    f"Navigation timed out after {NAVIGATION_TIMEOUT_MS // 1000}s while loading the page.",
                    category="navigation_timeout", source="browser",
                    details={"url": url, "raw_error": reason}) from error
            if "ERR_NAME_NOT_RESOLVED" in reason:
                raise ExtractionError(
                    f"Could not resolve host name for {url}.",
                    category="dns_failure", source="network",
                    details={"url": url, "raw_error": reason}) from error
            if "ERR_CONNECTION_TIMED_OUT" in reason or "ERR_TIMED_OUT" in reason:
                raise ExtractionError(
                    f"Connection timed out while loading {url}.",
                    category="connection_timeout", source="network",
                    details={"url": url, "raw_error": reason}) from error
            if any(code in reason for code in ("ERR_CONNECTION_REFUSED", "ERR_CONNECTION_RESET", "ERR_ADDRESS_UNREACHABLE")):
                raise ExtractionError(
                    f"Network connection failed while loading {url}: {reason}",
                    category="connection_error", source="network",
                    details={"url": url, "raw_error": reason}) from error
            if "ERR_CERT_" in reason or "ERR_SSL_" in reason:
                raise ExtractionError(
                    f"TLS/SSL certificate error while connecting to {url}: {reason}",
                    category="tls_error", source="network",
                    details={"url": url, "raw_error": reason}) from error
            raise ExtractionError(
                f"The page could not be loaded: {reason}",
                category="navigation_error", source="browser",
                details={"url": url, "raw_error": reason}) from error

        proxy_events = self._proxy.events_since(proxy_start)
        log["proxy_events"] = proxy_events

        if response is None:
            context.close()
            diagnosed = _diagnose_proxy_events(proxy_events, url)
            if diagnosed:
                raise diagnosed
            raise ExtractionError(
                "No HTTP response was received from the destination server.",
                category="no_response", source="network", details={"url": url})

        if response.status >= 400:
            diagnosed = _diagnose_http_error(response, proxy_events)
            context.close()
            raise diagnosed

        content_type = response.headers.get("content-type", "")
        if "html" not in content_type.lower():
            context.close()
            raise ExtractionError(
                f"Unsupported content type: {content_type or 'unknown'} (only HTML pages can be inspected).",
                category="unsupported_content_type", source="destination",
                http_status=response.status, details={"url": response.url, "content_type": content_type})
        return context, page, log


# Runs inside the page and returns plain JSON-friendly data.
_COLLECT_JS = r"""
() => {
  const clean = s => (s || '').replace(/\s+/g, ' ').trim();
  const selector = el => {
    if (el.id && document.querySelectorAll('#' + CSS.escape(el.id)).length === 1)
      return '#' + CSS.escape(el.id);
    const parts = [];
    for (; el && el.nodeType === 1 && el !== document.documentElement; el = el.parentElement) {
      let i = 1;
      for (let s = el.previousElementSibling; s; s = s.previousElementSibling)
        if (s.tagName === el.tagName) i++;
      parts.unshift(el.tagName.toLowerCase() + ':nth-of-type(' + i + ')');
    }
    return parts.join(' > ');
  };
  const visible = el => {
    const s = getComputedStyle(el), r = el.getBoundingClientRect();
    return s.visibility !== 'hidden' && s.display !== 'none' && +s.opacity > 0.05
           && r.width > 0 && r.height > 0;
  };
  const background = el => {
    for (; el; el = el.parentElement) {
      const c = getComputedStyle(el).backgroundColor;
      if (c && !/rgba\(.*,\s*0\)$/.test(c) && c !== 'transparent') return c;
    }
    return 'rgb(255, 255, 255)';
  };
  const group = el => {
    const marked = /cookie|consent|modal|popup|banner|offer|upsell|subscribe|dialog/i;
    for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) {
      if (p.matches('dialog, [role=dialog], form') || marked.test(p.id + ' ' + p.className))
        // "cookie-actions" / "cookie-inner" style wrappers belong to the banner around them
        if (!/action|button|btn|choice|inner|wrap|panel/i.test(p.id + ' ' + p.className)) return p;
    }
    return el.parentElement || document.body;
  };
  const describe = el => {
    const s = getComputedStyle(el), r = el.getBoundingClientRect(), g = group(el);
    const own = s.backgroundColor;
    return {
      selector: selector(el),
      text: clean(el.innerText || el.value || el.getAttribute('aria-label')).slice(0, 200),
      tag: el.tagName.toLowerCase(),
      type: (el.getAttribute('type') || '').toLowerCase(),
      visible: visible(el),
      width: Math.round(r.width), height: Math.round(r.height),
      x: Math.round(r.left + scrollX), y: Math.round(r.top + scrollY),
      font_size: parseFloat(s.fontSize), font_weight: parseInt(s.fontWeight) || 400,
      color: s.color, background_color: background(el),
      has_background: !!own && own !== 'transparent' && !/rgba\(.*,\s*0\)$/.test(own),
      in_form: !!el.closest('form'),
      group: selector(g),
      group_text: clean(g.innerText).slice(0, 400)
    };
  };
  const all = (q, limit) => Array.from(document.querySelectorAll(q)).slice(0, limit);
  const labelOf = el => {
    let t = el.labels && el.labels.length
      ? Array.from(el.labels).map(l => l.innerText || l.textContent).join(' ')
      : (el.getAttribute('aria-label') || (el.parentElement || {}).textContent);
    return clean(t).slice(0, 250);
  };

  return {
    title: document.title,
    page_text: (document.body ? document.body.innerText : '').slice(0, %d),
    buttons: all('button, input[type=button], input[type=submit], input[type=reset], [role=button]', 150)
      .map(describe),
    links: all('a[href]', 250).map(el => Object.assign(describe(el), {
      href: el.href, raw_href: el.getAttribute('href') })),
    inputs: all('input[type=checkbox], input[type=radio]', 100).map(el => ({
      selector: selector(el), type: el.type, name: el.name || '', label: labelOf(el),
      checked: el.checked, checked_by_default: el.defaultChecked,
      box: (r => ({ x: Math.round(r.left + scrollX), y: Math.round(r.top + scrollY),
                    width: Math.round(r.width), height: Math.round(r.height) }))(
             (el.closest('label') || el).getBoundingClientRect()),
      required: el.required, disabled: el.disabled, visible: visible(el) })),
    forms: all('form', 30).map(f => ({
      selector: selector(f), action: f.getAttribute('action') || '',
      method: (f.getAttribute('method') || 'get').toLowerCase(),
      fields: Array.from(f.elements).slice(0, 40).map(e => ({
        tag: e.tagName.toLowerCase(), type: e.type || '', name: e.name || '' })) }))
  };
}
""" % MAX_TEXT


def collect_website_data(page, url):
    """Turn a loaded Playwright page into the shared website_data structure."""
    data = page.evaluate(_COLLECT_JS)
    data.update({
        "url": url,
        "screenshots": [],
        "metadata": {
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "final_url": page.url,
        },
    })
    return data


def extract_website(session, url, screenshot_path=None):
    """Load url and return website_data.  Raises ExtractionError on failure."""
    context, page, log = session.open(url)
    try:
        data = collect_website_data(page, url)
        if (not (data.get("title") or "").strip()
                and not (data.get("page_text") or "").strip()
                and not data.get("buttons")
                and not data.get("links")
                and not data.get("inputs")
                and not data.get("forms")):
            raise ExtractionError(
                "The page returned an empty document with no title, visible text, or interactive elements.",
                category="empty_response",
                source="destination",
                details={"url": data["metadata"].get("final_url") or url},
            )
        if screenshot_path:
            # The whole page (up to 4000px) so findings can be pointed at.
            height = page.evaluate("document.documentElement.scrollHeight")
            page.screenshot(path=str(screenshot_path), full_page=True, clip={
                "x": 0, "y": 0, "width": 1280, "height": max(800, min(height, 4000))})
            data["screenshots"].append(str(screenshot_path))
        data["metadata"]["blocked_requests"] = log["blocked"][:20]
        if log.get("browser_errors"):
            data["metadata"]["browser_errors"] = log["browser_errors"][:20]
        if log.get("proxy_events"):
            data["metadata"]["proxy_events"] = log["proxy_events"][:20]
        if re.search(r"captcha|verify you are (a )?human|access denied",
                     data["page_text"][:2000], re.I):
            data["metadata"]["warning"] = (
                "The page looks like a CAPTCHA or access-block screen; results may "
                "not describe the real website.")
        return data
    except PlaywrightError as error:
        raise ExtractionError(
            f"The page could not be read: {str(error).splitlines()[0]}",
            category="extraction_error", source="browser", details={"url": url}) from error
    finally:
        context.close()
