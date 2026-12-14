"""Network safety: URL validation and a filtering proxy (SSRF protection).

The scanner visits addresses typed by users, so it must never be tricked into
reaching the machine it runs on or the private network around it.

Why a proxy?  Checking the URL once is not enough: a page can redirect to
http://127.0.0.1, and a DNS name can change its answer between the check and the
connection ("DNS rebinding").  All browser traffic goes through the small proxy
below, which resolves every host itself, rejects non-public addresses and then
connects to exactly the address it checked.
"""
import ipaddress
import select
import socket
import socketserver
import threading
from urllib.parse import urlsplit

ALLOWED_PORTS = {80, 443, 8080, 8443}
ALLOWED_HTTP_METHODS = {"CONNECT", "GET", "HEAD", "OPTIONS"}
MAX_BYTES_PER_SCAN = 40 * 1024 * 1024


class UnsafeURLError(ValueError):
    """Raised when a URL is invalid or points somewhere we refuse to visit."""


class DNSResolutionError(UnsafeURLError):
    """Raised when a host name cannot be resolved via DNS."""


def resolve_public(host, port):
    """Return one public IP for host, or raise UnsafeURLError."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as error:
        raise DNSResolutionError(f"Could not resolve host '{host}': {error}") from error
    addresses = [info[4][0] for info in infos]
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%")[0])
        if not ip.is_global or ip.is_multicast:
            raise UnsafeURLError(
                "Refusing to scan a local, private or reserved network address.")
    return addresses[0]


class SafetyPolicy:
    """Decides which destinations may be reached.

    local_prefix is used only by demo mode, e.g. 'http://127.0.0.1:5000/demo/'.
    That single folder on our own machine is then allowed; nothing else local is.
    """

    def __init__(self, local_prefix=None):
        self.local_prefix = local_prefix

    def is_demo_url(self, url):
        if not self.local_prefix or not url.startswith(self.local_prefix):
            return False
        return ".." not in url and "%" not in urlsplit(url).path

    def check_url(self, url):
        """Validate a full URL and return the IP address to connect to."""
        if not isinstance(url, str) or not url.strip() or len(url) > 2000:
            raise UnsafeURLError("Enter a website address.")
        if any(ch.isspace() for ch in url):
            raise UnsafeURLError("The address must not contain spaces.")
        try:
            parts = urlsplit(url)
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            raise UnsafeURLError("The address is not a valid URL.")
        if parts.scheme not in ("http", "https"):
            raise UnsafeURLError("Only http:// and https:// addresses are allowed.")
        if not parts.hostname:
            raise UnsafeURLError("The address has no host name.")
        if parts.username or parts.password:
            raise UnsafeURLError("Addresses containing a user name or password are not allowed.")
        if self.is_demo_url(url):
            return parts.hostname
        if port not in ALLOWED_PORTS:
            raise UnsafeURLError(f"Port {port} is not allowed.")
        return resolve_public(parts.hostname, port)


def _header_safe(value):
    return str(value or "").replace("\r", " ").replace("\n", " ").strip()[:240]


class _ProxyHandler(socketserver.BaseRequestHandler):
    def _send_proxy_response(self, status_line, error_code, reason=""):
        headers = (
            f"HTTP/1.1 {status_line}\r\n"
            f"X-Proxy-Source: filtering-proxy\r\n"
            f"X-Proxy-Error: {_header_safe(error_code)}\r\n"
            f"X-Proxy-Reason: {_header_safe(reason)}\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1", "replace")
        try:
            self.request.sendall(headers)
        except OSError:
            pass

    def handle(self):
        client = self.request
        client.settimeout(20)
        head = b""
        method = ""
        target = ""
        host = ""
        port = None
        try:
            while b"\r\n\r\n" not in head and len(head) < 65536:
                chunk = client.recv(4096)
                if not chunk:
                    return
                head += chunk
            request_line, _, rest = head.partition(b"\r\n")
            method, target, version = request_line.decode("latin-1").split(" ", 2)
            method_upper = method.upper()
            if method_upper not in ALLOWED_HTTP_METHODS:
                raise UnsafeURLError(
                    f"HTTP method '{method_upper}' is blocked by the read-only safety policy.")

            policy = self.server.policy
            if method_upper == "CONNECT":  # HTTPS tunnel
                url = f"https://{target}/"
                parts = urlsplit(url)
                host = parts.hostname or target
                port = parts.port or 443
                ip = policy.check_url(url)
                try:
                    upstream = socket.create_connection((ip, port), timeout=15)
                except (TimeoutError, socket.timeout) as error:
                    reason = f"Connection to {host}:{port} timed out."
                    self.server.record_event("connection_timeout", method_upper, target, host, reason)
                    self._send_proxy_response("504 Gateway Timeout", "connection_timeout", reason)
                    return
                except OSError as error:
                    reason = f"Could not connect to {host}:{port}: {error}"
                    self.server.record_event("connection_error", method_upper, target, host, reason)
                    self._send_proxy_response("502 Bad Gateway", "connection_error", reason)
                    return
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            else:  # plain HTTP
                parts = urlsplit(target)
                host = parts.hostname or ""
                port = parts.port or 80
                if parts.scheme != "http":
                    raise UnsafeURLError("Unsupported proxy request scheme.")
                ip = policy.check_url(target)
                try:
                    upstream = socket.create_connection((ip, port), timeout=15)
                except (TimeoutError, socket.timeout):
                    reason = f"Connection to {host}:{port} timed out."
                    self.server.record_event("connection_timeout", method_upper, target, host, reason)
                    self._send_proxy_response("504 Gateway Timeout", "connection_timeout", reason)
                    return
                except OSError as error:
                    reason = f"Could not connect to {host}:{port}: {error}"
                    self.server.record_event("connection_error", method_upper, target, host, reason)
                    self._send_proxy_response("502 Bad Gateway", "connection_error", reason)
                    return
                path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
                headers, _, body = rest.partition(b"\r\n\r\n")
                kept = [line for line in headers.split(b"\r\n")
                        if not line.lower().startswith((b"connection:", b"proxy-connection:"))]
                upstream.sendall(f"{method_upper} {path} {version}\r\n".encode("latin-1")
                                 + b"\r\n".join(kept)
                                 + b"\r\nConnection: close\r\n\r\n" + body)
            with upstream:
                try:
                    self._relay(client, upstream, method_upper, target, host)
                except OSError:
                    pass
        except DNSResolutionError as error:
            self.server.record_event("dns_failure", method or "REQUEST", target, host, str(error))
            self._send_proxy_response("502 Bad Gateway", "dns_failure", str(error))
        except UnsafeURLError as error:
            req_line = head.split(b"\r\n")[0].decode("latin-1", "replace")[:200]
            self.server.record_block(req_line, "policy_blocked", method or "REQUEST", target, host, str(error))
            self._send_proxy_response("403 Forbidden", "policy_blocked", str(error))
        except ValueError as error:
            req_line = head.split(b"\r\n")[0].decode("latin-1", "replace")[:200]
            reason = f"Malformed proxy request: {error}"
            self.server.record_block(req_line, "invalid_request", method or "REQUEST", target, host, reason)
            self._send_proxy_response("400 Bad Request", "invalid_request", reason)
        except OSError:
            pass

    def _relay(self, client, upstream, method="", target="", host=""):
        sockets = [client, upstream]
        while True:
            readable, _, _ = select.select(sockets, [], [], 15)
            if not readable:
                return
            for source in readable:
                data = source.recv(65536)
                if not data:
                    return
                if source is upstream:
                    exceeded = self.server.add_bytes(len(data))
                    if exceeded:
                        self.server.record_event(
                            "transfer_limit_exceeded", method, target, host,
                            f"Scan exceeded the {MAX_BYTES_PER_SCAN // (1024 * 1024)} MB transfer limit.")
                        return
                (upstream if source is client else client).sendall(data)


class FilteringProxy(socketserver.ThreadingTCPServer):
    """Local proxy that enforces a SafetyPolicy.  Use as a context manager."""

    daemon_threads = True
    block_on_close = False

    def __init__(self, policy):
        super().__init__(("127.0.0.1", 0), _ProxyHandler)
        self.policy = policy
        self._lock = threading.Lock()
        self.bytes_received = 0
        self.blocked = []
        self.events = []

    def add_bytes(self, count):
        with self._lock:
            self.bytes_received += count
            return self.bytes_received > MAX_BYTES_PER_SCAN

    def record_event(self, category, method, target, host, reason):
        with self._lock:
            self.events.append({
                "category": category,
                "source": "proxy",
                "method": method,
                "target": target[:200],
                "host": host,
                "reason": reason,
            })

    def record_block(self, request_line, category, method, target, host, reason):
        with self._lock:
            self.blocked.append(request_line)
            self.events.append({
                "category": category,
                "source": "proxy",
                "method": method,
                "target": target[:200],
                "host": host,
                "reason": reason,
            })

    def event_count(self):
        with self._lock:
            return len(self.events)

    def events_since(self, index):
        with self._lock:
            return list(self.events[index:])

    @property
    def address(self):
        return f"http://127.0.0.1:{self.server_address[1]}"

    def __enter__(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.shutdown()
        self.server_close()
