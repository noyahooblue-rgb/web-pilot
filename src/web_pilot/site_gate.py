"""Site gate (WB6): the allowlist, enforced before a request leaves the browser.

A route handler cannot do this alone. Playwright calls a route handler for the first request
only: when the response is a redirect, the browser follows it without calling the handler again
(also when the handler fulfilled the redirect itself). So a page on an allowed site that answers
``302 Location: https://elsewhere/`` used to reach ``elsewhere`` before the engine looked at
``page.url`` and reported SITE_BLOCKED.

Each browser context therefore gets its own gate: a small HTTP proxy on 127.0.0.1 that the
context is configured to use for EVERY request (``bypass: <-loopback>`` removes the browser's
implicit loopback bypass). The browser sends each hop of a redirect, each image, script and
frame, and each ``CONNECT`` for https through it. A request to a host outside the allowlist is
answered by the gate with 403 and never sent anywhere: not to the host, not to a machine proxy.
It is recorded as SITE_BLOCKED with method and origin + path only (never the query string; for
https only the origin is known before the tunnel opens).

Allowed requests are passed on unchanged: directly, or through the machine's proxy
(``HTTP(S)_PROXY`` / ``NO_PROXY``, the Windows settings) as before. Loopback destinations always
go direct, as the browser did on its own. The gate never follows a redirect itself: it relays
the response and the browser comes back to the gate for the next hop.
"""

from __future__ import annotations

import base64
import ipaddress
import select
import socket
import threading
import urllib.parse
import urllib.request
import weakref
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from playwright.sync_api import BrowserContext

from web_pilot.net_guard import BlockedRequest, record_target

SITE_BLOCKED = "SITE_BLOCKED"
CONNECT_TIMEOUT = 30.0
IDLE_TIMEOUT = 300.0
_HOP_BY_HOP = frozenset(
    {"connection", "proxy-connection", "keep-alive", "proxy-authorization", "te", "upgrade"}
)


_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class _SiteRule:
    scheme: str | None  # None: http and https
    host: str  # lower case, IPv6 without brackets
    port: int | None  # None: any port (only when the entry names no scheme and no port)
    is_ip: bool


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _parse_rule(entry: str) -> _SiteRule | None:
    """An allowlist entry: ``host``, ``host:port``, ``scheme://host`` or ``scheme://host:port``.

    A scheme without a port means that scheme's default port. Entries that cannot be parsed
    allow nothing.
    """
    raw = entry.strip().lower()
    if not raw:
        return None
    scheme: str | None = None
    if "://" in raw:
        scheme = raw.split("://", 1)[0]
        if scheme not in _DEFAULT_PORTS:
            return None
        parts = urllib.parse.urlsplit(raw)
    else:
        parts = urllib.parse.urlsplit("//" + raw)
    if parts.username is not None or parts.password is not None:
        return None
    host = parts.hostname or ""
    try:
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    if port is None and scheme is not None:
        port = _DEFAULT_PORTS[scheme]
    return _SiteRule(scheme, host, port, _is_ip(host))


def _host_matches(rule: _SiteRule, host: str) -> bool:
    if host == rule.host:
        return True
    # names have subdomains; IP literals do not (evil.127.0.0.1 is a name, not 127.0.0.1)
    return not rule.is_ip and not _is_ip(host) and host.endswith("." + rule.host)


def _rules(allowed_sites: tuple[str, ...] | list[str]) -> list[_SiteRule]:
    return [r for r in (_parse_rule(s) for s in allowed_sites) if r is not None]


def is_site_allowed(url: str, allowed_sites: tuple[str, ...] | list[str]) -> bool:
    """May a request to `url` go out? Scheme and port are matched when an entry names them."""
    if not url or url in {"about:blank", "chrome://newtab/"}:
        return True
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    try:
        port = parsed.port or _DEFAULT_PORTS[scheme]
    except ValueError:
        return False
    for rule in _rules(allowed_sites):
        if rule.scheme is not None and rule.scheme != scheme:
            continue
        if rule.port is not None and rule.port != port:
            continue
        if _host_matches(rule, host):
            return True
    return False


def connect_allowed(host: str, port: int, allowed_sites: tuple[str, ...] | list[str]) -> bool:
    """May a tunnel (CONNECT) to host:port be opened? Port 443 for an allowed host, any other
    port only when an entry for that host names it explicitly."""
    h = host.strip("[]").lower()
    if not h:
        return False
    for rule in _rules(allowed_sites):
        if not _host_matches(rule, h):
            continue
        if port == 443 and rule.scheme in (None, "https") and rule.port in (None, 443):
            return True
        if port != 443 and rule.port == port:
            return True
    return False


def _is_loopback(host: str) -> bool:
    h = host.strip("[]").lower()
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _upstream_proxy(scheme: str, host: str) -> tuple[str, int, str] | None:
    """The machine proxy for this destination as (host, port, Proxy-Authorization), or None."""
    if _is_loopback(host):
        return None
    try:
        if urllib.request.proxy_bypass(host):
            return None
    except Exception:
        pass
    url = urllib.request.getproxies().get(scheme)
    if not url:
        return None
    p = urllib.parse.urlsplit(url if "://" in url else f"http://{url}")
    if not p.hostname:
        return None
    auth = ""
    if p.username:
        raw = f"{urllib.parse.unquote(p.username)}:{urllib.parse.unquote(p.password or '')}"
        auth = "Basic " + base64.b64encode(raw.encode()).decode()
    return p.hostname, p.port or 80, auth


def _split_host_port(authority: str, default_port: int) -> tuple[str, int | None]:
    """host and port of an authority (IPv6 in brackets); port None when it is not a port."""
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, port = authority.rpartition(":") if ":" in authority else (authority, "", "")
    if not port:
        return host, default_port
    return host, int(port) if port.isdigit() and 0 < int(port) < 65536 else None


def _pipe(a: socket.socket, b: socket.socket) -> None:
    socks = [a, b]
    while True:
        ready, _, _ = select.select(socks, [], [], IDLE_TIMEOUT)
        if not ready:
            return
        for s in ready:
            data = s.recv(65536)
            if not data:
                return
            (b if s is a else a).sendall(data)


class SiteGate:
    """One gate per browser context. Use as a context manager, or call close()."""

    def __init__(self, allowed_sites: tuple[str, ...] | list[str]) -> None:
        self._sites = tuple(allowed_sites)
        self._lock = threading.Lock()
        self.blocked: list[BlockedRequest] = []
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self))
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self._closed = False

    @property
    def proxy(self) -> dict[str, str]:
        """Playwright ``proxy=`` setting for a context: every request, loopback included."""
        port = self._server.server_address[1]
        return {"server": f"http://127.0.0.1:{port}", "bypass": "<-loopback>"}

    def allows(self, url: str) -> bool:
        return is_site_allowed(url, self._sites)

    def allows_tunnel(self, host: str, port: int) -> bool:
        return connect_allowed(host, port, self._sites)

    def refuse(self, method: str, target: str) -> None:
        with self._lock:
            self.blocked.append(BlockedRequest(method.upper(), target, SITE_BLOCKED))

    def count(self) -> int:
        with self._lock:
            return len(self.blocked)

    def since(self, mark: int) -> list[BlockedRequest]:
        with self._lock:
            return list(self.blocked[mark:])

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self) -> SiteGate:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


_GATES: weakref.WeakKeyDictionary[BrowserContext, SiteGate] = weakref.WeakKeyDictionary()


def new_gated_context(browser: Any, allowed_sites: tuple[str, ...], **kwargs: Any) -> Any:
    """A new context of `browser` whose every request goes through its own SiteGate.

    The gate is closed when the context closes.
    """
    gate = SiteGate(allowed_sites)
    try:
        context = browser.new_context(proxy=gate.proxy, **kwargs)
    except BaseException:
        gate.close()
        raise
    _GATES[context] = gate
    context.on("close", lambda _ctx: gate.close())
    return context


def gate_for(context: BrowserContext) -> SiteGate | None:
    return _GATES.get(context)


def _make_handler(gate: SiteGate) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _deny(self, method: str, target: str) -> None:
            gate.refuse(method, target)
            body = b"blocked by web-pilot: site outside the allowlist"
            self.send_response(403, "Forbidden")
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def _bad_gateway(self) -> None:
            self.send_response(502, "Bad Gateway")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True

        # -- https: a tunnel, judged by its host before it is opened ----------------------------
        def do_CONNECT(self) -> None:  # noqa: N802
            # A tunnel authority has no userinfo; one that carries it is refused, and the record
            # never shows it.
            userinfo, _, authority = self.path.rpartition("@")
            host, port = _split_host_port(authority, 443)
            shown = host.lower() if ":" not in host else f"[{host.lower()}]"
            origin = f"https://{shown}" + ("" if port in (443, None) else f":{port}")
            if userinfo or port is None or not gate.allows_tunnel(host, port):
                self._deny("CONNECT", origin)
                return
            try:
                upstream = self._open_tunnel(host, port)
            except OSError:
                self._bad_gateway()
                return
            self.send_response(200, "Connection Established")
            self.end_headers()
            self.close_connection = True
            try:
                _pipe(self.connection, upstream)
            except OSError:
                pass
            finally:
                upstream.close()

        def _open_tunnel(self, host: str, port: int) -> socket.socket:
            via = _upstream_proxy("https", host)
            if via is None:
                return socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
            phost, pport, auth = via
            sock = socket.create_connection((phost, pport), timeout=CONNECT_TIMEOUT)
            authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            req = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
            if auth:
                req += f"Proxy-Authorization: {auth}\r\n"
            sock.sendall((req + "\r\n").encode("latin-1"))
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(4096)
                if not chunk or len(head) > 65536:
                    sock.close()
                    raise OSError("machine proxy closed the tunnel request")
                head += chunk
            status = head.split(b"\r\n", 1)[0].split()
            if len(status) < 2 or status[1] != b"200":
                sock.close()
                raise OSError("machine proxy refused the tunnel")
            return sock

        # -- plain http: every method, judged by its absolute URL ------------------------------
        def _forward(self) -> None:
            method = self.command
            url = self.path
            parts = urllib.parse.urlsplit(url)
            if parts.scheme != "http" or not parts.hostname:
                self._deny(method, record_target(url))
                return
            if not gate.allows(url):
                self._deny(method, record_target(url))
                return
            host, port = parts.hostname, parts.port or 80
            via = _upstream_proxy("http", host)
            try:
                if via is None:
                    upstream = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
                    target = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
                else:
                    upstream = socket.create_connection(via[:2], timeout=CONNECT_TIMEOUT)
                    target = url
            except OSError:
                self._bad_gateway()
                return
            try:
                lines = [f"{method} {target} HTTP/1.1"]
                for name, value in self.headers.items():
                    if name.lower() not in _HOP_BY_HOP:
                        lines.append(f"{name}: {value}")
                if via is not None and via[2]:
                    lines.append(f"Proxy-Authorization: {via[2]}")
                lines.append("Connection: close")
                upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
                self._relay_body(upstream)
                self.close_connection = True
                while True:
                    data = upstream.recv(65536)
                    if not data:
                        break
                    self.wfile.write(data)
                self.wfile.flush()
            except OSError:
                pass
            finally:
                upstream.close()

        def _relay_body(self, upstream: socket.socket) -> None:
            length = self.headers.get("Content-Length")
            if length is not None and length.strip().isdigit():
                left = int(length)
                while left > 0:
                    data = self.rfile.read(min(left, 65536))
                    if not data:
                        break
                    upstream.sendall(data)
                    left -= len(data)
            elif "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                while True:
                    size_line = self.rfile.readline()
                    upstream.sendall(size_line)
                    size = int(size_line.split(b";", 1)[0].strip() or b"0", 16)
                    if size == 0:
                        while True:  # trailers, up to the empty line
                            trailer = self.rfile.readline()
                            upstream.sendall(trailer)
                            if trailer in (b"\r\n", b"\n", b""):
                                return
                    upstream.sendall(self.rfile.read(size + 2))

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _forward

    return Handler
