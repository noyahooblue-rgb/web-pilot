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

In a readonly flow the gate also refuses every write over plain http that the guard (net_guard) did
not let the browser send, so that nothing the browser does by itself can slip out. What goes through
a tunnel it cannot see.
"""

from __future__ import annotations

import base64
import ipaddress
import re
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

from web_pilot.net_guard import (
    SAFE_METHODS,
    BlockedRequest,
    policy_for,
    record_target,
    release_guard,
)

SITE_BLOCKED = "SITE_BLOCKED"
CONNECT_TIMEOUT = 30.0
IDLE_TIMEOUT = 300.0
CLIENT_TIMEOUT = 60.0  # a client connection that sends nothing for this long is closed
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
        addr = ipaddress.ip_address(h)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    # ::ffff:127.0.0.1 is loopback; older Python versions answer False for it
    mapped = getattr(addr, "ipv4_mapped", None)
    return bool(mapped is not None and mapped.is_loopback)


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
        self._live: set[socket.socket] = set()
        self._context: weakref.ref[BrowserContext] | None = None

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
        with self._lock:
            self._closed = True
            live = list(self._live)
        for sock in live:  # tunnels too: nothing leaves any more, whatever the browser still holds
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self._server.shutdown()
        self._server.server_close()

    def track(self, sock: socket.socket) -> bool:
        """Remember a connection to cut it at the end. False: this is the end."""
        with self._lock:
            if not self._closed:
                self._live.add(sock)
            return not self._closed

    def untrack(self, sock: socket.socket) -> None:
        with self._lock:
            self._live.discard(sock)

    def guard(self, context: BrowserContext) -> None:
        self._context = weakref.ref(context)

    def unsent(self, method: str, url: str) -> bool:
        """A write of a readonly flow that its guard did not let out; recorded there."""
        context = self._context() if self._context is not None else None
        policy = policy_for(context) if context is not None else None
        if method in SAFE_METHODS or policy is None or policy.sent(method, url):
            return False
        policy.refuse(method, url, "write request that the browser was not allowed to send")
        return True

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
    gate.guard(context)
    context.on("close", lambda _ctx: gate.close())
    return context


def gate_for(context: BrowserContext) -> SiteGate | None:
    return _GATES.get(context)


def close_gated(context: Any) -> None:
    """Cut the network of `context` (its gate), close it, then let go of the browser.

    In this order: a page may send something when it is closed, and a browser sends what the guard
    still holds when the guard goes. The guard goes even when closing the context fails (a browser
    that died under the run)."""
    gate = _GATES.get(context)
    if gate is not None:
        gate.close()
    try:
        context.close()
    except Exception:
        pass
    finally:
        release_guard(context)


MAX_LINE = 65536
_FRAMING = frozenset({"content-length", "transfer-encoding"})
_CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,16}")
_DIGITS = re.compile(r"[0-9]{1,18}")


class _BadRequest(Exception):
    pass


@dataclass(frozen=True)
class _Framing:
    length: int | None = None
    chunked: bool = False


def _request_framing(headers: Any) -> _Framing:
    """How the request body is delimited, or _BadRequest when that is ambiguous (RFC 9112 §6):
    Content-Length together with Transfer-Encoding, several different Content-Length values,
    a Content-Length that is not a plain number, a Transfer-Encoding other than chunked."""
    te = [v for raw in headers.get_all("Transfer-Encoding") or [] for v in raw.split(",")]
    cl = [v for raw in headers.get_all("Content-Length") or [] for v in raw.split(",")]
    if te and cl:
        raise _BadRequest("Content-Length together with Transfer-Encoding")
    if te:
        if [v.strip().lower() for v in te] != ["chunked"]:
            raise _BadRequest("Transfer-Encoding other than chunked")
        return _Framing(chunked=True)
    if cl:
        values = {v.strip() for v in cl}
        if len(values) != 1 or not _DIGITS.fullmatch(next(iter(values))):
            raise _BadRequest("Content-Length is ambiguous or not a number")
        return _Framing(length=int(next(iter(values))))
    return _Framing()


def _make_handler(gate: SiteGate) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = CLIENT_TIMEOUT  # socketserver applies it to the client connection

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def handle(self) -> None:
            if gate.track(self.connection):
                try:
                    super().handle()
                except OSError:
                    pass  # cut by the browser or by close()
                finally:
                    gate.untrack(self.connection)

        def _deny(self, method: str, target: str) -> None:
            gate.refuse(method, target)
            self._forbid(b"blocked by web-pilot: site outside the allowlist")

        def _forbid(self, body: bytes) -> None:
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
            self.close_connection = True
            try:
                if gate.track(upstream):
                    self.send_response(200, "Connection Established")
                    self.end_headers()
                    _pipe(self.connection, upstream)
            except OSError:
                pass
            finally:
                gate.untrack(upstream)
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
            if gate.unsent(method, url):
                self._forbid(b"blocked by web-pilot: not a confirmed request")
                return
            try:
                framing = _request_framing(self.headers)
            except _BadRequest:
                self._bad_request()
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
                if not gate.track(upstream):
                    return
                # hop-by-hop: the fixed set plus every header the client names in Connection
                named = {
                    v.strip().lower()
                    for raw in self.headers.get_all("Connection") or []
                    for v in raw.split(",")
                }
                drop = _HOP_BY_HOP | _FRAMING | named
                lines = [f"{method} {target} HTTP/1.1"]
                for name, value in self.headers.items():
                    if name.lower() not in drop:
                        lines.append(f"{name}: {value}")
                if framing.length is not None:
                    lines.append(f"Content-Length: {framing.length}")
                elif framing.chunked:
                    lines.append("Transfer-Encoding: chunked")
                if via is not None and via[2]:
                    lines.append(f"Proxy-Authorization: {via[2]}")
                lines.append("Connection: close")
                upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
                try:
                    self._relay_body(upstream, framing)
                except _BadRequest:
                    upstream.close()  # the upstream never sees a complete request
                    self._bad_request()
                    return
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
                gate.untrack(upstream)
                upstream.close()

        def _bad_request(self) -> None:
            body = b"bad request: ambiguous or broken message framing"
            self.send_response(400, "Bad Request")
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def _line(self) -> bytes:
            line = self.rfile.readline(MAX_LINE + 1)
            if len(line) > MAX_LINE or not line.endswith(b"\n"):
                raise _BadRequest("line too long or truncated")
            return line

        def _relay_body(self, upstream: socket.socket, framing: _Framing) -> None:
            if framing.length is not None:
                left = framing.length
                while left > 0:
                    data = self.rfile.read(min(left, 65536))
                    if not data:
                        raise _BadRequest("body shorter than Content-Length")
                    upstream.sendall(data)
                    left -= len(data)
                return
            if not framing.chunked:
                return
            while True:
                size_line = self._line()
                size_field = size_line.split(b";", 1)[0].strip()
                if not _CHUNK_SIZE.fullmatch(size_field):
                    raise _BadRequest("chunk size is not hex")
                try:
                    size = int(size_field, 16)
                except ValueError as exc:
                    raise _BadRequest("chunk size is not hex") from exc
                if size == 0:
                    upstream.sendall(size_line)
                    while True:  # trailers, up to the empty line
                        trailer = self._line()
                        upstream.sendall(trailer)
                        if trailer in (b"\r\n", b"\n"):
                            return
                data = self.rfile.read(size + 2)
                if len(data) != size + 2 or not data.endswith(b"\r\n"):
                    raise _BadRequest("chunk shorter than its size")
                upstream.sendall(size_line + data)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _forward

    return Handler
