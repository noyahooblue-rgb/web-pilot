"""WB6 review rework (ruling #376 on antigravity #373).

P1-WB6-1  an allowlist entry with a scheme matches that scheme only, with a port that port only;
          IP literals have no subdomains; CONNECT is allowed to 443 only, unless an entry names
          the port.
P1-WB6-2  refusal records are scheme://host[:port]/path: never userinfo (account, password),
          never the query string; the same for net_guard's records and origins.
P1-WB6-3  a request whose body framing is ambiguous or broken is answered 400 and never reaches
          the upstream: Content-Length together with Transfer-Encoding, several different
          Content-Length values, a Content-Length that is not a number, a Transfer-Encoding
          other than chunked, a chunk size that is not hex.
P2        headers named in Connection are not forwarded; an idle client connection times out;
          every context with a gate closes the gate in a finally (close_gated), also in the
          healer and the recorder; ::ffff:127.0.0.1 is loopback.
"""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from web_pilot import net_guard, site_gate
from web_pilot.site_gate import SiteGate, connect_allowed, is_site_allowed
from web_pilot.testsite import FictionalTestSite


@pytest.fixture()
def site_a() -> Iterator[FictionalTestSite]:
    with FictionalTestSite() as s:
        yield s


@pytest.fixture()
def site_b() -> Iterator[FictionalTestSite]:
    with FictionalTestSite() as s:
        yield s


def _raw(gate: SiteGate, request: bytes) -> bytes:
    port = int(gate.proxy["server"].rsplit(":", 1)[1])
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.sendall(request)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        return data


def _status(reply: bytes) -> int:
    return int(reply.split(b" ", 2)[1])


# --- P1-WB6-1 -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "sites", "allowed"),
    [
        ("http://127.0.0.1:8080/x", ("http://127.0.0.1:8080",), True),
        ("http://127.0.0.1:9090/x", ("http://127.0.0.1:8080",), False),  # another port
        ("http://127.0.0.1/x", ("http://127.0.0.1:8080",), False),  # default port is not 8080
        ("https://127.0.0.1:8080/x", ("http://127.0.0.1:8080",), False),  # another scheme
        ("https://example.org/", ("https://example.org",), True),
        ("https://example.org:8443/", ("https://example.org",), False),  # scheme => its port
        ("http://example.org/", ("https://example.org",), False),
        ("https://a.example.org/", ("https://example.org",), True),  # a subdomain of a name
        ("http://example.org:8080/", ("example.org",), True),  # no scheme, no port: any
        ("https://a.example.org/", ("example.org",), True),
        ("http://example.org:8080/", ("example.org:8080",), True),
        ("http://example.org:8081/", ("example.org:8080",), False),
        ("http://evil.127.0.0.1/", ("127.0.0.1",), False),  # an IP literal has no subdomains
        ("http://evil.127.0.0.1/", ("http://127.0.0.1",), False),
        ("http://x.192.0.2.10/", ("192.0.2.10",), False),
        ("http://[::1]:8080/", ("[::1]:8080",), True),
        ("http://[::1]:8081/", ("[::1]:8080",), False),
        ("http://notexample.org/", ("example.org",), False),
    ],
)
def test_scheme_port_and_ip_literal_rules(url: str, sites: tuple[str, ...], allowed: bool) -> None:
    assert is_site_allowed(url, sites) is allowed


@pytest.mark.parametrize(
    ("host", "port", "sites", "allowed"),
    [
        ("127.0.0.1", 443, ("127.0.0.1",), True),
        ("127.0.0.1", 8443, ("127.0.0.1",), False),  # only 443 unless an entry names the port
        ("127.0.0.1", 8443, ("https://127.0.0.1:8443",), True),
        ("127.0.0.1", 9090, ("http://127.0.0.1:8080",), False),
        ("127.0.0.1", 8080, ("http://127.0.0.1:8080",), True),  # named explicitly
        ("a.example.org", 443, ("example.org",), True),
        ("a.example.org", 22, ("example.org",), False),
        ("evil.127.0.0.1", 443, ("127.0.0.1",), False),
        ("outside.invalid", 443, ("example.org",), False),
    ],
)
def test_connect_is_443_unless_named(
    host: str, port: int, sites: tuple[str, ...], allowed: bool
) -> None:
    assert connect_allowed(host, port, sites) is allowed


def test_allowlist_on_port_a_refuses_get_and_connect_to_port_b(
    site_a: FictionalTestSite, site_b: FictionalTestSite
) -> None:
    with SiteGate((f"http://127.0.0.1:{site_a.port}",)) as gate:
        ok = _raw(gate, f"GET {site_a.base_url}/list HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        assert _status(ok) == 200
        get_b = _raw(gate, f"GET {site_b.base_url}/list HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        assert _status(get_b) == 403
        connect_b = _raw(
            gate, f"CONNECT 127.0.0.1:{site_b.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode()
        )
        assert _status(connect_b) == 403
        assert [b.reason for b in gate.blocked] == ["SITE_BLOCKED", "SITE_BLOCKED"]
    assert site_b.access_log == []


def test_a_bare_host_allows_no_tunnel_to_other_ports(site_b: FictionalTestSite) -> None:
    with SiteGate(("127.0.0.1",)) as gate:
        reply = _raw(gate, f"CONNECT 127.0.0.1:{site_b.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        assert _status(reply) == 403
    assert site_b.access_log == []


# --- P1-WB6-2 -----------------------------------------------------------------------------------

USER = "alice-demo"
PASSWORD = "Sekret-Pass-77"  # fictional


def _no_creds(text: str) -> None:
    assert USER not in text and PASSWORD not in text and "tok=" not in text, text


@pytest.mark.parametrize(
    ("request_line", "recorded"),
    [
        (
            f"GET http://{USER}:{PASSWORD}@outside.invalid/secret?tok=xyz HTTP/1.1",
            "http://outside.invalid/secret",
        ),
        (
            f"GET http://{USER}:{PASSWORD}@outside.invalid:8080/s?tok=1 HTTP/1.1",
            "http://outside.invalid:8080/s",
        ),
        (f"GET http://{USER}@[2001:db8::1]:8080/p?tok=1 HTTP/1.1", "http://[2001:db8::1]:8080/p"),
        (f"CONNECT {USER}:{PASSWORD}@outside.invalid:443 HTTP/1.1", "https://outside.invalid"),
        (
            f"GET ftp://{USER}:{PASSWORD}@outside.invalid/f?tok=1 HTTP/1.1",
            "ftp://outside.invalid/f",
        ),
    ],
)
def test_refusal_records_carry_no_userinfo(request_line: str, recorded: str) -> None:
    with SiteGate(("127.0.0.1",)) as gate:
        reply = _raw(gate, f"{request_line}\r\nHost: x\r\n\r\n".encode())
        assert _status(reply) == 403
        _no_creds(reply.decode("latin-1"))
        targets = [b.target for b in gate.blocked]
    assert targets == [recorded]
    _no_creds(repr(targets))


def test_net_guard_records_and_origins_carry_no_userinfo() -> None:
    url = f"http://{USER}:{PASSWORD}@127.0.0.1:5555/api/login?tok=1"
    assert net_guard._origin_of(url) == "http://127.0.0.1:5555"
    assert net_guard._origin_of(f"http://{USER}@[::1]:8080/x") == "http://[::1]:8080"
    policy = net_guard.LoginPolicy()
    policy.refuse("POST", url, "write request outside a login step")
    assert [b.target for b in policy.blocked] == ["http://127.0.0.1:5555/api/login"]
    _no_creds(repr(policy.blocked))


# --- P1-WB6-3 -----------------------------------------------------------------------------------


class _RawUpstream:
    """Accepts connections, records the raw bytes of each request, answers 200."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.requests: list[bytes] = []
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            with conn:
                conn.settimeout(0.5)
                data = b""
                try:
                    while True:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                except OSError:
                    pass
                self.requests.append(data)
                try:
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    )
                except OSError:
                    pass

    def close(self) -> None:
        self._stop = True
        self.sock.close()


@pytest.fixture()
def upstream() -> Iterator[_RawUpstream]:
    u = _RawUpstream()
    yield u
    u.close()


def _post(upstream: _RawUpstream, headers: str, body: bytes) -> tuple[int, list[bytes]]:
    with SiteGate(("127.0.0.1",)) as gate:
        head = f"POST http://127.0.0.1:{upstream.port}/form HTTP/1.1\r\nHost: x\r\n{headers}\r\n"
        reply = _raw(gate, head.encode() + body)
    time.sleep(0.7)  # let the upstream finish recording whatever reached it
    return _status(reply), [r for r in upstream.requests if r]


@pytest.mark.parametrize(
    ("headers", "body"),
    [
        (
            "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n",
            b"0\r\n\r\nGET /smuggled HTTP/1.1\r\n\r\n",
        ),
        ("Transfer-Encoding: chunked\r\nContent-Length: 30\r\n", b"0\r\n\r\n"),
        ("Content-Length: 4\r\nContent-Length: 5\r\n", b"abcde"),
        ("Content-Length: 4, 5\r\n", b"abcde"),
        ("Content-Length: abc\r\n", b"abcd"),
        ("Content-Length: -1\r\n", b"abcd"),
        ("Content-Length: +4\r\n", b"abcd"),
        ("Transfer-Encoding: identity\r\n", b"abcd"),
        ("Transfer-Encoding: chunked, identity\r\n", b"0\r\n\r\n"),
        ("Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n", b"0\r\n\r\n"),
    ],
)
def test_ambiguous_framing_is_400_and_never_forwarded(
    upstream: _RawUpstream, headers: str, body: bytes
) -> None:
    status, reached = _post(upstream, headers, body)
    assert status == 400
    assert reached == []


@pytest.mark.parametrize(
    "size_line",
    [b"zz\r\n", b"\r\n", b"4;x=\xff\xff\r\n" + b"9" * 70000],
    # Explicit ids: the default id of the 70 000-byte case does not fit in a Windows environment
    # variable (PYTEST_CURRENT_TEST, 32 767 characters) and pytest 9 fails before the test runs.
    ids=["non-hex", "empty", "overlong"],
)
def test_a_broken_chunk_size_is_400(upstream: _RawUpstream, size_line: bytes) -> None:
    status, reached = _post(
        upstream, "Transfer-Encoding: chunked\r\n", size_line + b"abcd\r\n0\r\n\r\n"
    )
    assert status == 400
    for raw in reached:  # the headers may have gone out; no complete request ever did
        assert not raw.endswith(b"0\r\n\r\n")


def test_well_formed_bodies_still_go_through(upstream: _RawUpstream) -> None:
    status, reached = _post(upstream, "Content-Length: 4\r\nContent-Length: 4\r\n", b"abcd")
    assert status == 200
    assert reached and reached[-1].count(b"Content-Length:") == 1 and reached[-1].endswith(b"abcd")
    upstream.requests.clear()
    status, reached = _post(upstream, "Transfer-Encoding: chunked\r\n", b"4\r\nabcd\r\n0\r\n\r\n")
    assert status == 200
    assert reached and reached[-1].endswith(b"4\r\nabcd\r\n0\r\n\r\n")


# --- P2 -----------------------------------------------------------------------------------------


def test_headers_named_in_connection_are_not_forwarded(upstream: _RawUpstream) -> None:
    with SiteGate(("127.0.0.1",)) as gate:
        reply = _raw(
            gate,
            (
                f"GET http://127.0.0.1:{upstream.port}/x HTTP/1.1\r\nHost: x\r\n"
                "Connection: X-Hop-Secret, keep-alive\r\nX-Hop-Secret: 1\r\nX-Keep: 2\r\n\r\n"
            ).encode(),
        )
    assert _status(reply) == 200
    time.sleep(0.7)
    sent = b"".join(upstream.requests).lower()
    assert b"x-keep: 2" in sent
    assert b"x-hop-secret" not in sent


def test_an_idle_client_connection_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(site_gate, "CLIENT_TIMEOUT", 0.5, raising=False)
    with SiteGate(("127.0.0.1",)) as gate:
        port = int(gate.proxy["server"].rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            t0 = time.monotonic()
            try:
                data = sock.recv(10)
            except (TimeoutError, OSError):
                data = b"still-open"
            assert data == b"", "the gate kept an idle client connection open"
            assert time.monotonic() - t0 < 3


class _FakeContext:
    def __init__(self, fail: bool) -> None:
        self.fail = fail
        self.closed = False

    def close(self) -> None:
        self.closed = True
        if self.fail:
            raise RuntimeError("browser died")


@pytest.mark.parametrize("fail", [False, True])
def test_close_gated_always_closes_the_gate(fail: bool) -> None:
    ctx = _FakeContext(fail)
    gate = SiteGate(("127.0.0.1",))
    site_gate._GATES[ctx] = gate  # type: ignore[index]
    site_gate.close_gated(ctx)
    assert ctx.closed
    assert gate._closed


@pytest.mark.parametrize("module", ["healer.py", "recorder.py", "engine.py"])
def test_every_gated_context_is_closed_through_close_gated(module: str) -> None:
    src = (Path(site_gate.__file__).parent / module).read_text(encoding="utf-8")
    assert "new_gated_context(" in src
    assert "context.close()" not in src  # a bare close would leave the gate to an event
    assert "close_gated(context)" in src


@pytest.mark.parametrize(
    ("host", "loopback"),
    [
        ("::ffff:127.0.0.1", True),
        ("[::ffff:127.0.0.1]", True),
        ("::ffff:7f00:1", True),
        ("::ffff:192.0.2.1", False),
        ("127.0.0.1", True),
        ("::1", True),
        ("192.0.2.1", False),
    ],
)
def test_ipv4_mapped_loopback_is_loopback(host: str, loopback: bool) -> None:
    assert site_gate._is_loopback(host) is loopback
