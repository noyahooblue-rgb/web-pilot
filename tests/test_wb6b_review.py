"""WB6 review rework (ruling #376 on antigravity #373).

P1-WB6-1  an allowlist entry with a scheme matches that scheme only, with a port that port only;
          IP literals have no subdomains; CONNECT is allowed to 443 only, unless an entry names
          the port.
P1-WB6-2  refusal records are scheme://host[:port]/path: never userinfo (account, password),
          never the query string; the same for net_guard's records and origins.
"""

from __future__ import annotations

import socket
from collections.abc import Iterator

import pytest

from web_pilot import net_guard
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
