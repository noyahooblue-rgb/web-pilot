"""WB6 review rework (ruling #376 on antigravity #373).

P1-WB6-1  an allowlist entry with a scheme matches that scheme only, with a port that port only;
          IP literals have no subdomains; CONNECT is allowed to 443 only, unless an entry names
          the port.
"""

from __future__ import annotations

import socket
from collections.abc import Iterator
from typing import Any

import pytest

from web_pilot import site_gate
from web_pilot.site_gate import SiteGate, is_site_allowed
from web_pilot.testsite import FictionalTestSite


def connect_allowed(*args: Any) -> Any:
    return getattr(site_gate, "connect_allowed")(*args)  # noqa: B009 - added by the fix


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
