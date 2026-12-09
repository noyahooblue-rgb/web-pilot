"""WB6 (ruling #350, item 1): the allowlist is enforced BEFORE a request is sent, on every path.

A browser follows a 302 by itself, and loads images and scripts of a page by itself; until WB6
the allowlist was only checked afterwards, on page.url. Now nothing addressed to a host outside
the allowlist leaves the browser: not the first request, not a redirect hop, not a subresource.
Each refusal is recorded as SITE_BLOCKED; a refused navigation ends the run as blocked.
"""

from __future__ import annotations

import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from web_pilot.engine import ReasonCode, run
from web_pilot.flow import validate_flow_data
from web_pilot.testsite import FictionalTestSite


@pytest.fixture()
def site() -> Iterator[FictionalTestSite]:
    with FictionalTestSite() as s:
        yield s


@pytest.fixture()
def outside() -> Iterator[FictionalTestSite]:
    """A second site that is reachable but NOT in the allowlist (addressed as localhost)."""
    with FictionalTestSite() as s:
        yield s


def _outside_url(outside: FictionalTestSite, path: str) -> str:
    return f"http://localhost:{outside.port}{path}"


def _flow(path: str, *, level: str = "readonly") -> Any:
    return validate_flow_data(
        {
            "name": "wb6",
            "version": 1,
            "level": level,
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "outputs": {},
            "steps": [
                {"id": "g", "intent": "open", "action": "goto", "url": "{input.base_url}" + path},
                {
                    "id": "t",
                    "intent": "read",
                    "action": "read_text",
                    "target": [{"strategy": "css", "value": "h1"}],
                },
            ],
        }
    )


def _site_blocked(res: Any) -> list[str]:
    return [b.target for b in res.blocked_requests if b.reason == "SITE_BLOCKED"]


@pytest.mark.parametrize("level", ["readonly", "write"])
def test_a_302_out_of_the_allowlist_never_reaches_the_outside_site(
    site: FictionalTestSite, outside: FictionalTestSite, tmp_path: Path, level: str
) -> None:
    target = _outside_url(outside, "/list")
    res = run(
        _flow(f"/redirect?to={target}", level=level), {"base_url": site.base_url}, None, tmp_path
    )
    assert (res.status, res.reason) == ("blocked", ReasonCode.SITE_BLOCKED), res.error
    assert res.failed_step_id == "g"
    assert outside.access_log == []
    assert [p for _m, p in site.access_log] == [f"/redirect?to={target}"]
    assert _site_blocked(res) == [f"http://localhost:{outside.port}/list"]


def test_a_redirect_chain_is_stopped_at_the_hop_that_leaves(
    site: FictionalTestSite, outside: FictionalTestSite, tmp_path: Path
) -> None:
    target = _outside_url(outside, "/list")
    inner = urllib.parse.quote(f"/redirect?to={target}", safe="")
    res = run(_flow(f"/redirect?to={inner}"), {"base_url": site.base_url}, None, tmp_path)
    assert (res.status, res.reason) == ("blocked", ReasonCode.SITE_BLOCKED)
    assert outside.access_log == []
    assert len(site.access_log) == 2  # both hops inside the allowlist went out, nothing else


def test_a_redirect_inside_the_allowlist_still_works(
    site: FictionalTestSite, tmp_path: Path
) -> None:
    res = run(_flow("/redirect?to=/list"), {"base_url": site.base_url}, None, tmp_path)
    assert res.status == "passed", res.error
    assert _site_blocked(res) == []


def test_a_subresource_from_outside_is_never_requested(
    site: FictionalTestSite, outside: FictionalTestSite, tmp_path: Path
) -> None:
    src = urllib.parse.quote(_outside_url(outside, "/pixel.png?k=v"), safe="")
    res = run(_flow(f"/with-image?src={src}"), {"base_url": site.base_url}, None, tmp_path)
    assert res.status == "passed", res.error  # the page itself is fine; the image is refused
    assert outside.access_log == []
    # recorded as origin + path, never the query string (the browser may ask more than once)
    assert set(_site_blocked(res)) == {f"http://localhost:{outside.port}/pixel.png"}


# --- with a machine proxy configured --------------------------------------------------------


class _RecordingProxy(BaseHTTPRequestHandler):
    seen: list[str] = []

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _record(self) -> None:
        type(self).seen.append(f"{self.command} {self.path}")

    def do_CONNECT(self) -> None:  # noqa: N802
        self._record()
        self.send_response(502)
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        self._record()
        direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with direct.open(self.path, timeout=10) as resp:
                body, code = resp.read(), resp.status
        except urllib.error.HTTPError as err:
            body, code = err.read(), err.code
        except Exception:
            body, code = b"upstream failed", 502
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def machine_proxy(monkeypatch: pytest.MonkeyPatch) -> Iterator[type[_RecordingProxy]]:
    _RecordingProxy.seen = []
    server = HTTPServer(("127.0.0.1", 0), _RecordingProxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    for var in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(var, raising=False)
    for var in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        monkeypatch.setenv(var, url)
    yield _RecordingProxy
    server.shutdown()


def test_a_redirect_out_of_the_allowlist_never_reaches_the_machine_proxy(
    site: FictionalTestSite, tmp_path: Path, machine_proxy: type[_RecordingProxy]
) -> None:
    res = run(
        _flow("/redirect?to=http://outside.example.invalid/x"),
        {"base_url": site.base_url},
        None,
        tmp_path,
    )
    assert (res.status, res.reason) == ("blocked", ReasonCode.SITE_BLOCKED)
    assert [s for s in machine_proxy.seen if "outside.example.invalid" in s] == []
    assert _site_blocked(res) == ["http://outside.example.invalid/x"]


def test_an_https_host_outside_the_allowlist_is_refused_before_connect(
    site: FictionalTestSite, tmp_path: Path, machine_proxy: type[_RecordingProxy]
) -> None:
    res = run(
        _flow("/redirect?to=https://outside.example.invalid/secret?token=abc"),
        {"base_url": site.base_url},
        None,
        tmp_path,
    )
    assert (res.status, res.reason) == ("blocked", ReasonCode.SITE_BLOCKED)
    assert machine_proxy.seen == []
    blocked = _site_blocked(res)
    assert blocked and all("token" not in b for b in blocked)
