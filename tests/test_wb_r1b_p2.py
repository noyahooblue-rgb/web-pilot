"""Rework batch, second part: the review's P2 items (event #325, ruling #329).

K1  gate: DELETE through http.client / curl spellings; only top-level build/ and dist/ skipped
K2  recorder: the login window opens only for a click inside the armed credential form
K3  atomic writes: the temporary name is unique per thread and call
K4  screenshots: contenteditable text and inputs inside frames are masked too
K5  the lazy-export test needs Playwright and says so
and: a failed step that borrows an earlier screenshot says which step took it
"""

from __future__ import annotations

import base64
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import Page, sync_playwright

from web_pilot import credentials
from web_pilot.engine import run
from web_pilot.evidence import take_screenshot
from web_pilot.flow import validate_flow_data
from web_pilot.gate import scan_directory
from web_pilot.testsite import FictionalTestSite

_DEL = "DEL" + "ETE"  # assembled so this file stays clean under the gate it tests


def _write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _r1(root: Path) -> list[str]:
    return [v.rel_path for v in scan_directory(root) if v.rule == "R1"]


# --- K1 ---


@pytest.mark.parametrize(
    "line",
    [
        f'conn.request("{_DEL}", "/items/1")',
        f"conn.request('{_DEL}', url)",
        f"curl -X{_DEL} http://127.0.0.1/x",
        f"curl --request {_DEL} http://127.0.0.1/x",
        f"curl -X '{_DEL}' http://127.0.0.1/x",
        f'urllib.request.Request(url, method="{_DEL}")',
    ],
)
def test_more_delete_spellings_are_caught(tmp_path: Path, line: str) -> None:
    _write(tmp_path, "src/app.py", line + "\n")
    assert _r1(tmp_path) == ["src/app.py"]


def test_a_build_directory_inside_the_source_tree_is_scanned(tmp_path: Path) -> None:
    _write(tmp_path, "src/web_pilot/build/helper.py", f'conn.request("{_DEL}", "/x")\n')
    _write(tmp_path, "src/dist/helper.py", f'conn.request("{_DEL}", "/x")\n')
    assert sorted(_r1(tmp_path)) == ["src/dist/helper.py", "src/web_pilot/build/helper.py"]


def test_top_level_build_output_is_still_skipped(tmp_path: Path) -> None:
    _write(tmp_path, "build/lib/x.py", f'conn.request("{_DEL}", "/x")\n')
    _write(tmp_path, "dist/x.py", f'conn.request("{_DEL}", "/x")\n')
    assert _r1(tmp_path) == []


# --- K2 ---


def test_recording_opens_the_login_window_only_for_a_click_inside_the_form(
    tmp_path: Path,
) -> None:
    from web_pilot.credentials import DictCredentialProvider
    from web_pilot.fake_model import FakeModelServer, make_tool_turn
    from web_pilot.llm import ModelConfig, OpenAICompatClient
    from web_pilot.recorder import record_flow
    from web_pilot.testsite.server import DEFAULT_DEMO_PASS, DEFAULT_DEMO_USER

    script = [
        make_tool_turn(
            "fill", {"ref_id": 1, "value_expr": "{cred:demo.username}", "intent": "账号"}
        ),
        make_tool_turn(
            "fill", {"ref_id": 2, "value_expr": "{cred:demo.password}", "intent": "口令"}
        ),
        make_tool_turn("click", {"ref_id": 4, "intent": "看公告"}),  # outside the form
        make_tool_turn("click", {"ref_id": 3, "intent": "点登录"}),  # the form's own submit
        make_tool_turn("finish", {"outputs": {}}),
    ]
    with FictionalTestSite() as site, FakeModelServer(script) as fake:
        client = OpenAICompatClient(ModelConfig(base_url=fake.base_url, model="fake-v41"))
        record_flow(
            "只读录制",
            flow_name="r1b-login",
            start_url_expr="{input.base_url}/login-extra",
            sites=["127.0.0.1"],
            level="readonly",
            inputs_schema={"base_url": "string"},
            sample_inputs={"base_url": site.base_url},
            workdir=tmp_path / "rec",
            model_client=client,
            creds=DictCredentialProvider(
                {"demo.username": DEFAULT_DEMO_USER, "demo.password": DEFAULT_DEMO_PASS}
            ),
        )
        posts = [e for e in site.access_log if e[0] == "POST"]
    assert posts == [("POST", "/login")], posts


# --- K3 ---


def test_concurrent_atomic_writes_never_share_a_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    names: list[str] = []
    import os

    real_open = os.open

    def spy(path: str, *args: Any, **kwargs: Any) -> int:
        names.append(path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy)
    target = tmp_path / "vault.enc"
    barrier = threading.Barrier(8)

    def writer(i: int) -> None:
        barrier.wait()
        credentials._atomic_write(target, f"payload-{i}".encode())

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(names) == 8 and len(set(names)) == 8
    assert target.read_bytes().startswith(b"payload-")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["vault.enc"]


# --- K4 ---

SECRET = "Canary-Frame-Mask-5520"


@pytest.fixture(scope="module")
def page() -> Iterator[Page]:
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        pg = browser.new_page(viewport={"width": 320, "height": 260})
        yield pg
        browser.close()


def _colours(page: Page, png: Path, box: dict[str, float]) -> int:
    url = "data:image/png;base64," + base64.b64encode(png.read_bytes()).decode()
    result: Any = page.evaluate(
        """async ([url, box]) => {
            const img = new Image(); img.src = url; await img.decode();
            const c = document.createElement('canvas'); c.width = img.width; c.height = img.height;
            const g = c.getContext('2d'); g.drawImage(img, 0, 0);
            const d = g.getImageData(box.x, box.y, box.w, box.h).data;
            const seen = new Set();
            for (let i = 0; i < d.length; i += 4) seen.add(d[i] + ',' + d[i+1] + ',' + d[i+2]);
            return seen.size;
        }""",
        [url, box],
    )
    return int(result)


_STYLE = "position:absolute;left:10px;width:240px;height:34px;font-size:20px"


def test_contenteditable_text_with_a_secret_is_masked(page: Page, tmp_path: Path) -> None:
    page.set_content(
        f"<body style='margin:0'><div id=ce contenteditable style='{_STYLE};top:10px'>"
        f"{SECRET}</div><div id=plain contenteditable style='{_STYLE};top:60px'>public</div>"
        "</body>"
    )
    shot = tmp_path / "ce.png"
    take_screenshot(page, shot, secrets=(SECRET,))
    assert _colours(page, shot, {"x": 14, "y": 14, "w": 230, "h": 26}) == 1
    assert _colours(page, shot, {"x": 14, "y": 64, "w": 230, "h": 26}) > 1
    assert page.locator("[data-wp-mask]").count() == 0


def test_a_password_box_inside_an_iframe_is_masked(page: Page, tmp_path: Path) -> None:
    inner = (
        f"<body style='margin:0'><input id=pw type=password value='{SECRET}' "
        f"style='{_STYLE};top:10px'></body>"
    )
    page.set_content(
        "<body style='margin:0'><iframe id=f style='position:absolute;left:0;top:0;"
        "width:300px;height:80px;border:0' srcdoc=\""
        + inner.replace('"', "&quot;")
        + '"></iframe></body>'
    )
    frame = page.frame_locator("#f")
    frame.locator("#pw").wait_for()
    shot = tmp_path / "frame.png"
    take_screenshot(page, shot, secrets=(SECRET,))
    assert _colours(page, shot, {"x": 14, "y": 14, "w": 230, "h": 26}) == 1
    assert frame.locator("[data-wp-mask]").count() == 0


# --- the borrowed "before" screenshot names its step ---


def test_a_failed_step_says_which_step_took_its_before_screenshot(tmp_path: Path) -> None:
    flow = validate_flow_data(
        {
            "name": "r1b-evidence",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "outputs": {},
            "steps": [
                {"id": "g", "intent": "open", "action": "goto", "url": "{input.base_url}/form"},
                {
                    "id": "r1",
                    "intent": "read",
                    "action": "read_text",
                    "target": [{"strategy": "css", "value": "h1"}],
                },
                {
                    "id": "r2",
                    "intent": "read missing",
                    "action": "read_text",
                    "target": [{"strategy": "css", "value": "#missing"}],
                    "timeout_ms": 600,
                },
            ],
        }
    )
    with FictionalTestSite() as site:
        res = run(flow, {"base_url": site.base_url}, None, tmp_path / "r")
    bad = res.steps[-1]
    assert bad.step_id == "r2" and bad.status == "failed"
    assert bad.screenshot_before == "g_after.png"
    assert bad.screenshot_before_step == "g"
    own = next(s for s in res.steps if s.step_id == "g")
    assert own.screenshot_before_step in ("", "g")  # its own shots need no note
