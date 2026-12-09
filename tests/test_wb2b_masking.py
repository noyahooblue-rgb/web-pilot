"""WB2b / P2-WP1: pixel masking of credential inputs and api_key scrubbing."""

from __future__ import annotations

import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import Page, sync_playwright

from web_pilot.evidence import take_screenshot
from web_pilot.llm import ModelCallError, ModelConfig, OpenAICompatClient
from web_pilot.snapshot import capture_page_snapshot

SECRET = "Canary-Pixel-Mask-4471"

FORM = f"""
<body style='margin:0;background:#fff'>
<input id=pw type=password value='{SECRET}' style='position:absolute;left:10px;top:10px;
  width:220px;height:30px;font-size:20px'>
<input id=user type=text value='{SECRET}' style='position:absolute;left:10px;top:60px;
  width:220px;height:30px;font-size:20px'>
<input id=plain type=text value='public text' style='position:absolute;left:10px;top:110px;
  width:220px;height:30px;font-size:20px'>
</body>
"""


@pytest.fixture(scope="module")
def page() -> Iterator[Page]:
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        pg = browser.new_page(viewport={"width": 300, "height": 200})
        yield pg
        browser.close()


def _distinct_colours(shooter: Page, png: Path, box: dict[str, float]) -> int:
    """Count distinct pixel colours inside the box of a PNG, decoded by the browser itself."""
    import base64

    data_url = "data:image/png;base64," + base64.b64encode(png.read_bytes()).decode()
    result: Any = shooter.evaluate(
        """async ([url, box]) => {
            const img = new Image();
            img.src = url;
            await img.decode();
            const c = document.createElement('canvas');
            c.width = img.width; c.height = img.height;
            const g = c.getContext('2d');
            g.drawImage(img, 0, 0);
            const d = g.getImageData(box.x, box.y, box.w, box.h).data;
            const seen = new Set();
            for (let i = 0; i < d.length; i += 4) seen.add(d[i] + ',' + d[i+1] + ',' + d[i+2]);
            return [seen.size, [...seen][0]];
        }""",
        [data_url, box],
    )
    return int(result[0])


def _inner_box(page: Page, sel: str) -> dict[str, float]:
    bb = page.locator(sel).bounding_box()
    assert bb is not None
    return {"x": bb["x"] + 4, "y": bb["y"] + 4, "w": bb["width"] - 8, "h": bb["height"] - 8}


def test_password_and_secret_valued_inputs_are_blacked_out(page: Page, tmp_path: Path) -> None:
    page.set_content(FORM)
    out = tmp_path / "shot.png"
    take_screenshot(page, out, secrets=(SECRET,))
    assert out.exists()
    assert _distinct_colours(page, out, _inner_box(page, "#pw")) == 1
    assert _distinct_colours(page, out, _inner_box(page, "#user")) == 1
    assert _distinct_colours(page, out, _inner_box(page, "#plain")) > 1  # text still visible


def test_masking_leaves_the_page_unchanged(page: Page, tmp_path: Path) -> None:
    page.set_content(FORM)
    page.screenshot(path=str(tmp_path / "warm.png"))  # lets Chromium normalise inline styles
    before = page.content()
    take_screenshot(page, tmp_path / "s.png", secrets=(SECRET,))
    assert page.content() == before
    assert page.locator("#user").input_value() == SECRET


def test_a_failing_screenshot_does_not_leave_marks_behind(page: Page, tmp_path: Path) -> None:
    page.set_content(FORM)
    bad = tmp_path / "no-such-dir" / "deeper" / "s.png"
    try:
        take_screenshot(page, bad, secrets=(SECRET,))
    except Exception:
        pass
    assert page.locator("[data-wp-mask]").count() == 0


def test_annotated_model_screenshot_is_masked_too(page: Page, tmp_path: Path) -> None:
    page.set_content(FORM)
    shot = tmp_path / "som.png"
    capture_page_snapshot(page, secrets=(SECRET,), annotate_screenshot_path=shot)
    # the SoM badges sit on top-left corners; the centre of the input stays readable evidence
    assert _distinct_colours(page, shot, _inner_box(page, "#pw")) == 1


def test_model_error_text_never_contains_the_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    key = "sk-test-Zq81LmN0pRtUvWxYz"

    def boom(self: Any, req: Any, timeout: float | None = None) -> Any:
        raise OSError(f"tunnel refused for key {key}")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", boom)
    client = OpenAICompatClient(
        ModelConfig(base_url="http://127.0.0.1:9/v1", model="m", api_key=key)
    )
    with pytest.raises(ModelCallError) as exc:
        client.chat(mode="locate", step_id="s", messages=[{"role": "user", "content": "hi"}])
    assert key not in str(exc.value)


def test_screenshots_are_not_sent_to_the_model_by_default() -> None:
    assert ModelConfig(base_url="http://127.0.0.1:9/v1", model="m").send_screenshot is False
