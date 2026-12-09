"""WB2b / WP-O4: one IPC round trip per check, identical results to the old serial code.

The *_serial functions below are the pre-WB2b implementations, kept here only as the reference.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, sync_playwright

from web_pilot.engine import _check_danger_element, _read_table_rows
from web_pilot.flow import DEFAULT_DANGER_KEYWORDS, LocatorCandidate, matches_danger_keyword
from web_pilot.hitl import (
    DEFAULT_HITL_KEYWORDS,
    DEFAULT_HITL_SELECTORS,
    HITLDetection,
    detect_human_needed,
)


@pytest.fixture(scope="module")
def page() -> Iterator[Page]:
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        pg = browser.new_page()
        yield pg
        browser.close()


class Spy:
    """Delegates to a real Playwright object but allows only the named members."""

    def __init__(self, real: Any, allowed: set[str]) -> None:
        self._real = real
        self._allowed = allowed
        self.calls: list[str] = []

    def __getattr__(self, name: str) -> Any:
        if name not in self._allowed:
            raise AssertionError(f"unexpected round trip: .{name}")
        self.calls.append(name)
        return getattr(self._real, name)


# ---- reference (old) implementations ---------------------------------------------------------


def detect_human_needed_serial(
    page: Page,
    *,
    extra_selectors: tuple[str, ...] = (),
    extra_keywords: tuple[str, ...] = (),
) -> HITLDetection | None:
    for kind, selectors in DEFAULT_HITL_SELECTORS.items():
        for sel in selectors:
            try:
                loc = page.locator(sel)
                if loc.count() > 0 and loc.first.is_visible():
                    return HITLDetection(kind=kind, detail=f"matched selector {sel}")
            except Exception:
                continue
    for sel in extra_selectors:
        try:
            loc = page.locator(sel)
            if loc.count() > 0 and loc.first.is_visible():
                return HITLDetection(kind="custom", detail=f"matched custom selector {sel}")
        except Exception:
            continue
    try:
        body_text = str(page.locator("body").inner_text(timeout=1500))
    except Exception:
        body_text = ""
    lower_body = body_text.lower()
    for kind, keywords in DEFAULT_HITL_KEYWORDS.items():
        for kw in keywords:
            if kw.lower() in lower_body:
                return HITLDetection(kind=kind, detail=f"matched keyword {kw}")
    for kw in extra_keywords:
        if kw.lower() in lower_body:
            return HITLDetection(kind="custom", detail=f"matched custom keyword {kw}")
    return None


def check_danger_serial(
    loc: Locator,
    candidates: tuple[LocatorCandidate, ...],
    danger_keywords: tuple[str, ...],
) -> str | None:
    for cand in candidates:
        hit = matches_danger_keyword(cand.display_text(), danger_keywords)
        if hit is not None:
            return hit
    snippets: list[str] = []
    try:
        txt = str(loc.inner_text(timeout=1000)).strip()
        if txt:
            snippets.append(txt)
    except Exception:
        pass
    for attr in ("aria-label", "value", "title", "name"):
        try:
            v = loc.get_attribute(attr, timeout=500)
            if v and str(v).strip():
                snippets.append(str(v).strip())
        except Exception:
            pass
    if not snippets:
        return "<unreadable_element>"
    for text in snippets:
        hit = matches_danger_keyword(text, danger_keywords)
        if hit is not None:
            return hit
    return None


def read_table_serial(table_loc: Locator) -> list[dict[str, str]]:
    headers = [str(h).strip() for h in table_loc.locator("thead th").all_inner_texts()]
    rows_out: list[dict[str, str]] = []
    tr_list = table_loc.locator("tbody tr")
    for idx in range(tr_list.count()):
        cells = [str(c).strip() for c in tr_list.nth(idx).locator("td").all_inner_texts()]
        if headers and len(headers) == len(cells):
            rows_out.append(dict(zip(headers, cells, strict=False)))
        else:
            rows_out.append({f"col_{i}": v for i, v in enumerate(cells)})
    return rows_out


# ---- HITL ------------------------------------------------------------------------------------

HITL_PAGES = {
    "clean": "<h1>Orders</h1><p>nothing special</p>",
    "otp visible": "<form><input name='otp_code'></form>",
    "otp hidden": "<form style='display:none'><input name='otp_code'></form>",
    "otp visibility hidden": "<input name='otp_code' style='visibility:hidden'>",
    "captcha visible after hidden twin": (
        "<input name='captcha_a' style='display:none'><input name='captcha_b'>"
    ),
    "qr class": "<div class='qr-login'>x</div>",
    "keyword zh": "<p>请使用手机扫码</p>",
    "keyword en mixed case": "<p>please complete the CAPTCHA now</p>",
    "keyword in hidden text only": "<p style='display:none'>二次验证</p><p>ok</p>",
    "2fa selector beats qr keyword": "<input name='totp'><p>扫码登录</p>",
    "no body content": "",
}


@pytest.mark.parametrize("name", sorted(HITL_PAGES))
def test_hitl_batch_equals_serial(page: Page, name: str) -> None:
    page.set_content(HITL_PAGES[name])
    assert detect_human_needed(page) == detect_human_needed_serial(page)


def test_hitl_extra_selectors_and_keywords_equal_serial(page: Page) -> None:
    page.set_content("<div id='slot'>Pay now</div><p>Weitere Prüfung</p>")
    for kwargs in (
        {"extra_selectors": ("#slot",)},
        {"extra_selectors": ("#nope",)},
        {"extra_keywords": ("prüfung",)},
        {"extra_keywords": ("absent",)},
        {"extra_selectors": ("#nope",), "extra_keywords": ("weitere",)},
    ):
        assert detect_human_needed(page, **kwargs) == detect_human_needed_serial(page, **kwargs)


def test_hitl_playwright_only_selector_falls_back_and_matches_serial(page: Page) -> None:
    page.set_content("<button>Confirm identity</button>")
    kwargs = {"extra_selectors": ("text=Confirm identity",)}
    expected = detect_human_needed_serial(page, **kwargs)
    assert expected is not None  # the old code understood Playwright selector engines
    assert detect_human_needed(page, **kwargs) == expected


def test_hitl_uses_a_single_evaluate_for_css_only_input(page: Page) -> None:
    page.set_content("<p>plain</p>")
    spy = Spy(page, {"evaluate"})
    assert detect_human_needed(spy) is None
    assert spy.calls == ["evaluate"]


# ---- danger element ----------------------------------------------------------------------------

DANGER_HTML = """
<button id=b1>Export report</button>
<button id=b2>Delete everything</button>
<button id=b3 aria-label='Remove account'>x</button>
<input id=b4 type=submit value='Approve payment'>
<a id=b5 title='Shutdown now' href='#'>&nbsp;</a>
<input id=b6 name='delete_all' type=button>
<button id=b7></button>
<button id=b8>  next page  </button>
<svg id=b9 width=10 height=10 aria-label='drop table'><rect width=5 height=5></rect></svg>
<button id=b10 value='sync'>safe words</button>
"""


@pytest.mark.parametrize("sel", [f"#b{i}" for i in range(1, 11)])
def test_danger_check_batch_equals_serial(page: Page, sel: str) -> None:
    page.set_content(DANGER_HTML)
    loc = page.locator(sel)
    cands = (LocatorCandidate(strategy="css", value=sel),)
    assert _check_danger_element(loc, cands, DEFAULT_DANGER_KEYWORDS) == check_danger_serial(
        loc, cands, DEFAULT_DANGER_KEYWORDS
    )


def test_danger_check_uses_one_round_trip(page: Page) -> None:
    page.set_content(DANGER_HTML)
    spy = Spy(page.locator("#b1"), {"evaluate"})
    cands = (LocatorCandidate(strategy="css", value="#b1"),)
    assert _check_danger_element(spy, cands, DEFAULT_DANGER_KEYWORDS) is None  # type: ignore[arg-type]
    assert spy.calls == ["evaluate"]


def test_danger_check_stays_fail_closed_when_the_element_is_gone(page: Page) -> None:
    page.set_content("<p>nothing here</p>")
    cands = (LocatorCandidate(strategy="css", value="#gone"),)
    assert (
        _check_danger_element(page.locator("#gone"), cands, DEFAULT_DANGER_KEYWORDS)
        == "<unreadable_element>"
    )


# ---- table ------------------------------------------------------------------------------------

TABLES = {
    "headers and rows": (
        "<table id=t><thead><tr><th>ID</th><th> Name </th></tr></thead>"
        "<tbody><tr><td>1</td><td>alpha </td></tr><tr><td>2</td><td>beta</td></tr></tbody></table>"
    ),
    "cell count differs from headers": (
        "<table id=t><thead><tr><th>A</th><th>B</th></tr></thead>"
        "<tbody><tr><td>1</td></tr><tr><td>1</td><td>2</td></tr></tbody></table>"
    ),
    "no thead": "<table id=t><tbody><tr><td>x</td><td>y</td></tr></tbody></table>",
    "empty": "<table id=t><thead><tr><th>A</th></tr></thead><tbody></tbody></table>",
    "multi-line cell": (
        "<table id=t><thead><tr><th>A</th></tr></thead>"
        "<tbody><tr><td>line1<br>line2</td></tr></tbody></table>"
    ),
    "hidden cell text": (
        "<table id=t><thead><tr><th>A</th><th>B</th></tr></thead>"
        "<tbody><tr><td>shown</td><td style='display:none'>hidden</td></tr></tbody></table>"
    ),
}


@pytest.mark.parametrize("name", sorted(TABLES))
def test_table_batch_equals_serial(page: Page, name: str) -> None:
    page.set_content(TABLES[name])
    table = page.locator("#t")
    assert _read_table_rows(page, table) == read_table_serial(table)


def test_table_read_uses_one_round_trip(page: Page) -> None:
    page.set_content(TABLES["headers and rows"])
    spy = Spy(page.locator("#t"), {"evaluate"})
    rows = _read_table_rows(page, spy)  # type: ignore[arg-type]
    assert rows == [{"ID": "1", "Name": "alpha"}, {"ID": "2", "Name": "beta"}]
    assert spy.calls == ["evaluate"]
