"""Human-in-the-loop (HITL) detection for QR login, 2FA, and CAPTCHA (R10 / W-04)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

DEFAULT_HITL_SELECTORS: dict[str, tuple[str, ...]] = {
    "qr_login": (
        "[data-hitl='qr']",
        ".qr-login",
        "#qr-code",
        "img[alt*='二维码']",
    ),
    "two_factor": (
        "[data-hitl='2fa']",
        "input[name*='otp']",
        "input[name*='totp']",
        "input[name*='sms_code']",
        "#two-factor-form",
    ),
    "captcha": (
        "[data-hitl='captcha']",
        "input[name*='captcha']",
        ".captcha-box",
        ".slider-captcha",
        "#captcha-img",
    ),
}

DEFAULT_HITL_KEYWORDS: dict[str, tuple[str, ...]] = {
    "qr_login": ("扫码登录", "扫描二维码", "请使用手机扫码", "QR Code Login"),
    "two_factor": ("二次验证", "短信验证码", "动态口令", "邮箱验证码", "Two-Factor"),
    "captcha": ("图形验证码", "滑块验证", "拖动滑块", "人机验证", "CAPTCHA"),
}


@dataclass(frozen=True)
class HITLDetection:
    kind: str  # qr_login | two_factor | captcha | custom
    detail: str


_PROBE_JS = """(selectors) => ({
  hits: selectors.map(sel => {
    try {
      const el = document.querySelector(sel);
      if (!el) return false;
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden';
    } catch (e) {
      return null;  // not a CSS selector (e.g. a Playwright engine): ask Playwright instead
    }
  }),
  text: document.body ? document.body.innerText : '',
})"""


def _selector_visible(page: Any, sel: str) -> bool:
    """Playwright's own verdict, for selectors the page's CSS engine cannot evaluate."""
    try:
        loc = page.locator(sel)
        return bool(loc.count() > 0 and loc.first.is_visible())
    except Exception:
        return False


def detect_human_needed(
    page: Any,
    *,
    extra_selectors: tuple[str, ...] = (),
    extra_keywords: tuple[str, ...] = (),
) -> HITLDetection | None:
    """Inspect a Playwright page for QR login, 2FA, or CAPTCHA triggers (R10).

    One ``page.evaluate`` answers every CSS selector and returns the body text; the keyword and
    selector lists stay in Python so there is a single source for them. Selectors the browser's
    CSS engine rejects fall back to Playwright. Order of checks and results match the old
    serial implementation. Never attempts to solve CAPTCHAs or automate 2FA.
    """
    default_pairs = [(kind, sel) for kind, sels in DEFAULT_HITL_SELECTORS.items() for sel in sels]
    all_selectors = [sel for _kind, sel in default_pairs] + list(extra_selectors)
    try:
        probe = page.evaluate(_PROBE_JS, all_selectors)
        hits = list(probe["hits"])
        body_text = str(probe["text"] or "")
    except Exception:
        hits = [None] * len(all_selectors)
        body_text = ""

    def visible(idx: int) -> bool:
        verdict = hits[idx]
        return _selector_visible(page, all_selectors[idx]) if verdict is None else bool(verdict)

    for idx, (kind, sel) in enumerate(default_pairs):
        if visible(idx):
            return HITLDetection(kind=kind, detail=f"matched selector {sel}")

    for offset, sel in enumerate(extra_selectors):
        if visible(len(default_pairs) + offset):
            return HITLDetection(kind="custom", detail=f"matched custom selector {sel}")

    lower_body = body_text.lower()
    for kind, keywords in DEFAULT_HITL_KEYWORDS.items():
        for kw in keywords:
            if kw.lower() in lower_body:
                return HITLDetection(kind=kind, detail=f"matched keyword {kw}")

    for kw in extra_keywords:
        if kw.lower() in lower_body:
            return HITLDetection(kind="custom", detail=f"matched custom keyword {kw}")

    return None
