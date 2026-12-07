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


def detect_human_needed(
    page: Any,
    *,
    extra_selectors: tuple[str, ...] = (),
    extra_keywords: tuple[str, ...] = (),
) -> HITLDetection | None:
    """Inspect a Playwright page for QR login, 2FA, or CAPTCHA triggers (R10).

    Never attempts to solve CAPTCHAs or automate 2FA.
    """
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
