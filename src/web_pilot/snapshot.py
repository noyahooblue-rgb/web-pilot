"""Sanitized text snapshots and Set-of-Mark numbered screenshots for AI recording/healing (W-05)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from playwright.sync_api import Page

from web_pilot.evidence import take_screenshot
from web_pilot.flow import LocatorCandidate
from web_pilot.sanitize import scrub_secrets


@dataclass(frozen=True)
class InteractiveElement:
    ref_id: int
    role: str
    tag: str
    name: str
    input_type: str
    value_masked: str
    disabled: bool
    checked: bool | None
    candidates: tuple[LocatorCandidate, ...]


@dataclass(frozen=True)
class PageSnapshot:
    url: str
    title: str
    elements: tuple[InteractiveElement, ...]
    text_summary: str
    annotated_screenshot: str | None = None

    def get_element(self, ref_id: int) -> InteractiveElement | None:
        for el in self.elements:
            if el.ref_id == ref_id:
                return el
        return None


_EXTRACT_JS = """() => {
  const sel = 'a, button, input, textarea, select, [role="button"], [role="link"], table';
  const nodes = Array.from(document.querySelectorAll(sel));
  const out = [];
  let idx = 1;
  for (const el of nodes) {
    const rect = el.getBoundingClientRect();
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden'
        || rect.width === 0 || rect.height === 0) {
      continue;
    }
    const tag = el.tagName.toLowerCase();
    const inputType = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : '';
    let role = el.getAttribute('role') || '';
    if (!role) {
      const isBtn = tag === 'button'
        || (tag === 'input' && (inputType === 'submit' || inputType === 'button'));
      if (isBtn) role = 'button';
      else if (tag === 'a') role = 'link';
      else if (tag === 'select') role = 'combobox';
      else if (tag === 'textarea') role = 'textbox';
      else if (tag === 'input' && inputType === 'checkbox') role = 'checkbox';
      else if (tag === 'input') role = 'textbox';
      else if (tag === 'table') role = 'table';
    }
    let labelText = '';
    if (el.id) {
      const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
      if (lbl) labelText = (lbl.innerText || lbl.textContent || '').trim();
    }
    if (!labelText && el.closest('label')) {
      labelText = (el.closest('label').innerText || '').trim();
    }
    const rawTxt = (el.innerText || el.textContent || '').trim();
    const innerText = rawTxt.replace(/\\s+/g, ' ').slice(0, 80);
    const ariaLabel = (el.getAttribute('aria-label') || '').trim();
    const fallback = (tag !== 'table' ? innerText : '') || el.getAttribute('name') || el.id || '';
    const name = labelText || ariaLabel || fallback;
    let val = '';
    if (tag === 'input' || tag === 'textarea' || tag === 'select') {
      if (inputType === 'password') {
        val = '***';
      } else {
        val = String(el.value || '');
      }
    }
    const testId = el.getAttribute('data-testid') || '';
    const elId = el.id || '';
    const elNameAttr = el.getAttribute('name') || '';
    out.push({
      ref_id: idx++,
      role,
      tag,
      name,
      label: labelText,
      inner_text: innerText,
      input_type: inputType,
      value: val,
      disabled: Boolean(el.disabled),
      checked: (tag === 'input' && inputType === 'checkbox') ? Boolean(el.checked) : null,
      test_id: testId,
      id: elId,
      name_attr: elNameAttr,
      bbox: [rect.x, rect.y, rect.width, rect.height],
    });
  }
  return out;
}"""

_ADD_BADGES_JS = """(items) => {
  const container = document.createElement('div');
  container.id = '__wp_som_overlay__';
  container.style.position = 'fixed';
  container.style.top = '0';
  container.style.left = '0';
  container.style.pointerEvents = 'none';
  container.style.zIndex = '2147483647';
  for (const it of items) {
    const [x, y] = it.bbox;
    const badge = document.createElement('span');
    badge.textContent = String(it.ref_id);
    badge.style.position = 'fixed';
    badge.style.left = Math.max(0, x) + 'px';
    badge.style.top = Math.max(0, y) + 'px';
    badge.style.background = '#d93025';
    badge.style.color = '#ffffff';
    badge.style.fontSize = '11px';
    badge.style.fontWeight = 'bold';
    badge.style.padding = '1px 4px';
    badge.style.borderRadius = '3px';
    container.appendChild(badge);
  }
  document.body.appendChild(container);
}"""

_REMOVE_BADGES_JS = """() => {
  const el = document.getElementById('__wp_som_overlay__');
  if (el) el.remove();
}"""


def _build_candidates(raw: dict[str, Any]) -> tuple[LocatorCandidate, ...]:
    cands: list[LocatorCandidate] = []
    role = str(raw.get("role") or "")
    label = str(raw.get("label") or "")
    name = str(raw.get("name") or "")
    test_id = str(raw.get("test_id") or "")
    el_id = str(raw.get("id") or "")
    name_attr = str(raw.get("name_attr") or "")
    tag = str(raw.get("tag") or "")

    if role in ("button", "link", "checkbox") and name:
        cands.append(LocatorCandidate(strategy="role", role=role, name=name))
    if label:
        cands.append(LocatorCandidate(strategy="label", value=label))
    if tag in ("button", "a") and name:
        cands.append(LocatorCandidate(strategy="text", value=name))
    if test_id:
        cands.append(LocatorCandidate(strategy="test_id", value=test_id))
    if el_id:
        cands.append(LocatorCandidate(strategy="css", value=f"#{el_id}"))
    elif name_attr and tag:
        cands.append(LocatorCandidate(strategy="css", value=f"{tag}[name='{name_attr}']"))
    elif tag:
        cands.append(LocatorCandidate(strategy="css", value=tag))
    return tuple(cands)


def capture_page_snapshot(
    page: Page,
    *,
    secrets: Iterable[str] = (),
    max_chars: int = 6000,
    annotate_screenshot_path: Path | None = None,
) -> PageSnapshot:
    """Capture R4/R8-sanitized interactive text snapshot and optional numbered screenshot."""
    secret_tuple = tuple(s for s in secrets if s)
    raw_items: list[dict[str, Any]] = page.evaluate(_EXTRACT_JS) or []

    elements: list[InteractiveElement] = []
    lines: list[str] = [
        f"URL: {scrub_secrets(page.url, secret_tuple)}",
        f"TITLE: {scrub_secrets(page.title(), secret_tuple)}",
        "ELEMENTS:",
    ]

    for item in raw_items:
        ref_id = int(item["ref_id"])
        input_type = str(item.get("input_type") or "")
        raw_val = str(item.get("value") or "")
        name_clean = scrub_secrets(str(item.get("name") or ""), secret_tuple)
        if input_type == "password" or any(
            kw in name_clean.lower() for kw in ("口令", "密码", "password", "secret", "token")
        ):
            val_masked = "***" if raw_val or input_type == "password" else ""
        else:
            val_masked = scrub_secrets(raw_val, secret_tuple)

        el = InteractiveElement(
            ref_id=ref_id,
            role=str(item.get("role") or ""),
            tag=str(item.get("tag") or ""),
            name=name_clean,
            input_type=input_type,
            value_masked=val_masked,
            disabled=bool(item.get("disabled")),
            checked=item.get("checked") if isinstance(item.get("checked"), bool) else None,
            candidates=_build_candidates(item),
        )
        elements.append(el)

        flags: list[str] = []
        if el.disabled:
            flags.append("disabled")
        if el.checked is not None:
            flags.append(f"checked={str(el.checked).lower()}")
        if el.value_masked:
            flags.append(f"value={el.value_masked}")
        flag_str = f" ({', '.join(flags)})" if flags else ""
        lines.append(f"[{el.ref_id}] {el.role or el.tag} name={el.name!r}{flag_str}")

    annotated_name: str | None = None
    if annotate_screenshot_path is not None:
        annotate_screenshot_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            page.evaluate(_ADD_BADGES_JS, raw_items)
            take_screenshot(page, annotate_screenshot_path, secrets=secret_tuple)
            annotated_name = annotate_screenshot_path.name
        finally:
            try:
                page.evaluate(_REMOVE_BADGES_JS)
            except Exception:
                pass

    summary = scrub_secrets("\n".join(lines), secret_tuple)
    if len(summary) > max_chars:
        summary = summary[: max_chars - 16] + "\n...[truncated]"

    return PageSnapshot(
        url=scrub_secrets(page.url, secret_tuple),
        title=scrub_secrets(page.title(), secret_tuple),
        elements=tuple(elements),
        text_summary=summary,
        annotated_screenshot=annotated_name,
    )
