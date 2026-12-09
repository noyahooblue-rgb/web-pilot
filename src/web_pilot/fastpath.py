"""HTTP fast path for readonly flows (WP-O3, WQ2, WQ4).

A flow opts in with ``fast_path: http``. Only goto, read_text and read_table with CSS targets
qualify (checked when the flow is loaded). The path is deliberately small:

* the client has ``get`` and nothing else; redirects are followed by hand, at most 5, and every
  hop is checked against the site allowlist BEFORE it is requested;
* the URL (path and query) must not contain a danger word;
* it uses the proxy the machine is configured with (``HTTP(S)_PROXY`` / ``NO_PROXY``); since a
  request is only ever made for an allowed URL, the proxy only ever sees allowed sites;
* cookies come from the decrypted storageState, in memory, filtered by domain, path, secure and
  expiry; ``Set-Cookie`` of responses is ignored;
* the body is capped at 5 MiB.

Anything it cannot answer the way the browser would raises FastPathFallback and the whole flow
runs in the browser instead; the reason is kept in the result. There is no partial result.
"""

from __future__ import annotations

import hashlib
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from web_pilot.flow import FlowDefinition, FlowStep, matches_danger_keyword

MAX_REDIRECTS = 5
MAX_BODY_BYTES = 5 * 1024 * 1024
MIN_PAGE_TEXT = 20  # less visible text than this: the content is probably built by script
_HTML_TYPES = ("text/html", "application/xhtml+xml")
_BLOCK_TAGS = frozenset({"br", "p", "div", "li", "ul", "ol", "table", "tr", "pre", "section"})


class FastPathBlocked(RuntimeError):
    """The request must not be made at all. Final: the run ends as blocked, no browser retry."""

    def __init__(self, message: str, *, reason: str = "SITE_BLOCKED", step_id: str = "") -> None:
        super().__init__(message)
        self.reason = reason  # SITE_BLOCKED | DANGER_BLOCKED
        self.step_id = step_id


class FastPathFallback(RuntimeError):
    """The fast path cannot answer this faithfully: run the flow in the browser instead."""


@dataclass(frozen=True)
class FastResponse:
    url: str
    status: int
    content_type: str
    body: bytes


def fast_path_available() -> bool:
    """True when the optional extras (lxml, cssselect) are installed."""
    try:
        import cssselect  # noqa: F401
        import lxml.html  # noqa: F401
    except ImportError:
        return False
    return True


# --- cookies ------------------------------------------------------------------------------------


def cookie_header_for(url: str, cookies: list[dict[str, Any]], *, now: float | None = None) -> str:
    """The Cookie header for ``url`` from storageState cookies; '' when none applies."""
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    path = parts.path or "/"
    secure = parts.scheme == "https"
    stamp = time.time() if now is None else now
    pairs: dict[str, str] = {}
    for c in cookies:
        domain = str(c.get("domain") or "").lower()
        if not domain or not host:
            continue
        if domain.startswith("."):
            bare = domain.lstrip(".")
            if host != bare and not host.endswith("." + bare):
                continue
        elif host != domain:
            continue
        cpath = str(c.get("path") or "/")
        if not (path == cpath or path.startswith(cpath.rstrip("/") + "/") or cpath == "/"):
            continue
        if c.get("secure") and not secure:
            continue
        expires = c.get("expires")
        if isinstance(expires, int | float) and expires > 0 and expires <= stamp:
            continue
        pairs[str(c.get("name", ""))] = str(c.get("value", ""))
    return "; ".join(f"{k}={v}" for k, v in pairs.items() if k)


# --- the client ---------------------------------------------------------------------------------


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # redirects are followed by hand, hop by hop


class FastHttpClient:
    """GET only. Everything else does not exist on this class."""

    def __init__(
        self,
        allowed_sites: tuple[str, ...],
        *,
        cookies: list[dict[str, Any]] | None = None,
        danger_keywords: tuple[str, ...] = (),
        timeout: float = 10.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._sites = allowed_sites
        self._cookies = list(cookies or [])
        self._danger = danger_keywords
        self._timeout = timeout
        self._clock = clock
        # the default opener already honours HTTP(S)_PROXY / NO_PROXY from the environment
        self._opener = urllib.request.build_opener(_NoRedirects())

    def _check(self, url: str) -> None:
        from web_pilot.engine import _is_site_allowed

        if not _is_site_allowed(url, self._sites):
            raise FastPathBlocked(f"site not in allowlist: {url}")
        parts = urllib.parse.urlsplit(url)
        text = urllib.parse.unquote(f"{parts.path}?{parts.query}")
        hit = matches_danger_keyword(text, self._danger)
        if hit is not None:
            raise FastPathBlocked(f"url contains the danger word '{hit}'", reason="DANGER_BLOCKED")

    def get(self, url: str) -> FastResponse:
        current = url
        for _hop in range(MAX_REDIRECTS + 1):
            self._check(current)
            headers = {
                "Accept": "text/html,application/xhtml+xml;q=0.9,application/json;q=0.8",
                "User-Agent": "web-pilot-fastpath",
            }
            cookie = cookie_header_for(current, self._cookies, now=self._clock())
            if cookie:
                headers["Cookie"] = cookie
            req = urllib.request.Request(current, headers=headers, method="GET")
            try:
                with self._opener.open(req, timeout=self._timeout) as resp:
                    status, ctype, location = resp.status, resp.headers.get("Content-Type", ""), ""
                    body = resp.read(MAX_BODY_BYTES + 1)
            except urllib.error.HTTPError as err:  # 3xx (no redirect handler) and 4xx/5xx
                status, ctype = err.code, err.headers.get("Content-Type", "")
                location = err.headers.get("Location", "") if 300 <= err.code < 400 else ""
                try:
                    body = err.read(MAX_BODY_BYTES + 1)
                finally:
                    err.close()
            except (urllib.error.URLError, OSError, ValueError) as exc:
                raise FastPathFallback(f"request failed: {exc.__class__.__name__}") from exc
            if len(body) > MAX_BODY_BYTES:
                raise FastPathFallback("response body too large")
            if 300 <= status < 400 and location:
                current = urllib.parse.urljoin(current, location)
                continue
            return FastResponse(url=current, status=status, content_type=ctype, body=body)
        raise FastPathBlocked(f"too many redirects (more than {MAX_REDIRECTS})")


# --- reading pages ------------------------------------------------------------------------------


def _charset_of(content_type: str) -> str:
    for part in content_type.split(";")[1:]:
        key, _, value = part.strip().partition("=")
        if key.lower() == "charset" and value:
            return value.strip("\"'")
    return "utf-8"


def _parse(resp: FastResponse) -> Any:
    """Parse with the charset the server declared (a page without a meta tag is not guessed)."""
    import lxml.html

    try:
        text = resp.body.decode(_charset_of(resp.content_type), errors="replace")
    except LookupError:
        text = resp.body.decode("utf-8", errors="replace")
    try:
        return lxml.html.document_fromstring(text)
    except Exception as exc:  # lxml raises several error types for unusable documents
        raise FastPathFallback("response is not parseable HTML") from exc


def _strip_non_content(root: Any) -> Any:
    """A copy without script, style, noscript and template: what a person could read."""
    import copy

    clone = copy.deepcopy(root)
    for el in list(clone.iter("script", "style", "noscript", "template")):
        parent = el.getparent()
        if parent is not None:
            parent.remove(el)
    return clone


def _collapse(text: str) -> str:
    return " ".join(text.split())


def _page_text(root: Any) -> str:
    return _collapse(_strip_non_content(root).text_content())


def _select_one(root: Any, css: str) -> Any:
    from cssselect import SelectorSyntaxError

    try:
        found = root.cssselect(css)
    except SelectorSyntaxError as exc:
        raise FastPathFallback(f"selector cannot be evaluated here: {css}") from exc
    if not found:
        raise FastPathFallback(f"target not found: {css}")
    if len(found) > 1:
        raise FastPathFallback(f"target matches {len(found)} elements: {css}")
    return found[0]


def _check_visible_and_plain(el: Any) -> None:
    node = el
    while node is not None:
        if node.get("hidden") is not None or "display:none" in (node.get("style") or "").replace(
            " ", ""
        ):
            raise FastPathFallback("target is hidden")
        node = node.getparent()
    for sub in el.iterdescendants():
        if isinstance(sub.tag, str) and sub.tag.lower() in _BLOCK_TAGS:
            raise FastPathFallback("text depends on page layout (block content inside target)")


def _element_text(el: Any) -> str:
    _check_visible_and_plain(el)
    return _collapse(el.text_content())


def _read_table(el: Any, secrets: list[str] | tuple[str, ...] = ()) -> list[dict[str, str]]:
    from web_pilot.sanitize import scrub_secrets

    headers = [scrub_secrets(_element_text(h), secrets) for h in el.cssselect("thead th")]
    rows: list[dict[str, str]] = []
    for tr in el.cssselect("tbody tr"):
        cells = [scrub_secrets(_element_text(td), secrets) for td in tr.cssselect("td")]
        if headers and len(headers) == len(cells):
            rows.append(dict(zip(headers, cells, strict=False)))
        else:
            rows.append({f"col_{i}": v for i, v in enumerate(cells)})
    return rows


def _check_page(flow: FlowDefinition, resp: FastResponse, root: Any) -> None:
    """Raise FastPathFallback when the page is not one the HTTP path may judge."""
    from web_pilot.hitl import DEFAULT_HITL_KEYWORDS, DEFAULT_HITL_SELECTORS

    if resp.status < 200 or resp.status >= 300:
        raise FastPathFallback(f"status {resp.status} for {resp.url}")
    ctype = resp.content_type.split(";")[0].strip().lower()
    if ctype not in _HTML_TYPES:
        raise FastPathFallback(f"unsupported content type '{ctype or 'none'}'")
    # a person is needed? same markers as the browser path, from the same lists
    selectors = [s for group in DEFAULT_HITL_SELECTORS.values() for s in group]
    for sel in (*selectors, *flow.hitl_selectors):
        try:
            if root.cssselect(sel):
                raise FastPathFallback(f"human intervention marker on the page ({sel})")
        except Exception as exc:
            if isinstance(exc, FastPathFallback):
                raise
            raise FastPathFallback(f"selector cannot be evaluated here: {sel}") from exc
    text = _page_text(root).lower()
    for words in DEFAULT_HITL_KEYWORDS.values():
        for kw in words:
            if kw.lower() in text:
                raise FastPathFallback(f"human intervention text on the page ({kw})")
    for kw in flow.hitl_keywords:
        if kw.lower() in text:
            raise FastPathFallback(f"human intervention text on the page ({kw})")
    path = urllib.parse.urlsplit(resp.url).path.lower()
    if root.cssselect("input[type=password]") or any(w in path for w in ("login", "signin")):
        raise FastPathFallback("login page")
    if len(text) < MIN_PAGE_TEXT:
        raise FastPathFallback("almost no text: the content is probably built by script")
    for container in root.cssselect("#app, #root"):
        if not _collapse(container.text_content()) and len(container) == 0:
            raise FastPathFallback("empty root container: the content is built by script")


def _check_expect(step: FlowStep, resp: FastResponse, root: Any) -> None:
    exp = step.expect
    if exp is None:
        return
    if exp.visible or exp.hidden:
        raise FastPathFallback("expect.visible / expect.hidden are not evaluated on the HTTP path")
    if exp.url_contains is not None and exp.url_contains not in resp.url:
        raise FastPathFallback("expected url fragment missing")
    if exp.text_contains is not None and exp.text_contains not in _page_text(root):
        raise FastPathFallback("expected text missing")


# --- running a flow -----------------------------------------------------------------------------


def run_fast(
    flow: FlowDefinition,
    steps: list[FlowStep],
    inputs: dict[str, Any],
    step_outputs: dict[str, Any],
    creds: Any,
    secrets: list[str],
    cookies: list[dict[str, Any]],
    *,
    timeout_s: float = 10.0,
) -> tuple[list[Any], dict[str, Any]]:
    """Run every step over HTTP; return (evidence, step_outputs). Any doubt raises Fallback."""
    from web_pilot.engine import ReasonCode, StepEvidence, _resolve_value
    from web_pilot.sanitize import scrub_secrets

    client = FastHttpClient(
        flow.sites, cookies=cookies, danger_keywords=flow.danger_keywords, timeout=timeout_s
    )
    outputs = dict(step_outputs)
    evidence: list[Any] = []
    response: FastResponse | None = None
    root: Any = None
    for step in steps:
        t0 = time.monotonic()
        out: Any = None
        if step.action == "goto":
            if not step.url:
                raise FastPathFallback("goto step without url")
            url, _ = _resolve_value(step.url, inputs=inputs, step_outputs=outputs, creds=creds)
            try:
                response = client.get(url)
            except FastPathBlocked as exc:
                exc.step_id = step.id
                raise
            root = _parse(response)
            _check_page(flow, response, root)
            _check_expect(step, response, root)
        elif step.action in {"read_text", "read_table"}:
            if response is None or root is None:
                raise FastPathFallback("read step before any page was loaded")
            matches = [c.value for c in step.target if c.strategy == "css" and c.value]
            if not matches:
                raise FastPathFallback("no CSS target")
            el = _select_one(root, matches[0])
            if step.action == "read_text":
                out = scrub_secrets(_element_text(el), secrets)
            else:
                out = _read_table(el, secrets)
            _check_expect(step, response, root)
        else:
            raise FastPathFallback(f"action {step.action} is not available on the HTTP path")
        excerpt = scrub_secrets(_page_text(root), secrets)[:1200] if root is not None else ""
        evidence.append(
            StepEvidence(
                step_id=step.id,
                action=step.action,
                status="passed",
                reason=ReasonCode.OK,
                duration_ms=int((time.monotonic() - t0) * 1000),
                snapshot_excerpt=excerpt,
                output=out,
                text_digest=hashlib.sha256(excerpt.encode("utf-8")).hexdigest(),
            )
        )
        if out is not None:
            outputs[step.id] = out
            if step.output_key:
                outputs[step.output_key] = out
    return evidence, outputs
