"""The one network guard (WB1 / P1-WP2, P1-WP4-2).

Replay, healing and recording all install the same guard on their browser context. Outside the
two narrow allowances below, every request whose method is not GET, HEAD or OPTIONS is aborted.

Login allowance
    Taken from the credential form itself: the POST target of the form that contains the
    password box the credentials are typed into. It must be a same-origin path without a danger
    word, and only exists after the window is opened right before the submit click: at most
    30 seconds and at most 3 POST requests, to that one path.

Human window
    While a person works on a verification page (second factor, captcha, QR), the POST paths
    of the VISIBLE forms ON THAT PAGE are allowed: same origin, no danger word in the path, at
    most 5 requests. It exists only while the human-continue hook runs and is closed when the hook
    returns, or after 10 minutes at the latest. A script of the page is not a person: its other
    requests stay blocked.

Confirmed queries
    Many list pages query with POST. The flow may name such requests in ``query_posts`` after a
    person confirmed each one during the recording. A POST goes out only if its address, query
    string and body are the ones confirmed (query_post.py says which places may differ), it comes
    from the page itself (no frame, no worker) and no header asks for another method. A redirect in
    answer to it is cut off, because the browser would send the body on to the next address.

Audit
    Every POST that is let through is recorded (method, origin + path, reason code). Never the
    query string and never the body.

Everything is bound to the browser context, not the browser, so a pooled browser (WB3) cannot
carry an allowance from one run into the next.

Sites (WB6)
    The allowlist of hosts is enforced by the site gate (site_gate.py), also per context and for
    every level: a request to a host outside the allowlist, a redirect hop or a subresource
    included, is refused before it is sent and recorded as SITE_BLOCKED. A route handler cannot
    do that part, because Playwright does not call it again for redirect hops.
"""

from __future__ import annotations

import posixpath
import threading
import time
import weakref
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import SplitResult, unquote, urlsplit

from playwright.sync_api import BrowserContext, Locator, Page
from playwright.sync_api import Error as PlaywrightError

from web_pilot.flow import matches_danger_keyword
from web_pilot.query_post import QueryPost, ShapeError, matches, read_request

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
LOGIN_WINDOW_SECONDS = 30.0
LOGIN_MAX_POSTS = 3
HUMAN_MAX_POSTS = 5
HUMAN_WINDOW_SECONDS = 600.0


@dataclass(frozen=True)
class AllowedRequest:
    method: str
    target: str  # origin + path only: never the query string or the body
    reason_code: str


@dataclass(frozen=True)
class BlockedRequest:
    method: str
    target: str  # origin + path only: query strings can carry secrets
    reason: str


def _authority(parts: SplitResult) -> str:
    """host[:port] of a split URL, IPv6 in brackets. Never the userinfo (account, password)."""
    host = (parts.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    return host if port is None else f"{host}:{port}"


def _origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme.lower()}://{_authority(parts)}"


def record_target(url: str) -> str:
    """What a request record shows: scheme://host[:port]/path. No userinfo, no query string."""
    return f"{_origin_of(url)}{urlsplit(url).path or '/'}"


def _norm_path(path: str) -> str:
    """Decoded, dot-segment-free path; '' becomes '/'."""
    path = (path or "/").replace("\\", "/")  # a backslash is a slash to browsers and servers
    cleaned = posixpath.normpath(unquote(path))
    if path.endswith("/") and cleaned != "/":
        cleaned += "/"
    return cleaned if cleaned.startswith("/") else "/" + cleaned


class LoginPolicy:
    """State of the two allowances for one browser context."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        window_seconds: float = LOGIN_WINDOW_SECONDS,
        max_posts: int = LOGIN_MAX_POSTS,
        human_max_posts: int = HUMAN_MAX_POSTS,
        human_window_seconds: float = HUMAN_WINDOW_SECONDS,
    ) -> None:
        self._clock = clock
        self._window_seconds = window_seconds
        self._max_posts = max_posts
        self._human_max_posts = human_max_posts
        self._human_window_seconds = human_window_seconds
        self._lock = threading.Lock()
        self.blocked: list[BlockedRequest] = []
        self.allowed: list[AllowedRequest] = []
        self._mode: str | None = None  # None | "login" | "human"
        self._origin = ""
        self._paths: frozenset[str] = frozenset()
        self._opened_at: float | None = None
        self._used = 0

    # -- login allowance -------------------------------------------------------------------
    def arm(
        self,
        origin: str,
        path: str,
        danger_keywords: tuple[str, ...],
        login_path: str | None = None,
    ) -> str | None:
        """Remember the credential form's POST path (and the flow's declared login_path).

        Returns a refusal reason or None.
        """
        norm = _norm_path(path)
        hit = matches_danger_keyword(norm, danger_keywords)
        if hit is not None:
            return f"login form posts to a path containing the danger word '{hit}'"
        paths = {norm}
        if login_path:
            declared = _norm_path(login_path)
            hit = matches_danger_keyword(declared, danger_keywords)
            if hit is not None:
                return f"login_path contains the danger word '{hit}'"
            paths.add(declared)
        with self._lock:
            self._mode = "login"
            self._origin = origin.lower().rstrip("/")
            self._paths = frozenset(paths)
            self._opened_at = None
            self._used = 0
        return None

    def open_window(self) -> None:
        with self._lock:
            if self._mode == "login":
                self._opened_at = self._clock()
                self._used = 0

    # -- human window ----------------------------------------------------------------------
    def open_human_window(self, origin: str, paths: set[str]) -> None:
        with self._lock:
            self._mode = "human"
            self._origin = origin.lower().rstrip("/")
            self._paths = frozenset(_norm_path(p) for p in paths)
            self._opened_at = self._clock()
            self._used = 0

    def close(self) -> None:
        with self._lock:
            self._mode = None
            self._origin = ""
            self._paths = frozenset()
            self._opened_at = None
            self._used = 0

    @property
    def in_human_window(self) -> bool:
        with self._lock:
            return self._mode == "human"

    # -- decisions -------------------------------------------------------------------------
    def refuse(self, method: str, url: str, reason: str) -> None:
        with self._lock:
            self.blocked.append(BlockedRequest(method.upper(), record_target(url), reason))

    def allows(self, method: str, url: str) -> bool:
        """True if this request may go out; every decision is recorded (blocked / allowed)."""
        m = method.upper()
        if m in SAFE_METHODS:
            return True
        reason, code = self._decide(m, url)
        if reason is not None:
            self.refuse(m, url, reason)
            return False
        with self._lock:
            self.allowed.append(AllowedRequest(m, record_target(url), code))
        return True

    def allows_query(
        self, request: Any, query_posts: tuple[QueryPost, ...], inputs: Mapping[str, str]
    ) -> bool:
        """True for a query that a person confirmed; recorded. Never refuses by itself."""
        url = str(request.url)
        if str(request.method).upper() != "POST" or not query_posts:
            return False
        headers = {str(k).lower(): str(v) for k, v in request.headers.items()}
        if any("method" in name for name in headers):  # X-HTTP-Method and its relatives
            return False
        body = request.post_data_buffer
        if body is None and headers.get("content-length", "0") != "0":
            return False  # there is a body, but it cannot be seen
        try:
            seen = read_request(url, headers.get("content-type", ""), body or b"")
        except ShapeError:
            return False
        if not any(matches(entry, seen, inputs) for entry in query_posts):
            return False
        with self._lock:
            self.allowed.append(AllowedRequest("POST", record_target(url), "CONFIRMED_QUERY"))
        return True

    def _decide(self, method: str, url: str) -> tuple[str | None, str]:
        with self._lock:
            if self._mode is None or self._opened_at is None:
                return "write request outside an open login or human window", ""
            if method != "POST":
                return f"{method} is never allowed in a login or human window", ""
            if _origin_of(url) != self._origin:
                return "request goes to another origin than the page", ""
            if _norm_path(urlsplit(url).path) not in self._paths:
                return "path is not a form target of the login or verification page", ""
            if self._mode == "login":
                if self._clock() - self._opened_at > self._window_seconds:
                    return "login window expired", ""
                limit, code = self._max_posts, "LOGIN_WINDOW_POST"
            else:
                if self._clock() - self._opened_at > self._human_window_seconds:
                    return "human window expired", ""
                limit, code = self._human_max_posts, "HUMAN_WINDOW_POST"
            if self._used >= limit:
                return "too many POST requests in the window", ""
            self._used += 1
            return None, code


_POLICIES: weakref.WeakKeyDictionary[BrowserContext, LoginPolicy] = weakref.WeakKeyDictionary()


def policy_for(context: BrowserContext) -> LoginPolicy | None:
    return _POLICIES.get(context)


def install_readonly_guard(
    context: BrowserContext,
    in_login_step: list[bool],
    *,
    query_posts: tuple[QueryPost, ...] = (),
    inputs: Mapping[str, Any] | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> LoginPolicy:
    """Install the guard on `context`. `in_login_step[0]` says a login action is running."""
    policy = LoginPolicy(clock=clock)
    _POLICIES[context] = policy
    values = {k: str(v) for k, v in (inputs or {}).items()}
    watched: weakref.WeakSet[Page] = weakref.WeakSet()
    if query_posts:
        context.on("page", lambda page: _cut_redirects(context, page, query_posts, policy, watched))

    def _from_page(request: Any) -> bool:
        try:
            frame = request.frame
            return frame.parent_frame is None and frame.page in watched
        except PlaywrightError:  # a worker, or a page that is only being opened
            return False

    def _guard(route: Any) -> None:
        request = route.request
        method = str(request.method).upper()
        url = str(request.url)
        if method in SAFE_METHODS or (
            query_posts
            and _from_page(request)
            and policy.allows_query(request, query_posts, values)
        ):
            route.continue_()
        elif (in_login_step[0] or policy.in_human_window) and policy.allows(method, url):
            route.continue_()
        else:
            if not (in_login_step[0] or policy.in_human_window):
                policy.refuse(method, url, "write request outside a login step")
            route.abort("blockedbyclient")

    context.route("**/*", _guard)
    return policy


def _cut_redirects(
    context: BrowserContext,
    page: Page,
    query_posts: tuple[QueryPost, ...],
    policy: LoginPolicy,
    watched: weakref.WeakSet[Page],
) -> None:
    """Stop at the answer of a confirmed address if it is a redirect.

    A route handler is not asked again for the next hop, so the browser itself is told to hold these
    answers. Until that is in place no query of the page goes out.
    """
    cdp = context.new_cdp_session(page)

    def held(event: dict[str, Any]) -> None:
        code = event.get("responseStatusCode") or 0
        request = event["request"]
        if 300 <= code < 400 and str(request["method"]).upper() not in SAFE_METHODS:
            policy.refuse(request["method"], request["url"], "a confirmed query was redirected")
            cdp.send(
                "Fetch.failRequest",
                {"requestId": event["requestId"], "errorReason": "BlockedByClient"},
            )
        else:
            cdp.send("Fetch.continueRequest", {"requestId": event["requestId"]})

    cdp.on("Fetch.requestPaused", held)
    patterns = [
        {"urlPattern": entry.url.replace("*", "\\*").replace("?", "\\?") + "*"}
        | {"requestStage": "Response"}
        for entry in query_posts
    ]
    cdp.send("Fetch.enable", {"patterns": patterns})
    watched.add(page)


def arm_login(
    context: BrowserContext,
    page: Page,
    password_box: Locator,
    danger_keywords: tuple[str, ...],
    login_path: str | None = None,
) -> str | None:
    """Arm the login allowance from the form that holds `password_box`.

    Returns None when armed (or when this context has no guard, i.e. a write flow) and a
    refusal reason otherwise: not a password box, form posts to another origin, danger word.
    """
    policy = policy_for(context)
    if policy is None:
        return None
    # getAttribute, not el.form.action: a field named "action" inside the form would shadow the
    # property with the field element itself (DOM clobbering).
    info = password_box.evaluate(
        "el => ({type: (el.getAttribute('type') || '').toLowerCase(),"
        " hasForm: !!el.form,"
        " action: el.form ? new URL(el.form.getAttribute('action') || location.href,"
        " location.href).href : ''})"
    )
    if not isinstance(info, dict) or info.get("type") != "password":
        return "credentials may only arm a login from a password box"
    if not info.get("hasForm"):
        if login_path:
            # a script login: the flow declared where it posts, nothing else is opened
            return policy.arm(_origin_of(page.url), login_path, danger_keywords)
        return "the password box is not inside a form: declare login_path for a script login"
    action = str(info.get("action") or page.url)
    if _origin_of(action) != _origin_of(page.url):
        return "login form posts to another origin than the page"
    return policy.arm(
        _origin_of(action), urlsplit(action).path, danger_keywords, login_path=login_path
    )


def open_login_window(context: BrowserContext) -> None:
    policy = policy_for(context)
    if policy is not None:
        policy.open_window()


# getAttribute, not f.method / f.action: a field named "method" or "action" inside the form would
# shadow those properties with the field element itself (DOM clobbering).
_VISIBLE_POST_FORMS_JS = """() => Array.from(document.forms)
  .filter(f => (f.getAttribute('method') || 'get').toLowerCase() === 'post')
  .filter(f => {
    const r = f.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && getComputedStyle(f).visibility !== 'hidden';
  })
  .map(f => new URL(f.getAttribute('action') || location.href, location.href).href)"""


def open_human_window(
    context: BrowserContext, page: Page, danger_keywords: tuple[str, ...] = ()
) -> None:
    """Allow the POST targets of the visible forms on the page a person is about to work on.

    Forms that are hidden, point to another origin or whose path carries a danger word are left
    out.
    """
    policy = policy_for(context)
    if policy is None:
        return
    actions = page.evaluate(_VISIBLE_POST_FORMS_JS)
    origin = _origin_of(page.url)
    paths: set[str] = set()
    for action in actions if isinstance(actions, list) else []:
        if _origin_of(str(action)) != origin:
            continue
        path = urlsplit(str(action)).path
        if matches_danger_keyword(_norm_path(path), danger_keywords) is not None:
            continue
        paths.add(path)
    policy.open_human_window(origin, paths)


def close_policy(context: BrowserContext) -> None:
    policy = policy_for(context)
    if policy is not None:
        policy.close()
