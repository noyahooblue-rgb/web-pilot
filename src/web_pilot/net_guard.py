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
    Many list pages ask with POST. A readonly flow may hold such requests in ``query_posts``, each
    confirmed by a person during the recording. A POST goes out only if it is literally one of them
    (query_post.py says what may differ) and comes from the page that the flow works on: no frame,
    no other window. When its answer redirects it, the next hop is refused.

Two gates
    A route handler belongs to the pages of a context. It does not see a request of a SharedWorker,
    of a window that was opened a moment ago, or of a page that is being left. So the handler only
    judges. What it lets out it registers, and a second gate holds every request of the whole
    browser: anything else than a read goes on only as a registered one, once. What nobody
    registered is refused, whatever sent it. For plain http the SiteGate asks a third time.
    While a readonly flow runs, a page opened later in another context of the same browser cannot
    write either. A page that was open before may still do so.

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

import base64
import posixpath
import threading
import time
import weakref
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import SplitResult, unquote, urlsplit

from playwright.sync_api import Browser, BrowserContext, Locator, Page
from playwright.sync_api import Error as PlaywrightError

from web_pilot.flow import matches_danger_keyword
from web_pilot.query_post import QueryPost, unusual, which

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
LOGIN_WINDOW_SECONDS = 30.0
#: A registered request reaches the second gate at once; one that does not was given up by the page.
REGISTERED_SECONDS = 10.0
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
        self._sent: set[tuple[str, str]] = set()
        self._query_page: Page | None = None
        self._queries: tuple[QueryPost, ...] = ()
        self._inputs: dict[str, Any] = {}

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

    def passed(self, method: str, url: str) -> None:
        """The browser is about to send this."""
        with self._lock:
            self._sent.add((method.upper(), url.split("#")[0]))

    def sent(self, method: str, url: str) -> bool:
        with self._lock:
            return (method.upper(), url.split("#")[0]) in self._sent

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

    def confirmed(self, request: Any) -> QueryPost | None:
        """The query that a person confirmed and that this request is; recorded when it is one."""
        try:
            if self._query_page is None or request.frame != self._query_page.main_frame:
                return None
        except PlaywrightError:  # it belongs to no page, or to one that is only being opened
            return None
        at = which(self._queries, request, self._inputs)
        if at is None:
            return None
        with self._lock:
            self.allowed.append(
                AllowedRequest("POST", record_target(str(request.url)), "CONFIRMED_QUERY")
            )
        return self._queries[at]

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


@dataclass(frozen=True)
class _Registered:
    policy: LoginPolicy
    request: Any
    what: tuple[Any, ...]
    login: bool
    at: float


def _what(method: str, url: str, headers: Mapping[str, str], body: bytes) -> tuple[Any, ...]:
    """What must be the same for both gates. The type of the body counts like an unusual header."""
    kind = {k.lower(): v for k, v in headers.items()}.get("content-type", "")
    return method.upper(), url.split("#")[0], kind, unusual(headers), body


class _BrowserGate:
    """Holds every request of a browser and lets a write go on only once, as registered."""

    def __init__(self, browser: Browser) -> None:
        self.policies: list[LoginPolicy] = []
        self._registered: list[_Registered] = []
        self._logins: dict[str, LoginPolicy] = {}  # the browser's number of a request that went out
        self._cdp = browser.new_browser_cdp_session()
        self._cdp.on("Fetch.requestPaused", self._held)
        self._cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "*"}]})

    def register(self, policy: LoginPolicy, request: Any, body: bytes, *, login: bool) -> None:
        what = _what(request.method, request.url, request.headers, body)
        self._registered.append(_Registered(policy, request, what, login, time.monotonic()))

    def forget(self, policy: LoginPolicy, request: Any = None) -> None:
        """The page gave this request up, or is gone with all of them."""
        self._registered = [
            r
            for r in self._registered
            if r.policy is not policy or (request is not None and r.request != request)
        ]

    def release(self, policy: LoginPolicy) -> bool:
        """This context is closed. True when it was the last one and the gate is gone.

        Letting go of a held request sends it. Whoever calls this has cut the network before.
        """
        self.forget(policy)
        self.policies = [p for p in self.policies if p is not policy]
        if self.policies:
            return False
        try:
            self._cdp.send("Fetch.disable")
            self._cdp.detach()
        except PlaywrightError:
            pass  # the browser is gone
        return True

    def _held(self, event: dict[str, Any]) -> None:
        number, request = str(event["requestId"]), event["request"]
        method, url = str(request["method"]).upper(), str(request["url"])
        reason = "" if method in SAFE_METHODS else self._refusal(event, number, method, url)
        try:
            if reason:
                for policy in self.policies:
                    policy.refuse(method, url, reason)
                fail = {"requestId": number, "errorReason": "BlockedByClient"}
                self._cdp.send("Fetch.failRequest", fail)
            else:
                self._cdp.send("Fetch.continueRequest", {"requestId": number})
        except PlaywrightError:
            pass  # given up in the meantime; it was not sent

    def _refusal(self, event: dict[str, Any], number: str, method: str, url: str) -> str:
        if before := event.get("redirectedRequestId"):
            policy = self._logins.get(str(before))
            if policy is None:
                return "a confirmed query was redirected"
        else:
            entry = self._take(event["request"], method, url)
            if entry is None:
                return "write request that no page was allowed to send"
            policy = entry.policy
            if not entry.login:
                policy.passed(method, url)
                return ""
        self._logins[number] = policy
        policy.passed(method, url)
        return ""

    def _take(self, request: dict[str, Any], method: str, url: str) -> _Registered | None:
        oldest = time.monotonic() - REGISTERED_SECONDS
        self._registered = [r for r in self._registered if r.at >= oldest]
        parts = [str(p.get("bytes") or "") for p in request.get("postDataEntries") or []]
        body = b"".join(map(base64.b64decode, parts))
        if not body and request.get("postData"):
            body = str(request["postData"]).encode()
        if request.get("hasPostData") and (not body or not all(parts)):
            return None  # nobody can see what it says
        what = _what(method, url, request.get("headers") or {}, body)
        found = next((r for r in self._registered if r.what == what), None)
        if found is not None:
            self._registered.remove(found)
        return found


_BROWSER_GATES: weakref.WeakKeyDictionary[Browser, _BrowserGate] = weakref.WeakKeyDictionary()


def release_guard(context: BrowserContext) -> None:
    """After `context` was closed and its network cut: other contexts may use the browser again."""
    policy = _POLICIES.get(context)
    browser = context.browser if policy is not None else None
    if policy is None or browser is None:
        return
    gate = _BROWSER_GATES.get(browser)
    if gate is not None and gate.release(policy):
        _BROWSER_GATES.pop(browser, None)


def install_readonly_guard(
    context: BrowserContext,
    in_login_step: list[bool],
    *,
    clock: Callable[[], float] = time.monotonic,
) -> LoginPolicy:
    """Install the guard on `context`. `in_login_step[0]` says a login action is running."""
    browser = context.browser
    if browser is None:
        raise RuntimeError("a readonly flow needs a browser of its own, not a stored profile")
    policy = LoginPolicy(clock=clock)
    gate = _BROWSER_GATES.get(browser)
    if gate is None:
        gate = _BROWSER_GATES[browser] = _BrowserGate(browser)
    gate.policies.append(policy)
    _POLICIES[context] = policy

    def _guard(route: Any) -> None:
        request = route.request
        method = str(request.method).upper()
        url = str(request.url)
        if method in SAFE_METHODS:
            route.continue_()
        elif (query := policy.confirmed(request)) is not None:
            # A body that cannot be seen looks like none. So "none" is made sure of.
            empty = query.kind == "none"
            body = b"" if empty else request.post_data_buffer or b""
            gate.register(policy, request, body, login=False)
            route.continue_(**({"post_data": b""} if empty else {}))
        elif (in_login_step[0] or policy.in_human_window) and policy.allows(method, url):
            gate.register(policy, request, request.post_data_buffer or b"", login=True)
            route.continue_()
        else:
            if not (in_login_step[0] or policy.in_human_window):
                policy.refuse(method, url, "write request outside a login step")
            route.abort("blockedbyclient")

    context.route("**/*", _guard)
    context.on("requestfailed", lambda request: gate.forget(policy, request))
    context.on("page", lambda page: page.on("close", lambda _: gate.forget(policy)))
    return policy


def allow_queries(page: Page, queries: tuple[QueryPost, ...], inputs: Mapping[str, Any]) -> None:
    """Let ``page`` send the confirmed queries of its flow."""
    policy = policy_for(page.context)
    if policy is not None:
        policy._query_page, policy._queries, policy._inputs = page, queries, dict(inputs)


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
