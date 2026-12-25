"""Sanitization utilities enforcing R4 (secret scrubbing) and R6 (no absolute paths)."""

from __future__ import annotations

import re
from collections.abc import Iterable

_WIN_DRIVE_RE = re.compile(r"[A-Za-z]:\\[^\s\"'<>|]+")
_UNC_PATH_RE = re.compile(r"\\\\[A-Za-z0-9._-]+\\[^\s\"'<>|]+")
_UNIX_ABS_RE = re.compile(
    r"(?<![A-Za-z0-9:/])/(?:home|Users|tmp|var|etc|opt|usr|working_dir|root|private)/[^\s\"'<>|]+"
)
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", re.IGNORECASE)
_COOKIE_HDR_RE = re.compile(r"((?:Cookie|Set-Cookie)\s*:\s*)[^\r\n]+", re.IGNORECASE)
_AUTH_HDR_RE = re.compile(r"(Authorization\s*:\s*)[^\r\n]+", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"((?:password|passwd|secret|token|api_key|apikey)\s*[:=]\s*[\"']?)([^\"'\s,;}\]]+)",
    re.IGNORECASE,
)

#: A quote or a bar may be a part of the address: rather lose the one after it than stop early.
_ADDRESS_RE = re.compile(r"(?:https?|wss?)://[^\s\"<>]+", re.IGNORECASE)
#: What Playwright adds to an error: pieces of the page, with whatever its links hold.
_CALL_LOG_RE = re.compile(r"\s*Call log:.*", re.DOTALL)


def public_address(url: str) -> str:
    """An address without account, query, fragment, or a path part that looks like a token.

    A token that is shorter than 16 characters or all letters is not recognized in a path.
    """
    scheme, slashes, rest = re.split(r"[?#]", url, maxsplit=1)[0].partition("://")
    host, *path = re.sub(r";[^/]*", "", rest).split("/")
    shown = ["…" if len(p) >= 16 and re.search(r"\d|eyJ|%", p) else p for p in path]
    return f"{scheme}{slashes}{'/'.join([host.rpartition('@')[2], *shown])}"


def strip_absolute_paths(text: str) -> str:
    """Replace absolute Windows, UNC, and Unix filesystem paths with <PATH> (R6)."""
    if not text:
        return text
    out = _UNC_PATH_RE.sub("<PATH>", text)
    out = _WIN_DRIVE_RE.sub("<PATH>", out)
    out = _UNIX_ABS_RE.sub("<PATH>", out)
    return out


def scrub_secrets(text: str, secrets: Iterable[str] = ()) -> str:
    """Scrub known secret values and common credential/header patterns (R4/R8)."""
    if not text:
        return text
    out = text
    # Replace longest secrets first to avoid partial substring residue.
    ordered = sorted({s for s in secrets if s and len(s) >= 2}, key=len, reverse=True)
    for sec in ordered:
        out = out.replace(sec, "***")
    out = _BEARER_RE.sub(r"\1***", out)
    out = _AUTH_HDR_RE.sub(r"\1***", out)
    out = _COOKIE_HDR_RE.sub(r"\1***", out)
    out = _KV_SECRET_RE.sub(r"\1***", out)
    return out


def sanitize_error(message: str, secrets: Iterable[str] = ()) -> str:
    """Secret scrubbing (R4), of the addresses too, and absolute-path stripping (R6)."""
    message = _CALL_LOG_RE.sub("", message)
    message = _ADDRESS_RE.sub(lambda found: public_address(found[0]), message)
    return strip_absolute_paths(scrub_secrets(message, secrets))
