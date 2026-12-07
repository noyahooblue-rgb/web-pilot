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
    """Apply both secret scrubbing (R4) and absolute-path stripping (R6) to error strings."""
    return strip_absolute_paths(scrub_secrets(message, secrets))
