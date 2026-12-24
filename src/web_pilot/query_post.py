"""A POST request that a person confirmed to be a query, kept as the shape of the whole request.

An address says little: one gateway can list and delete. So the recording keeps the query string and
the body too, and a replay lets out only a request that is the same in every place, except for

``{input.x}``   the value of an input, wherever the recorded value was used,
``{number}``    a number of a pager or a clock (by the name of the field),
``{id}``        an identifier that differs per order (by the name of the field),
``{hidden}``    a value whose field name says that it is a secret; it was never kept.

A body that is neither a form nor JSON, or that two parsers could read in two ways, has no shape and
cannot be confirmed.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

NUMBER, ID, HIDDEN = "{number}", "{id}", "{hidden}"
_MARKS = (NUMBER, ID, HIDDEN)
_INPUT_RE = re.compile(r"\{input\.([A-Za-z0-9_]+)\}")
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")

_NUMBER_KEYS = frozenset(
    "page pageno pagenum pagenumber pageindex currentpage current pagesize size limit offset skip "
    "start rows draw t ts timestamp random".split()
)
_SECRET_RE = re.compile(
    r"token|passw|pwd|secret|session|ticket|csrf|xsrf|^sid$|^sign(ature)?$|^auth|密码|口令", re.I
)
#: A field like this chooses what the server does, so its value is never left open.
_CHOOSING = frozenset(
    "action method op oper operation func function service interface api cmd command type event "
    "biz task job step handler".split()
)
_CHANGING = frozenset(
    "mutation create insert update delete remove submit approve publish execute save cancel revoke "
    "reject drop modify edit".split()
)
#: "updateTime" and the like name a field, not an operation.
_HARMLESS_AFTER = frozenset("time date at by user name".split())
_CHANGING_ZH = re.compile(
    r"(?<![已待未])(删除|新增|修改|提交|发布|审批|取消|保存|作废)(?![中人时])"
)


class ShapeError(ValueError):
    """This request cannot be described exactly, so it cannot be confirmed."""


@dataclass(frozen=True)
class QueryPost:
    url: str  # origin + path
    query: tuple[tuple[str, str], ...]
    kind: str  # none | form | json
    body: Any  # form: the pairs like ``query``; json: the value

    def as_data(self) -> dict[str, Any]:
        data: dict[str, Any] = {"url": self.url}
        if self.query:
            data["query"] = [list(p) for p in self.query]
        if self.kind == "form":
            data["form"] = [list(p) for p in self.body]
        elif self.kind == "json":
            data["json"] = self.body
        return data

    def text(self) -> str:
        """The request as a person judges it."""
        out = f"POST {self.url}"
        if self.query:
            out += "?" + "&".join(f"{k}={v}" for k, v in self.query)
        if self.kind == "form":
            out += " " + "&".join(f"{k}={v}" for k, v in self.body)
        elif self.kind == "json":
            out += " " + json.dumps(self.body, ensure_ascii=False)
        return out

    def leaves(self) -> list[tuple[str, Any]]:
        body = list(self.body) if self.kind == "form" else list(_leaves("", self.body))
        return [*self.query, *(body if self.kind != "none" else [])]

    def inputs(self) -> set[str]:
        return {
            name for _, v in self.leaves() if isinstance(v, str) for name in _INPUT_RE.findall(v)
        }

    def changing(self) -> str | None:
        """A word that says this is no query after all; the second line behind the person."""
        key: str
        for key, value in self.leaves():
            if "_method" in key.lower() or "http-method" in key.lower():
                return key
            for text in (key, value):
                if isinstance(text, str) and (word := changing_word(text)):
                    return word
        return None


def changing_word(text: str) -> str | None:
    words: list[str] = [w.lower() for w in _WORD_RE.findall(text)]
    for word, after in zip(words, [*words, ""][1:], strict=True):
        if word in _CHANGING and after not in _HARMLESS_AFTER:
            return word
    hit = _CHANGING_ZH.search(text)
    return hit.group() if hit else None


def _leaves(key: str, value: Any) -> list[tuple[str, Any]]:
    if isinstance(value, dict):
        # The name of a field inside is looked at even when its value is empty.
        return [pair for k, v in value.items() for pair in (_leaves(k, v) or [(k, None)])]
    if isinstance(value, list):
        return [pair for v in value for pair in _leaves(key, v)]
    return [(key, value)]


# ---- reading a request ------------------------------------------------------------------------


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ShapeError("the body has the same field twice")
    return out


def _constant(name: str) -> Any:
    raise ShapeError(f"the body has the number {name}")


def read_request(url: str, content_type: str, body: bytes) -> QueryPost:
    """The request as it is, nothing replaced."""
    from web_pilot.net_guard import record_target  # that module imports this one

    query = tuple(parse_qsl(urlsplit(url).query, keep_blank_values=True))
    if not body:
        return QueryPost(record_target(url), query, "none", None)
    try:
        text = body.decode("utf-8")
        if "x-www-form-urlencoded" in content_type.lower():
            pairs = tuple(parse_qsl(text, keep_blank_values=True, errors="strict"))
            return QueryPost(record_target(url), query, "form", pairs)
        value = json.loads(text, object_pairs_hook=_object, parse_constant=_constant)
    except ShapeError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ShapeError("the body is neither a form nor JSON") from exc
    return QueryPost(record_target(url), query, "json", value)


# ---- recording --------------------------------------------------------------------------------


def _key_words(key: str) -> list[str]:
    return [w.lower() for w in _WORD_RE.findall(key)]


def _is_id(key: str, value: str) -> bool:
    words = _key_words(key)
    if not words or words[-1] not in ("id", "ids") or set(words) & _CHOOSING:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value) and re.search(r"\d", value))


def _leaf(key: str, value: Any, inputs: Mapping[str, str]) -> Any:
    if value is None or isinstance(value, bool):
        return value
    text = str(value)
    if any(mark in text for mark in _MARKS) or "{input." in text:
        raise ShapeError("a value looks like a placeholder")
    if text and _SECRET_RE.search(key):
        return HIDDEN
    if re.sub(r"[^a-z]", "", key.lower()) in _NUMBER_KEYS and _is_number(value):
        return NUMBER
    if isinstance(value, str):
        # The longest first: one input may be a part of another.
        for name, given in sorted(inputs.items(), key=lambda kv: -len(kv[1])):
            if given:
                value = value.replace(given, f"{{input.{name}}}")
        if "{input." in value:
            return value
    return ID if _is_id(key, text) else value


def _is_number(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    return isinstance(value, int | float) or bool(
        isinstance(value, str) and re.fullmatch(r"\d+(\.\d+)?", value, re.ASCII)
    )


def _shape(key: str, value: Any, inputs: Mapping[str, str]) -> Any:
    if isinstance(value, dict):
        return {k: _shape(k, v, inputs) for k, v in value.items()}
    if isinstance(value, list):
        return [_shape(key, v, inputs) for v in value]
    return _leaf(key, value, inputs)


def shape_of(url: str, content_type: str, body: bytes, inputs: Mapping[str, str]) -> QueryPost:
    """What a recording keeps of a request."""
    raw = read_request(url, content_type, body)

    def pairs(given: Any) -> tuple[tuple[str, str], ...]:
        return tuple((k, str(_leaf(k, v, inputs))) for k, v in given)

    kept = raw.body
    if raw.kind == "form":
        kept = pairs(raw.body)
    elif raw.kind == "json":
        kept = _shape("", raw.body, inputs)
    return QueryPost(raw.url, pairs(raw.query), raw.kind, kept)


# ---- replay -----------------------------------------------------------------------------------


def _same(key: str, wanted: Any, value: Any, inputs: Mapping[str, str]) -> bool:
    if isinstance(wanted, dict):
        return (
            isinstance(value, dict)
            and wanted.keys() == value.keys()
            and all(_same(k, w, value[k], inputs) for k, w in wanted.items())
        )
    if isinstance(wanted, list):
        return (
            isinstance(value, list)
            and len(wanted) == len(value)
            and all(_same(key, w, v, inputs) for w, v in zip(wanted, value, strict=True))
        )
    if wanted == NUMBER:
        return _is_number(value)
    if wanted == ID:
        return isinstance(value, int | str) and _is_id(key, str(value))
    if wanted == HIDDEN:
        return isinstance(value, str | int) and not isinstance(value, bool)
    if isinstance(wanted, str):
        filled = _INPUT_RE.sub(lambda m: str(inputs.get(m.group(1), "\0")), wanted)
        return isinstance(value, str) and value == filled
    # 1 == True and 1 == 1.0 in Python; to a server they may differ.
    return type(wanted) is type(value) and bool(wanted == value)


def matches(entry: QueryPost, seen: QueryPost, inputs: Mapping[str, str]) -> bool:
    def pairs(wanted: Any, given: Any) -> bool:
        return len(wanted) == len(given) and all(
            k == k2 and _same(k, w, v, inputs)
            for (k, w), (k2, v) in zip(wanted, given, strict=True)
        )

    if (entry.url, entry.kind) != (seen.url, seen.kind) or not pairs(entry.query, seen.query):
        return False
    if entry.kind == "form":
        return pairs(entry.body, seen.body)
    return entry.kind == "none" or _same("", entry.body, seen.body, inputs)


def from_data(data: Mapping[str, Any]) -> QueryPost:
    """An entry of a flow file (already checked against the schema)."""

    def pairs(name: str) -> tuple[tuple[str, str], ...]:
        return tuple((str(k), str(v)) for k, v in data.get(name) or [])

    if "form" in data and "json" in data:
        raise ShapeError("a request has a form or JSON, not both")
    if "form" in data:
        return QueryPost(str(data["url"]), pairs("query"), "form", pairs("form"))
    if "json" in data:
        return QueryPost(str(data["url"]), pairs("query"), "json", data["json"])
    return QueryPost(str(data["url"]), pairs("query"), "none", None)
