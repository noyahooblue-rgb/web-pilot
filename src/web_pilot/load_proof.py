"""Proof that a list was loaded: which answers the page got when a person walked to it.

A page cannot say "these rows belong to your query". But the recording knows which addresses
answered after the last action that loaded anything, and a replay reads the table only after the
same ones have answered well again, for requests sent after that same action. Anything else (an old
request, another operation of the same gateway, the sign-in page) does not count.

Address and query string are compared literally, except for the values of inputs and for numbers
that differ from order to order. This opens nothing: what may be *sent* is decided elsewhere.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

NUMBER = "{number}"
_INPUT_RE = re.compile(r"\{input\.([A-Za-z0-9_]+)\}")
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_NUMBER_RE = re.compile(r"\d{1,20}", re.ASCII)

#: A field with such a word in its name chooses what the server does: never replaced or left open.
_CHOOSING = frozenset(
    "action method op oper operation func function service interface api cmd command type event "
    "biz task job handler code status state flag mode".split()
)
_PAGING = frozenset(
    "page pageno pagenum pagenumber pageindex currentpage current pagesize size limit offset skip "
    "start rows draw t ts timestamp random r".split()
)
#: An input shorter than this is not searched for inside longer texts.
_LONG = 6


def chooses(key: str) -> bool:
    return any(w.lower() in _CHOOSING for w in _WORD_RE.findall(key))


def distinctive(value: str) -> bool:
    """Whether a text that equals this value can only mean the input ("B44", but not "1")."""
    return len(value) >= _LONG or bool(
        len(value) >= 3 and re.search(r"[A-Za-z]", value) and re.search(r"\d", value)
    )


def templated(text: str, inputs: Mapping[str, str]) -> str:
    """``text`` with the values of inputs replaced by ``{input.x}``, where that is beyond doubt."""
    # The longest first: one value may be a part of another.
    for key, value in sorted(inputs.items(), key=lambda kv: -len(kv[1])):
        if value and (len(value) >= _LONG or (text == value and distinctive(value))):
            text = text.replace(value, f"{{input.{key}}}")
    return text


@dataclass(frozen=True)
class Answer:
    url: str  # origin + path
    query: tuple[tuple[str, str], ...]
    type: str  # "" when the answer did not say

    def as_data(self) -> dict[str, Any]:
        return {"url": self.url, "query": [list(p) for p in self.query], "type": self.type}


@dataclass(frozen=True)
class Evidence:
    after: str  # the step whose requests count
    answers: tuple[Answer, ...]

    def filled(self, inputs: Mapping[str, Any]) -> Evidence:
        """With the values of this run in place of the inputs."""

        def fill(text: str) -> str:
            return _INPUT_RE.sub(lambda m: str(inputs.get(m.group(1), "\0")), text)

        return Evidence(
            self.after,
            tuple(
                Answer(fill(a.url), tuple((k, fill(v)) for k, v in a.query), a.type)
                for a in self.answers
            ),
        )

    def inputs(self) -> set[str]:
        texts = [t for a in self.answers for t in (a.url, *(v for _, v in a.query))]
        return {name for text in texts for name in _INPUT_RE.findall(text)}


def from_data(data: Mapping[str, Any]) -> Evidence:
    return Evidence(
        str(data["after"]),
        tuple(
            Answer(str(a["url"]), tuple((str(k), str(v)) for k, v in a["query"]), str(a["type"]))
            for a in data["answers"]
        ),
    )


def media_type(header: str) -> str:
    return header.split(";")[0].strip().lower()


def _split(url: str) -> tuple[str, tuple[tuple[str, str], ...]]:
    from web_pilot.net_guard import record_target  # that module imports flow, which imports this

    return unquote(record_target(url)), tuple(
        parse_qsl(urlsplit(url).query, keep_blank_values=True)
    )


def _open_number(key: str, value: str) -> bool:
    if not _NUMBER_RE.fullmatch(value) and not re.fullmatch(r"0\.\d+", value, re.ASCII):
        return False
    words = _WORD_RE.findall(key)
    return re.sub(r"[^a-z]", "", key.lower()) in _PAGING or (
        not chooses(key) and (len(value) >= 4 or (bool(words) and words[-1].lower() == "id"))
    )


def describe(url: str, content_type: str, inputs: Mapping[str, str]) -> Answer:
    """What a recording keeps of one good answer."""
    target, query = _split(url)
    origin, slash, path = target.partition("://")
    host, _, path = path.partition("/")
    parts = [NUMBER if _NUMBER_RE.fullmatch(p) else templated(p, inputs) for p in path.split("/")]

    def value(key: str, text: str) -> str:
        if chooses(key):
            return text
        kept = templated(text, inputs)
        return NUMBER if kept == text and _open_number(key, text) else kept

    return Answer(
        f"{origin}{slash}{host}/{'/'.join(parts)}",
        tuple((k, value(k, v)) for k, v in query),
        media_type(content_type),
    )


def _same(wanted: str, seen: str) -> bool:
    if wanted == NUMBER:
        return bool(re.fullmatch(r"\d+(\.\d+)?", seen, re.ASCII))
    return wanted == seen


def is_for(answer: Answer, url: str) -> bool:
    """Whether a request to ``url`` is the one of ``answer``, whose inputs are filled in."""
    target, query = _split(url)
    wanted, got = answer.url.split("/"), target.split("/")
    return (
        len(wanted) == len(got)
        and all(_same(w, g) for w, g in zip(wanted, got, strict=True))
        and len(answer.query) == len(query)
        and all(
            k == name and _same(w, v) for (k, w), (name, v) in zip(answer.query, query, strict=True)
        )
    )
