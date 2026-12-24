"""Proof that a list was loaded: which answers the page got when a person walked to it.

A page cannot say "these rows belong to your query". But the recording knows which requests of the
page were answered after each action, and a replay reads the table only after all of them, as many
as there were, have been answered well again. A request of one of these addresses that failed voids
the proof, whatever its query string was: it may be a part of the list.

Address and query string are compared literally, except for the values of inputs, for numbers that
differ from order to order and for secrets, whose values are not kept. This opens nothing: what may
be *sent* is decided elsewhere.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

NUMBER = "{number}"
#: A value that is not written down: it is, or looks like, a secret.
ANY = "{any}"
_INPUT_RE = re.compile(r"\{input\.([A-Za-z0-9_]+)\}")
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_NUMBER_RE = re.compile(r"\d{1,20}", re.ASCII)

#: A field with such a word in its name chooses what the server does: never replaced or left open.
_CHOOSING = frozenset(
    "action method op oper operation func function service interface api cmd command type event "
    "biz task job handler code status state flag mode".split()
)
#: Different in every request, and without a meaning when the value is a long number.
CLOCK = frozenset("t ts timestamp random rand rnd r nocache".split())
_SECRET_WORDS = frozenset(
    "auth authorization code credential credentials jwt otp pin pwd sid sig sign signature".split()
)
_SECRET_RE = re.compile(
    "token|ticket|secret|passw|session|credential|jwt|(access|api|app|private|secret)key"
)
#: The name of a box or a field that holds a secret, for a person's window (JavaScript) and here.
SECRET_FIELD = (
    r"密码|口令|密钥|秘钥|授权码|鉴权码|签名|凭[证据](?!编?号)|"
    r"(access|api|app|private|session)[\s_-]?key(?!word)|(access|session)[\s_-]?id|credential|jwt|"
    r"验证码|校验码|动态码|passw|passcode|pwd|captcha|token|secret|\b(pin|otp|ak|sk)\b"
)
#: An input shorter than this is not searched for inside words.
_LONG = 6


def words_of(key: str) -> list[str]:
    return [w.lower() for w in _WORD_RE.findall(key)]


def chooses(key: str) -> bool:
    return not _CHOOSING.isdisjoint(words_of(key))


def secret_name(key: str) -> bool:
    """Whether a field of this name may let whoever has its value in."""
    words = words_of(key)
    return bool(_SECRET_WORDS.intersection(words) or _SECRET_RE.search("".join(words)))


def made_up(value: str) -> bool:
    """Looks like a key or a token: long, and letters and digits mixed."""
    return bool(
        len(value) >= 16
        and re.fullmatch(r"[A-Za-z0-9+/=_.~-]+", value)
        and re.search(r"[A-Za-z]", value)
        and len(re.findall(r"\d", value)) >= 4
    )


def like_a_key(value: str) -> bool:
    """What a person typed or a body holds is less often a key than a part of an address is."""
    if len(value) < 16 or not value.isascii() or " " in value:
        return False
    mixed = any(
        all(re.search(kind, run) for kind in ("[a-z]", "[A-Z]", "[0-9]"))
        for run in re.findall(r"[A-Za-z0-9]{16,}", value)
    )
    return made_up(value) or mixed or bool(re.search(r"[!#$%^&*]", value))


def _whole(value: str) -> str:
    """A pattern for a value; a short one counts only when it is not a part of a longer word."""
    found = re.escape(value)
    return found if len(value) >= _LONG else rf"(?<![A-Za-z0-9]){found}(?![A-Za-z0-9])"


def _distinctive(value: str) -> bool:
    """Whether this text can only mean the input ("B44", but not "1" or "8831")."""
    return len(value) >= _LONG or bool(
        len(value) >= 3 and re.search(r"[A-Za-z]", value) and re.search(r"\d", value)
    )


def templated(text: str, inputs: Mapping[str, str]) -> str:
    """``text`` with the values of inputs replaced by ``{input.x}``, where that is beyond doubt."""
    names = {value: key for key, value in inputs.items() if value and _distinctive(value)}
    if not names:
        return text
    # The longest first: one value may be a part of another.
    values = sorted(names, key=len, reverse=True)
    return re.sub("|".join(map(_whole, values)), lambda m: f"{{input.{names[m.group(0)]}}}", text)


def left_over(text: str, inputs: Mapping[str, str]) -> str:
    """The value of an input that ``text`` still has after :func:`templated`, or "".

    Nobody can tell whether such a text changes with the order. Kept as it is, it would quietly
    lead the next order to this one's list.
    """
    rest = _INPUT_RE.sub(" ", templated(text, inputs))
    for value in inputs.values():
        if value and any(re.search(_whole(value), t, re.IGNORECASE) for t in (rest, unquote(rest))):
            return value
    return ""


@dataclass(frozen=True)
class Answer:
    after: str  # the step after which it was asked
    url: str  # origin + path
    query: tuple[tuple[str, str], ...]
    type: str  # "" when the answer did not say
    post: int | None = None  # which of the flow's confirmed queries it was, if not a GET

    def as_data(self) -> dict[str, Any]:
        data = {"after": self.after, "url": self.url, "query": [list(p) for p in self.query]}
        return data | {"type": self.type} | ({} if self.post is None else {"post": self.post})

    def shown(self) -> str:
        """For the person who checks that there is no secret in it."""
        return self.url + ("?" if self.query else "") + "&".join(f"{k}={v}" for k, v in self.query)


@dataclass(frozen=True)
class Evidence:
    answers: tuple[Answer, ...]

    def filled(self, inputs: Mapping[str, Any]) -> Evidence:
        """With the values of this run in place of the inputs."""

        def fill(text: str) -> str:
            return _INPUT_RE.sub(lambda m: str(inputs.get(m.group(1), "\0")), text)

        return Evidence(
            tuple(
                replace(a, url=fill(a.url), query=tuple((k, fill(v)) for k, v in a.query))
                for a in self.answers
            )
        )

    def inputs(self) -> set[str]:
        texts = [t for a in self.answers for t in (a.url, *(v for _, v in a.query))]
        return {name for text in texts for name in _INPUT_RE.findall(text)}


def from_data(data: Mapping[str, Any]) -> Evidence:
    return Evidence(
        tuple(
            Answer(
                str(a["after"]),
                str(a["url"]),
                tuple((str(k), str(v)) for k, v in a["query"]),
                str(a["type"]),
                a.get("post"),
            )
            for a in data["answers"]
        )
    )


def media_type(header: str) -> str:
    return header.split(";")[0].strip().lower()


def split(url: str) -> tuple[str, tuple[tuple[str, str], ...]]:
    from web_pilot.net_guard import record_target  # that module imports flow, which imports this

    return unquote(record_target(url)), tuple(
        parse_qsl(urlsplit(url).query, keep_blank_values=True)
    )


def _clock(key: str, value: str) -> bool:
    name = re.sub(r"[^a-z]", "", key.lower())
    return (key == "_" or name in CLOCK) and bool(
        re.fullmatch(r"\d{4,20}|0?\.\d+", value, re.ASCII)
    )


def identity(url: str) -> str:
    """The same for a request and its repetition, whose time stamp may differ."""
    target, query = split(url)
    return repr((target, [(k, "" if _clock(k, v) else v) for k, v in query]))


def _open_number(key: str, value: str) -> bool:
    if _clock(key, value):
        return True
    words = _WORD_RE.findall(key)
    return bool(_NUMBER_RE.fullmatch(value)) and (
        len(value) >= 4 or (bool(words) and words[-1].lower() == "id")
    )


def describe(after: str, url: str, content_type: str, inputs: Mapping[str, str]) -> Answer:
    """What a recording keeps of one good answer."""
    target, query = split(url)
    origin, slash, path = target.partition("://")
    host, _, path = path.partition("/")

    def part(text: str) -> str:
        kept = templated(text, inputs)
        if kept != text or left_over(text, inputs):
            return kept
        if ";" in text or made_up(text):
            return ANY
        return NUMBER if _NUMBER_RE.fullmatch(text) else text

    def value(key: str, text: str) -> str:
        if chooses(key):  # "code" may be a ticket as well as the name of an operation
            return ANY if secret_name(key) and made_up(text) else text
        if secret_name(key):
            return ANY
        kept = templated(text, inputs)
        if kept != text or left_over(text, inputs):
            return kept
        return NUMBER if _open_number(key, text) else ANY if made_up(text) else text

    return Answer(
        after,
        f"{origin}{slash}{host}/{'/'.join(map(part, path.split('/')))}",
        tuple((k, value(k, v)) for k, v in query),
        media_type(content_type),
    )


def _same(wanted: str, seen: str) -> bool:
    if wanted == NUMBER:
        return bool(re.fullmatch(r"\d*\.?\d+", seen, re.ASCII))
    return wanted == seen or (wanted == ANY and bool(seen))


def same_address(answer: Answer, url: str) -> bool:
    """Whether ``url`` is the address of ``answer``, whatever the query strings are."""
    wanted, got = answer.url.split("/"), split(url)[0].split("/")
    return len(wanted) == len(got) and all(map(_same, wanted, got))


def is_for(answer: Answer, url: str) -> bool:
    """Whether a request to ``url`` is the one of ``answer``, whose inputs are filled in."""
    query = split(url)[1]
    return (
        same_address(answer, url)
        and len(answer.query) == len(query)
        and all(
            k == name and _same(w, v) for (k, w), (name, v) in zip(answer.query, query, strict=True)
        )
    )


def unmatched(
    answers: Sequence[Answer], count: int, fits: Callable[[Answer, int], bool]
) -> list[Answer]:
    """The answers left over when each of ``count`` requests stands for one of them at most."""
    taken: dict[int, Answer] = {}

    def place(answer: Answer, tried: set[int]) -> bool:
        for i in range(count):
            if i not in tried and fits(answer, i):
                tried.add(i)
                if i not in taken or place(taken[i], tried):
                    taken[i] = answer
                    return True
        return False

    return [a for a in answers if not place(a, set())]
