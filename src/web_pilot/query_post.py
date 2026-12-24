"""POST requests that a person confirmed to be queries.

Many list pages ask with POST. An address says little about such a request: one gateway can list and
delete. So a flow keeps the whole request (address, query string, unusual headers, kind of body and
body), and a replay lets out only one that is literally the same. What may differ is marked:

``{input.x}``  the value of an input of at least 6 characters; the recording finds it by itself,
``{page}``     the number of a page, at most 6 digits, by the name of the field,
``{time}``     a time stamp of 10 or 13 digits, by the name of the field,
``{number}``   a number of at least 4 digits, only where the person said that it differs,
``{uuid}``     a UUID, only where the person said so,
``{any}``      a header that looks like a secret; its value is not kept.

A mark for a JSON number instead of a string ends with ``:int``. A field that may choose what the
server does (``action``, ``type``, ``status`` ... anywhere on the way to it) never gets a mark.

A request that holds a secret, that names a changing operation, or whose body two parsers could read
in two ways cannot be confirmed. The words are only a reminder. What protects is that nothing but
the confirmed request goes out.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from web_pilot.load_proof import (
    ANY,
    CLOCK,
    SECRET_FIELD,
    chooses,
    like_a_key,
    made_up,
    secret_name,
    words_of,
)

_INPUT_RE = re.compile(r"\{input\.([A-Za-z0-9_]+)\}")
_UUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
#: What a marked value may be. All ASCII: other digits are something else to a server.
_MARKS = {
    "{page}": re.compile(r"[0-9]{1,6}"),
    "{time}": re.compile(r"[0-9]{10}|[0-9]{13}"),
    "{number}": re.compile(r"[0-9]{4,20}"),
    "{uuid}": re.compile(_UUID),
}
_INT = ":int}"
_SHOWN = {
    "{page}": "（页码）",
    "{time}": "（时间）",
    "{number}": "（每次不同的数字）",
    "{uuid}": "（每次不同的编号）",
    ANY: "（像密钥或编号，不保存，也不核对）",
}
_PAGE_KEYS = frozenset(
    "page pageno pagenum pagenumber pageindex currentpage current offset skip".split()
)
#: Headers that the browser sets, or that say nothing about what is asked for.
_COMMON_HEADERS = frozenset(
    "accept accept-charset accept-encoding accept-language cache-control connection content-length "
    "content-type cookie dnt host origin pragma priority referer upgrade-insecure-requests "
    "user-agent".split()
)
_CHANGING = frozenset(
    "add approve cancel confirm copy create del delete deploy drop edit exec execute import insert "
    "modify mutation publish reject remove reset revoke run save submit sync trigger update "
    "upload".split()
)
#: "updateTime" and the like name a field, not an operation.
_HARMLESS_AFTER = frozenset("time date at status".split())
#: Often a noun, so these only remind: "release/list" is a list.
_REMINDING = frozenset("audit close finish lock release restart rollback start stop unlock".split())
#: Names that may choose the operation although no capital letter parts their words. A number in
#: such a field cannot be left open. "transactionId" is no "actionId".
_MAY_CHOOSE = re.compile(
    r"(?<!trans)action|oper|func|service|interface|command|cmd|method|verb|opcode|optype"
    r"|(code|type|status|state)$|^(act|do|opr)$"
)
#: Names of secrets as they are written in a body, besides those of a box on a page.
_SECRET_IN_BODY = re.compile(rf"{SECRET_FIELD}|(?<!by)pass$|cookie|saml", re.ASCII | re.IGNORECASE)
#: The number, state or kind of a ticket or a signature is no secret, nor is whether one passed.
_ABOUT_IT = re.compile(
    r"(ticket|sign|auth)[_-]?(no|id|status|state|time|date|type|name)$",
    re.ASCII | re.IGNORECASE,
)
_YES_NO = frozenset({"0", "1", "y", "n", "yes", "no", "true", "false"})
_CHANGING_ZH = re.compile(
    r"(?<![已待未])(删除|新增|修改|提交|发布|审批|取消|保存|作废)(?![中人时])"
)

#: Where a value is: its section, then the names of the fields around it, its own last. The place in
#: a list is a name of its own, "第 2 个".
Place = tuple[str, ...]


class ShapeError(ValueError):
    """This request cannot be confirmed; the text says why, without anything of its content."""


@dataclass(frozen=True)
class QueryPost:
    url: str  # origin + path, literally
    query: tuple[tuple[str, str], ...] = ()
    headers: tuple[tuple[str, str], ...] = ()  # the unusual ones, sorted
    content_type: str = ""
    kind: str = "none"  # none | form | json
    body: Any = None  # form: pairs like ``query``; json: the value

    def as_data(self) -> dict[str, Any]:
        data: dict[str, Any] = {"url": self.url, "content_type": self.content_type}
        if self.query:
            data["query"] = [list(p) for p in self.query]
        if self.headers:
            data["headers"] = [list(p) for p in self.headers]
        if self.kind == "form":
            data["form"] = [list(p) for p in self.body]
        elif self.kind == "json":
            data["json"] = self.body
        return data

    def mapped(self, change: Callable[[int, Place, Any], Any]) -> QueryPost:
        """With every value replaced by ``change(number, place, value)``, in a fixed order."""
        count = -1

        def leaf(place: Place, value: Any) -> Any:
            nonlocal count
            count += 1
            return change(count, place, value)

        def pairs(section: str, given: Any) -> tuple[tuple[str, str], ...]:
            return tuple((k, leaf((section, k), v)) for k, v in given)

        def walk(place: Place, value: Any) -> Any:
            if isinstance(value, dict) and value:
                # Counted in the order of the names: to JSON their order means nothing.
                done = {k: walk((*place, k), value[k]) for k in sorted(value)}
                return {k: done[k] for k in value}
            if isinstance(value, list) and value:
                return [walk((*place, f"第 {i} 个"), v) for i, v in enumerate(value, 1)]
            return leaf(place, value)

        query, headers = pairs("query", self.query), pairs("header", self.headers)
        body = self.body
        if self.kind == "form":
            body = pairs("body", body)
        elif self.kind == "json":
            body = walk(("body",), body)
        return replace(self, query=query, headers=headers, body=body)

    def leaves(self) -> list[tuple[Place, Any]]:
        found: list[tuple[Place, Any]] = []

        def keep(_no: int, place: Place, value: Any) -> Any:
            found.append((place, value))
            return value

        self.mapped(keep)
        return found

    def inputs(self) -> set[str]:
        values = [v for _, v in self.leaves() if isinstance(v, str)]
        return {name for v in values for name in _INPUT_RE.findall(v)}

    def lines(self) -> list[str]:
        """The request as a person judges it."""
        shown = [f"{describe_place(place)} = {_text(value)}" for place, value in self.leaves()]
        return [f"POST {self.url}", *shown]


@dataclass(frozen=True)
class Candidate:
    """A POST of a recording, for the person to confirm."""

    entry: QueryPost
    #: The values that the person may let differ: number of the value -> its mark.
    may_differ: dict[int, str] = field(default_factory=dict)

    def confirmed(self, differ: set[int]) -> QueryPost:
        if not differ <= self.may_differ.keys():
            raise ShapeError("这个字段不能设成会变")
        return self.entry.mapped(lambda no, _place, v: self.may_differ[no] if no in differ else v)


def _text(value: Any) -> str:
    if _is_mark(value) or value == ANY:
        return _SHOWN[value.replace(_INT, "}")]
    if isinstance(value, str):
        return _INPUT_RE.sub(lambda m: f"（这张单的 {m.group(1)}）", value) or "（空）"
    return json.dumps(value, ensure_ascii=False)


def describe_place(place: Place) -> str:
    section = {"query": "网址参数", "header": "请求头", "body": "内容"}[place[0]]
    return f"{section} {'.'.join(place[1:])}".strip()


# ---- reading a request ------------------------------------------------------------------------


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ShapeError("同一个字段出现了两次")
    return out


def _constant(_name: str) -> Any:
    raise ShapeError("内容里有特殊数字")


def _float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ShapeError("内容里有特殊数字")
    return value


def unusual(headers: Mapping[str, str]) -> tuple[tuple[str, str], ...]:
    """The headers that say something about what is asked for, sorted."""
    names = {str(k).lower(): str(v) for k, v in headers.items()}
    return tuple(
        sorted(
            (k, v)
            for k, v in names.items()
            if k not in _COMMON_HEADERS and not k.startswith("sec-")
        )
    )


def read_request(url: str, headers: Mapping[str, str], body: bytes | None) -> QueryPost:
    """The request as it is, nothing replaced."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or "@" in parts.netloc:
        raise ShapeError("网址里带着账号")
    names = {str(k).lower(): str(v) for k, v in headers.items()}
    if any("method" in name for name in names):  # X-HTTP-Method and its relatives
        raise ShapeError("请求头里要求改用别的方法")
    content_type = names.get("content-type", "").strip().lower()
    try:
        query = tuple(parse_qsl(parts.query, keep_blank_values=True, errors="strict"))
    except ValueError:
        raise ShapeError("看不懂网址里的参数") from None
    plain = QueryPost(
        f"{parts.scheme}://{parts.netloc}{parts.path or '/'}",
        query,
        unusual(headers),
        content_type,
    )
    if not body:
        if body is None and content_type:
            raise ShapeError("看不到请求的内容")
        return plain
    if "multipart" in content_type:
        raise ShapeError("看不懂请求的内容")
    try:
        text = body.decode("utf-8")
        if "x-www-form-urlencoded" in content_type:
            pairs = tuple(parse_qsl(text, keep_blank_values=True, errors="strict"))
            return replace(plain, kind="form", body=pairs)
        value = json.loads(
            text, object_pairs_hook=_object, parse_constant=_constant, parse_float=_float
        )
    except ShapeError:
        raise
    except (ValueError, RecursionError):
        raise ShapeError("看不懂请求的内容") from None  # the original text has a part of it
    return replace(plain, kind="json", body=value)


# ---- recording --------------------------------------------------------------------------------


def _choosing(place: Place) -> bool:
    return any(map(chooses, place[1:]))


def _may_choose(place: Place) -> bool:
    return _choosing(place) or any(_MAY_CHOOSE.search(name.lower()) for name in place[1:])


def _marked(mark: str, value: Any) -> str:
    return mark if isinstance(value, str) else mark[:-1] + _INT


def _fits(mark: str, value: Any) -> bool:
    """Whether a marked place may hold this value."""
    if mark.endswith(_INT):
        if type(value) is not int or value < 0:
            return False
        mark = mark[: -len(_INT)] + "}"
        return mark != "{uuid}" and bool(_MARKS[mark].fullmatch(str(value)))
    return isinstance(value, str) and bool(_MARKS[mark].fullmatch(value))


def _is_mark(value: Any) -> bool:
    return isinstance(value, str) and (value in _MARKS or value.replace(_INT, "}") in _MARKS)


def _by_name(place: Place) -> str:
    """The mark that the name of a field allows without asking the person."""
    if place[0] == "header" or _choosing(place) or len(place) < 2:
        return ""
    name = re.sub(r"[^a-z]", "", place[-1].lower())
    return "{page}" if name in _PAGE_KEYS else "{time}" if name in CLOCK or place[-1] == "_" else ""


def _known(place: Place, value: Any) -> str:
    mark = _by_name(place)
    return mark and (_marked(mark, value) if _fits(_marked(mark, value), value) else "")


def candidate(raw: QueryPost, inputs: Mapping[str, str]) -> Candidate:
    """What a recording shows of a request, or a ShapeError that says why it cannot be confirmed."""
    long = {v: k for k, v in inputs.items() if len(v) >= 6}
    given = sorted(long, key=len, reverse=True)  # one value may be a part of another
    may_differ: dict[int, str] = {}
    if any(v in unquote(raw.url) for v in given):
        raise ShapeError("地址里写着这张单的版本号，换一张单地址就变了")

    def shape(no: int, place: Place, value: Any) -> Any:
        if isinstance(value, str) and (_is_mark(value) or value == ANY or "{input." in value):
            raise ShapeError("有一个值和程序自己的记号一样")
        if place[0] == "header" and not _asks(place[-1]) and _private(place, value):
            return ANY
        if mark := _known(place, value):
            return mark
        if _choosing(place) or isinstance(value, bool):
            return value
        if isinstance(value, str) and given:
            value = re.sub(
                "|".join(map(re.escape, given)), lambda m: f"{{input.{long[m.group()]}}}", value
            )
            if "{input." in value:
                return value
        for mark in (
            ("{number}", "{uuid}") if place[0] != "header" and not _may_choose(place) else ()
        ):
            if _fits(_marked(mark, value), value):
                may_differ[no] = _marked(mark, value)
        return value

    entry = raw.mapped(shape)
    if reason := problem(entry):
        raise ShapeError(reason)
    return Candidate(entry, may_differ)


def _asks(header: str) -> bool:
    """Whether a header may choose the operation; the "Api" of X-Api-Key does not."""
    return chooses(re.sub(r"api[-_]?key", "", header, flags=re.IGNORECASE))


def _private(place: Place, value: Any) -> bool:
    """Whether a value is, or may be, a secret."""
    if value is None or isinstance(value, bool) or value == "":
        return False
    # A "code" is a module's or a system's as often as a ticket; a ticket looks made up.
    names = list(place[1:])
    text = _INPUT_RE.sub(" ", str(value))
    if place[0] != "header":
        yes_no = text.lower() in _YES_NO
        names = [
            name
            for name in names
            if not _ABOUT_IT.search(name) and not (yes_no and re.search(r"(?i)pass$", name))
        ]
        names += re.findall(r"([\w-]+)\s*[=:]", text)  # "user=a&password=b" within one value
        if any(map(_SECRET_IN_BODY.search, names)):
            return True
    if any(secret_name(re.sub(r"(?i)code(?![a-z])", "", name)) for name in names):
        return True
    if re.fullmatch(_UUID, text):
        return place[0] == "header"  # there it only numbers the request
    return "eyJ" in text or made_up(text) or like_a_key(text)


# ---- what no request may have -----------------------------------------------------------------


def changing_word(text: str, more: frozenset[str] = frozenset()) -> str:
    """A word in ``text`` that names a changing operation, or ""."""
    words = words_of(text)
    for word, after in zip(words, [*words[1:], ""], strict=False):
        if word in _CHANGING | more and after not in _HARMLESS_AFTER:
            return word
    hit = _CHANGING_ZH.search(text)
    return hit.group() if hit else ""


def _nested(value: str) -> bool:
    try:
        return isinstance(json.loads(value), dict | list)
    except (ValueError, RecursionError):
        return False


def problem(entry: QueryPost) -> str:
    """Why this request cannot be confirmed, or ""; checked again when a flow is loaded."""
    path = unquote(urlsplit(entry.url).path)
    segments = [s for s in path.split("/") if s]
    if any(s in (".", "..") for s in path.replace("\\", "/").split("/")):
        return "地址的写法不寻常"
    if ";" in path or any(made_up(s) or "eyJ" in s for s in segments):
        return "地址里像是带着密钥"
    if segments and (word := changing_word(segments[-1])):
        return f"地址像是改动操作（{word}）"
    for place, value in entry.leaves():
        where = describe_place(place)
        if any("_method" in name.lower() or "http-method" in name.lower() for name in place[1:]):
            return f"{where} 要求改用别的方法"
        if any(made_up(_INPUT_RE.sub(" ", name)) for name in place[1:]):
            return "有一个字段名像密钥"
        if value == ANY:
            if place[0] != "header" or _asks(place[-1]):
                return f"{where} 不能不核对"
            continue
        if _is_mark(value):
            named = value.replace(_INT, "}") in ("{number}", "{uuid}")
            if _choosing(place) or place[0] == "header" or (named and _may_choose(place)):
                return f"{where} 决定做什么操作，不能设成会变"
            name = value.replace(_INT, "}")
            if name in ("{page}", "{time}") and _by_name(place) != name:
                return f"{where} 不是页码或时间，不能设成会变"
            continue
        if _private(place, value):
            return f"{where} 像是密钥"
        if isinstance(value, str):
            if _nested(value):
                return f"{where} 里又套着一层内容，看不清"
            if re.match(r"\s*mutation\b", value):
                return f"{where} 是改动操作"
            if _choosing(place):
                if "{input." in value:
                    return f"{where} 决定做什么操作，不能随单变化"
                if word := changing_word(value):
                    return f"{where} 像是改动操作（{word}）"
    return ""


def reminder(entry: QueryPost) -> str:
    """A word that the person should look at twice, or "". It decides nothing."""
    leaves = entry.leaves()
    texts = [urlsplit(entry.url).path, *(v for _, v in leaves if isinstance(v, str))]
    found = [changing_word(text, _REMINDING) for text in texts]
    found += [changing_word(name) for place, _ in leaves for name in place[1:]]
    return next(filter(None, found), "")


# ---- replay -----------------------------------------------------------------------------------


def matches(entry: QueryPost, seen: QueryPost, inputs: Mapping[str, Any]) -> bool:
    """Whether ``seen`` is the confirmed request, with the values of this run."""

    def same(wanted: Any, value: Any) -> bool:
        if isinstance(wanted, dict):
            return (
                isinstance(value, dict)
                and wanted.keys() == value.keys()
                and all(same(w, value[k]) for k, w in wanted.items())
            )
        if isinstance(wanted, list):
            return (
                isinstance(value, list)
                and len(wanted) == len(value)
                and all(map(same, wanted, value))
            )
        if _is_mark(wanted):
            return _fits(wanted, value)
        if isinstance(wanted, str):
            filled = _INPUT_RE.sub(lambda m: str(inputs.get(m.group(1), "\0")), wanted)
            return isinstance(value, str) and value == filled
        # 1 == True and 1 == 1.0 in Python; to a server they may differ.
        return type(wanted) is type(value) and bool(wanted == value)

    def pairs(wanted: Any, given: Any) -> bool:
        return len(wanted) == len(given) and all(
            k == k2 and (same(w, v) or (w == ANY and bool(v)))
            for (k, w), (k2, v) in zip(wanted, given, strict=True)
        )

    if (entry.url, entry.kind, entry.content_type) != (seen.url, seen.kind, seen.content_type):
        return False
    if not pairs(entry.query, seen.query) or not pairs(entry.headers, seen.headers):
        return False
    if entry.kind == "form":
        return pairs(entry.body, seen.body)
    return entry.kind == "none" or same(entry.body, seen.body)


def which(entries: tuple[QueryPost, ...], request: Any, inputs: Mapping[str, Any]) -> int | None:
    """The number of the confirmed query that this browser request is."""
    if not entries or str(request.method).upper() != "POST":
        return None
    try:
        seen = read_request(str(request.url), request.headers, request.post_data_buffer)
    except ShapeError:
        return None
    return next((i for i, entry in enumerate(entries) if matches(entry, seen, inputs)), None)


def identity(entry: QueryPost, request: Any) -> str:
    """The same for a query and its repetition; another one for another page of the list."""
    seen = read_request(str(request.url), request.headers, request.post_data_buffer)
    kept = [v for _, v in entry.leaves()]

    def blank(no: int, _place: Place, value: Any) -> Any:
        varies = no < len(kept) and (kept[no] == ANY or _is_mark(kept[no]))
        return "" if varies and not kept[no].startswith("{page") else value

    return repr(seen.mapped(blank))


def from_data(data: Mapping[str, Any]) -> QueryPost:
    """An entry of a flow file (already checked against the schema)."""

    def pairs(name: str) -> tuple[tuple[str, str], ...]:
        return tuple((str(k), str(v)) for k, v in data.get(name) or [])

    if "form" in data and "json" in data:
        raise ShapeError("a request has a form or JSON, not both")
    kind = "form" if "form" in data else "json" if "json" in data else "none"
    body = pairs("form") if kind == "form" else data.get("json")
    return QueryPost(
        str(data["url"]), pairs("query"), pairs("headers"), str(data["content_type"]), kind, body
    )
