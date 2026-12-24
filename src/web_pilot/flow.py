"""YAML flow file schema, validation, danger-word checking, and flow diff (W-02)."""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from web_pilot.load_proof import Evidence, from_data
from web_pilot.query_post import QueryPost, problem
from web_pilot.query_post import from_data as query_from_data
from web_pilot.shown_version import Shows
from web_pilot.shown_version import from_data as shows_from_data

# R1: default danger keywords (may be appended to, NEVER removed).
DEFAULT_DANGER_KEYWORDS: tuple[str, ...] = (
    "提交",
    "删除",
    "审批",
    "发布",
    "确认",
    "执行",
    "保存",
    "Submit",
    "Delete",
    "Approve",
    "Publish",
    "Confirm",
    "Run",
    "Save",
)

VALID_ACTIONS: tuple[str, ...] = (
    "goto",
    "click",
    "fill",
    "select",
    "check",
    "press",
    "wait_for",
    "read_text",
    "read_table",
    "download",
    "assert",
    "login",
)

FLOW_JSON_SCHEMA: dict[str, Any] = {
    "$defs": {
        "pairs": {
            "type": "array",
            "items": {
                "type": "array",
                "items": {"type": "string"},
                "minItems": 2,
                "maxItems": 2,
            },
        }
    },
    "type": "object",
    "required": ["name", "version", "level", "sites", "steps"],
    "additionalProperties": False,
    "properties": {
        "name": {"type": "string", "minLength": 1},
        "version": {"type": "integer", "minimum": 1},
        "level": {"type": "string", "enum": ["readonly", "write"]},
        "query_posts": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["url", "content_type"],
                "additionalProperties": False,
                "properties": {
                    "url": {"type": "string", "minLength": 1},
                    "content_type": {"type": "string"},
                    "query": {"$ref": "#/$defs/pairs"},
                    "headers": {"$ref": "#/$defs/pairs"},
                    "form": {"$ref": "#/$defs/pairs"},
                    "json": {},
                },
            },
        },
        "sites": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "minLength": 1},
        },
        "inputs": {
            "type": "object",
            "additionalProperties": {"type": "string"},
        },
        "outputs": {
            "type": "object",
            "additionalProperties": {"type": "string"},
        },
        "login": {"type": ["string", "null"]},
        "login_path": {"type": "string"},
        "extra_danger_keywords": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
        },
        "hitl_selectors": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
        },
        "hitl_keywords": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
        },
        "evidence_screenshots": {"type": "string", "enum": ["all", "key", "none"]},
        "fast_path": {"type": "string", "enum": ["http"]},
        "steps": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["id", "intent", "action"],
                "additionalProperties": False,
                "properties": {
                    "id": {"type": "string", "minLength": 1},
                    "intent": {"type": "string", "minLength": 1},
                    "action": {"type": "string", "enum": list(VALID_ACTIONS)},
                    "url": {"type": "string"},
                    "target": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["strategy"],
                            "additionalProperties": False,
                            "properties": {
                                "strategy": {
                                    "type": "string",
                                    "enum": ["role", "label", "text", "test_id", "css"],
                                },
                                "role": {"type": "string"},
                                "name": {"type": "string"},
                                "value": {"type": "string"},
                                "exact": {"type": "boolean"},
                            },
                        },
                    },
                    "value": {"type": "string"},
                    "username_target": {"type": "array"},
                    "password_target": {"type": "array"},
                    "submit_target": {"type": "array"},
                    "username": {"type": "string"},
                    "password": {"type": "string"},
                    "expect": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "url_contains": {"type": "string"},
                            "text_contains": {"type": "string"},
                            "visible": {"type": "array"},
                            "hidden": {"type": "array"},
                        },
                    },
                    "next": {"type": "array"},
                    "max_pages": {"type": "integer", "minimum": 1},
                    "loaded_by": {
                        "type": "object",
                        "required": ["answers"],
                        "additionalProperties": False,
                        "properties": {
                            "answers": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "required": ["after", "url", "query", "type"],
                                    "additionalProperties": False,
                                    "properties": {
                                        "after": {"type": "string", "minLength": 1},
                                        "url": {"type": "string", "minLength": 1},
                                        "query": {
                                            "type": "array",
                                            "items": {
                                                "type": "array",
                                                "items": {"type": "string"},
                                                "minItems": 2,
                                                "maxItems": 2,
                                            },
                                        },
                                        "type": {"type": "string"},
                                        "post": {"type": "integer", "minimum": 0},
                                    },
                                },
                            },
                        },
                    },
                    "shows": {
                        "type": "object",
                        "required": ["input"],
                        "additionalProperties": False,
                        "properties": {
                            "input": {"type": "string", "minLength": 1},
                            "at": {"type": "string", "minLength": 1},
                            "text": {"type": "string", "minLength": 1},
                            "column": {"type": "string", "minLength": 1},
                            "also": {"type": "array", "items": {"type": "string"}},
                        },
                        "oneOf": [{"required": ["at", "text"]}, {"required": ["column"]}],
                    },
                    "columns": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                    "confirm": {"type": "string", "enum": ["human", "none"]},
                    "retries": {"type": "integer", "minimum": 0},
                    "timeout_ms": {"type": "integer", "minimum": 100},
                    "output_key": {"type": "string"},
                },
            },
        },
    },
}

_VAR_REF_RE = re.compile(r"\{([a-zA-Z0-9_.-]+)\}")
_CRED_REF_RE = re.compile(r"^\{cred:[A-Za-z0-9_.-]+\}$")
_PASSWORD_HINT_RE = re.compile(r"(?:password|passwd|口令|密码|secret|token)", re.IGNORECASE)


class FlowValidationError(ValueError):
    """Raised when a flow YAML fails schema or semantic validation."""

    def __init__(self, message: str, *, step_id: str | None = None) -> None:
        self.step_id = step_id
        prefix = f"[step={step_id}] " if step_id else ""
        super().__init__(f"{prefix}{message}")


@dataclass(frozen=True)
class LocatorCandidate:
    strategy: str  # role | label | text | test_id | css
    role: str = ""
    name: str = ""
    value: str = ""
    exact: bool = False

    def display_text(self) -> str:
        return " ".join(p for p in (self.name, self.value) if p).strip()


@dataclass(frozen=True)
class StepExpect:
    url_contains: str | None = None
    text_contains: str | None = None
    visible: tuple[LocatorCandidate, ...] = ()
    hidden: tuple[LocatorCandidate, ...] = ()


@dataclass(frozen=True)
class FlowStep:
    id: str
    intent: str
    action: str
    url: str | None = None
    target: tuple[LocatorCandidate, ...] = ()
    value: str | None = None
    username_target: tuple[LocatorCandidate, ...] = ()
    password_target: tuple[LocatorCandidate, ...] = ()
    submit_target: tuple[LocatorCandidate, ...] = ()
    username: str | None = None
    password: str | None = None
    expect: StepExpect | None = None
    next_target: tuple[LocatorCandidate, ...] = ()
    max_pages: int = 1
    loaded_by: Evidence | None = None
    shows: Shows | None = None
    columns: tuple[str, ...] = ()
    confirm: str = "none"
    retries: int = 0
    timeout_ms: int | None = None
    output_key: str | None = None


@dataclass(frozen=True)
class FlowDefinition:
    name: str
    version: int
    level: str  # readonly | write
    sites: tuple[str, ...]
    inputs: dict[str, str] = field(default_factory=dict)
    outputs: dict[str, str] = field(default_factory=dict)
    login: str | None = None
    login_path: str | None = None
    extra_danger_keywords: tuple[str, ...] = ()
    hitl_selectors: tuple[str, ...] = ()
    hitl_keywords: tuple[str, ...] = ()
    evidence_screenshots: str | None = None
    fast_path: str | None = None
    query_posts: tuple[QueryPost, ...] = ()
    steps: tuple[FlowStep, ...] = ()

    @property
    def danger_keywords(self) -> tuple[str, ...]:
        """Always includes all DEFAULT_DANGER_KEYWORDS plus any extra configured words."""
        merged = list(DEFAULT_DANGER_KEYWORDS)
        for kw in self.extra_danger_keywords:
            if kw not in merged:
                merged.append(kw)
        return tuple(merged)


def matches_danger_keyword(
    text: str, keywords: tuple[str, ...] = DEFAULT_DANGER_KEYWORDS
) -> str | None:
    """Return the matched danger keyword if text hits the danger list, else None."""
    if not text:
        return None
    low = text.strip().lower()
    for kw in keywords:
        if kw.lower() in low:
            return kw
    return None


def _fast_path_installed() -> bool:
    try:
        import cssselect  # noqa: F401
        import lxml.html  # noqa: F401
    except ImportError:
        return False
    return True


_FAST_PATH_ACTIONS = frozenset({"goto", "read_text", "read_table"})


def _validate_fast_path(level: str, steps: list[FlowStep]) -> None:
    """fast_path: http is only for readonly flows made of goto/read steps with CSS targets."""
    if level != "readonly":
        raise FlowValidationError("fast_path is only allowed in readonly flows")
    if not _fast_path_installed():
        raise FlowValidationError(
            "fast_path needs the optional packages lxml and cssselect "
            "(pip install 'web-pilot[fast]'); they are not installed"
        )
    for st in steps:
        if st.action not in _FAST_PATH_ACTIONS:
            raise FlowValidationError(
                f"fast_path: step '{st.id}' uses action '{st.action}'; "
                "only goto, read_text and read_table qualify",
                step_id=st.id,
            )
        if st.action != "goto":
            if not st.target or any(c.strategy != "css" for c in st.target):
                raise FlowValidationError(
                    f"fast_path: step '{st.id}' must locate its target with CSS only",
                    step_id=st.id,
                )
            if st.next_target or st.loaded_by is not None or st.shows is not None or st.columns:
                raise FlowValidationError(
                    f"fast_path: step '{st.id}' needs a browser", step_id=st.id
                )


def _validate_query_post(
    raw: dict[str, Any], sites: tuple[str, ...], inputs: set[str]
) -> QueryPost:
    """A request that a readonly flow may POST, because a person confirmed that it only asks."""
    from web_pilot.site_gate import is_site_allowed  # that module imports this one

    try:
        entry = query_from_data(raw)
    except ValueError as exc:
        raise FlowValidationError(str(exc)) from exc
    parts = urllib.parse.urlsplit(entry.url)
    if (
        parts.scheme not in ("http", "https")
        or "@" in parts.netloc
        or "?" in entry.url
        or "#" in entry.url
        or not _LOGIN_PATH_RE.match(parts.path)
        or not is_site_allowed(entry.url, sites)
    ):
        raise FlowValidationError("query_posts needs a plain address on one of the sites")
    if reason := problem(entry):
        raise FlowValidationError(f"query_posts: {reason}")
    if unknown := entry.inputs() - inputs:
        raise FlowValidationError(f"query_posts uses unknown inputs {sorted(unknown)}")
    return entry


_LOGIN_PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$")


def _validate_login_path(path: str, danger_words: tuple[str, ...]) -> str:
    """login_path: plain same-origin path, no host, query, dot segment or danger word."""
    if not _LOGIN_PATH_RE.match(path) or path.startswith("//"):
        raise FlowValidationError(
            "login_path must be a plain absolute path such as /api/login "
            "(no host, query or fragment)"
        )
    decoded = urllib.parse.unquote(path)
    if any(seg in {".", ".."} for seg in decoded.split("/")):
        raise FlowValidationError("login_path must not contain dot segments")
    hit = matches_danger_keyword(decoded, danger_words)
    if hit is not None:
        raise FlowValidationError(f"login_path contains the danger word '{hit}'")
    return path


def _parse_locators(raw: Any, step_id: str, field_name: str) -> tuple[LocatorCandidate, ...]:
    if not raw:
        return ()
    if not isinstance(raw, list):
        raise FlowValidationError(
            f"{field_name} must be a list of locator candidates", step_id=step_id
        )
    out: list[LocatorCandidate] = []
    for item in raw:
        if not isinstance(item, dict) or "strategy" not in item:
            raise FlowValidationError(f"invalid locator entry in {field_name}", step_id=step_id)
        out.append(
            LocatorCandidate(
                strategy=str(item["strategy"]),
                role=str(item.get("role", "")),
                name=str(item.get("name", "")),
                value=str(item.get("value", "")),
                exact=bool(item.get("exact", False)),
            )
        )
    return tuple(out)


def _validate_var_refs(
    text: str,
    *,
    step_id: str,
    defined_inputs: set[str],
    prior_steps: set[str],
) -> None:
    for match in _VAR_REF_RE.finditer(text):
        expr = match.group(1)
        if expr.startswith("cred:"):
            cred_key = expr[5:]
            if not cred_key:
                raise FlowValidationError("empty credential reference", step_id=step_id)
            continue
        if expr.startswith("input."):
            key = expr[6:]
            if key not in defined_inputs:
                raise FlowValidationError(f"undefined input variable: {expr}", step_id=step_id)
            continue
        if expr.startswith("steps."):
            parts = expr.split(".")
            if len(parts) < 3 or parts[2] != "out":
                raise FlowValidationError(f"invalid step output reference: {expr}", step_id=step_id)
            ref_step = parts[1]
            if ref_step not in prior_steps:
                raise FlowValidationError(
                    f"step output reference points to unknown or future step: {expr}",
                    step_id=step_id,
                )
            continue
        raise FlowValidationError(f"unknown variable reference syntax: {{{expr}}}", step_id=step_id)


def validate_flow_data(data: Any) -> FlowDefinition:
    """Validate raw parsed YAML data against schema and semantic rules (W-02)."""
    if not isinstance(data, dict):
        raise FlowValidationError("flow document must be a YAML mapping")

    validator = jsonschema.Draft202012Validator(FLOW_JSON_SCHEMA)
    errors = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
    if errors:
        err = errors[0]
        step_id: str | None = None
        path_parts = list(err.path)
        if len(path_parts) >= 2 and path_parts[0] == "steps" and isinstance(path_parts[1], int):
            steps_raw = data.get("steps")
            if isinstance(steps_raw, list) and path_parts[1] < len(steps_raw):
                cand = steps_raw[path_parts[1]]
                if isinstance(cand, dict) and isinstance(cand.get("id"), str):
                    step_id = cand["id"]
        raise FlowValidationError(f"schema error: {err.message}", step_id=step_id)

    sites = tuple(s.strip() for s in data["sites"] if isinstance(s, str) and s.strip())
    if not sites:
        raise FlowValidationError("sites allowlist must not be empty")

    level = str(data["level"])
    evidence_mode = str(data["evidence_screenshots"]) if data.get("evidence_screenshots") else None
    if level == "write" and evidence_mode == "none":
        raise FlowValidationError(
            "evidence_screenshots 'none' is not allowed for write-level flows"
        )
    inputs = {str(k): str(v) for k, v in (data.get("inputs") or {}).items()}
    outputs = {str(k): str(v) for k, v in (data.get("outputs") or {}).items()}
    extra_danger = tuple(str(x) for x in (data.get("extra_danger_keywords") or []))
    danger_words = tuple(list(DEFAULT_DANGER_KEYWORDS) + list(extra_danger))

    login_path: str | None = None
    if "login_path" in data:
        login_path = _validate_login_path(str(data["login_path"]), danger_words)

    defined_inputs = set(inputs.keys())
    seen_ids: set[str] = set()
    parsed_steps: list[FlowStep] = []

    for raw_step in data["steps"]:
        sid = str(raw_step["id"])
        if sid in seen_ids:
            raise FlowValidationError(f"duplicate step id: {sid}", step_id=sid)

        action = str(raw_step["action"])
        confirm = str(raw_step.get("confirm", "none"))
        target = _parse_locators(raw_step.get("target"), sid, "target")
        u_target = _parse_locators(raw_step.get("username_target"), sid, "username_target")
        p_target = _parse_locators(raw_step.get("password_target"), sid, "password_target")
        s_target = _parse_locators(raw_step.get("submit_target"), sid, "submit_target")
        n_target = _parse_locators(raw_step.get("next"), sid, "next")

        # R1: readonly flows MUST NOT contain confirm:human write steps
        if level == "readonly" and confirm == "human":
            raise FlowValidationError(
                "readonly flow cannot contain confirm:human write step",
                step_id=sid,
            )

        # R4: login password MUST be a {cred:...} reference, never plaintext
        raw_pw = raw_step.get("password")
        if action == "login":
            if raw_pw is not None and not _CRED_REF_RE.match(str(raw_pw)):
                raise FlowValidationError(
                    "login password must use {cred:...} reference, never plaintext",
                    step_id=sid,
                )
            raw_user = raw_step.get("username")
            if raw_user is not None:
                _validate_var_refs(
                    str(raw_user),
                    step_id=sid,
                    defined_inputs=defined_inputs,
                    prior_steps=seen_ids,
                )

        # R4: fill into password-like targets MUST use {cred:...} reference
        val = raw_step.get("value")
        if val is not None:
            val_str = str(val)
            if action == "fill":
                target_desc = " ".join(c.display_text() for c in target)
                if _PASSWORD_HINT_RE.search(target_desc) and not _CRED_REF_RE.match(val_str):
                    raise FlowValidationError(
                        "password field fill must use {cred:...} reference, never plaintext",
                        step_id=sid,
                    )
            _validate_var_refs(
                val_str,
                step_id=sid,
                defined_inputs=defined_inputs,
                prior_steps=seen_ids,
            )

        url = raw_step.get("url")
        if url is not None:
            _validate_var_refs(
                str(url),
                step_id=sid,
                defined_inputs=defined_inputs,
                prior_steps=seen_ids,
            )

        exp_raw = raw_step.get("expect")
        expect: StepExpect | None = None
        if isinstance(exp_raw, dict):
            expect = StepExpect(
                url_contains=exp_raw.get("url_contains"),
                text_contains=exp_raw.get("text_contains"),
                visible=_parse_locators(exp_raw.get("visible"), sid, "expect.visible"),
                hidden=_parse_locators(exp_raw.get("hidden"), sid, "expect.hidden"),
            )

        # R1 static guard: reject readonly clicks whose target explicitly names a danger keyword
        if level == "readonly" and action == "click":
            for cand in target:
                hit = matches_danger_keyword(cand.display_text(), danger_words)
                if hit is not None:
                    raise FlowValidationError(
                        f"readonly flow forbids clicking danger keyword '{hit}'",
                        step_id=sid,
                    )

        # M3 static guard: write flow danger clicks MUST declare confirm: human
        if level == "write" and action == "click" and confirm != "human":
            for cand in target:
                hit = matches_danger_keyword(cand.display_text(), danger_words)
                if hit is not None:
                    raise FlowValidationError(
                        f"write flow danger click matching '{hit}' requires confirm: human",
                        step_id=sid,
                    )

        # M4 static guard: read_table pagination next button must also obey danger keyword rules
        if action == "read_table" and n_target:
            for cand in n_target:
                hit = matches_danger_keyword(cand.display_text(), danger_words)
                if hit is not None:
                    if level == "readonly":
                        raise FlowValidationError(
                            f"readonly flow read_table next forbids danger keyword '{hit}'",
                            step_id=sid,
                        )
                    if confirm != "human":
                        raise FlowValidationError(
                            f"write flow read_table danger next '{hit}' requires confirm: human",
                            step_id=sid,
                        )

        loaded_by: Evidence | None = None
        if raw_step.get("loaded_by") is not None:
            loaded_by = from_data(raw_step["loaded_by"])
            if action != "read_table":
                raise FlowValidationError("loaded_by is for read_table only", step_id=sid)
            if not {a.after for a in loaded_by.answers} <= seen_ids:
                raise FlowValidationError("loaded_by names no earlier step", step_id=sid)
            if unknown := loaded_by.inputs() - set(inputs):
                raise FlowValidationError(
                    f"loaded_by uses unknown inputs {sorted(unknown)}", step_id=sid
                )

        shows: Shows | None = None
        if raw_step.get("shows") is not None:
            shows = shows_from_data(raw_step["shows"])
            if action != "read_table":
                raise FlowValidationError("shows is for read_table only", step_id=sid)
            if unknown := {shows.input, *shows.also} - set(inputs):
                raise FlowValidationError(
                    f"shows uses unknown inputs {sorted(unknown)}", step_id=sid
                )
            if shows.text and _VAR_REF_RE.findall(shows.text) != [f"input.{shows.input}"]:
                raise FlowValidationError("shows.text must name its input once", step_id=sid)

        if raw_step.get("columns") and action != "read_table":
            raise FlowValidationError("columns is for read_table only", step_id=sid)

        parsed_steps.append(
            FlowStep(
                id=sid,
                intent=str(raw_step["intent"]),
                action=action,
                url=str(url) if url is not None else None,
                target=target,
                value=str(val) if val is not None else None,
                username_target=u_target,
                password_target=p_target,
                submit_target=s_target,
                username=str(raw_step["username"])
                if raw_step.get("username") is not None
                else None,
                password=str(raw_pw) if raw_pw is not None else None,
                expect=expect,
                next_target=n_target,
                max_pages=int(raw_step.get("max_pages", 1)),
                loaded_by=loaded_by,
                shows=shows,
                columns=tuple(raw_step.get("columns") or ()),
                confirm=confirm,
                retries=int(raw_step.get("retries", 0)),
                timeout_ms=int(raw_step["timeout_ms"]) if raw_step.get("timeout_ms") else None,
                output_key=str(raw_step["output_key"]) if raw_step.get("output_key") else None,
            )
        )
        seen_ids.add(sid)

    # Validate top-level output mappings reference valid step outputs
    for out_name, out_expr in outputs.items():
        _validate_var_refs(
            out_expr,
            step_id=f"outputs.{out_name}",
            defined_inputs=defined_inputs,
            prior_steps=seen_ids,
        )

    fast_path = str(data["fast_path"]) if data.get("fast_path") else None
    if fast_path is not None:
        _validate_fast_path(level, parsed_steps)

    query_posts = tuple(
        _validate_query_post(raw, sites, defined_inputs) for raw in data.get("query_posts") or []
    )
    if query_posts and level != "readonly":
        raise FlowValidationError("query_posts is for readonly flows only")
    used = [a.post for s in parsed_steps if s.loaded_by for a in s.loaded_by.answers]
    if any(at is not None and at >= len(query_posts) for at in used):
        raise FlowValidationError("loaded_by names a query that query_posts does not have")

    return FlowDefinition(
        name=str(data["name"]),
        version=int(data["version"]),
        level=level,
        sites=sites,
        inputs=inputs,
        outputs=outputs,
        login=str(data["login"]) if data.get("login") else None,
        login_path=login_path,
        extra_danger_keywords=extra_danger,
        hitl_selectors=tuple(str(x) for x in (data.get("hitl_selectors") or [])),
        hitl_keywords=tuple(str(x) for x in (data.get("hitl_keywords") or [])),
        evidence_screenshots=evidence_mode,
        fast_path=fast_path,
        query_posts=query_posts,
        steps=tuple(parsed_steps),
    )


def load_flow(path: Path | str) -> FlowDefinition:
    """Load and validate a YAML flow file from disk."""
    p = Path(path)
    raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    return validate_flow_data(raw)


@dataclass(frozen=True)
class StepChange:
    step_id: str
    kind: str  # added | removed | modified
    changed_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class FlowDiff:
    old_version: int
    new_version: int
    changes: tuple[StepChange, ...]

    @property
    def added(self) -> list[StepChange]:
        return [c for c in self.changes if c.kind == "added"]

    @property
    def removed(self) -> list[StepChange]:
        return [c for c in self.changes if c.kind == "removed"]

    @property
    def modified(self) -> list[StepChange]:
        return [c for c in self.changes if c.kind == "modified"]


def diff_flows(old_flow: FlowDefinition, new_flow: FlowDefinition) -> FlowDiff:
    """Compute step-by-step differences between two flow versions (W-02)."""
    old_map = {s.id: s for s in old_flow.steps}
    new_map = {s.id: s for s in new_flow.steps}
    changes: list[StepChange] = []

    for s in old_flow.steps:
        if s.id not in new_map:
            changes.append(StepChange(step_id=s.id, kind="removed"))

    for s in new_flow.steps:
        if s.id not in old_map:
            changes.append(StepChange(step_id=s.id, kind="added"))
            continue
        prev = old_map[s.id]
        if prev != s:
            diff_fields = tuple(
                fld
                for fld in (
                    "intent",
                    "action",
                    "url",
                    "target",
                    "value",
                    "expect",
                    "next_target",
                    "max_pages",
                    "loaded_by",
                    "shows",
                    "columns",
                    "confirm",
                )
                if getattr(prev, fld) != getattr(s, fld)
            )
            changes.append(StepChange(step_id=s.id, kind="modified", changed_fields=diff_fields))

    return FlowDiff(
        old_version=old_flow.version,
        new_version=new_flow.version,
        changes=tuple(changes),
    )
