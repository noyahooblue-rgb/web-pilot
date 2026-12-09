"""OpenAI-compatible LLM adapter with R8 sanitization, truncation, thinking toggle, and audit."""

from __future__ import annotations

import base64
import json
import time
import urllib.parse
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from web_pilot.sanitize import sanitize_error, scrub_secrets


class ModelNotConfiguredError(RuntimeError):
    """Raised when an AI-assisted mode (record/heal) is invoked without model config."""


class ModelCallError(RuntimeError):
    """Raised when a model endpoint call fails (error text sanitized per R6/R8)."""


@dataclass(frozen=True)
class ModelConfig:
    base_url: str
    model: str
    api_key: str = field(default="", repr=False)
    max_tokens: int = 1024
    thinking_locate: bool | None = None
    thinking_heal: bool | None = None
    send_screenshot: bool = False
    use_system_proxy: bool = False
    max_snapshot_chars: int = 6000
    timeout_seconds: float = 30.0


@dataclass(frozen=True)
class ModelAuditEntry:
    """R8 audit record: mode, step, duration, token usage — strictly zero prompt/response text."""

    mode: str
    step_id: str
    duration_ms: int
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class ModelResponse:
    content: str
    tool_calls: tuple[ToolCall, ...]
    audit: ModelAuditEntry


def _is_loopback_url(url: str) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _scrub_payload_obj(obj: Any, secrets: tuple[str, ...]) -> Any:
    if isinstance(obj, str):
        return scrub_secrets(obj, secrets)
    if isinstance(obj, list):
        return [_scrub_payload_obj(x, secrets) for x in obj]
    if isinstance(obj, dict):
        return {k: _scrub_payload_obj(v, secrets) for k, v in obj.items()}
    return obj


@dataclass
class OpenAICompatClient:
    """Minimal OpenAI-compatible Chat Completions client (stdlib urllib, zero secrets in logs)."""

    config: ModelConfig
    audit_log: list[ModelAuditEntry] = field(default_factory=list)

    def chat(
        self,
        *,
        mode: str,
        step_id: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        image_path: Path | None = None,
        secrets: Iterable[str] = (),
        thinking: bool | None = None,
        max_tokens: int | None = None,
    ) -> ModelResponse:
        # the API key must never survive into an error text, whatever the caller passed
        secret_tuple = tuple(s for s in (*secrets, self.config.api_key) if s)
        scrubbed_messages: list[dict[str, Any]] = []
        for msg in messages:
            cleaned = _scrub_payload_obj(msg, secret_tuple)
            if isinstance(cleaned, dict):
                scrubbed_messages.append(cleaned)

        # M8: screenshots are opt-in via ModelConfig.send_screenshot (default False)
        if (
            self.config.send_screenshot
            and image_path is not None
            and image_path.exists()
            and scrubbed_messages
        ):
            b64 = base64.b64encode(image_path.read_bytes()).decode("ascii")
            last = dict(scrubbed_messages[-1])
            text_part = str(last.get("content", ""))
            last["content"] = [
                {"type": "text", "text": text_part},
                {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{b64}"}},
            ]
            scrubbed_messages[-1] = last

        use_thinking = (
            thinking
            if thinking is not None
            else (self.config.thinking_heal if mode == "heal" else self.config.thinking_locate)
        )
        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": scrubbed_messages,
            "max_tokens": max_tokens if max_tokens is not None else self.config.max_tokens,
        }
        # S5: only send thinking field when explicitly configured
        if use_thinking is not None:
            payload["thinking"] = {"type": "enabled" if use_thinking else "disabled"}
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        endpoint = self.config.base_url.rstrip("/")
        if not endpoint.endswith("/chat/completions"):
            endpoint = f"{endpoint}/chat/completions"

        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(endpoint, data=body_bytes, headers=headers, method="POST")
        # S5/S7: bypass system proxy by default (always bypass for loopback)
        opener = (
            urllib.request.build_opener()
            if (self.config.use_system_proxy and not _is_loopback_url(endpoint))
            else urllib.request.build_opener(urllib.request.ProxyHandler({}))
        )

        t0 = time.monotonic()
        try:
            with opener.open(req, timeout=self.config.timeout_seconds) as resp:
                raw_resp = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            raise ModelCallError(sanitize_error(f"model call failed: {exc}", secret_tuple)) from exc
        dur_ms = int((time.monotonic() - t0) * 1000)

        usage = raw_resp.get("usage") if isinstance(raw_resp, dict) else {}
        if not isinstance(usage, dict):
            usage = {}
        audit = ModelAuditEntry(
            mode=mode,
            step_id=step_id,
            duration_ms=dur_ms,
            prompt_tokens=int(usage.get("prompt_tokens", 0)),
            completion_tokens=int(usage.get("completion_tokens", 0)),
            total_tokens=int(usage.get("total_tokens", 0)),
        )
        self.audit_log.append(audit)

        choices = raw_resp.get("choices") if isinstance(raw_resp, dict) else []
        msg_obj = choices[0].get("message", {}) if isinstance(choices, list) and choices else {}
        content = str(msg_obj.get("content") or "") if isinstance(msg_obj, dict) else ""

        parsed_calls: list[ToolCall] = []
        raw_calls = msg_obj.get("tool_calls") if isinstance(msg_obj, dict) else None
        if isinstance(raw_calls, list):
            for idx, item in enumerate(raw_calls):
                if not isinstance(item, dict):
                    continue
                fn = item.get("function") or {}
                if not isinstance(fn, dict):
                    continue
                name = str(fn.get("name") or "")
                raw_args = fn.get("arguments")
                args: dict[str, Any]
                if isinstance(raw_args, dict):
                    args = raw_args
                elif isinstance(raw_args, str) and raw_args.strip():
                    try:
                        loaded = json.loads(raw_args)
                        args = loaded if isinstance(loaded, dict) else {}
                    except ValueError:
                        args = {}
                else:
                    args = {}
                parsed_calls.append(
                    ToolCall(id=str(item.get("id") or f"call_{idx}"), name=name, arguments=args)
                )

        return ModelResponse(content=content, tool_calls=tuple(parsed_calls), audit=audit)
