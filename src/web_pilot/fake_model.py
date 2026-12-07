"""Local OpenAI-compatible fake model stub server driven by scripted tool calls (W-05)."""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


@dataclass
class _StubState:
    script: list[dict[str, Any]]
    cursor: int = 0
    requests_log: list[dict[str, Any]] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)


def _make_handler(state: _StubState) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            try:
                parsed = json.loads(raw_body)
            except ValueError:
                parsed = {"raw": raw_body}

            with state.lock:
                state.requests_log.append(parsed if isinstance(parsed, dict) else {"body": parsed})
                if state.cursor < len(state.script):
                    turn = state.script[state.cursor]
                    state.cursor += 1
                else:
                    turn = {
                        "tool_calls": [
                            {
                                "id": "call_eof",
                                "type": "function",
                                "function": {"name": "finish", "arguments": "{}"},
                            }
                        ]
                    }

            tool_calls = turn.get("tool_calls", [])
            content = str(turn.get("content", ""))
            resp_obj = {
                "id": f"chatcmpl-fake-{state.cursor}",
                "object": "chat.completion",
                "model": str(parsed.get("model", "fake-model")) if isinstance(parsed, dict) else "",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": content,
                            "tool_calls": tool_calls,
                        },
                        "finish_reason": "tool_calls" if tool_calls else "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 120,
                    "completion_tokens": 35,
                    "total_tokens": 155,
                },
            }
            data = json.dumps(resp_obj, ensure_ascii=False).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return _Handler


def make_tool_turn(name: str, arguments: dict[str, Any], call_id: str = "call_1") -> dict[str, Any]:
    """Helper to construct a scripted OpenAI tool-call turn."""
    return {
        "tool_calls": [
            {
                "id": call_id,
                "type": "function",
                "function": {
                    "name": name,
                    "arguments": json.dumps(arguments, ensure_ascii=False),
                },
            }
        ]
    }


class FakeModelServer:
    """Context-managed local OpenAI-compatible stub server for deterministic W2/W3 tests."""

    def __init__(self, script: list[dict[str, Any]] | Path) -> None:
        if isinstance(script, Path):
            loaded = json.loads(script.read_text(encoding="utf-8"))
            turns = loaded if isinstance(loaded, list) else []
        else:
            turns = list(script)
        self._state = _StubState(script=turns)
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self._state))
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        host_str = host.decode("ascii") if isinstance(host, bytes) else str(host)
        return f"http://{host_str}:{port}/v1"

    @property
    def call_count(self) -> int:
        with self._state.lock:
            return len(self._state.requests_log)

    @property
    def requests_log(self) -> list[dict[str, Any]]:
        with self._state.lock:
            return list(self._state.requests_log)

    def __enter__(self) -> FakeModelServer:
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3)
