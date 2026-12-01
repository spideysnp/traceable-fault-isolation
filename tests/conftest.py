from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from ollama import ChatResponse, Message

from tfi.probes import ExecResult

FIXTURES = Path(__file__).parent / "fixtures"


def fixture(name: str) -> str:
    path = FIXTURES / name
    return path.read_text() if path.exists() else ""


def curl_capture(name: str) -> tuple[str, str]:
    return fixture(f"{name}.json"), fixture(f"{name}.stderr")


class FakeExecutor:
    """Stands in for docker exec. Maps the tool name to canned output."""

    def __init__(self, outputs: dict[str, tuple[int, str, str]] | None = None) -> None:
        stdout, stderr = curl_capture("curl_ok")
        self.outputs = outputs or {
            "dig": (0, fixture("dig_noerror.txt"), ""),
            "ping": (0, fixture("ping_ok.txt"), ""),
            "curl": (0, stdout, stderr),
        }
        self.calls: list[tuple[str, list[str]]] = []

    def __call__(self, container: str, argv: list[str], timeout: float) -> ExecResult:
        self.calls.append((container, argv))
        code, out, err = self.outputs[argv[0]]
        return ExecResult(code, out, err, 1.0)


def call(tool: str, /, **arguments: Any) -> Message.ToolCall:
    return Message.ToolCall(function=Message.ToolCall.Function(name=tool, arguments=arguments))


def reply(
    *calls: Message.ToolCall, content: str = "", thinking: str = "Checking the layers."
) -> ChatResponse:
    return ChatResponse(
        model="fake",
        message=Message(
            role="assistant", content=content, thinking=thinking, tool_calls=list(calls) or None
        ),
        prompt_eval_count=100,
        eval_count=20,
        total_duration=1_000_000,
        eval_duration=500_000,
        done=True,
        done_reason="stop",
    )


class FakeClient:
    """Returns scripted responses and records every chat request."""

    def __init__(self, script: list[ChatResponse | Callable[[dict], ChatResponse]]) -> None:
        self.script = list(script)
        self.requests: list[dict[str, Any]] = []

    def chat(self, **kwargs: Any) -> ChatResponse:
        self.requests.append({**kwargs, "messages": list(kwargs["messages"])})
        if not self.script:
            raise AssertionError("FakeClient ran out of scripted responses")
        step = self.script.pop(0)
        return step(kwargs) if callable(step) else step


@pytest.fixture
def executor() -> FakeExecutor:
    return FakeExecutor()
