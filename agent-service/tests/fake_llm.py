from __future__ import annotations

from collections.abc import Callable
from typing import Any

from langchain_core.messages import AIMessage


class _FakeRunnable:
    def __init__(self, fn: Callable[[list[Any]], Any]) -> None:
        self._fn = fn

    def invoke(self, messages: list[Any]) -> Any:
        return self._fn(messages)


class FakeChatModel:
    """Configurable fake chat model for deterministic unit tests (no network)."""

    def __init__(
        self,
        structured_handlers: dict[str, Callable[[list[Any], int], Any]] | None = None,
        tool_calls_script: list[list[dict[str, Any]]] | None = None,
    ) -> None:
        self.structured_handlers = structured_handlers or {}
        self.tool_calls_script = list(tool_calls_script or [])
        self.tool_turn = 0
        self.structured_calls: dict[str, int] = {}
        self.total_invocations = 0

    def bind_tools(self, _tools: list[Any]) -> _FakeRunnable:
        def _run(_messages: list[Any]) -> AIMessage:
            self.total_invocations += 1
            if self.tool_turn < len(self.tool_calls_script):
                calls = self.tool_calls_script[self.tool_turn]
                self.tool_turn += 1
                if not calls:
                    self.tool_turn = 0
                return AIMessage(content="", tool_calls=calls)
            self.tool_turn = 0
            return AIMessage(content="Finished tool inspection.")

        return _FakeRunnable(_run)

    def with_structured_output(self, schema: type[Any]) -> _FakeRunnable:
        name = schema.__name__

        def _run(messages: list[Any]) -> Any:
            self.total_invocations += 1
            count = self.structured_calls.get(name, 0) + 1
            self.structured_calls[name] = count
            handler = self.structured_handlers.get(name)
            if handler is not None:
                return handler(messages, count)
            raise RuntimeError(f"No handler configured for schema {name}")

        return _FakeRunnable(_run)
