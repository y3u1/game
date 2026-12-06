"""Shared admission control for model calls from all scene workers."""

from __future__ import annotations

import math
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from threading import Condition
from typing import Iterator


@dataclass(eq=False)
class _Waiter:
    scenario: str
    model: str
    priority: bool


class RequestScheduler:
    def __init__(self, *, max_inflight: int = 0, per_scenario: int = 0) -> None:
        self._global_limit = max(1, max_inflight) if max_inflight else None
        self._scenario_limit = max(1, per_scenario) if per_scenario else None
        self._condition = Condition()
        self._pending: list[_Waiter] = []
        self._inflight: Counter[str] = Counter()
        self._last_scenario: str | None = None
        self._cooldown: dict[str, float] = {}
        self._disabled: set[str] = set()

    def cool_down(self, model: str, seconds: float) -> None:
        with self._condition:
            self._cooldown[model] = max(
                self._cooldown.get(model, 0.0), time.monotonic() + seconds
            )
            self._condition.notify_all()

    def disable(self, model: str) -> None:
        with self._condition:
            self._disabled.add(model)
            self._condition.notify_all()

    @contextmanager
    def slot(
        self, scenario: str, model: str, deadline: float, *, priority: bool = False
    ) -> Iterator[float]:
        waiter = _Waiter(scenario, model, priority)
        with self._condition:
            self._pending.append(waiter)
            try:
                while True:
                    now = time.monotonic()
                    if model in self._disabled:
                        raise ModelUnavailableError(f"Model unavailable for this account: {model}")
                    if now >= deadline:
                        raise TimeoutError(f"Deadline exceeded in model queue: {scenario}")
                    eligible = [
                        item for item in self._pending
                        if item.model not in self._disabled
                        and self._cooldown.get(item.model, 0.0) <= now
                        and (
                            self._scenario_limit is None
                            or self._inflight[item.scenario] < self._scenario_limit
                        )
                    ]
                    if eligible and (
                        self._global_limit is None or self._inflight.total() < self._global_limit
                    ):
                        winner = min(
                            eligible,
                            key=lambda item: (not item.priority, item.scenario == self._last_scenario),
                        )
                        if winner is waiter:
                            self._inflight[scenario] += 1
                            self._last_scenario = scenario
                            break
                    wait = deadline - now
                    cooldown = self._cooldown.get(model, 0.0) - now
                    if cooldown > 0:
                        wait = min(wait, cooldown)
                    self._condition.wait(wait if math.isfinite(wait) else None)
            finally:
                self._pending.remove(waiter)
                self._condition.notify_all()
        try:
            yield now
        finally:
            with self._condition:
                self._inflight[scenario] -= 1
                if not self._inflight[scenario]:
                    del self._inflight[scenario]
                self._condition.notify_all()


class ModelUnavailableError(RuntimeError):
    """A provider has rejected the configured credential or model."""
