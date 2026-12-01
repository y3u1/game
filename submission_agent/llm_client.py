"""OpenAI-compatible LLM client for the competition runtime.

Reads OPENAI_BASE_URL, OPENAI_API_KEY, and OPENAI_MODEL (JSON array string),
applies model-specific ``reasoning_effort`` top-level parameters, retries
transient errors, and tracks estimated RMB cost against the 5 RMB run budget.
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Any


# Pricing in RMB per 1M tokens: (input_price, output_price)
MODEL_PRICING_RMB: dict[str, tuple[float, float]] = {
    "hy4-flash": (0.5, 2.0),
    "glm-5.3-flash": (0.8, 2.8),
    "deepseek-v4.1-flash": (2.0, 8.0),
    "hy4": (6.0, 18.0),
    "glm-5.3": (8.0, 28.0),
    "deepseek-v4-pro": (9.0, 27.0),
}

# Supported reasoning_effort values per model (README.md §10)
MODEL_REASONING_VALUES: dict[str, tuple[str, ...]] = {
    "deepseek-v4.1-flash": ("none", "low", "high", "max"),
    "glm-5.3-flash": ("low", "medium", "high", "max"),
    "glm-5.3": ("low", "medium", "high", "max"),
    "hy4": ("none", "low", "medium", "high", "max"),
    "hy4-flash": ("low", "medium", "high", "max"),
    "deepseek-v4-pro": ("low", "high", "max"),
}

# Default preference order balancing quality and the 5 RMB / 21-scenario budget
DEFAULT_MODEL_PREFERENCE: tuple[str, ...] = (
    "deepseek-v4.1-flash",
    "glm-5.3-flash",
    "hy4-flash",
    "hy4",
    "glm-5.3",
    "deepseek-v4-pro",
)


def parse_openai_models(raw: str | None) -> list[str]:
    """Parse OPENAI_MODEL env var (JSON array string or single string)."""
    text = (raw or "").strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return [text]
    if isinstance(parsed, list):
        return [str(m).strip() for m in parsed if str(m).strip()]
    if isinstance(parsed, str) and parsed.strip():
        return [parsed.strip()]
    return []


def select_model(available_models: list[str], preferred: str | None = None) -> str:
    """Pick an exact model name from the platform-provided allowlist."""
    if not available_models:
        return preferred or ""
    if preferred and preferred in available_models:
        return preferred
    for candidate in DEFAULT_MODEL_PREFERENCE:
        if candidate in available_models:
            return candidate
    return available_models[0]


def resolve_reasoning_effort(model: str, desired: str | None = "low") -> str | None:
    """Return a valid reasoning_effort value for ``model`` or None."""
    if not desired:
        return None
    desired = desired.strip().lower()
    supported = MODEL_REASONING_VALUES.get(model)
    if supported is None:
        return desired
    if desired in supported:
        return desired
    # Safe fallback: never send 'none' to glm-5.3* or 'medium' to deepseek-v4.1-flash
    for fallback in ("low", "medium", "high", "none"):
        if fallback in supported:
            return fallback
    return supported[0]


@dataclass
class BudgetTracker:
    """Tracks token consumption and estimated RMB spend across scenarios."""

    max_cost_rmb: float = 4.8
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_cost_rmb: float = 0.0
    call_count: int = 0
    per_model_calls: dict[str, int] = field(default_factory=dict)

    def record(self, model: str, input_tokens: int, output_tokens: int) -> float:
        self.total_input_tokens += max(0, input_tokens)
        self.total_output_tokens += max(0, output_tokens)
        self.call_count += 1
        self.per_model_calls[model] = self.per_model_calls.get(model, 0) + 1
        in_price, out_price = MODEL_PRICING_RMB.get(model, (2.0, 8.0))
        cost = (input_tokens * in_price + output_tokens * out_price) / 1_000_000.0
        self.total_cost_rmb += cost
        return cost

    def remaining_rmb(self) -> float:
        return max(0.0, self.max_cost_rmb - self.total_cost_rmb)

    def exhausted(self) -> bool:
        return self.total_cost_rmb >= self.max_cost_rmb


class BudgetExceededError(RuntimeError):
    """Raised when estimated LLM spend reaches the configured safety ceiling."""


class CompetitionLLMClient:
    """Thin wrapper over the OpenAI Python SDK for competition endpoints."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        available_models: list[str] | None = None,
        model: str | None = None,
        reasoning_effort: str | None = None,
        budget: BudgetTracker | None = None,
        timeout_seconds: float = 120.0,
        max_retries: int = 3,
    ) -> None:
        self.base_url = (base_url if base_url is not None else os.environ.get("OPENAI_BASE_URL", "")).strip()
        self.api_key = (api_key if api_key is not None else os.environ.get("OPENAI_API_KEY", "")).strip()
        self.available_models = (
            available_models
            if available_models is not None
            else parse_openai_models(os.environ.get("OPENAI_MODEL", "[]"))
        )
        env_preferred = os.environ.get("AGENT_MODEL", "").strip() or None
        self.model = select_model(self.available_models, preferred=model or env_preferred)
        env_effort = os.environ.get("AGENT_REASONING_EFFORT", "low").strip()
        self.reasoning_effort = resolve_reasoning_effort(
            self.model,
            reasoning_effort if reasoning_effort is not None else env_effort,
        )
        self.budget = budget or BudgetTracker(
            max_cost_rmb=float(os.environ.get("AGENT_MAX_COST_RMB", "4.8"))
        )
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self._client: Any = None
        self._disable_reasoning_effort: bool = False

    @property
    def is_configured(self) -> bool:
        return bool(self.base_url and self.api_key and self.model)

    def _get_client(self) -> Any:
        if self._client is None:
            from openai import OpenAI

            self._client = OpenAI(
                base_url=self.base_url,
                api_key=self.api_key,
                timeout=self.timeout_seconds,
                max_retries=0,
            )
        return self._client

    def chat_completion(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int = 4096,
        temperature: float = 0.0,
        model: str | None = None,
        reasoning_effort: str | None = None,
    ) -> Any:
        """Call /chat/completions with retry, reasoning_effort, and cost tracking."""
        if self.budget.exhausted():
            raise BudgetExceededError(
                f"LLM budget exhausted ({self.budget.total_cost_rmb:.4f} / {self.budget.max_cost_rmb:.2f} RMB)"
            )
        if not self.is_configured:
            raise RuntimeError(
                "LLM client is not configured (missing OPENAI_BASE_URL, OPENAI_API_KEY, or OPENAI_MODEL)."
            )

        target_model = model or self.model
        effort = (
            None
            if self._disable_reasoning_effort
            else resolve_reasoning_effort(
                target_model,
                reasoning_effort if reasoning_effort is not None else self.reasoning_effort,
            )
        )

        kwargs: dict[str, Any] = {
            "model": target_model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"
        if effort:
            kwargs["extra_body"] = {"reasoning_effort": effort}

        client = self._get_client()
        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                response = client.chat.completions.create(**kwargs)
                usage = getattr(response, "usage", None)
                if usage is not None:
                    in_tok = int(getattr(usage, "prompt_tokens", 0) or 0)
                    out_tok = int(getattr(usage, "completion_tokens", 0) or 0)
                    self.budget.record(target_model, in_tok, out_tok)
                return response
            except Exception as exc:
                last_error = exc
                msg = str(exc).lower()
                # If gateway rejects reasoning_effort (e.g. 400 on pending models), drop it and retry once.
                if (
                    "reasoning_effort" in msg
                    and ("400" in msg or "invalid" in msg or "unsupported" in msg)
                    and "extra_body" in kwargs
                ):
                    print(
                        f"[llm] model={target_model} rejected reasoning_effort={effort!r}; retrying without it",
                        file=sys.stderr,
                    )
                    kwargs.pop("extra_body", None)
                    self._disable_reasoning_effort = True
                    continue

                # Do not retry context-length errors here; let reactive_compact handle them.
                if any(
                    marker in msg
                    for marker in (
                        "prompt_too_long",
                        "prompt is too long",
                        "too many tokens",
                        "context_length_exceeded",
                        "maximum context length",
                    )
                ):
                    raise

                # Retry transient rate-limit / server / timeout errors.
                retryable = any(
                    marker in msg
                    for marker in ("429", "rate limit", "timeout", "502", "503", "504", "500", "connection")
                )
                if retryable and attempt < self.max_retries:
                    delay = min(15.0, 2.0 ** attempt)
                    print(
                        f"[llm] transient error ({type(exc).__name__}), retrying in {delay:.1f}s...",
                        file=sys.stderr,
                    )
                    time.sleep(delay)
                    continue
                raise
        assert last_error is not None
        raise last_error
