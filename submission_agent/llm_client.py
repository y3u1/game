"""OpenAI-compatible LLM client with thread-safe budget control and role-based routing.

Reads OPENAI_BASE_URL, OPENAI_API_KEY, and OPENAI_MODEL (JSON array string),
routes cheap flash models to Hunters/Compactor and stronger models to
Synthesizer/Critic, applies model-specific top-level ``reasoning_effort``,
retries transient errors, and tracks estimated RMB cost against the 5 RMB cap.
"""

from __future__ import annotations

import json
import os
import sys
import threading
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

DEFAULT_MODEL_PREFERENCE: tuple[str, ...] = (
    "deepseek-v4.1-flash",
    "glm-5.3-flash",
    "hy4-flash",
    "hy4",
    "glm-5.3",
    "deepseek-v4-pro",
)

# Role-based model routing preferences: (preferred_models_tuple, desired_reasoning_effort)
ROLE_ROUTING: dict[str, tuple[tuple[str, ...], str]] = {
    "host_hunter": (
        ("glm-5.3-flash", "hy4-flash", "deepseek-v4.1-flash", "hy4", "glm-5.3", "deepseek-v4-pro"),
        "low",
    ),
    "net_hunter": (
        ("glm-5.3-flash", "hy4-flash", "deepseek-v4.1-flash", "hy4", "glm-5.3", "deepseek-v4-pro"),
        "low",
    ),
    "synthesizer": (
        ("deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash", "hy4", "glm-5.3", "deepseek-v4-pro"),
        "low",
    ),
    "critic": (
        ("deepseek-v4.1-flash", "glm-5.3-flash", "hy4", "deepseek-v4-pro", "hy4-flash", "glm-5.3"),
        "high",
    ),
    "compact_judge": (
        ("glm-5.3-flash", "hy4-flash", "deepseek-v4.1-flash", "hy4", "glm-5.3", "deepseek-v4-pro"),
        "low",
    ),
    "compactor": (
        ("hy4-flash", "glm-5.3-flash", "deepseek-v4.1-flash", "hy4", "glm-5.3", "deepseek-v4-pro"),
        "low",
    ),
}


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


def select_model(
    available_models: list[str],
    preferred: str | None = None,
    preference_order: tuple[str, ...] = DEFAULT_MODEL_PREFERENCE,
) -> str:
    """Pick an exact model name from the platform-provided allowlist."""
    if not available_models:
        return preferred or ""
    if preferred and preferred in available_models:
        return preferred
    for candidate in preference_order:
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
    """Thread-safe tracker of token consumption and estimated RMB spend."""

    max_cost_rmb: float = 4.6
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_cost_rmb: float = 0.0
    call_count: int = 0
    per_model_calls: dict[str, int] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def record(self, model: str, input_tokens: int, output_tokens: int) -> float:
        in_tok = max(0, int(input_tokens))
        out_tok = max(0, int(output_tokens))
        in_price, out_price = MODEL_PRICING_RMB.get(model, (2.0, 8.0))
        cost = (in_tok * in_price + out_tok * out_price) / 1_000_000.0
        with self._lock:
            self.total_input_tokens += in_tok
            self.total_output_tokens += out_tok
            self.call_count += 1
            self.per_model_calls[model] = self.per_model_calls.get(model, 0) + 1
            self.total_cost_rmb += cost
        return cost

    def remaining_rmb(self) -> float:
        with self._lock:
            return max(0.0, self.max_cost_rmb - self.total_cost_rmb)

    def exhausted(self) -> bool:
        with self._lock:
            return self.total_cost_rmb >= self.max_cost_rmb

    def per_scenario_remaining(self, remaining_scenarios: int) -> float:
        return self.remaining_rmb() / max(1, remaining_scenarios)

    def degradation_tier(self, remaining_scenarios: int) -> str:
        """3-tier graceful degradation based on remaining budget per scenario."""
        rem = self.per_scenario_remaining(remaining_scenarios)
        if rem < 0.02 or self.exhausted():
            return "fallback"
        if rem < 0.08:
            return "compact"
        return "full"


class BudgetExceededError(RuntimeError):
    """Raised when estimated LLM spend reaches the configured safety ceiling."""


class CompetitionLLMClient:
    """Thread-safe OpenAI SDK wrapper with role-based model routing & budget tracking."""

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
        self.env_override_model = (model or os.environ.get("AGENT_MODEL", "")).strip() or None
        self.model = select_model(self.available_models, preferred=self.env_override_model)
        env_effort = os.environ.get("AGENT_REASONING_EFFORT", "low").strip()
        self.reasoning_effort = resolve_reasoning_effort(
            self.model,
            reasoning_effort if reasoning_effort is not None else env_effort,
        )
        self.budget = budget or BudgetTracker(
            max_cost_rmb=float(os.environ.get("AGENT_MAX_COST_RMB", "4.6"))
        )
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self._client: Any = None
        self._client_lock = threading.Lock()
        self._disabled_reasoning_models: set[str] = set()

    @property
    def is_configured(self) -> bool:
        return bool(self.base_url and self.api_key and self.model)

    def resolve_for_role(self, role: str) -> tuple[str, str | None]:
        """Return (model_name, valid_reasoning_effort) for an agent role."""
        pref_order, desired_effort = ROLE_ROUTING.get(role, (DEFAULT_MODEL_PREFERENCE, "low"))
        chosen_model = select_model(
            self.available_models,
            preferred=self.env_override_model,
            preference_order=pref_order,
        )
        # Allow optional pro critic only when explicitly enabled & budget is comfortable
        if (
            role == "critic"
            and os.environ.get("AGENT_USE_PRO_CRITIC", "0") == "1"
            and "deepseek-v4-pro" in self.available_models
            and self.budget.remaining_rmb() > 1.5
        ):
            chosen_model = "deepseek-v4-pro"
            desired_effort = "low"
        effort = resolve_reasoning_effort(chosen_model, desired_effort)
        return chosen_model, effort

    def _get_client(self) -> Any:
        with self._client_lock:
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
        role: str | None = None,
    ) -> Any:
        """Call /chat/completions with role routing, retry, reasoning_effort, and cost tracking."""
        if self.budget.exhausted():
            raise BudgetExceededError(
                f"LLM budget exhausted ({self.budget.total_cost_rmb:.4f} / {self.budget.max_cost_rmb:.2f} RMB)"
            )
        if not self.is_configured:
            raise RuntimeError(
                "LLM client is not configured (missing OPENAI_BASE_URL, OPENAI_API_KEY, or OPENAI_MODEL)."
            )

        if role and model is None:
            role_model, role_effort = self.resolve_for_role(role)
            target_model = role_model
            desired_effort = reasoning_effort if reasoning_effort is not None else role_effort
        else:
            target_model = model or self.model
            desired_effort = reasoning_effort if reasoning_effort is not None else self.reasoning_effort

        effort = (
            None
            if target_model in self._disabled_reasoning_models
            else resolve_reasoning_effort(target_model, desired_effort)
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
                    self._disabled_reasoning_models.add(target_model)
                    continue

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
