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


# Pricing in RMB per 1M tokens: (input_price, output_price) — official 5-model roster
MODEL_PRICING_RMB: dict[str, tuple[float, float]] = {
    "hy4-flash": (0.5, 2.0),
    "glm-5.3-flash": (0.8, 2.8),
    "deepseek-v4.1-flash": (2.0, 8.0),
    "hy4": (6.0, 18.0),
    "glm-5.3": (8.0, 28.0),
}

# Supported reasoning_effort values per model (README.md §10)
MODEL_REASONING_VALUES: dict[str, tuple[str, ...]] = {
    "deepseek-v4.1-flash": ("none", "low", "high", "max"),
    "glm-5.3-flash": ("low", "medium", "high", "max"),
    "glm-5.3": ("low", "medium", "high", "max"),
    "hy4": ("none", "low", "medium", "high", "max"),
    "hy4-flash": ("low", "medium", "high", "max"),
}

DEFAULT_MODEL_PREFERENCE: tuple[str, ...] = (
    "deepseek-v4.1-flash",
    "glm-5.3-flash",
    "hy4-flash",
    "hy4",
    "glm-5.3",
)

# Role-based model routing preferences: (preferred_models_tuple, desired_reasoning_effort)
ROLE_ROUTING: dict[str, tuple[tuple[str, ...], str]] = {
    "host_hunter": (
        ("glm-5.3-flash", "hy4-flash", "deepseek-v4.1-flash", "hy4", "glm-5.3"),
        "low",
    ),
    "net_hunter": (
        ("glm-5.3-flash", "hy4-flash", "deepseek-v4.1-flash", "hy4", "glm-5.3"),
        "low",
    ),
    "synthesizer": (
        ("glm-5.3-flash", "deepseek-v4.1-flash", "hy4-flash", "glm-5.3", "hy4"),
        "none",
    ),
    "critic": (
        ("deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash", "glm-5.3", "hy4"),
        "low",
    ),
    "core_hunter": (
        ("deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash", "glm-5.3", "hy4"),
        "low",
    ),
    "compact_judge": (
        ("glm-5.3-flash", "hy4-flash", "deepseek-v4.1-flash", "hy4", "glm-5.3"),
        "low",
    ),
    "compactor": (
        ("glm-5.3-flash", "hy4-flash", "deepseek-v4.1-flash", "glm-5.3", "hy4"),
        "low",
    ),
    "triage_scout": (
        ("deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash", "glm-5.3", "hy4"),
        "high",
    ),
    "chain_investigator": (
        ("deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash", "glm-5.3", "hy4"),
        "high",
    ),
    "chain_investigator_flagship": (
        ("glm-5.3", "deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash", "hy4"),
        "low",
    ),
    "precision_auditor": (
        ("glm-5.3", "deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash", "hy4"),
        "medium",
    ),
    "tactic_mapper": (
        ("glm-5.3", "deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash", "hy4"),
        "medium",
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

    def record(
        self,
        model: str,
        input_tokens: int,
        output_tokens: int,
        cached_tokens: int = 0,
        reasoning_tokens: int = 0,
    ) -> float:
        from submission_agent.budget_ledger import calculate_call_cost_rmb

        in_tok = max(0, int(input_tokens))
        out_tok = max(0, int(output_tokens))
        cost = calculate_call_cost_rmb(
            model,
            prompt_tokens=in_tok,
            completion_tokens=out_tok,
            cached_tokens=cached_tokens,
            reasoning_tokens=reasoning_tokens,
        )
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
        budget_ledger: Any = None,
        timeout_seconds: float = 180.0,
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
            max_cost_rmb=float(os.environ.get("AGENT_MAX_COST_RMB", "18.5"))
        )
        self.budget_ledger = budget_ledger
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
        scenario_id: str | None = None,
        deadline_monotonic: float | None = None,
    ) -> Any:
        """Call /chat/completions with role routing, atomic budget reserve/settle, cache billing & retry."""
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

        # Safety guardrail: only clamp 'high'/'max' when max_tokens < 6144 unless explicitly opted-in,
        # so small-output calls don't burn all tokens on reasoning while large-output calls can reason deeply.
        if (
            (desired_effort or "").lower() in ("high", "max")
            and max_tokens < 6144
            and os.environ.get("AGENT_ALLOW_HIGH_REASONING", "0") != "1"
        ):
            desired_effort = "low"

        effort = (
            None
            if target_model in self._disabled_reasoning_models
            else resolve_reasoning_effort(target_model, desired_effort)
        )

        # Conservative prompt token estimate for pre-call atomic reservation
        est_chars = len(json.dumps(messages, ensure_ascii=False, default=str)) + (
            len(json.dumps(tools, ensure_ascii=False, default=str)) if tools else 0
        )
        est_prompt_tokens = max(256, int(est_chars / 2.6))

        scen_key = scenario_id or "_global"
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
            if deadline_monotonic is not None:
                rem = deadline_monotonic - time.monotonic()
                if rem <= 0.5:
                    raise TimeoutError(f"Deadline exceeded before LLM call (scenario={scen_key})")
                kwargs["timeout"] = max(0.5, min(self.timeout_seconds, rem))

            res_id: str | None = None
            reserved_rmb: float = 0.0
            settled = False
            if self.budget_ledger is not None:
                res_id, reserved_rmb = self.budget_ledger.reserve(
                    scenario_id=scen_key,
                    model=kwargs["model"],
                    est_prompt_tokens=est_prompt_tokens,
                    max_tokens=kwargs["max_tokens"],
                )
                if res_id is None:
                    orig_model = target_model
                    orig_max = kwargs["max_tokens"]
                    orig_needed = reserved_rmb
                    downgraded_max = min(kwargs["max_tokens"], 2048)
                    candidates: list[str] = []
                    if downgraded_max < kwargs["max_tokens"]:
                        candidates.append(target_model)
                    for m in ("deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash"):
                        if (not self.available_models or m in self.available_models) and m not in candidates:
                            if not (m == target_model and downgraded_max == kwargs["max_tokens"]):
                                candidates.append(m)
                    chosen_fallback: str | None = None
                    for cand in candidates:
                        res_id, reserved_rmb = self.budget_ledger.reserve(
                            scenario_id=scen_key,
                            model=cand,
                            est_prompt_tokens=est_prompt_tokens,
                            max_tokens=downgraded_max,
                        )
                        if res_id is not None:
                            chosen_fallback = cand
                            break
                    if res_id is None or chosen_fallback is None:
                        raise BudgetExceededError(
                            f"BudgetLedger hard cap reached for scenario={scen_key} (needed ~{reserved_rmb:.4f} RMB)"
                        )
                    target_model = chosen_fallback
                    kwargs["model"] = chosen_fallback
                    kwargs["max_tokens"] = downgraded_max
                    effort = (
                        None
                        if target_model in self._disabled_reasoning_models
                        else resolve_reasoning_effort(target_model, "low")
                    )
                    if effort:
                        kwargs["extra_body"] = {"reasoning_effort": effort}
                    else:
                        kwargs.pop("extra_body", None)
                    print(
                        f"[llm-fallback] scen={scen_key} role={role or ''} orig={orig_model}/{orig_max} "
                        f"-> fallback={chosen_fallback}/{downgraded_max} effort={effort} needed={orig_needed:.4f}RMB",
                        file=sys.stderr,
                    )

            try:
                t_call = time.monotonic()
                response = client.chat.completions.create(**kwargs)
                lat = time.monotonic() - t_call
                usage = getattr(response, "usage", None)
                in_tok = int(getattr(usage, "prompt_tokens", 0) or 0) if usage is not None else 0
                out_tok = int(getattr(usage, "completion_tokens", 0) or 0) if usage is not None else 0
                pt_det = getattr(usage, "prompt_tokens_details", None) if usage is not None else None
                ct_det = getattr(usage, "completion_tokens_details", None) if usage is not None else None
                cached_tok = int(
                    (pt_det.get("cached_tokens") if isinstance(pt_det, dict) else getattr(pt_det, "cached_tokens", 0)) or 0
                ) if pt_det is not None else 0
                reason_tok = int(
                    (ct_det.get("reasoning_tokens") if isinstance(ct_det, dict) else getattr(ct_det, "reasoning_tokens", 0)) or 0
                ) if ct_det is not None else 0

                call_cost = 0.0
                if usage is not None:
                    call_cost = self.budget.record(
                        target_model,
                        in_tok,
                        out_tok,
                        cached_tokens=cached_tok,
                        reasoning_tokens=reason_tok,
                    )
                if self.budget_ledger is not None and res_id is not None:
                    call_cost = self.budget_ledger.settle(
                        res_id=res_id,
                        scenario_id=scen_key,
                        model=target_model,
                        role=role or "",
                        prompt_tokens=in_tok if usage is not None else None,
                        cached_tokens=cached_tok,
                        completion_tokens=out_tok if usage is not None else None,
                        reasoning_tokens=reason_tok,
                        pessimistic_fallback_rmb=reserved_rmb,
                        status="ok",
                    )
                    settled = True
                choices = getattr(response, "choices", None) or []
                c0 = choices[0] if choices else None
                fr = str(getattr(c0, "finish_reason", "") or "") if c0 is not None else ""
                c0_msg = getattr(c0, "message", None) if c0 is not None else None
                tc_count = len(getattr(c0_msg, "tool_calls", None) or []) if c0_msg is not None else 0
                cache_pct = (cached_tok * 100.0 / in_tok) if in_tok > 0 else 0.0
                reason_pct = (reason_tok * 100.0 / out_tok) if out_tok > 0 else 0.0
                rem_str = (
                    f"{self.budget_ledger.scenario_remaining_rmb(scen_key):.4f}RMB"
                    if self.budget_ledger is not None
                    else f"{self.budget.remaining_rmb():.4f}RMB"
                )
                print(
                    f"[llm] scen={scen_key} role={role or ''} model={target_model} effort={effort} "
                    f"max_tok={kwargs['max_tokens']} lat={lat:.1f}s fr={fr} tcs={tc_count} "
                    f"in={in_tok}(cached={cached_tok},{cache_pct:.0f}%) "
                    f"out={out_tok}(reason={reason_tok},{reason_pct:.0f}%) "
                    f"cost={call_cost:.4f}RMB rem={rem_str}",
                    file=sys.stderr,
                )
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
                    if deadline_monotonic is not None and (deadline_monotonic - time.monotonic()) <= (delay + 1.0):
                        raise
                    print(
                        f"[llm] transient error ({type(exc).__name__}), retrying in {delay:.1f}s...",
                        file=sys.stderr,
                    )
                    time.sleep(delay)
                    continue
                raise
            finally:
                if self.budget_ledger is not None and res_id is not None and not settled:
                    self.budget_ledger.settle(
                        res_id=res_id,
                        scenario_id=scen_key,
                        model=target_model,
                        role=role or "",
                        prompt_tokens=None,
                        completion_tokens=None,
                        pessimistic_fallback_rmb=reserved_rmb,
                        status="error",
                    )
        assert last_error is not None
        raise last_error
