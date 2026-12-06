"""OpenAI-compatible LLM client with thread-safe budget control and role-based routing.

Reads OPENAI_BASE_URL, OPENAI_API_KEY, and OPENAI_MODEL (JSON array string),
routes cheap flash models to Hunters/Compactor and stronger models to
Synthesizer/Critic, applies model-specific top-level ``reasoning_effort``,
retries transient errors, and tracks estimated RMB cost against the 5 RMB cap.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import random
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

from submission_agent.request_scheduler import ModelUnavailableError, RequestScheduler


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
        "low",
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


def _retry_after(exc: Exception, default: float) -> float:
    headers = getattr(getattr(exc, "response", None), "headers", None) or {}
    value = headers.get("Retry-After") or headers.get("retry-after")
    if not value:
        return default
    try:
        seconds = float(value)
        return max(0.0, seconds) if math.isfinite(seconds) else default
    except ValueError:
        try:
            date = parsedate_to_datetime(value)
            if date.tzinfo is None:
                date = date.replace(tzinfo=timezone.utc)
            return max(0.0, (date - datetime.now(timezone.utc)).total_seconds())
        except (ValueError, TypeError):
            return default


class _SendFailed(Exception):
    def __init__(self, error: Exception, model: str, reasoning_requested: bool) -> None:
        super().__init__(str(error))
        self.error = error
        self.model = model
        self.reasoning_requested = reasoning_requested


def _token_detail(details: Any, key: str) -> int:
    if isinstance(details, dict):
        return int(details.get(key, 0) or 0)
    return int(getattr(details, key, 0) or 0)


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
        max_retries: int = 2,
        trace_path: Path | None = None,
        run_id: str = "default",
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
        self.max_retries = max(0, min(max_retries, 2))
        self.scheduler = RequestScheduler(
            max_inflight=int(os.environ.get("AGENT_MODEL_INFLIGHT", "0")),
            per_scenario=int(os.environ.get("AGENT_SCENE_MODEL_INFLIGHT", "0")),
        )
        self.trace_path = trace_path
        self.run_id = run_id
        self._trace_lock = threading.Lock()
        self._credential_rejected = threading.Event()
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

    def _trace(self, event: dict[str, Any]) -> None:
        if self.trace_path is None:
            return
        try:
            with self._trace_lock, self.trace_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps({"run_id": self.run_id, **event}, ensure_ascii=False) + "\n")
        except OSError as exc:
            print(f"[llm-trace] {type(exc).__name__}: {exc}", file=sys.stderr)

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
        evidence_revision: int | None = None,
        skill_id: str | None = None,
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
        logical_id = uuid.uuid4().hex
        deadline = deadline_monotonic if deadline_monotonic is not None else float("inf")
        priority = role in {"tactic_mapper", "technique_worker", "independent_critic"}
        schema_hash = hashlib.sha256(json.dumps(tools, sort_keys=True).encode()).hexdigest()
        prefix = [message for message in messages[:1] if message.get("role") == "system"]
        prefix_hash = hashlib.sha256(
            json.dumps(prefix, sort_keys=True, ensure_ascii=False).encode()
        ).hexdigest()
        options = [(target_model, max_tokens)]
        reduced_tokens = min(max_tokens, 2048)
        for fallback in (target_model, "deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash"):
            candidate = (fallback, reduced_tokens)
            if candidate not in options and fallback in self.available_models:
                options.append(candidate)

        for attempt in range(self.max_retries + 1):
            try:
                for candidate_model, candidate_tokens in options:
                    queued = time.monotonic()
                    event = {
                        "scenario_id": scen_key,
                        "role": role,
                        "logical_request_id": logical_id,
                        "attempt": attempt + 1,
                        "model": candidate_model,
                        "queued_monotonic": queued,
                        "tool_schema_sha256": schema_hash,
                        "system_prefix_sha256": prefix_hash,
                        "estimated_prompt_tokens": est_prompt_tokens,
                        "max_tokens": candidate_tokens,
                        "revision": evidence_revision,
                        "skill": skill_id,
                    }
                    try:
                        with self.scheduler.slot(
                            scen_key, candidate_model, deadline, priority=priority
                        ) as admitted:
                            event["admitted_monotonic"] = admitted
                            if self._credential_rejected.is_set():
                                raise PermissionError("Model account credential has been rejected")
                            chosen_effort = effort if candidate_model == target_model else (
                                resolve_reasoning_effort(candidate_model, "low")
                            )
                            if candidate_model in self._disabled_reasoning_models:
                                chosen_effort = None
                            request = {
                                "model": candidate_model,
                                "messages": messages,
                                "max_tokens": candidate_tokens,
                                "temperature": temperature,
                            }
                            if tools:
                                request.update(tools=tools, tool_choice="auto")
                            if chosen_effort:
                                request["extra_body"] = {"reasoning_effort": chosen_effort}
                            response = self._send_attempt(request, event, deadline, attempt)
                            return response
                    except BudgetExceededError:
                        event["status"] = "budget_rejected"
                    except ModelUnavailableError:
                        event["status"] = "model_unavailable"
                    finally:
                        event.setdefault("status", "not_sent")
                        event["finished_monotonic"] = time.monotonic()
                        self._trace(event)
                if event["status"] == "model_unavailable":
                    raise ModelUnavailableError(f"No permitted model available for {scen_key}")
                raise BudgetExceededError(f"BudgetLedger hard cap reached for scenario={scen_key}")
            except _SendFailed as failure:
                exc = failure.error
                status = getattr(exc, "status_code", None)
                reason = str(exc).lower()
                if "reasoning_effort" in reason and failure.reasoning_requested and (
                    status == 400 or "unsupported" in reason or "invalid" in reason
                ):
                    self._disabled_reasoning_models.add(failure.model)
                    retryable = True
                    delay = 0.0
                else:
                    retryable = status in {408, 429, 500, 502, 503, 504} or (
                        status is None and any(
                            word in type(exc).__name__.lower() for word in ("timeout", "connection")
                        )
                    )
                    if status == 403:
                        options = [option for option in options if option[0] != failure.model]
                        if not options:
                            raise exc
                        retryable = True
                    delay = 0.0 if status in {403, 429} else min(15.0, 2.0 ** attempt) + random.uniform(0, 0.25)
                if not retryable or attempt == self.max_retries or time.monotonic() + delay >= deadline:
                    raise exc
                if delay:
                    time.sleep(delay)
        raise AssertionError("Request attempts exhausted")

    def _send_attempt(
        self, request: dict[str, Any], event: dict[str, Any], deadline: float, attempt: int
    ) -> Any:
        """Reserve on admission, then account for the attempt before another send."""
        remaining = deadline - time.monotonic()
        if remaining <= 0.5:
            raise TimeoutError("Deadline exceeded before sending model request")
        model = request["model"]
        scene = event["scenario_id"]
        role = event["role"] or ""
        client = self._get_client()
        if self.budget.exhausted():
            raise BudgetExceededError(f"LLM budget exhausted for scenario={scene}")

        reservation = None
        reserved = 0.0
        if self.budget_ledger is not None:
            reservation, reserved = self.budget_ledger.reserve(
                scenario_id=scene,
                model=model,
                est_prompt_tokens=event["estimated_prompt_tokens"],
                max_tokens=request["max_tokens"],
            )
            if reservation is None:
                raise BudgetExceededError(f"Cannot reserve ~{reserved:.4f} RMB for {scene}")
        event["reserved_rmb"] = reserved
        remaining = deadline - time.monotonic()
        if remaining <= 0.5 or self._credential_rejected.is_set():
            if reservation is not None:
                self.budget_ledger.release_without_charge(reservation)
            if self._credential_rejected.is_set():
                raise PermissionError("Model account credential has been rejected")
            raise TimeoutError("Deadline exceeded after reserving model budget")

        event["sent_monotonic"] = time.monotonic()
        try:
            response = client.chat.completions.create(
                **request, timeout=min(self.timeout_seconds, remaining)
            )
        except Exception as exc:
            status = getattr(exc, "status_code", None)
            if status == 429:
                default = min(15.0, 2.0 ** attempt)
                self.scheduler.cool_down(model, _retry_after(exc, default) + random.uniform(0, 0.25))
            elif status == 401:
                self._credential_rejected.set()
                for available_model in {model, *self.available_models}:
                    self.scheduler.disable(available_model)
            elif status == 403:
                self.scheduler.disable(model)
            rejected = status in {400, 401, 403, 404, 422, 429}
            event.update(
                status="provider_rejected" if rejected else "sent_result_unknown",
                http_status=status,
                error_type=type(exc).__name__,
            )
            if reservation is not None:
                event["cost_rmb"] = self.budget_ledger.settle(
                    res_id=reservation, scenario_id=scene, model=model, role=role,
                    prompt_tokens=0 if rejected else None,
                    completion_tokens=0 if rejected else None,
                    pessimistic_fallback_rmb=reserved, status=event["status"],
                )
            raise _SendFailed(exc, model, "extra_body" in request) from exc

        event["received_monotonic"] = time.monotonic()
        event["provider_response_id"] = getattr(response, "id", None)
        usage = getattr(response, "usage", None)
        prompt = int(getattr(usage, "prompt_tokens", 0) or 0)
        completion = int(getattr(usage, "completion_tokens", 0) or 0)
        prompt_details = getattr(usage, "prompt_tokens_details", None)
        completion_details = getattr(usage, "completion_tokens_details", None)
        cached = _token_detail(prompt_details, "cached_tokens")
        reasoning = _token_detail(completion_details, "reasoning_tokens")

        cost = 0.0
        if usage is not None:
            cost = self.budget.record(model, prompt, completion, cached_tokens=cached, reasoning_tokens=reasoning)
        if reservation is not None:
            cost = self.budget_ledger.settle(
                res_id=reservation, scenario_id=scene, model=model, role=role,
                prompt_tokens=prompt if usage is not None else None,
                completion_tokens=completion if usage is not None else None,
                cached_tokens=cached, reasoning_tokens=reasoning,
                pessimistic_fallback_rmb=reserved, status="ok",
            )
        event.update(
            status="completed", prompt_tokens=prompt, cached_tokens=cached,
            completion_tokens=completion, reasoning_tokens=reasoning, cost_rmb=cost,
        )
        print(
            f"[llm] scen={scene} role={role} model={model} "
            f"lat={event['received_monotonic'] - event['sent_monotonic']:.1f}s "
            f"in={prompt}(cached={cached}) out={completion}(reason={reasoning}) cost={cost:.4f}RMB",
            file=sys.stderr,
        )
        return response
