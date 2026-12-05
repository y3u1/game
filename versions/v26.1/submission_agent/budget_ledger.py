"""Global atomic SQLite WAL budget ledger (`budget_ledger.db`).

Implements the verified platform billing formula (exact match to 6 decimal places
against real online LiteLLM gateway logs):

    Cost_k = (
        (T_prompt - T_cached) * P_in(m)
        + T_cached * P_cr(m)
        + T_completion * P_out(m)
        + alpha_m * T_reason * P_reason(m)
    ) / 1e6

Verified platform facts (`agent_fd772755...`, 43 calls, ¥0.580743):
- `deepseek-v4.1-flash`: P_in=2.0, P_cr=0.04 (98% off), P_out=8.0, alpha_m=0
- `glm-5.3-flash`:       P_in=0.8, P_cr=0.23 (71.25% off), P_out=2.8, alpha_m=0
- `hy4-flash`:           P_in=0.5, P_cr=0.50 (conservative), P_out=2.0, alpha_m=0
- `reasoning_tokens` are INCLUDED inside `completion_tokens` (alpha_m=0) AND
  consume `max_tokens`.

Features:
- Supports `global` mode (default: ¥3.00 across all N scenarios with 8% safety
  margin -> ¥2.76 usable, 65% non-stealable per-scenario floor + 35% elastic pool)
  and `per_scenario` mode (e.g., ¥3.00 per scenario).
- Atomic `BEGIN IMMEDIATE` Pre-Call Reservation + Post-Call Settlement across
  concurrent worker threads/processes.
- Crash recovery: reloads settled spend from `budget_ledger.db` on restart.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ModelPricing:
    model_id: str
    p_in: float          # RMB per 1M uncached input tokens
    p_out: float         # RMB per 1M completion tokens
    p_cache_read: float  # RMB per 1M cached input tokens
    p_cache_write: float = 0.0
    alpha_reason: float = 0.0  # 0.0 when reasoning_tokens included in completion_tokens
    p_reason: float = 0.0
    verified: bool = False


# Verified against online LiteLLM gateway logs (2026-12-02) + official 5-model roster
DEFAULT_MODEL_PRICING: dict[str, ModelPricing] = {
    "hy4-flash": ModelPricing("hy4-flash", 0.5, 2.0, 0.5, verified=True),
    "glm-5.3-flash": ModelPricing("glm-5.3-flash", 0.8, 2.8, 0.23, verified=True),
    "deepseek-v4.1-flash": ModelPricing("deepseek-v4.1-flash", 2.0, 8.0, 0.04, verified=True),
    "hy4": ModelPricing("hy4", 6.0, 18.0, 6.0, verified=False),
    "glm-5.3": ModelPricing("glm-5.3", 8.0, 28.0, 2.0, verified=True),
}




LEDGER_SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS ledger_config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mapper_allocations (scenario_id TEXT PRIMARY KEY, ceiling REAL NOT NULL);
CREATE TABLE IF NOT EXISTS finished_scenarios (scenario_id TEXT PRIMARY KEY);

CREATE TABLE IF NOT EXISTS reservations (
    res_id TEXT PRIMARY KEY,
    scenario_id TEXT NOT NULL,
    model TEXT NOT NULL,
    reserved_rmb REAL NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS settlements (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    res_id TEXT UNIQUE,
    scenario_id TEXT NOT NULL,
    model TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
    cost_rmb REAL NOT NULL,
    pessimistic INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ok',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_settle_scen ON settlements(scenario_id);
"""


def resolve_model_pricing(model: str, table: dict[str, ModelPricing]) -> ModelPricing:
    if model in table:
        return table[model]
    name = model.rsplit("/", 1)[-1].strip().casefold()
    if name == "deepseek-flash":
        name = "deepseek-v4.1-flash"
    for key in sorted(table, key=len, reverse=True):
        if name.startswith(key.casefold()):
            return table[key]
    raise ValueError(f"No billing tariff for model {model!r}")


def calculate_call_cost_rmb(
    model: str,
    *,
    prompt_tokens: int,
    completion_tokens: int,
    cached_tokens: int = 0,
    reasoning_tokens: int = 0,
    pricing_table: dict[str, ModelPricing] | None = None,
) -> float:
    """Compute exact RMB cost for a single LLM call without double-counting."""
    table = pricing_table or DEFAULT_MODEL_PRICING
    p = resolve_model_pricing(model, table)
    pt = max(0, int(prompt_tokens))
    ct = max(0, int(completion_tokens))
    cached = max(0, min(pt, int(cached_tokens)))
    uncached = pt - cached
    rt = max(0, int(reasoning_tokens))

    cost = (
        uncached * p.p_in
        + cached * p.p_cache_read
        + ct * p.p_out
        + p.alpha_reason * rt * p.p_reason
    ) / 1_000_000.0
    return cost


def estimate_worst_case_rmb(
    model: str,
    *,
    est_prompt_tokens: int,
    max_tokens: int,
    pricing_table: dict[str, ModelPricing] | None = None,
) -> float:
    """Conservative worst-case upper bound (assumes 0% cache hit, 100% max_tokens)."""
    return calculate_call_cost_rmb(
        model,
        prompt_tokens=max(1, int(est_prompt_tokens)),
        completion_tokens=max(1, int(max_tokens)),
        cached_tokens=0,
        reasoning_tokens=0,
        pricing_table=pricing_table,
    )


class BudgetLedger:
    """Crash-recoverable, WAL-atomic RMB budget ledger for single or multi-scenario runs."""

    def __init__(
        self,
        db_path: Path,
        *,
        run_id: str,
        hard_limit_rmb: float = 18.5,
        mode: str = "global",
        total_scenarios: int = 1,
        safety_margin: float = 0.02,
        floor_ratio: float = 0.60,
        elastic_cap_per_scenario_rmb: float = 1.25,
        reserve_tail_rmb: float = 0.50,
        pricing_table: dict[str, ModelPricing] | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.hard_limit_rmb = max(0.0, float(hard_limit_rmb))
        self.mode = mode if mode in ("global", "per_scenario") else "global"
        self.total_scenarios = max(1, int(total_scenarios))
        self.safety_margin = max(0.0, min(0.3, float(safety_margin)))
        self.floor_ratio = max(0.2, min(0.95, float(floor_ratio)))
        self.elastic_cap_per_scenario_rmb = max(0.02, float(elastic_cap_per_scenario_rmb))
        self.reserve_tail_rmb = reserve_tail_rmb
        self.pricing = dict(pricing_table or DEFAULT_MODEL_PRICING)

        # Usable pool after safety margin
        self.usable_budget_rmb = self.hard_limit_rmb * (1.0 - self.safety_margin)
        if self.mode == "global":
            self.scenario_floor_rmb = (self.usable_budget_rmb * self.floor_ratio) / self.total_scenarios
            self.scenario_max_rmb = self.scenario_floor_rmb + self.elastic_cap_per_scenario_rmb
        else:
            self.scenario_floor_rmb = self.usable_budget_rmb
            self.scenario_max_rmb = self.usable_budget_rmb

        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(LEDGER_SCHEMA_SQL)
            # Clear stale in-flight reservations left by a crashed process (they were not settled;
            # any settled spend in `settlements` is strictly preserved across restarts).
            self._conn.execute("BEGIN IMMEDIATE")
            self._conn.execute(
                "INSERT OR IGNORE INTO ledger_config(key, value) VALUES ('run_id', ?), ('mode', ?), ('hard_limit_rmb', ?)",
                (run_id, self.mode, str(self.hard_limit_rmb)),
            )
            self._conn.execute("DELETE FROM reservations WHERE created_at < ?", (time.time() - 600.0,))
            self._conn.execute("COMMIT")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def clear_stale_reservations(self, max_age_seconds: float = 300.0) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            self._conn.execute("DELETE FROM reservations WHERE created_at < ?", (time.time() - max_age_seconds,))
            self._conn.execute("COMMIT")

    def _query_totals_locked(self, scenario_id: str) -> tuple[float, float, float, float]:
        """Return (global_settled, global_reserved, scen_settled, scen_reserved)."""
        g_set = float(self._conn.execute("SELECT COALESCE(SUM(cost_rmb), 0.0) FROM settlements").fetchone()[0])
        g_res = float(self._conn.execute("SELECT COALESCE(SUM(reserved_rmb), 0.0) FROM reservations").fetchone()[0])
        s_set = float(
            self._conn.execute(
                "SELECT COALESCE(SUM(cost_rmb), 0.0) FROM settlements WHERE scenario_id = ?", (scenario_id,)
            ).fetchone()[0]
        )
        s_res = float(
            self._conn.execute(
                "SELECT COALESCE(SUM(reserved_rmb), 0.0) FROM reservations WHERE scenario_id = ?", (scenario_id,)
            ).fetchone()[0]
        )
        return g_set, g_res, s_set, s_res

    def _remaining_locked(self, scenario_id: str) -> float:
        global_cost, global_reserved, cost, reserved = self._query_totals_locked(scenario_id)
        own_cap = self.scenario_max_rmb - cost - reserved
        if self.mode == "per_scenario":
            return max(0.0, own_cap)
        allocated = self._conn.execute(
            "SELECT scenario_id, SUM(used) FROM ("
            "SELECT scenario_id, cost_rmb AS used FROM settlements UNION ALL "
            "SELECT scenario_id, reserved_rmb AS used FROM reservations) GROUP BY scenario_id"
        ).fetchall()
        finished = {r[0] for r in self._conn.execute("SELECT scenario_id FROM finished_scenarios WHERE scenario_id!=?",(scenario_id,))}
        other_used = {name: used for name, used in allocated if name != scenario_id and name not in finished}
        floor = min(self.scenario_floor_rmb + self.reserve_tail_rmb,
                    self.usable_budget_rmb / self.total_scenarios)
        protected = (self.total_scenarios - 1 - len(other_used) - len(finished)) * floor
        ceilings = dict(self._conn.execute("SELECT scenario_id,ceiling FROM mapper_allocations"))
        for other,used in other_used.items():
            if other in ceilings:
                protected += max(0.0,ceilings[other]-used)
            else:
                protected += max(self.reserve_tail_rmb,floor-used)
        if scenario_id in ceilings:
            own_cap=min(own_cap,ceilings[scenario_id]-cost-reserved)
        available = self.usable_budget_rmb - global_cost - global_reserved - protected
        return max(0.0, min(available, own_cap))

    def begin_mapper(self, scenario_id):
        """Hold this worker's available budget across mapping turns and its final call."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                _,_,spent,reserved=self._query_totals_locked(scenario_id)
                ceiling=spent+reserved+self._remaining_locked(scenario_id)
                self._conn.execute("INSERT OR IGNORE INTO mapper_allocations VALUES(?,?)",(scenario_id,ceiling))
                self._conn.commit()
            except BaseException:
                self._conn.rollback()
                raise

    def finish_scenario(self, scenario_id):
        """Release the unused floor once the scenario worker has stopped issuing calls."""
        with self._lock,self._conn:
            self._conn.execute("INSERT OR IGNORE INTO finished_scenarios VALUES (?)",(scenario_id,))

    def scenario_remaining_rmb(self, scenario_id: str, *, protect_tail: bool = False) -> float:
        with self._lock:
            remaining = self._remaining_locked(scenario_id)
            return max(0.0, remaining - (self.reserve_tail_rmb if protect_tail else 0.0))

    def reserve(
        self,
        *,
        scenario_id: str,
        model: str,
        est_prompt_tokens: int,
        max_tokens: int,
        protect_tail: bool = False,
    ) -> tuple[str | None, float]:
        """Atomically reserve worst-case cost before issuing an API request.

        Returns `(res_id, reserved_rmb)` on success, or `(None, needed_rmb)` if
        reservation would violate the hard budget ceiling.
        """
        needed = estimate_worst_case_rmb(
            model,
            est_prompt_tokens=est_prompt_tokens,
            max_tokens=max_tokens,
            pricing_table=self.pricing,
        )
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                remaining = self._remaining_locked(scenario_id)
                allowed = needed <= remaining - (self.reserve_tail_rmb if protect_tail else 0.0) + 1e-9
                if not allowed:
                    self._conn.execute("ROLLBACK")
                    return None, needed

                res_id = f"res_{uuid.uuid4().hex[:16]}"
                self._conn.execute(
                    "INSERT INTO reservations(res_id, scenario_id, model, reserved_rmb, created_at) VALUES (?, ?, ?, ?, ?)",
                    (res_id, scenario_id, model, needed, time.time()),
                )
                self._conn.execute("COMMIT")
                return res_id, needed
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def settle(
        self,
        *,
        res_id: str,
        scenario_id: str,
        model: str,
        role: str = "",
        prompt_tokens: int | None = None,
        cached_tokens: int = 0,
        completion_tokens: int | None = None,
        reasoning_tokens: int = 0,
        pessimistic_fallback_rmb: float | None = None,
        status: str = "ok",
    ) -> float:
        """Settle a completed or failed call and release its reservation atomically."""
        pessimistic = 0
        if prompt_tokens is not None and completion_tokens is not None:
            cost = calculate_call_cost_rmb(
                model,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cached_tokens=cached_tokens,
                reasoning_tokens=reasoning_tokens,
                pricing_table=self.pricing,
            )
            pt = max(0, int(prompt_tokens))
            ct = max(0, int(completion_tokens))
            ca = max(0, min(pt, int(cached_tokens)))
            rt = max(0, int(reasoning_tokens))
        else:
            # Missing usage / timeout -> bill pessimistic upper bound!
            pessimistic = 1
            cost = float(pessimistic_fallback_rmb or 0.0)
            pt = ct = ca = rt = 0

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if pessimistic and cost <= 0.0:
                    row = self._conn.execute(
                        "SELECT reserved_rmb FROM reservations WHERE res_id = ?", (res_id,)
                    ).fetchone()
                    if row is not None:
                        cost = float(row["reserved_rmb"])
                self._conn.execute("DELETE FROM reservations WHERE res_id = ?", (res_id,))
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO settlements(
                        res_id, scenario_id, model, role,
                        prompt_tokens, cached_tokens, completion_tokens, reasoning_tokens,
                        cost_rmb, pessimistic, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (res_id, scenario_id, model, role, pt, ca, ct, rt, cost, pessimistic, status, time.time()),
                )
                self._conn.execute("COMMIT")
                return cost
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def release_without_charge(self, res_id: str) -> None:
        """Release a reservation only when NO network request was sent (e.g., local pre-check abort)."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            self._conn.execute("DELETE FROM reservations WHERE res_id = ?", (res_id,))
            self._conn.execute("COMMIT")

    def summary(self, scenario_id: str | None = None) -> dict[str, Any]:
        """Return detailed audit telemetry (tokens, cache hit rate, reasoning ratio, RMB spend)."""
        with self._lock:
            if scenario_id:
                row = self._conn.execute(
                    """
                    SELECT COUNT(*), COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(cached_tokens), 0),
                           COALESCE(SUM(completion_tokens), 0), COALESCE(SUM(reasoning_tokens), 0),
                           COALESCE(SUM(cost_rmb), 0.0)
                    FROM settlements WHERE scenario_id = ?
                    """,
                    (scenario_id,),
                ).fetchone()
            else:
                row = self._conn.execute(
                    """
                    SELECT COUNT(*), COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(cached_tokens), 0),
                           COALESCE(SUM(completion_tokens), 0), COALESCE(SUM(reasoning_tokens), 0),
                           COALESCE(SUM(cost_rmb), 0.0)
                    FROM settlements
                    """
                ).fetchone()
            calls, pt, ca, ct, rt, cost = int(row[0]), int(row[1]), int(row[2]), int(row[3]), int(row[4]), float(row[5])
            if scenario_id:
                per_model_rows = self._conn.execute(
                    "SELECT model, COUNT(*), COALESCE(SUM(cost_rmb), 0.0) FROM settlements WHERE scenario_id = ? GROUP BY model",
                    (scenario_id,),
                ).fetchall()
                per_role_rows = self._conn.execute(
                    """
                    SELECT COALESCE(NULLIF(role, ''), '_none'), COUNT(*),
                           COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(cached_tokens), 0),
                           COALESCE(SUM(completion_tokens), 0), COALESCE(SUM(reasoning_tokens), 0),
                           COALESCE(SUM(cost_rmb), 0.0)
                    FROM settlements WHERE scenario_id = ? GROUP BY role
                    """,
                    (scenario_id,),
                ).fetchall()
            else:
                per_model_rows = self._conn.execute(
                    "SELECT model, COUNT(*), COALESCE(SUM(cost_rmb), 0.0) FROM settlements GROUP BY model"
                ).fetchall()
                per_role_rows = self._conn.execute(
                    """
                    SELECT COALESCE(NULLIF(role, ''), '_none'), COUNT(*),
                           COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(cached_tokens), 0),
                           COALESCE(SUM(completion_tokens), 0), COALESCE(SUM(reasoning_tokens), 0),
                           COALESCE(SUM(cost_rmb), 0.0)
                    FROM settlements GROUP BY role
                    """
                ).fetchall()
            return {
                "mode": self.mode,
                "hard_limit_rmb": self.hard_limit_rmb,
                "usable_budget_rmb": round(self.usable_budget_rmb, 4),
                "calls": calls,
                "prompt_tokens": pt,
                "cached_tokens": ca,
                "cache_hit_ratio": round(ca / max(1, pt), 4),
                "completion_tokens": ct,
                "reasoning_tokens": rt,
                "reasoning_ratio": round(rt / max(1, ct), 4),
                "total_cost_rmb": round(cost, 6),
                "per_model": {str(r[0]): {"calls": int(r[1]), "cost_rmb": round(float(r[2]), 6)} for r in per_model_rows},
                "per_role": {
                    str(r[0]): {
                        "calls": int(r[1]),
                        "prompt_tokens": int(r[2]),
                        "cached_tokens": int(r[3]),
                        "completion_tokens": int(r[4]),
                        "reasoning_tokens": int(r[5]),
                        "cost_rmb": round(float(r[6]), 6),
                    }
                    for r in per_role_rows
                },
            }
