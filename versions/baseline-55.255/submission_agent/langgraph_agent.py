"""Single-Core LangGraph Threat-Hunting Agent with Append-Only Cache, On-Demand Skills,
Three Pure-Local Tool Suites, Incremental Patching, and Programmatic Submission.

Graph topology (exact implementation of Final Design Doc v2.0):
    START
      -> stage0_profile_and_tools
      -> [budget_gate]
            ├── offline / low-budget -> build_and_validate_prediction
            └── ok -> cache_preserving_context
                        -> core_hunter_node
                              ├── truncated / parse error -> truncation_recover -> [loop_gate]
                              ├── tool_calls              -> tool_exec_and_cache -> [loop_gate]
                              └── no tool_calls / finish  -> [critic_on_demand_gate]
      [loop_gate]
            ├── continue -> cache_preserving_context
            └── stop     -> [critic_on_demand_gate]
      [critic_on_demand_gate]
            ├── dispute triggered & budget ok -> independent_critic_node -> apply_critic_patch -> build_and_validate_prediction
            └── skip                          -> build_and_validate_prediction
      build_and_validate_prediction -> atomic_submit_node -> END
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import Future, ThreadPoolExecutor, wait
from functools import wraps
from pathlib import Path
from threading import BoundedSemaphore
from typing import Any, TypedDict

from submission_agent.budget_ledger import BudgetLedger
from submission_agent.context_builder import (
    build_chain_investigator_initial_message,
    build_chain_investigator_system_prompt,
    build_independent_critic_messages,
    build_initial_user_message,
    build_precision_auditor_messages,
    build_static_system_prompt,
    build_tactic_mapper_messages,
    build_triage_scout_messages,
    estimate_messages_tokens,
    maybe_reset_epoch,
    validate_tool_message_pairing,
)
from submission_agent.detectors import scan_linux_logs, scan_web_logs, scan_zeek_logs
from submission_agent.evidence_store import EvidenceStore, make_op_id
from submission_agent.selected_log_mapper import map_selected, persist_receipt
from submission_agent.incremental_predictor import (
    atomic_submit_prediction,
    build_and_validate_prediction,
    validate_prediction_contract,
)
from submission_agent.investigation import (
    merge_proposals, parse_proposals, proposal_messages, read_task_rows, validate_tasks,
)
from submission_agent.judgment_helpers import (
    audit_ta_evidence_consistency,
    compute_chain_gap_hints,
    compute_evidence_risk_diagnostics,
    has_unexplained_stage0_leads,
)
from submission_agent.llm_client import BudgetExceededError, CompetitionLLMClient
from submission_agent.local_tools import (
    LocalToolExecutor,
    ProvenanceGraph,
    build_soc_hunting_dossier,
    get_adjudicator_tool_schemas,
    get_chain_investigator_tool_schemas,
    get_fixed_tool_schemas,
    get_tactic_mapper_tool_schemas,
    get_triage_scout_tool_schemas,
    run_peer_group_outliers,
    run_rita_zeek_hunting,
    scan_hijack_and_lolbas,
    scan_windows_security_high_signal,
)
from submission_agent.log_store import ScenarioLogStore
from submission_agent.skills import load_skill_delta
from submission_agent.unified_engine import UnifiedScanResult
from submission_agent.zircolite_tool import ZircoliteRunner


class HuntState(TypedDict, total=False):
    """Lightweight LangGraph runtime state (NEVER stores raw logs or full tool JSON)."""

    run_id: str
    scenario_id: str
    thread_id: str
    epoch: int
    turn_idx: int
    max_turns: int
    active_skill: str
    covered_surfaces: dict[str, bool]
    latest_rev_id: int
    truncation_retries: int
    consecutive_sql_turns: int
    finish_requested: bool
    done_reason: str
    # Append-only compact messages for current epoch
    messages: list[dict[str, Any]]
    # Pending assistant response / tool calls from last LLM call
    last_finish_reason: str
    pending_tool_calls: list[dict[str, Any]]
    triage_brief: dict[str, Any]
    investigation_tasks: list[dict[str, Any]]
    investigation_proposals: list[dict[str, Any]]
    context_limit_recovered: bool
    skip_investigation: bool
    gap_hint_injected: bool
    critic_triggered: bool
    critic_reason: str
    pending_critic_ops: list[dict[str, Any]]
    tactic_triggered: bool
    pending_tactic_ops: list[dict[str, Any]]
    # Final output metadata
    prediction: dict[str, Any]
    technique_links: list[dict[str, Any]]
    validation_report: dict[str, Any]
    submission_receipt: dict[str, Any]


def _extract_choice_info(response: Any) -> tuple[str, str, list[dict[str, Any]]]:
    """Safely parse `(finish_reason, content, serialized_tool_calls)` from OpenAI response."""
    choices = getattr(response, "choices", None) or []
    if not choices:
        return "empty", "", []
    c0 = choices[0]
    fr = str(getattr(c0, "finish_reason", "") or "")
    msg = getattr(c0, "message", None)
    if msg is None:
        return fr, "", []
    content = str(getattr(msg, "content", "") or "")
    raw_tcs = getattr(msg, "tool_calls", None) or []
    tcs: list[dict[str, Any]] = []
    for tc in raw_tcs:
        tc_id = str(getattr(tc, "id", "") or f"call_{len(tcs)}")
        fn = getattr(tc, "function", None)
        name = str(getattr(fn, "name", "") or "") if fn is not None else ""
        arg_str = str(getattr(fn, "arguments", "") or "{}") if fn is not None else "{}"
        tcs.append({"id": tc_id, "type": "function", "function": {"name": name, "arguments": arg_str}})
    return fr, content, tcs


def _fmt_tool_calls(tcs: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for tc in (tcs or [])[:6]:
        fn = tc.get("function") or {}
        name = str(fn.get("name") or "")
        args = str(fn.get("arguments") or "").replace("\n", " ").strip()
        if len(args) > 90:
            args = args[:87] + "..."
        out.append(f"{name}({args})")
    return out


def _fmt_patch_ops(ops: list[Any]) -> list[str]:
    out: list[str] = []
    for op in (ops or [])[:8]:
        if not isinstance(op, dict):
            continue
        kind = str(op.get("op") or "")
        if kind in ("confirm_ev", "retract_ev"):
            evs = op.get("ev_ids") or []
            out.append(f"{kind}:{len(evs)}={evs[:5]}")
        elif kind in ("set_ta", "remove_ta"):
            ta = op.get("ta") or op.get("ta_id") or ""
            refs = op.get("top_ev_ids") or op.get("ev_ids") or []
            out.append(f"{kind}:{ta}={refs[:3]}")
        elif kind == "add_step":
            out.append(f"add_step:{op.get('step_id') or op.get('step') or ''}")
        else:
            out.append(kind)
    return out


def _log_tool_exec(
    *,
    scen: str,
    actor: str,
    turn: int | str,
    name: str,
    args: dict[str, Any],
    effects: dict[str, Any],
) -> None:
    args_s = json.dumps(args, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(args_s) > 140:
        args_s = args_s[:137] + "..."
    rows = effects.get("total_rows", "-")
    chars = effects.get("out_chars", "-")
    ref = effects.get("result_ref", "-")
    cache = bool(effects.get("cache_hit", False))
    trunc = bool(effects.get("truncated", False))
    err = effects.get("error")
    err_part = f" err={err!r}" if err else ""
    print(
        f"[tool] scen={scen} actor={actor} turn={turn} name={name} args={args_s} "
        f"-> rows={rows} chars={chars} ref={ref} cache={cache} trunc={trunc}{err_part}",
        file=sys.stderr,
    )


def _parse_tool_args(raw_args: str) -> tuple[dict[str, Any] | None, str | None]:
    try:
        parsed = json.loads(raw_args or "{}")
        if not isinstance(parsed, dict):
            return None, "Tool arguments must be a JSON object."
        return parsed, None
    except json.JSONDecodeError as exc:
        return None, f"Truncated or invalid JSON arguments: {exc}"


def _timed_stage(method: Any) -> Any:
    @wraps(method)
    def timed(self: Any, state: HuntState) -> dict[str, Any]:
        started = time.monotonic()
        status = "completed"
        try:
            return method(self, state)
        except Exception:
            status = "failed"
            raise
        finally:
            self._diagnostic(
                stage=method.__name__, turn=state.get("turn_idx"), status=status,
                started_monotonic=started, finished_monotonic=time.monotonic(),
            )
    return timed


class LangGraphThreatHunter:
    """Single-Core LangGraph threat-hunting orchestrator for one scenario."""

    def __init__(
        self,
        *,
        log_store: ScenarioLogStore,
        llm_client: CompetitionLLMClient,
        workdir: Path,
        run_id: str,
        budget_ledger: BudgetLedger | None = None,
        output_path: Path | None = None,
        checkpoint: dict[str, str] | None = None,
        max_turns: int = 14,
        time_budget_seconds: float = 300.0,
        enable_critic: bool | None = None,
        zero_a_rules: bool | None = None,
        ta_subset_sync: bool | None = None,
        use_langgraph_checkpointer: bool = True,
        deadline_monotonic: float | None = None,
        stage0_slots: BoundedSemaphore | None = None,
    ) -> None:
        self.log_store = log_store
        self.llm_client = llm_client
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.scenario_id = log_store.scenario_name
        self.thread_id = f"{run_id}:{self.scenario_id}"
        self.budget_ledger = budget_ledger
        self.output_path = output_path
        self.checkpoint = checkpoint
        self.max_turns = max(1, int(max_turns))
        self.time_budget_seconds = max(0.0, float(time_budget_seconds))
        self.enable_critic = (
            enable_critic
            if enable_critic is not None
            else os.environ.get("AGENT_ENABLE_CRITIC", "1").strip() == "1"
        )
        self.zero_a_rules = (
            zero_a_rules
            if zero_a_rules is not None
            else os.environ.get("AGENT_ZERO_A_RULES", "0").strip() == "1"
        )
        self.ta_subset_sync = ta_subset_sync
        self.use_langgraph_checkpointer = use_langgraph_checkpointer
        self._investigator_role: str | None = None
        self._has_a_series_tier1: bool = False
        self._text_only_nudges: int = 0

        self._start_mono = time.monotonic()
        db_ver = hashlib.sha256(
            f"{self.scenario_id}:{len(self.log_store.id_to_loc)}:{self.zero_a_rules}".encode("utf-8")
        ).hexdigest()[:12]
        self.evidence_store = EvidenceStore(
            self.workdir / "evidence.db",
            scenario_id=self.scenario_id,
            run_id=self.run_id,
            db_version=db_ver,
        )

        # Runtime handles populated in Stage 0
        self.db_path: Path | None = None
        self.available_columns: list[str] = []
        self.hosts_list: list[str] = []
        self.sources_count: dict[str, int] = {}
        self.available_surfaces: dict[str, bool] = {}
        self.graph: ProvenanceGraph = ProvenanceGraph(None)
        self.executor: LocalToolExecutor | None = None
        self.system_prompt: str = ""
        self.stage0_profile: dict[str, Any] = {}
        self.fallback_stage0_ids: list[str] = []
        self.fallback_stage0_tas: dict[str, list[str]] = {}
        self.fixed_tools = get_fixed_tool_schemas()
        self.investigator_tools = get_chain_investigator_tool_schemas()
        self._last_isolation_report: dict[str, Any] = {}
        self._last_risk_diagnostics: dict[str, Any] = {}
        self._last_ta_warnings: list[dict[str, Any]] = []
        self._tier1_ev_ids: list[str] = []
        self._tier1_tas: list[str] = []
        self._tier1_ta_map: dict[str, list[str]] = {}
        self.deadline_monotonic = deadline_monotonic
        self.stage0_slots = stage0_slots
        self.scout_tasks = os.environ.get("AGENT_SCOUT_TASKS", "1") == "1"
        self.investigation_workers = max(0, min(2, int(os.environ.get("AGENT_INVESTIGATION_WORKERS", "2"))))
        self._late_investigations: list[Future[Any]] = []

    def _diagnostic(self, **event: Any) -> None:
        try:
            with (self.workdir / "stages.jsonl").open("a", encoding="utf-8") as stream:
                payload = {"run_id": self.run_id, "scenario_id": self.scenario_id, **event}
                stream.write(json.dumps(payload, ensure_ascii=False) + "\n")
        except OSError as exc:
            print(f"[stage-trace] {type(exc).__name__}: {exc}", file=sys.stderr)

    def _time_remaining(self) -> float:
        rem = self.time_budget_seconds - (time.monotonic() - self._start_mono)
        if self.deadline_monotonic is not None:
            rem = min(rem, self.deadline_monotonic - time.monotonic())
        return max(0.0, rem)

    def _llm_deadline(self) -> float:
        d = time.monotonic() + self._time_remaining()
        if self.deadline_monotonic is not None:
            d = min(d, self.deadline_monotonic)
        return d

    def _budget_remaining(self) -> float:
        if self.budget_ledger is not None:
            return self.budget_ledger.scenario_remaining_rmb(self.scenario_id)
        return self.llm_client.budget.remaining_rmb()

    # ========================================================================
    # Graph Nodes (100% aligned with Final Design Doc v2.0 Mermaid Diagram)
    # ========================================================================

    @_timed_stage
    def node_stage0(self, state: HuntState) -> dict[str, Any]:
        if self.stage0_slots is None:
            return self._run_stage0(state)
        if not self.stage0_slots.acquire(timeout=self._time_remaining()):
            raise TimeoutError("Scenario deadline exceeded while waiting for Stage 0")
        try:
            return self._run_stage0(state)
        finally:
            self.stage0_slots.release()

    def _run_stage0(self, state: HuntState) -> dict[str, Any]:
        """[Python] Normalize 16 log formats -> unified.db + Zircolite + 3 local suites."""
        if self._time_remaining() < 2.0:
            print(f"[stage0-lg] deadline exhausted before scan ({self.scenario_id}); skipping Stage 0", file=sys.stderr)
            self.stage0_profile = {
                "scenario": self.scenario_id,
                "total_indexed_records": len(self.log_store.id_to_loc),
                "hosts": [],
                "sources": {},
                "surfaces": {},
                "zero_a_rules_mode": self.zero_a_rules,
                "pre_confirmed_count": 0,
                "pre_confirmed_tas": [],
                "tier1_pre_confirmed": [],
                "tier2_sigma_seeds": [],
                "hijack_lolbas_seeds": [],
                "peer_outliers": [],
                "rita_hits": [],
                "winsec_high_signal": [],
                "web_linux_zeek_hits": [],
                "soc_hunting_dossier": {},
            }
            return {
                "epoch": 1,
                "turn_idx": 0,
                "active_skill": "host_hunting",
                "covered_surfaces": {},
                "latest_rev_id": self.evidence_store.latest_rev_id(),
                "truncation_retries": 0,
                "consecutive_sql_turns": 0,
                "finish_requested": False,
                "done_reason": "deadline_exhausted_before_stage0",
                "messages": [],
                "pending_tool_calls": [],
                "triage_brief": {},
                "skip_investigation": False,
                "gap_hint_injected": False,
                "critic_triggered": False,
                "tactic_triggered": False,
                "pending_tactic_ops": [],
            }
        t0 = time.monotonic()
        zr = ZircoliteRunner(self.log_store, self.workdir / "stage0_zircolite")

        # 1 & 2. Run Tier-1 unified_engine + Routed Tier-2 Sigma scan CONCURRENTLY!
        def _run_unified() -> Any:
            rem = self._time_remaining()
            if rem <= 0.5:
                return UnifiedScanResult(warnings=["Skipped unified scan due to exhausted deadline"])
            u_timeout = max(1, min(180, int(rem * 0.75)))
            if self.zero_a_rules:
                return zr.unified_engine.run(timeout_seconds=u_timeout, skip_rules=True)
            return zr.unified_engine.run(timeout_seconds=u_timeout)

        sigma_warnings = []
        def _run_sigma() -> list[dict[str, Any]]:
            rem = self._time_remaining()
            if rem <= 0.5:
                return []
            s_timeout = max(1, min(150, int(rem * 0.65)))
            try:
                sigma_res = zr.scan(include_unified=False, include_sigma=True, timeout_seconds=s_timeout)
                sigma_warnings.extend(sigma_res.warnings)
                return list(sigma_res.detections)
            except Exception as exc:
                sigma_warnings.append(str(exc))
                print(f"[stage0] sigma scan warning ({self.scenario_id}): {exc}", file=sys.stderr)
                return []

        with ThreadPoolExecutor(max_workers=2) as s0_pool:
            fut_u = s0_pool.submit(_run_unified)
            fut_s = s0_pool.submit(_run_sigma)
            unified_res = fut_u.result()
            tier2_dets = fut_s.result()

        self.db_path = unified_res.db_path
        tier1_dets = list(unified_res.detections)
        self._has_a_series_tier1 = any(
            str(d.get("title") or "").startswith("A")
            and len(str(d.get("title") or "")) >= 3
            and str(d.get("title") or "")[1:3].isdigit()
            for d in tier1_dets
        )

        # 3. Inspect unified.db columns, hosts & source distribution
        cols_set = zr.unified_engine.get_columns()
        self.available_columns = sorted(cols_set)
        if self.db_path is not None and self.db_path.is_file():
            conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, timeout=10.0)
            try:
                if "dhost" in cols_set:
                    self.hosts_list = sorted(
                        str(r[0])
                        for r in conn.execute("SELECT DISTINCT dhost FROM logs WHERE dhost IS NOT NULL AND dhost != ''").fetchall()
                    )
                if "dsource" in cols_set:
                    self.sources_count = {
                        str(r[0]): int(r[1])
                        for r in conn.execute("SELECT dsource, COUNT(*) FROM logs GROUP BY dsource").fetchall()
                        if r[0]
                    }
            finally:
                conn.close()

        self.available_surfaces = {
            "windows": any(k in self.sources_count for k in ("sysmon", "security", "ecar")),
            "linux": any(k in self.sources_count for k in ("syslog", "bash_history")),
            "web": "web" in self.sources_count,
            "zeek": any(k.startswith("zeek_") for k in self.sources_count),
            "multi_host": len(self.hosts_list) >= 2,
        }

        # 4. Build Heterogeneous Provenance Graph + Pre-warm pure-local suites CONCURRENTLY
        degraded = {}
        def suite(name, future, fallback):
            if future is None:
                return fallback
            try:
                value = future.result()
                if isinstance(value, dict) and value.get("error"):
                    degraded[name] = str(value["error"])
                return value
            except Exception as exc:
                degraded[name] = f"{type(exc).__name__}: {exc}"
                return fallback

        with ThreadPoolExecutor(max_workers=4) as suite_pool:
            f_graph = suite_pool.submit(ProvenanceGraph, self.db_path)
            f_hij = suite_pool.submit(scan_hijack_and_lolbas, self.db_path, scope="all", max_hits=30, log_store=self.log_store)
            f_ws = suite_pool.submit(scan_windows_security_high_signal, self.db_path, max_hits=20) if self.available_surfaces["windows"] else None
            f_dos = suite_pool.submit(build_soc_hunting_dossier, self.db_path, max_per_table=5)
            f_pp = suite_pool.submit(run_peer_group_outliers, self.db_path, entity_type="process", top_k=10)
            f_ppc = suite_pool.submit(run_peer_group_outliers, self.db_path, entity_type="parent_child", top_k=10)
            f_pm = suite_pool.submit(run_peer_group_outliers, self.db_path, entity_type="module", top_k=10)
            f_rita = suite_pool.submit(run_rita_zeek_hunting, self.db_path, mode="all", top_k=10) if self.available_surfaces["zeek"] else None
            f_web = suite_pool.submit(scan_web_logs, self.log_store, 20) if self.available_surfaces["web"] else None
            f_lnx = suite_pool.submit(scan_linux_logs, self.log_store, 20) if self.available_surfaces["linux"] else None
            f_zeek = suite_pool.submit(scan_zeek_logs, self.log_store, 20) if self.available_surfaces["zeek"] else None

            self.graph = suite("graph", f_graph, self.graph)
            hijack_lol_res = suite("hijack", f_hij, {"hits": []})
            winsec_res = suite("windows_security", f_ws, {"hits": []})
            dossier_raw = suite("dossier", f_dos, {})
            peer_proc_res = suite("peer_process", f_pp, {"outliers": []})
            peer_pc_res = suite("peer_parent_child", f_ppc, {"outliers": []})
            peer_mod_res = suite("peer_module", f_pm, {"outliers": []})
            rita_res = suite("rita", f_rita, {"hits": []})
            web_hits = suite("web", f_web, [])
            linux_hits = suite("linux", f_lnx, [])
            zeek_hits = suite("zeek", f_zeek, [])

        audit = {
            "degraded_tools": degraded,
            "unified_warnings": unified_res.warnings,
            "sigma_warnings": sigma_warnings,
        }
        (self.workdir / "stage0-health.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
        self.executor = LocalToolExecutor(
            db_path=self.db_path,
            log_store=self.log_store,
            evidence_store=self.evidence_store,
            provenance_graph=self.graph,
            available_columns=self.available_columns,
        )

        # Register 5-table SOC Hunting Dossier sample_dids as E00x
        soc_dossier: dict[str, list[dict[str, Any]]] = {}
        for tbl_name, rows_list in (dossier_raw or {}).items():
            clean_rows: list[dict[str, Any]] = []
            for row in rows_list:
                did = str(row.get("sample_did") or "")
                item = {k: v for k, v in row.items() if k != "sample_did"}
                if did and did in self.log_store.id_to_loc:
                    ev = self.evidence_store.register_evidence(
                        did,
                        host=str(row.get("host") or ""),
                        summary=f"Dossier({tbl_name}): {json.dumps(item, ensure_ascii=False)[:110]}",
                        semantic_tags=["soc_dossier", tbl_name],
                        provenance_ref="STAGE0_DOSSIER",
                    )
                    item["ev_id"] = ev
                clean_rows.append(item)
            if clean_rows:
                soc_dossier[tbl_name] = clean_rows

        # 5. Register Stage 0 seeds into evidence.db with short E00x IDs AND pre-confirm
        #    high-precision Tier-1 + zero-FP Tier-2 detections as the initial baseline draft!
        fb_ids: list[str] = []
        fb_ids_seen: set[str] = set()
        fb_tas: dict[str, list[str]] = defaultdict(list)
        preconfirm_evs: list[str] = []
        preconfirm_ta_evs: dict[str, list[str]] = defaultdict(list)

        fallback_sources = defaultdict(list)
        def _add_fb(did: str, tas: list[str], family: str, rule: str, level: str = "") -> None:
            if did not in self.log_store.id_to_loc:
                return
            origin = {"family": family, "rule": rule, "tactics": tas, "level": level}
            if origin not in fallback_sources[did]:
                fallback_sources[did].append(origin)
            if did not in fb_ids_seen:
                fb_ids_seen.add(did)
                fb_ids.append(did)
            for ta in tas:
                if did not in fb_tas[ta] and len(fb_tas[ta]) < 3:
                    fb_tas[ta].append(did)

        tier1_seeds: list[dict[str, Any]] = []
        for det in tier1_dets:
            ta_ids = det.get("ta_ids") or []
            title = str(det.get("title") or "")[:90]
            ev_list = []
            for m in det.get("matches", []):
                did = str(m.get("physical_record_id") or m.get("did") or "")
                if not did or did not in self.log_store.id_to_loc:
                    continue
                ev = self.evidence_store.register_evidence(
                    did,
                    host=str(m.get("dhost") or ""),
                    ts_ms=m.get("dms") if isinstance(m.get("dms"), int) else None,
                    source=str(m.get("dsource") or ""),
                    kind=str(m.get("dkind") or ""),
                    summary=f"Tier1[{title}]: {m.get('dimg') or m.get('dfile') or m.get('ddstip') or ''}"[:140],
                    semantic_tags=["tier1_rule", *ta_ids],
                    status="confirmed",
                    provenance_ref="STAGE0_T1",
                    rationale=f"High-precision Tier-1 cross-source correlation: {title}",
                )
                ev_list.append(ev)
                if ev not in preconfirm_evs:
                    preconfirm_evs.append(ev)
                for ta in ta_ids:
                    if ev not in preconfirm_ta_evs[ta] and len(preconfirm_ta_evs[ta]) < 3:
                        preconfirm_ta_evs[ta].append(ev)
                _add_fb(did, ta_ids, "unified", str(det.get("id") or title))
            if ev_list:
                # Show ALL ev_ids (no [:6] truncation!) so Agent sees every pre-confirmed anchor
                tier1_seeds.append({"rule": title, "tas": ta_ids, "count": len(ev_list), "ev_ids": ev_list})

        tier2_seeds: list[dict[str, Any]] = []
        for det in tier2_dets[:20]:
            ta_ids = det.get("ta_ids") or []
            title = str(det.get("title") or "")[:90]
            ev_list = []
            for m in (det.get("matches") or [])[:20]:
                did = str(m.get("physical_record_id") or "")
                if not did or did not in self.log_store.id_to_loc:
                    continue
                ev = self.evidence_store.register_evidence(
                    did,
                    source="sigma_tier2",
                    summary=f"Sigma[{title}]",
                    semantic_tags=["tier2_sigma", *ta_ids],
                    status="candidate",
                    provenance_ref="STAGE0_T2",
                    rationale=f"Zero-FP generalizable Sigma rule: {title}",
                )
                ev_list.append(ev)
                if not tier1_dets:
                    _add_fb(did, ta_ids, "sigma", str(det.get("id") or title), str(det.get("rule_level") or "").lower())
            if ev_list:
                tier2_seeds.append({"rule": title, "tas": ta_ids, "count": len(ev_list), "ev_ids": ev_list})

        # Commit pre-confirmed Tier-1 / zero-FP Tier-2 baseline into evidence.db (idempotent op_id)
        if preconfirm_evs or preconfirm_ta_evs:
            baseline_ops: list[dict[str, Any]] = []
            if preconfirm_evs:
                baseline_ops.append(
                    {
                        "op": "confirm_ev",
                        "ev_ids": preconfirm_evs,
                        "reason": "Stage 0 high-precision verified rule baseline",
                    }
                )
            for ta_id, evs in sorted(preconfirm_ta_evs.items()):
                baseline_ops.append(
                    {
                        "op": "set_ta",
                        "ta": ta_id,
                        "top_ev_ids": evs[:3],
                        "reason": "Stage 0 high-precision rule tactic mapping",
                    }
                )
            self.evidence_store.apply_patch_ops(
                op_id=make_op_id(self.thread_id, 0, "stage0_baseline"),
                actor="stage0_baseline",
                ops=baseline_ops,
                valid_did_checker=lambda did: did in self.log_store.id_to_loc,
            )

        hijack_seeds: list[dict[str, Any]] = []
        for h in hijack_lol_res.get("hits", [])[:25]:
            did = str(h.get("did") or "")
            if did not in self.log_store.id_to_loc:
                continue
            detail_txt = h.get("decoded_cmd") or h.get("path") or h.get("cmd") or ""
            ev = self.evidence_store.register_evidence(
                did,
                host=str(h.get("host") or ""),
                ts_ms=h.get("ts_ms"),
                source=str(h.get("source") or ""),
                summary=f"{h['category']}: {h.get('dll') or h.get('rule_id')} {detail_txt[:90]}",
                semantic_tags=[h["category"], h.get("technique", ""), *(h.get("tactics") or [])],
                provenance_ref="STAGE0_HIJACK_LOL",
            )
            hijack_seeds.append(
                {
                    "ev_id": ev,
                    "cat": h["category"],
                    "host": h.get("host"),
                    "tas": h.get("tactics"),
                    "detail": detail_txt[:90],
                }
            )
            if not tier1_dets and h["category"] == "hijacklibs":
                _add_fb(did, h.get("tactics") or ["TA0005"], "local", h["category"])

        winsec_seeds: list[dict[str, Any]] = []
        for h in winsec_res.get("hits", [])[:20]:
            did = str(h.get("did") or "")
            if did not in self.log_store.id_to_loc:
                continue
            ev = self.evidence_store.register_evidence(
                did,
                host=str(h.get("host") or ""),
                ts_ms=h.get("ts_ms"),
                source=str(h.get("source") or ""),
                summary=f"WinSec({h['category']}): {h.get('detail', '')[:100]}",
                semantic_tags=["winsec_high_signal", h["category"], *(h.get("tactics") or [])],
                provenance_ref="STAGE0_WINSEC",
            )
            winsec_seeds.append({"ev_id": ev, "cat": h["category"], "host": h.get("host"), "tas": h.get("tactics"), "detail": h.get("detail", "")[:90]})

        peer_seeds: list[dict[str, Any]] = []
        seen_peer_ev: set[str] = set()
        for ptype, pres, cap in (
            ("module", peer_mod_res, 5),
            ("parent_child", peer_pc_res, 5),
            ("process", peer_proc_res, 5),
        ):
            for o in pres.get("outliers", [])[:cap]:
                did = str(o.get("sample_did") or "")
                if did not in self.log_store.id_to_loc:
                    continue
                ev = self.evidence_store.register_evidence(
                    did,
                    host=str(o.get("sample_host") or ""),
                    summary=f"Peer({ptype}): {o['entity'][:90]} ({o['host_cnt']}/{o['total_hosts']} hosts)",
                    semantic_tags=["peer_group_outlier", f"peer_{ptype}"],
                    provenance_ref="STAGE0_PEER",
                )
                if ev not in seen_peer_ev:
                    seen_peer_ev.add(ev)
                    peer_seeds.append(
                        {
                            "ev_id": ev,
                            "type": ptype,
                            "entity": o["entity"][:80],
                            "hosts": f"{o['host_cnt']}/{o['total_hosts']}",
                            "host": o.get("sample_host"),
                        }
                    )

        rita_seeds: list[dict[str, Any]] = []
        for h in rita_res.get("hits", [])[:12]:
            did = str(h.get("sample_did") or h.get("did") or "")
            if did not in self.log_store.id_to_loc:
                continue
            ev = self.evidence_store.register_evidence(
                did,
                source="zeek",
                kind=str(h.get("category") or ""),
                summary=f"RITA({h.get('category')}): {h.get('dst_ip') or h.get('apex') or h.get('dquery')}",
                semantic_tags=[f"rita_{h.get('category')}"],
                provenance_ref="STAGE0_RITA",
            )
            rita_seeds.append({"ev_id": ev, "cat": h.get("category"), "target": h.get("dst_ip") or h.get("apex") or h.get("dquery")})

        linux_web_seeds: list[dict[str, Any]] = []
        for h in (web_hits[:6] + linux_hits[:6] + zeek_hits[:6]):
            did = str(h.get("physical_record_id") or "")
            if did not in self.log_store.id_to_loc:
                continue
            ta = str(h.get("suggested_ta") or "")
            ev = self.evidence_store.register_evidence(
                did,
                summary=f"{h.get('rule')}: {str(h.get('snippet') or '')[:80]}",
                semantic_tags=["local_scanner", ta] if ta else ["local_scanner"],
                provenance_ref="STAGE0_SCAN",
            )
            linux_web_seeds.append({"ev_id": ev, "rule": h.get("rule"), "ta": ta, "snippet": str(h.get("snippet") or "")[:75]})

        # One Sigma match can feed several overlapping rules. A count of rule IDs
        # does not establish independent corroboration for a physical record.
        local_support = defaultdict(set)
        for tool, rows in (("host_behavior", hijack_lol_res.get("hits", [])),
                           ("windows_security", winsec_res.get("hits", [])),
                           ("network_behavior", rita_res.get("hits", []))):
            for row in rows:
                did = row.get("did") or row.get("sample_did")
                if did:
                    local_support[did].add(tool)
        reviewed = []
        reviewed_tas = defaultdict(list)
        for did in fb_ids:
            origins = fallback_sources[did]
            if local_support[did] or any(o["family"] != "sigma" or o["level"] in {"high", "critical"} for o in origins):
                reviewed.append(did)
                for origin in origins:
                    for ta in origin["tactics"]:
                        if did not in reviewed_tas[ta] and len(reviewed_tas[ta]) < 3:
                            reviewed_tas[ta].append(did)
        mode = os.environ.get("AGENT_FALLBACK_POLICY", "baseline")
        if mode not in {"baseline", "reviewed"}:
            raise ValueError("AGENT_FALLBACK_POLICY must be baseline or reviewed")
        if mode == "reviewed" and not tier1_dets:
            fb_ids, fb_tas = reviewed, reviewed_tas
        (self.workdir / "fallback-review.json").write_text(json.dumps({
            "policy": mode, "has_tier1": bool(tier1_dets),
            "reviewed_ids": reviewed, "reviewed_tactics": reviewed_tas,
            "independent_tools": {k: sorted(v) for k, v in local_support.items() if v},
        }, ensure_ascii=False), encoding="utf-8")
        (self.workdir / "fallback-sources.json").write_text(
            json.dumps(fallback_sources, ensure_ascii=False, indent=2), encoding="utf-8")
        self.fallback_stage0_ids = fb_ids
        self.fallback_stage0_tas = dict(fb_tas)
        self._tier1_ev_ids = list(preconfirm_evs)
        self._tier1_tas = sorted(preconfirm_ta_evs.keys())
        self._tier1_ta_map = {ta: list(evs)[:3] for ta, evs in sorted(preconfirm_ta_evs.items())}
        self.system_prompt = build_chain_investigator_system_prompt(self.available_columns)
        self.stage0_profile = {
            "scenario": self.scenario_id,
            "total_indexed_records": len(self.log_store.id_to_loc),
            "hosts": self.hosts_list[:15],
            "sources": self.sources_count,
            "surfaces": self.available_surfaces,
            "zero_a_rules_mode": self.zero_a_rules,
            "pre_confirmed_count": len(preconfirm_evs),
            "pre_confirmed_tas": self._tier1_tas,
            "tier1_pre_confirmed": tier1_seeds[:18],
            "tier2_sigma_seeds": tier2_seeds[:15],
            "hijack_lolbas_seeds": hijack_seeds[:15],
            "peer_outliers": peer_seeds[:15],
            "rita_hits": rita_seeds[:10],
            "winsec_high_signal": winsec_seeds[:12],
            "web_linux_zeek_hits": linux_web_seeds[:12],
            "soc_hunting_dossier": soc_dossier,
        }

        if self.output_path is not None:
            try:
                ckpt_pred, ckpt_rep = build_and_validate_prediction(
                    evidence_store=self.evidence_store,
                    log_store=self.log_store,
                    fallback_stage0_tas=self.fallback_stage0_tas,
                    fallback_stage0_ids=self.fallback_stage0_ids,
                    ta_subset_sync=self.ta_subset_sync,
                )
                atomic_submit_prediction(
                    prediction=ckpt_pred,
                    validation_report=ckpt_rep,
                    evidence_store=self.evidence_store,
                    output_path=self.output_path,
                )
                if self.checkpoint is not None:
                    self.checkpoint.update(run=self.run_id, scenario=self.scenario_id,
                                           index=hashlib.sha256(self.log_store.index_path.read_bytes()).hexdigest(),
                                           answer=hashlib.sha256(self.output_path.read_bytes()).hexdigest())
            except Exception as exc:
                print(f"[stage0-lg] checkpoint write warning ({self.scenario_id}): {exc}", file=sys.stderr)

        elapsed = time.monotonic() - t0
        print(
            f"[stage0-lg] scenario={self.scenario_id} elapsed={elapsed:.1f}s zero_a={self.zero_a_rules} "
            f"preconf={len(preconfirm_evs)} t1={len(tier1_dets)} t2={len(tier2_dets)} "
            f"dossier={sum(len(v) for v in soc_dossier.values())} hijack_lol={len(hijack_seeds)} winsec={len(winsec_seeds)} "
            f"peer={len(peer_seeds)} rita={len(rita_seeds)} wlz={len(linux_web_seeds)} graph_edges={len(self.graph.did_edges)}",
            file=sys.stderr,
        )
        print(
            f"[stage0-detail] scen={self.scenario_id} has_a={self._has_a_series_tier1} "
            f"sources={self.sources_count} t1_rules={[s['rule'][:36] for s in tier1_seeds[:8]]} "
            f"t2_rules={[s['rule'][:36] for s in tier2_seeds[:8]]} preconf_tas={self._tier1_tas}",
            file=sys.stderr,
        )
        return {
            "epoch": 1,
            "turn_idx": 0,
            "active_skill": "host_hunting",
            "covered_surfaces": self.available_surfaces,
            "latest_rev_id": self.evidence_store.latest_rev_id(),
            "truncation_retries": 0,
            "consecutive_sql_turns": 0,
            "finish_requested": False,
            "done_reason": "",
            "messages": [],
            "pending_tool_calls": [],
            "triage_brief": {},
            "skip_investigation": False,
            "gap_hint_injected": False,
            "critic_triggered": False,
            "tactic_triggered": False,
            "pending_tactic_ops": [],
        }

    def route_after_stage0(self, state: HuntState) -> str:
        """[Python] Decide whether to enter 4-role LLM hunting or fall back deterministically."""
        if not self.llm_client.is_configured:
            return "build_and_validate"
        if self._budget_remaining() < 0.008 or self._time_remaining() < 20.0:
            return "build_and_validate"
        return "triage_scout"

    @_timed_stage
    def node_triage_scout(self, state: HuntState) -> dict[str, Any]:
        """[LLM] Role 1: Triage Scout (deepseek-v4.1-flash, high, <= 3 turns, 6 tools)."""
        assert self.executor is not None
        has_unexplained, unexplained_list = has_unexplained_stage0_leads(self.stage0_profile, self._tier1_ev_ids)
        msgs = build_triage_scout_messages(
            self.stage0_profile,
            unexplained_leads=unexplained_list,
            available_columns=self.available_columns,
        )
        triage_tools = get_triage_scout_tool_schemas(investigation_tasks=self.scout_tasks)
        if self.scout_tasks:
            msgs.append({
                "role": "user",
                "content": (
                    "In submit_triage_brief, optionally hand off up to two distinct investigation_tasks. "
                    "Use anchored, unanswered questions only. Check process predecessor/successor, "
                    "a host-to-network relation, or routine activity as an alternative explanation. "
                    "For each task specify the skill, existing anchor IDs, question, what would support "
                    "it and what would weaken it. Do not invent a second task."
                ),
            })
        allowed_triage = {t["function"]["name"] for t in triage_tools}
        brief: dict[str, Any] = {}
        length_retries = 0
        text_nudges = 0
        turns_used = 0

        for t_turn in range(3):
            if self._budget_remaining() < 0.008 or self._time_remaining() < 20.0:
                break
            turns_used = t_turn + 1
            if t_turn == 2 and not brief:
                msgs.append(
                    {
                        "role": "user",
                        "content": (
                            "FINAL TRIAGE TURN: Call `submit_triage_brief` NOW with `anchor_ev_ids`, `suspected_hosts`, and `attack_hypothesis`."
                        ),
                    }
                )
            try:
                resp = self.llm_client.chat_completion(
                    messages=msgs,
                    tools=triage_tools,
                    max_tokens=8192,
                    temperature=0.0,
                    role="triage_scout",
                    reasoning_effort=None,
                    scenario_id=self.scenario_id,
                    deadline_monotonic=self._llm_deadline(),
                )
            except Exception as exc:
                print(f"[lg-triage] turn={t_turn} error ({self.scenario_id}): {exc}", file=sys.stderr)
                break

            fr, content, tcs = _extract_choice_info(resp)
            txt_prev = content.replace("\n", " ").strip()[:100]
            print(
                f"[lg-triage] scen={self.scenario_id} turn={t_turn} fr={fr} tcs={_fmt_tool_calls(tcs)} text={txt_prev!r}",
                file=sys.stderr,
            )
            if fr == "length":
                if length_retries < 1 and t_turn < 2:
                    length_retries += 1
                    msgs.append(
                        {
                            "role": "user",
                            "content": "Your previous response was truncated. Keep your next call concise and invoke verification tools or `submit_triage_brief`.",
                        }
                    )
                    continue
                break
            if not tcs:
                if content and text_nudges < 1 and t_turn < 2:
                    text_nudges += 1
                    msgs.append({"role": "assistant", "content": content})
                    msgs.append(
                        {
                            "role": "user",
                            "content": "Continue triage: call verification tools (`get_records_by_ids`, `sweep_hypothesis_rules`, `extract_attack_subgraph`) or call `submit_triage_brief`.",
                        }
                    )
                    continue
                break
            msgs.append({"role": "assistant", "content": content or "", "tool_calls": tcs})
            done_triage = False
            for tc in tcs:
                tc_id = str(tc["id"])
                name = str(tc["function"]["name"])
                parsed, err = _parse_tool_args(tc["function"]["arguments"])
                if err or parsed is None:
                    msgs.append({"role": "tool", "tool_call_id": tc_id, "content": json.dumps({"error": err or "Invalid args"})})
                    continue
                if name not in allowed_triage:
                    msgs.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc_id,
                            "content": json.dumps({"error": f"Tool {name!r} is not permitted for triage_scout"}),
                        }
                    )
                    continue
                if name == "submit_triage_brief":
                    brief = dict(parsed)
                    msgs.append({"role": "tool", "tool_call_id": tc_id, "content": json.dumps({"accepted": True})})
                    done_triage = True
                else:
                    op_id = make_op_id(self.thread_id, 800 + t_turn, tc_id)
                    tool_out, t_eff = self.executor.execute(
                        name,
                        parsed,
                        epoch=90,
                        op_id=op_id,
                        actor="triage_scout",
                    )
                    _log_tool_exec(scen=self.scenario_id, actor="triage_scout", turn=t_turn, name=name, args=parsed, effects=t_eff)
                    msgs.append({"role": "tool", "tool_call_id": tc_id, "content": tool_out})
            if done_triage:
                break

        anchors = [str(x).strip().upper() for x in (brief.get("anchor_ev_ids") or []) if str(x).strip()]
        tier1_set = {str(x).upper() for x in self._tier1_ev_ids}
        skip_inv = bool(
            self._has_a_series_tier1
            and self._tier1_ev_ids
            and brief.get("tier1_clean_only") is True
            and anchors
            and all(a in tier1_set for a in anchors)
            and not has_unexplained
        )
        print(
            f"[lg-triage-done] scen={self.scenario_id} turns={turns_used} skip_inv={skip_inv} "
            f"has_a={self._has_a_series_tier1} has_unexp={has_unexplained} unexp_cnt={len(unexplained_list)} "
            f"tier1_clean={brief.get('tier1_clean_only')} anchors={anchors[:12]} "
            f"hosts={brief.get('suspected_hosts') or brief.get('suspect_hosts') or []} "
            f"hyp={str(brief.get('attack_hypothesis') or '')[:140]!r}",
            file=sys.stderr,
        )
        tasks = validate_tasks(
            brief.pop("investigation_tasks", None),
            known_ids=self.log_store.id_to_loc,
            resolve=self.evidence_store.resolve_ref_to_did,
            columns=self.available_columns,
            surfaces=self.available_surfaces,
        ) if self.scout_tasks else []
        self._diagnostic(stage="scout_handoff", anchors=anchors[:12], tasks=tasks, skip=skip_inv)
        return {"triage_brief": brief, "skip_investigation": skip_inv, "investigation_tasks": tasks}

    def route_after_triage(self, state: HuntState) -> str:
        return "tactic_mapper_gate" if state.get("skip_investigation") else "cache_preserving_context"

    def _read_only_investigation(
        self, task: dict[str, Any], db_path: Path, revision: int, deadline: float
    ) -> tuple[list[dict[str, Any]], str]:
        try:
            rows = read_task_rows(db_path, task, self.available_columns, deadline)
            if not rows or {row["did"] for row in rows}.issubset(task["anchor_ids"]):
                return [], "no_related_rows"
            response = self.llm_client.chat_completion(
                messages=proposal_messages(task, rows),
                max_tokens=1200,
                reasoning_effort="none",
                role="scout_investigation",
                scenario_id=self.scenario_id,
                deadline_monotonic=deadline,
                evidence_revision=revision,
                skill_id=task["skill"],
            )
            if time.monotonic() >= deadline:
                return [], "late"
            finish, content, calls = _extract_choice_info(response)
            if finish == "length" or calls:
                return [], "invalid_response"
            proposals = parse_proposals(content, rows, task)
            return ([], "invalid_response") if proposals is None else (proposals, "completed")
        except Exception as exc:
            # Optional tasks cannot take down the original investigation.
            return [], type(exc).__name__

    def _investigate_handoff(self, tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
        duration = min(25.0, self._time_remaining() - 20.0)
        if not tasks or not self.investigation_workers or self.db_path is None:
            return []
        if duration <= 1.0 or self._budget_remaining() < 0.03:
            self._diagnostic(stage="scout_investigation", status="insufficient_time_or_budget")
            return []
        revision = self.evidence_store.latest_rev_id()
        retracted = self.evidence_store.retracted_dids()
        tasks = [task for task in tasks if not retracted.intersection(task["anchor_ids"])]
        if not tasks:
            return []
        deadline = time.monotonic() + duration
        proposals = []
        pool = ThreadPoolExecutor(max_workers=min(self.investigation_workers, len(tasks)))
        try:
            futures = [
                pool.submit(self._read_only_investigation, task, self.db_path, revision, deadline)
                for task in tasks
            ]
            completed, pending = wait(futures, timeout=max(0.0, deadline - time.monotonic()))
            self._late_investigations.extend(future for future in pending if not future.cancel())
            for task, future in zip(tasks, futures):
                result, status = future.result() if future in completed else ([], "deadline")
                self._diagnostic(
                    stage="scout_investigation", status=status, revision=revision,
                    task_id=task["task_id"], skill=task["skill"], proposals=result,
                )
                proposals.extend(result)
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        merged = merge_proposals(proposals, self.log_store.id_to_loc, self.evidence_store.retracted_dids())
        self._diagnostic(stage="scout_proposal_merge", revision=self.evidence_store.latest_rev_id(), proposals=merged)
        return merged

    def _scout_handoff_message(
        self, tasks: list[dict[str, Any]], proposals: list[dict[str, Any]],
    ) -> dict[str, str] | None:
        if not tasks:
            return None
        retracted = self.evidence_store.retracted_dids()
        active_tasks = [task for task in tasks if not retracted.intersection(task["anchor_ids"])]
        if not active_tasks:
            return None
        task_ids = {task["task_id"] for task in active_tasks}
        active_proposals = []
        for proposal in proposals:
            if proposal["physical_id"] in retracted:
                continue
            observations = [
                item for item in proposal["observations"]
                if item["task_id"] in task_ids and not retracted.intersection(item["support_ids"])
            ]
            if observations:
                active_proposals.append({**proposal, "observations": observations})
        return {
            "role": "user",
            "content": (
                "SCOUT TASK HANDOFF (recommendations only). Verify all relationships "
                "against the current evidence before committing anything. Multiple observations "
                "of the same transaction do not establish independent corroboration.\n"
                + json.dumps({"tasks": active_tasks, "proposals": active_proposals}, ensure_ascii=False)
            ),
        }

    @_timed_stage
    def node_context(self, state: HuntState) -> dict[str, Any]:
        """[Python] Append-only cache-preserving context preparation (+ Epoch Reset only >20k)."""
        msgs = list(state.get("messages") or [])
        epoch = int(state.get("epoch") or 1)
        turn_idx = int(state.get("turn_idx") or 0)
        max_turns = int(state.get("max_turns") or self.max_turns)
        active_skill = str(state.get("active_skill") or "host_hunting")
        tasks = state.get("investigation_tasks") or []
        proposals = state.get("investigation_proposals") or []

        gap_hints = compute_chain_gap_hints(self.db_path, self.evidence_store)
        gap_injected = bool(state.get("gap_hint_injected"))

        if not msgs:
            triage_brief = dict(state.get("triage_brief") or {})
            msgs = [
                {"role": "system", "content": self.system_prompt},
                {
                    "role": "user",
                    "content": build_chain_investigator_initial_message(
                        self.stage0_profile,
                        triage_brief,
                        chain_gap_hints=gap_hints,
                    ),
                },
            ]
            if tasks:
                proposals = self._investigate_handoff(tasks)
                handoff = self._scout_handoff_message(tasks, proposals)
                if handoff is not None:
                    msgs.append(handoff)
        else:
            msgs, epoch, did_reset = maybe_reset_epoch(
                msgs,
                system_prompt=self.system_prompt,
                evidence_store=self.evidence_store,
                active_skill=active_skill,
                epoch=epoch,
            )
            if did_reset:
                print(f"[ctx-lg] scenario={self.scenario_id} deterministic Epoch->{epoch} reset", file=sys.stderr)
                handoff = self._scout_handoff_message(tasks, proposals)
                if handoff is not None:
                    msgs.insert(2, handoff)
            if turn_idx >= 1 and gap_hints and not gap_injected and turn_idx < max_turns - 1:
                gap_injected = True
                print(
                    f"[ctx-lg-gap] scen={self.scenario_id} turn={turn_idx} gaps={[g.get('gap') for g in gap_hints[:4]]}",
                    file=sys.stderr,
                )
                msgs.append(
                    {
                        "role": "user",
                        "content": (
                            "CHAIN GAP CHECK: "
                            + json.dumps(gap_hints[:4], ensure_ascii=False, separators=(",", ":"))
                        ),
                    }
                )
            # Mid-run incremental checkpoint nudge (avoid holding everything for the final turn!)
            baseline_rev = 1 if self._tier1_ev_ids else 0
            if turn_idx == max(4, max_turns // 2) and turn_idx < max_turns - 1 and self.evidence_store.latest_rev_id() <= baseline_rev:
                msgs.append(
                    {
                        "role": "user",
                        "content": (
                            "CHECKPOINT REMINDER: Persist your verified findings so far with a compact "
                            "`update_prediction_patch(..., finish=false)` call (do not wait until the final turn to submit everything in one giant JSON). "
                            "If the true intrusion chain is already complete and verified, you may set `finish=true` now."
                        ),
                    }
                )
            # Last-turn soft convergence nudge (appended ONLY, never mutates prior messages!)
            if turn_idx == max_turns - 1:
                msgs.append(
                    {
                        "role": "user",
                        "content": (
                            "FINAL TURN: Call `update_prediction_patch` now to confirm your highest-precision E00x "
                            "evidence, retract any false positives, set top-3 E00x per verified TAxxxx, and set `finish=true`."
                        ),
                    }
                )

        return {
            "messages": msgs, "epoch": epoch, "gap_hint_injected": gap_injected,
            "investigation_proposals": proposals,
        }

    @_timed_stage
    def node_core_hunter(self, state: HuntState) -> dict[str, Any]:
        """[LLM] Role 2: Chain Investigator (deepseek-v4.1-flash, low, 98% cache discount, max_tokens=8192)."""
        msgs = list(state.get("messages") or [])
        turn_idx = int(state.get("turn_idx") or 0)
        self._investigator_role = "chain_investigator"

        try:
            resp = self.llm_client.chat_completion(
                messages=msgs,
                tools=self.investigator_tools,
                max_tokens=16384,
                temperature=0.0,
                role=self._investigator_role,
                reasoning_effort=None,
                scenario_id=self.scenario_id,
                deadline_monotonic=self._llm_deadline(),
                evidence_revision=self.evidence_store.latest_rev_id(),
                skill_id=str(state.get("active_skill") or "host_hunting"),
            )
        except BudgetExceededError as exc:
            print(f"[lg-hunter] budget ceiling reached ({self.scenario_id}): {exc}", file=sys.stderr)
            return {"finish_requested": True, "done_reason": "budget_exhausted", "pending_tool_calls": [], "last_finish_reason": "budget"}
        except Exception as exc:
            error = str(exc).lower()
            if not state.get("context_limit_recovered") and any(
                marker in error for marker in (
                    "context_length_exceeded", "prompt_too_long", "prompt is too long",
                    "too many tokens", "maximum context length",
                )
            ):
                rebuilt, epoch, _ = maybe_reset_epoch(
                    msgs, system_prompt=self.system_prompt, evidence_store=self.evidence_store,
                    active_skill=str(state.get("active_skill") or "host_hunting"),
                    epoch=int(state.get("epoch") or 1), epoch_reset_tokens=0,
                )
                retry_messages = rebuilt[:2]
                handoff = self._scout_handoff_message(
                    state.get("investigation_tasks") or [], state.get("investigation_proposals") or [],
                )
                if handoff is not None:
                    retry_messages.append(handoff)
                self._diagnostic(stage="context_reset", reason="provider_context_limit", epoch=epoch)
                return {
                    "messages": retry_messages, "epoch": epoch, "context_limit_recovered": True,
                    "pending_tool_calls": [], "last_finish_reason": "text_nudge",
                }
            print(f"[lg-hunter] LLM error ({self.scenario_id}): {exc}", file=sys.stderr)
            return {"finish_requested": True, "done_reason": f"llm_error:{type(exc).__name__}", "pending_tool_calls": [], "last_finish_reason": "error"}

        fr, content, tcs = _extract_choice_info(resp)
        est_tok = estimate_messages_tokens(msgs)
        txt_prev = content.replace("\n", " ").strip()[:120]
        print(
            f"[lg-hunter] scen={self.scenario_id} turn={turn_idx}/{state.get('max_turns') or self.max_turns} "
            f"epoch={state.get('epoch') or 1} est_tok={est_tok} fr={fr} tcs={_fmt_tool_calls(tcs)} text={txt_prev!r}",
            file=sys.stderr,
        )
        if fr == "length":
            return {"last_finish_reason": "length", "pending_tool_calls": tcs, "turn_idx": turn_idx + 1}

        if tcs:
            # Verify all tool call arguments parse cleanly before appending
            for tc in tcs:
                _, err = _parse_tool_args(tc["function"]["arguments"])
                if err:
                    return {"last_finish_reason": "parse_error", "pending_tool_calls": [], "turn_idx": turn_idx + 1}
            assistant_msg: dict[str, Any] = {"role": "assistant", "content": content or "", "tool_calls": tcs}
            msgs.append(assistant_msg)
            return {
                "messages": msgs,
                "last_finish_reason": fr or "tool_calls",
                "pending_tool_calls": tcs,
                "turn_idx": turn_idx + 1,
            }

        # No tool calls -> allow up to 3 text-only reasoning turns if budget/turns remain, else stop cleanly
        if content:
            msgs.append({"role": "assistant", "content": content})
            if turn_idx < int(state.get("max_turns") or self.max_turns) - 1 and self._text_only_nudges < 3:
                self._text_only_nudges += 1
                msgs.append(
                    {
                        "role": "user",
                        "content": (
                            "Continue your investigation: invoke tools to verify remaining upstream/downstream chain links, "
                            "or call `update_prediction_patch(..., finish=true)` when all evidence is confirmed."
                        ),
                    }
                )
                return {
                    "messages": msgs,
                    "last_finish_reason": "text_nudge",
                    "pending_tool_calls": [],
                    "finish_requested": False,
                    "turn_idx": turn_idx + 1,
                }
        print(
            f"[lg-hunter-stop] scen={self.scenario_id} turn={turn_idx} fr={fr or 'stop'} nudges={self._text_only_nudges}",
            file=sys.stderr,
        )
        return {
            "messages": msgs,
            "last_finish_reason": fr or "stop",
            "pending_tool_calls": [],
            "finish_requested": True,
            "done_reason": "model_stop",
            "turn_idx": turn_idx + 1,
        }

    def route_after_hunter(self, state: HuntState) -> str:
        fr = str(state.get("last_finish_reason") or "")
        if fr in ("length", "parse_error"):
            return "truncation_recover"
        if fr == "text_nudge":
            return "cache_preserving_context"
        if state.get("pending_tool_calls"):
            return "tool_exec_and_cache"
        return "critic_on_demand_gate"

    def node_truncation_recover(self, state: HuntState) -> dict[str, Any]:
        """[Python] Recover safely from `finish_reason=length` or JSON truncation without losing prior revisions."""
        retries = int(state.get("truncation_retries") or 0)
        msgs = list(state.get("messages") or [])
        print(f"[lg-trunc-recover] scen={self.scenario_id} retries={retries + 1} fallback={retries >= 1}", file=sys.stderr)
        if retries >= 1:
            return {"finish_requested": True, "done_reason": "truncation_fallback", "truncation_retries": retries + 1}
        msgs.append(
            {
                "role": "user",
                "content": (
                    "Your previous response was truncated or had invalid JSON arguments. Prior confirmed revisions in "
                    "evidence.db are intact. Keep your next call concise: use ONLY short E00x refs (<=10 per op) in a "
                    "small `update_prediction_patch` call."
                ),
            }
        )
        return {
            "messages": msgs,
            "truncation_retries": retries + 1,
            "pending_tool_calls": [],
            "last_finish_reason": "recovered",
        }

    def node_tool_exec(self, state: HuntState) -> dict[str, Any]:
        """[Python] Execute pending tool calls with query cache, Compact-on-Insert & op_id idempotency."""
        assert self.executor is not None
        msgs = list(state.get("messages") or [])
        tcs = list(state.get("pending_tool_calls") or [])
        epoch = int(state.get("epoch") or 1)
        turn_idx = int(state.get("turn_idx") or 0)
        active_skill = str(state.get("active_skill") or "host_hunting")
        finish_req = bool(state.get("finish_requested"))
        consec_sql = int(state.get("consecutive_sql_turns") or 0)
        turn_tool_names: list[str] = []

        allowed_inv = {t["function"]["name"] for t in self.investigator_tools}
        for tc in tcs:
            tc_id = str(tc["id"])
            name = str(tc["function"]["name"])
            turn_tool_names.append(name)
            parsed_args, err = _parse_tool_args(tc["function"]["arguments"])
            if err or parsed_args is None:
                tool_out = json.dumps({"error": err or "Invalid arguments"})
                effects: dict[str, Any] = {}
            elif name not in allowed_inv:
                tool_out = json.dumps({"error": f"Tool {name!r} is not permitted for chain_investigator"})
                effects = {}
            else:
                op_id = make_op_id(self.thread_id, turn_idx, tc_id)
                tool_out, effects = self.executor.execute(
                    name,
                    parsed_args,
                    epoch=epoch,
                    op_id=op_id,
                    actor="core_hunter",
                    skill_loader=lambda tgt, rsn: load_skill_delta(tgt, rsn, available_surfaces=self.available_surfaces),
                )
                _log_tool_exec(scen=self.scenario_id, actor="core_hunter", turn=turn_idx, name=name, args=parsed_args, effects=effects)
                if name == "update_prediction_patch":
                    print(
                        f"[patch] scen={self.scenario_id} actor=core_hunter turn={turn_idx} "
                        f"finish={bool(parsed_args.get('finish'))} ops={_fmt_patch_ops(parsed_args.get('ops') or [])} "
                        f"res={effects.get('patch_applied')}",
                        file=sys.stderr,
                    )
            if effects.get("switched_skill"):
                active_skill = str(effects["switched_skill"])
            if effects.get("finish_requested"):
                finish_req = True
            msgs.append({"role": "tool", "tool_call_id": tc_id, "content": tool_out})

        # SQL Loop-Breaker: prevent repetitive SQL-only pagination loops
        pivoted = any(
            n in (
                "extract_attack_subgraph",
                "expand_exact_corroboration",
                "sweep_hypothesis_rules",
                "trace_process_tree",
                "correlate_host_zeek",
                "trace_lateral_movement",
                "audit_graph_isolation",
                "update_prediction_patch",
            )
            for n in turn_tool_names
        )
        if pivoted:
            consec_sql = 0
        elif any(n in ("query_unified_sql", "read_tool_result") for n in turn_tool_names):
            consec_sql += 1
        if consec_sql >= 10 and not finish_req:
            print(f"[lg-loop-breaker] scen={self.scenario_id} turn={turn_idx} consec_sql={consec_sql}", file=sys.stderr)
            # Append nudge directly inside the last tool message (keeps valid pairing!)
            msgs[-1]["content"] = (
                msgs[-1]["content"]
                + "\n[LOOP-BREAKER DIRECTIVE: Stop raw SQL pagination. Pivot immediately using `extract_attack_subgraph`, "
                "`expand_exact_corroboration`, or `update_prediction_patch` on your strongest E00x leads!]"
            )

        return {
            "messages": validate_tool_message_pairing(msgs),
            "pending_tool_calls": [],
            "active_skill": active_skill,
            "latest_rev_id": self.evidence_store.latest_rev_id(),
            "consecutive_sql_turns": consec_sql,
            "finish_requested": finish_req,
            "done_reason": "finish_requested" if finish_req else state.get("done_reason", ""),
        }

    def route_loop_gate(self, state: HuntState) -> str:
        """[Python] Decide whether to loop back for another turn or move to Critic gate."""
        if state.get("finish_requested"):
            return "critic_on_demand_gate"
        turn_idx = int(state.get("turn_idx") or 0)
        max_turns = int(state.get("max_turns") or self.max_turns)
        # Grant 1 grace turn if the final turn hit JSON parse_error/length truncation and just recovered
        grace = 1 if (state.get("last_finish_reason") == "recovered" and int(state.get("truncation_retries") or 0) == 1) else 0
        if turn_idx >= max_turns + grace:
            return "critic_on_demand_gate"
        if self._budget_remaining() < 0.008 or self._time_remaining() < 20.0:
            return "critic_on_demand_gate"
        return "cache_preserving_context"

    def node_critic_gate(self, state: HuntState) -> dict[str, Any]:
        """[Python] Trigger Stage 3 Tool-Enabled Flagship Precision Auditor whenever budget permits."""
        confirmed = self.evidence_store.list_evidence(status="confirmed", limit=300)
        cur_tas = sorted(self.evidence_store.get_ta_claims().keys())
        cur_steps = self.evidence_store.get_attack_steps()
        print(
            f"[lg-hunter-done] scen={self.scenario_id} turns={state.get('turn_idx') or 0} "
            f"done_reason={state.get('done_reason') or 'model_stop'} confirmed={len(confirmed)} "
            f"tas={cur_tas} steps={len(cur_steps)} trunc_retries={state.get('truncation_retries') or 0} "
            f"text_nudges={self._text_only_nudges}",
            file=sys.stderr,
        )
        if not self.enable_critic or not self.llm_client.is_configured:
            print(f"[lg-critic-gate] scen={self.scenario_id} triggered=False reason=disabled_or_unconfigured", file=sys.stderr)
            return {"critic_triggered": False, "critic_reason": "disabled_or_unconfigured"}
        if self._budget_remaining() < 0.08 or self._time_remaining() < 25.0:
            print(
                f"[lg-critic-gate] scen={self.scenario_id} triggered=False reason=budget_or_time_low "
                f"rem={self._budget_remaining():.4f} time={self._time_remaining():.1f}s",
                file=sys.stderr,
            )
            return {"critic_triggered": False, "critic_reason": "budget_or_time_low"}

        dids = [e["did"] for e in confirmed]
        iso_rep = self.graph.audit_isolation(dids)
        iso_rep["isolated_ev_ids"] = [
            self.evidence_store.resolve_did_to_ev_id(d) or d for d in iso_rep.get("isolated_dids", [])
        ]
        for comp in iso_rep.get("components", []):
            comp["ev_ids"] = [self.evidence_store.resolve_did_to_ev_id(d) or d for d in comp.get("dids", [])]
        self._last_isolation_report = iso_rep
        self._last_risk_diagnostics = compute_evidence_risk_diagnostics(
            self.db_path,
            self.evidence_store,
            iso_rep,
            self._tier1_ev_ids,
        )

        is_blind = not self.stage0_profile.get("tier1_pre_confirmed")
        triggered = bool(not state.get("skip_investigation") and (is_blind or bool(confirmed)))
        if triggered:
            reason = "blind_scenario_adjudication" if is_blind else "precision_and_blindspot_adjudication"
        else:
            reason = "skip_investigation_clean" if state.get("skip_investigation") else "no_confirmed_and_not_blind"
        print(
            f"[lg-critic-gate] scen={self.scenario_id} triggered={triggered} reason={reason} "
            f"confirmed={len(confirmed)} iso_ratio={iso_rep.get('isolated_ratio', 0.0)} "
            f"comps={iso_rep.get('component_count', 0)} high_risk={bool(self._last_risk_diagnostics.get('has_high_risk_non_tier1'))} "
            f"flagged={len(self._last_risk_diagnostics.get('flagged_items') or [])}",
            file=sys.stderr,
        )
        return {"critic_triggered": triggered, "critic_reason": reason}

    def route_after_critic_gate(self, state: HuntState) -> str:
        return "independent_critic" if state.get("critic_triggered") else "tactic_mapper_gate"

    @_timed_stage
    def node_independent_critic(self, state: HuntState) -> dict[str, Any]:
        """[LLM] Role 3: Precision Auditor (glm-5.3, low, <= 4 turns, 10 tools, non-TA ops only)."""
        assert self.executor is not None
        collected_ops: list[dict[str, Any]] = []
        try:
            msgs = build_precision_auditor_messages(
                scenario_id=self.scenario_id,
                evidence_store=self.evidence_store,
                isolation_report=self._last_isolation_report,
                hosts_profile=self.hosts_list,
                sources_profile=self.sources_count,
                dossier=self.stage0_profile.get("soc_hunting_dossier") or {},
                tier1_ev_ids=self._tier1_ev_ids,
                risk_diagnostics=self._last_risk_diagnostics,
                available_columns=self.available_columns,
            )
            adj_tools = get_adjudicator_tool_schemas()
            allowed_adj = {t["function"]["name"] for t in adj_tools}
            length_retries = 0
            text_nudges = 0
            turns_used = 0

            for adj_turn in range(4):
                if self._budget_remaining() < 0.008 or self._time_remaining() < 15.0:
                    break
                turns_used = adj_turn + 1
                if adj_turn == 3:
                    msgs.append(
                        {
                            "role": "user",
                            "content": (
                                "FINAL ADJUDICATION TURN: Call `update_prediction_patch(..., finish=true)` NOW with your final "
                                "retractions/confirmations/steps (or `ops=[]` if the draft is already optimal)."
                            ),
                        }
                    )
                try:
                    resp = self.llm_client.chat_completion(
                        messages=msgs,
                        tools=adj_tools,
                        max_tokens=8192,
                        temperature=0.0,
                        role="precision_auditor",
                        reasoning_effort=None,
                        scenario_id=self.scenario_id,
                        deadline_monotonic=self._llm_deadline(),
                    )
                except Exception as exc:
                    print(f"[lg-adjudicator] turn={adj_turn} error ({self.scenario_id}): {exc}", file=sys.stderr)
                    break

                fr, content, tcs = _extract_choice_info(resp)
                txt_prev = content.replace("\n", " ").strip()[:100]
                print(
                    f"[lg-critic] scen={self.scenario_id} turn={adj_turn} fr={fr} tcs={_fmt_tool_calls(tcs)} text={txt_prev!r}",
                    file=sys.stderr,
                )
                if fr == "length":
                    if length_retries < 1 and adj_turn < 3:
                        length_retries += 1
                        msgs.append(
                            {
                                "role": "user",
                                "content": "Your previous response was truncated. Keep your next call concise and invoke `update_prediction_patch(..., finish=true)` or a targeted check.",
                            }
                        )
                        continue
                    break
                if not tcs:
                    if content and text_nudges < 2 and adj_turn < 3:
                        text_nudges += 1
                        msgs.append({"role": "assistant", "content": content})
                        msgs.append(
                            {
                                "role": "user",
                                "content": "Continue adjudication: invoke verification tools or call `update_prediction_patch(..., finish=true)`.",
                            }
                        )
                        continue
                    break

                msgs.append({"role": "assistant", "content": content or "", "tool_calls": tcs})
                done_adj = False
                for tc in tcs:
                    tc_id = str(tc["id"])
                    name = str(tc["function"]["name"])
                    parsed, err = _parse_tool_args(tc["function"]["arguments"])
                    if err or parsed is None:
                        msgs.append({"role": "tool", "tool_call_id": tc_id, "content": json.dumps({"error": err or "Invalid args"})})
                        continue
                    if name not in allowed_adj:
                        msgs.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc_id,
                                "content": json.dumps({"error": f"Tool {name!r} is not permitted for precision_auditor"}),
                            }
                        )
                        continue
                    if name == "update_prediction_patch":
                        ops = parsed.get("ops") or []
                        if isinstance(ops, list):
                            # Hard guardrail: Precision Auditor handles evidence/steps ONLY; TA mutations belong to Tactic Mapper
                            ev_only = [
                                op for op in ops
                                if isinstance(op, dict) and op.get("op") in ("confirm_ev", "retract_ev", "add_step")
                            ]
                            collected_ops.extend(ev_only)
                        msgs.append({"role": "tool", "tool_call_id": tc_id, "content": json.dumps({"accepted_ops": len(ev_only) if isinstance(ops, list) else 0})})
                        if bool(parsed.get("finish")) or adj_turn == 3:
                            done_adj = True
                    else:
                        op_id = make_op_id(self.thread_id, 900 + adj_turn, tc_id)
                        tool_out, c_eff = self.executor.execute(
                            name,
                            parsed,
                            epoch=99,
                            op_id=op_id,
                            actor="independent_critic",
                        )
                        _log_tool_exec(scen=self.scenario_id, actor="precision_auditor", turn=adj_turn, name=name, args=parsed, effects=c_eff)
                        msgs.append({"role": "tool", "tool_call_id": tc_id, "content": tool_out})
                if done_adj:
                    break
            print(
                f"[lg-critic-done] scen={self.scenario_id} turns={turns_used} ops={_fmt_patch_ops(collected_ops)}",
                file=sys.stderr,
            )
        except Exception as exc:
            print(f"[lg-adjudicator] optional role failed gracefully ({self.scenario_id}): {exc}", file=sys.stderr)

        return {"pending_critic_ops": collected_ops}

    def node_apply_critic_patch(self, state: HuntState) -> dict[str, Any]:
        """[Python] Apply Critic revision patch idempotently."""
        ops = [
            op for op in (state.get("pending_critic_ops") or [])
            if isinstance(op, dict) and op.get("op") in ("confirm_ev", "retract_ev", "add_step")
        ]
        if ops:
            op_id = make_op_id(self.thread_id, 999, "critic_patch")
            res = self.evidence_store.apply_patch_ops(
                op_id=op_id,
                actor="independent_critic",
                ops=ops,
                valid_did_checker=lambda did: did in self.log_store.id_to_loc,
            )
            print(
                f"[patch] scen={self.scenario_id} actor=precision_auditor ops={_fmt_patch_ops(ops)} res={res}",
                file=sys.stderr,
            )
        return {"pending_critic_ops": [], "latest_rev_id": self.evidence_store.latest_rev_id()}

    def node_tactic_mapper_gate(self, state: HuntState) -> dict[str, Any]:
        """[Python] Decide whether Role 4 (Tactic Mapper) needs to refine TAxxxx claims."""
        if not self.enable_critic or not self.llm_client.is_configured:
            return {"tactic_triggered": False}
        if self._budget_remaining() < 0.04 or self._time_remaining() < 15.0:
            return {"tactic_triggered": False}
        confirmed = self.evidence_store.list_evidence(status="confirmed", limit=300)
        if not confirmed:
            return {"tactic_triggered": False}
        current_ta_map = {
            k: list(v.get("top_ev_ids") or [])[:3]
            for k, v in sorted(self.evidence_store.get_ta_claims().items())
        }
        self._last_ta_warnings = audit_ta_evidence_consistency(self.evidence_store, self.db_path)
        triggered = bool(not state.get("skip_investigation") or bool(self._last_ta_warnings) or not current_ta_map)
        print(
            f"[lg-tactic-gate] scen={self.scenario_id} triggered={triggered} confirmed={len(confirmed)} "
            f"cur_tas={sorted(current_ta_map)} warnings={len(self._last_ta_warnings)}",
            file=sys.stderr,
        )
        return {"tactic_triggered": triggered}

    def route_after_tactic_gate(self, state: HuntState) -> str:
        return "tactic_mapper" if state.get("tactic_triggered") else "build_and_validate"

    def _missing_tactic_counterevidence(
        self, op: dict[str, Any], confirmed_evs: set[str],
    ) -> bool:
        ta_id = str(op.get("ta") or op.get("ta_id") or "").strip().upper()
        clearing = op["op"] == "remove_ta" or (op.get("top_ev_ids") == [] and not op.get("ev_ids"))
        protected = set(self._tier1_ta_map.get(ta_id, []))
        if not (clearing and protected and protected <= confirmed_evs):
            return False
        cited = op.get("ev_ids")
        if isinstance(cited, str):
            cited = [cited]
        return not isinstance(cited, list) or not any(
            str(ref).strip().upper() in confirmed_evs for ref in cited
        )

    @_timed_stage
    def node_tactic_mapper(self, state: HuntState) -> dict[str, Any]:
        """[LLM] Role 4: ATT&CK Tactic Mapper (glm-5.3, medium, <= 4 turns, 6 tools)."""
        assert self.executor is not None
        collected_ops: list[dict[str, Any]] = []
        try:
            msgs = build_tactic_mapper_messages(
                scenario_id=self.scenario_id,
                evidence_store=self.evidence_store,
                tier1_tas=self._tier1_tas,
                ta_consistency_warnings=self._last_ta_warnings,
                available_columns=self.available_columns,
            )
            ta_tools = get_tactic_mapper_tool_schemas()
            allowed_ta = {t["function"]["name"] for t in ta_tools}
            confirmed_evs = {
                str(e["ev_id"]).upper()
                for e in self.evidence_store.list_evidence(status="confirmed", limit=None)
            }
            length_retries = 0
            text_nudges = 0
            turns_used = 0

            for ta_turn in range(4):
                if self._budget_remaining() < 0.02 or self._time_remaining() < 10.0:
                    break
                turns_used = ta_turn + 1
                if ta_turn == 3:
                    msgs.append(
                        {
                            "role": "user",
                            "content": (
                                "FINAL TACTIC MAPPING TURN: Call `update_prediction_patch(..., finish=true)` NOW with your "
                                "`set_ta` / `remove_ta` ops (or `ops=[]` if current TAs are already exact)."
                            ),
                        }
                    )
                try:
                    resp = self.llm_client.chat_completion(
                        messages=msgs,
                        tools=ta_tools,
                        max_tokens=8192,
                        temperature=0.0,
                        role="tactic_mapper",
                        reasoning_effort=None,
                        scenario_id=self.scenario_id,
                        deadline_monotonic=self._llm_deadline(),
                    )
                except Exception as exc:
                    print(f"[lg-tactic] turn={ta_turn} error ({self.scenario_id}): {exc}", file=sys.stderr)
                    break

                fr, content, tcs = _extract_choice_info(resp)
                txt_prev = content.replace("\n", " ").strip()[:100]
                print(
                    f"[lg-tactic] scen={self.scenario_id} turn={ta_turn} fr={fr} tcs={_fmt_tool_calls(tcs)} text={txt_prev!r}",
                    file=sys.stderr,
                )
                if fr == "length":
                    if length_retries < 1 and ta_turn < 3:
                        length_retries += 1
                        msgs.append(
                            {
                                "role": "user",
                                "content": "Your previous response was truncated. Keep your next call concise and invoke `update_prediction_patch(..., finish=true)`.",
                            }
                        )
                        continue
                    break
                if not tcs:
                    if content and text_nudges < 2 and ta_turn < 3:
                        text_nudges += 1
                        msgs.append({"role": "assistant", "content": content})
                        msgs.append(
                            {
                                "role": "user",
                                "content": "Continue tactic mapping: inspect evidence/guidance or call `update_prediction_patch(..., finish=true)`.",
                            }
                        )
                        continue
                    break
                msgs.append({"role": "assistant", "content": content or "", "tool_calls": tcs})
                done_ta = False
                for tc in tcs:
                    tc_id = str(tc["id"])
                    name = str(tc["function"]["name"])
                    parsed, err = _parse_tool_args(tc["function"]["arguments"])
                    if err or parsed is None:
                        msgs.append({"role": "tool", "tool_call_id": tc_id, "content": json.dumps({"error": err or "Invalid args"})})
                        continue
                    if name not in allowed_ta:
                        msgs.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc_id,
                                "content": json.dumps({"error": f"Tool {name!r} is not permitted for tactic_mapper"}),
                            }
                        )
                        continue
                    if name == "update_prediction_patch":
                        ops = parsed.get("ops") or []
                        accepted = []
                        blocked = []
                        if isinstance(ops, list):
                            for op in ops:
                                if not isinstance(op, dict) or op.get("op") not in ("set_ta", "remove_ta"):
                                    continue
                                if self._missing_tactic_counterevidence(op, confirmed_evs):
                                    blocked.append(op.get("ta") or op.get("ta_id"))
                                else:
                                    accepted.append(op)
                        collected_ops.extend(accepted)
                        receipt: dict[str, Any] = {"accepted_ta_ops": len(accepted)}
                        if blocked:
                            receipt.update(
                                blocked_protected_tas=blocked,
                                action="Supply confirmed contradictory E00x records in ev_ids, or leave the protected claim unchanged.",
                            )
                        msgs.append({"role": "tool", "tool_call_id": tc_id, "content": json.dumps(receipt)})
                        if (bool(parsed.get("finish")) and not blocked) or ta_turn == 3:
                            done_ta = True
                    else:
                        op_id = make_op_id(self.thread_id, 950 + ta_turn, tc_id)
                        tool_out, ta_eff = self.executor.execute(
                            name,
                            parsed,
                            epoch=98,
                            op_id=op_id,
                            actor="tactic_mapper",
                        )
                        _log_tool_exec(scen=self.scenario_id, actor="tactic_mapper", turn=ta_turn, name=name, args=parsed, effects=ta_eff)
                        msgs.append({"role": "tool", "tool_call_id": tc_id, "content": tool_out})
                if done_ta:
                    break
            print(
                f"[lg-tactic-done] scen={self.scenario_id} turns={turns_used} ops={_fmt_patch_ops(collected_ops)}",
                file=sys.stderr,
            )
        except Exception as exc:
            print(f"[lg-tactic] optional role failed gracefully ({self.scenario_id}): {exc}", file=sys.stderr)

        return {"pending_tactic_ops": collected_ops}

    def node_apply_tactic_patch(self, state: HuntState) -> dict[str, Any]:
        """[Python] Apply Tactic Mapper TA-only patch idempotently with anchor-preservation merge."""
        raw_ops = [
            dict(op)
            for op in (state.get("pending_tactic_ops") or [])
            if isinstance(op, dict) and op.get("op") in ("set_ta", "remove_ta")
        ]
        existing_claims = self.evidence_store.get_ta_claims()
        confirmed_evs = {
            str(e["ev_id"]).upper()
            for e in self.evidence_store.list_evidence(status="confirmed", limit=None)
        }
        ops: list[dict[str, Any]] = []
        for op in raw_ops:
            ta_id = str(op.get("ta") or op.get("ta_id") or "").strip().upper()
            if self._missing_tactic_counterevidence(op, confirmed_evs):
                print(f"[tactic-review] {ta_id}: retained rule claim; no contradictory evidence cited", file=sys.stderr)
                continue
            if op.get("op") == "set_ta":
                # The final mapper uses an explicitly empty anchor list to clear a claim.
                # A missing field or a populated legacy ev_ids field has different semantics.
                if op.get("top_ev_ids") == [] and not op.get("ev_ids"):
                    ops.append({**op, "op": "remove_ta"})
                    continue
                if ta_id in existing_claims:
                    kept_existing = [
                        str(x)
                        for x in (existing_claims[ta_id].get("top_ev_ids") or [])
                        if str(x).upper() in confirmed_evs
                    ]
                    new_refs = op.get("top_ev_ids") or op.get("ev_ids") or []
                    if isinstance(new_refs, str):
                        new_refs = [new_refs]
                    merged: list[str] = []
                    for ref in kept_existing + [str(x) for x in new_refs]:
                        if ref and ref not in merged:
                            merged.append(ref)
                        if len(merged) >= 3:
                            break
                    if merged:
                        op["top_ev_ids"] = merged
            ops.append(op)
        if ops:
            op_id = make_op_id(self.thread_id, 1000, "tactic_patch")
            res = self.evidence_store.apply_patch_ops(
                op_id=op_id,
                actor="tactic_mapper",
                ops=ops,
                valid_did_checker=lambda did: did in self.log_store.id_to_loc,
            )
            print(
                f"[patch] scen={self.scenario_id} actor=tactic_mapper ops={_fmt_patch_ops(ops)} res={res}",
                file=sys.stderr,
            )
        return {"pending_tactic_ops": [], "latest_rev_id": self.evidence_store.latest_rev_id()}

    def node_build_and_validate(self, state: HuntState) -> dict[str, Any]:
        """[Python] Deterministic assembly & strict contract validation."""
        pred, report = build_and_validate_prediction(
            evidence_store=self.evidence_store,
            log_store=self.log_store,
            fallback_stage0_tas=self.fallback_stage0_tas,
            fallback_stage0_ids=self.fallback_stage0_ids,
            ta_subset_sync=self.ta_subset_sync,
        )
        from .expansion_review import review_expansion
        anchors = [self.evidence_store.resolve_ref_to_did(ev) for ev in self._tier1_ev_ids]
        anchor_tactics = {ta: [self.evidence_store.resolve_ref_to_did(ev) for ev in evs]
                          for ta, evs in self._tier1_ta_map.items()}
        pred, review = review_expansion(pred, anchors, anchor_tactics, self.db_path)
        validate_prediction_contract(pred, self.log_store.id_to_loc)
        report.update(ta_count=len(pred["ta_physical_ids"]), id_count=len(pred["physical_id_set"]))
        report["termination_reason"] = state.get("done_reason") or "pipeline_completed"
        (self.workdir / "expansion-review.json").write_text(json.dumps(review), encoding="utf-8")
        retracted_cnt = len(self.evidence_store.retracted_dids())
        ta_counts = {k: len(v) for k, v in sorted(pred["ta_physical_ids"].items())}
        print(
            f"[submit-lg] scen={self.scenario_id} elapsed={time.monotonic() - self._start_mono:.1f}s "
            f"stage0_ids={len(self._tier1_ev_ids)} final_ids={len(pred['physical_id_set'])} retracted={retracted_cnt} "
            f"stage0_tas={self._tier1_tas} final_tas={sorted(pred['ta_physical_ids'])} ta_counts={ta_counts} "
            f"fallback={report.get('used_stage0_fallback')} warnings={report.get('warnings', [])[:5]}",
            file=sys.stderr,
        )
        return {"prediction": pred, "validation_report": report}

    @_timed_stage
    def node_selected_log_mapper(self, state: HuntState) -> dict[str, Any]:
        pred, mapping = map_selected(state["prediction"], self.db_path)
        validate_prediction_contract(pred, self.log_store.id_to_loc)
        persist_receipt(self.workdir, mapping)
        return {"prediction": pred, "technique_links": mapping["links"], "validation_report": dict(state["validation_report"], ta_count=len(pred["ta_physical_ids"]))}

    @_timed_stage
    def node_technique_worker(self,state: HuntState) -> dict[str, Any]:
        from .technique_worker import interpret
        import os,json
        pred, audit = interpret(state["prediction"],state.get("technique_links",[]),self.db_path,os.environ.get("TECHNIQUE_MODE","full"))
        validate_prediction_contract(pred,self.log_store.id_to_loc)
        (self.workdir/"technique-worker.json").write_text(json.dumps(audit),encoding="utf8")
        return {"prediction":pred,"validation_report":dict(state["validation_report"],ta_count=len(pred["ta_physical_ids"]),id_count=len(pred["physical_id_set"]))}

    @_timed_stage
    def node_atomic_submit(self, state: HuntState) -> dict[str, Any]:
        """[Python] Deterministic atomic `predict.json` write + receipt persistence."""
        receipt = atomic_submit_prediction(
            prediction=state["prediction"],
            validation_report=state["validation_report"],
            evidence_store=self.evidence_store,
            output_path=self.output_path,
        )
        if self.checkpoint is not None and self.output_path is not None:
            self.checkpoint.update(run=self.run_id, scenario=self.scenario_id,
                                   index=hashlib.sha256(self.log_store.index_path.read_bytes()).hexdigest(),
                                   answer=hashlib.sha256(self.output_path.read_bytes()).hexdigest())
        return {"submission_receipt": receipt}

    # ========================================================================
    # Graph Compilation & Execution (Official LangGraph + Safe Fallback)
    # ========================================================================

    def _run_with_langgraph(self, initial_state: HuntState) -> HuntState:
        from langgraph.graph import END, START, StateGraph  # type: ignore

        builder = StateGraph(HuntState)
        builder.add_node("stage0_profile_and_tools", self.node_stage0)
        builder.add_node("triage_scout", self.node_triage_scout)
        builder.add_node("cache_preserving_context", self.node_context)
        builder.add_node("core_hunter", self.node_core_hunter)
        builder.add_node("truncation_recover", self.node_truncation_recover)
        builder.add_node("tool_exec_and_cache", self.node_tool_exec)
        builder.add_node("critic_on_demand_gate", self.node_critic_gate)
        builder.add_node("independent_critic", self.node_independent_critic)
        builder.add_node("apply_critic_patch", self.node_apply_critic_patch)
        builder.add_node("tactic_mapper_gate", self.node_tactic_mapper_gate)
        builder.add_node("tactic_mapper", self.node_tactic_mapper)
        builder.add_node("apply_tactic_patch", self.node_apply_tactic_patch)
        builder.add_node("build_and_validate", self.node_build_and_validate)
        builder.add_node("selected_log_mapper", self.node_selected_log_mapper)
        builder.add_node("technique_worker", self.node_technique_worker)
        builder.add_node("atomic_submit", self.node_atomic_submit)

        builder.add_edge(START, "stage0_profile_and_tools")
        builder.add_conditional_edges(
            "stage0_profile_and_tools",
            self.route_after_stage0,
            {
                "triage_scout": "triage_scout",
                "build_and_validate": "build_and_validate",
            },
        )
        builder.add_conditional_edges(
            "triage_scout",
            self.route_after_triage,
            {
                "cache_preserving_context": "cache_preserving_context",
                "tactic_mapper_gate": "tactic_mapper_gate",
            },
        )
        builder.add_edge("cache_preserving_context", "core_hunter")
        builder.add_conditional_edges(
            "core_hunter",
            self.route_after_hunter,
            {
                "truncation_recover": "truncation_recover",
                "tool_exec_and_cache": "tool_exec_and_cache",
                "cache_preserving_context": "cache_preserving_context",
                "critic_on_demand_gate": "critic_on_demand_gate",
            },
        )
        builder.add_conditional_edges(
            "truncation_recover",
            self.route_loop_gate,
            {
                "cache_preserving_context": "cache_preserving_context",
                "critic_on_demand_gate": "critic_on_demand_gate",
            },
        )
        builder.add_conditional_edges(
            "tool_exec_and_cache",
            self.route_loop_gate,
            {
                "cache_preserving_context": "cache_preserving_context",
                "critic_on_demand_gate": "critic_on_demand_gate",
            },
        )
        builder.add_conditional_edges(
            "critic_on_demand_gate",
            self.route_after_critic_gate,
            {
                "independent_critic": "independent_critic",
                "tactic_mapper_gate": "tactic_mapper_gate",
            },
        )
        builder.add_edge("independent_critic", "apply_critic_patch")
        builder.add_edge("apply_critic_patch", "tactic_mapper_gate")
        builder.add_conditional_edges(
            "tactic_mapper_gate",
            self.route_after_tactic_gate,
            {
                "tactic_mapper": "tactic_mapper",
                "build_and_validate": "build_and_validate",
            },
        )
        builder.add_edge("tactic_mapper", "apply_tactic_patch")
        builder.add_edge("apply_tactic_patch", "build_and_validate")
        builder.add_edge("build_and_validate", "selected_log_mapper")
        builder.add_edge("selected_log_mapper", "technique_worker")
        builder.add_edge("technique_worker", "atomic_submit")
        builder.add_edge("atomic_submit", END)

        checkpointer = None
        ckpt_conn = None
        if self.use_langgraph_checkpointer:
            try:
                from langgraph.checkpoint.sqlite import SqliteSaver  # type: ignore

                ckpt_conn = sqlite3.connect(str(self.workdir / "checkpoints.db"), check_same_thread=False)
                checkpointer = SqliteSaver(ckpt_conn)
            except Exception:
                from langgraph.checkpoint.memory import MemorySaver  # type: ignore

                checkpointer = MemorySaver()

        try:
            app = builder.compile(checkpointer=checkpointer)
            rec_limit = max(160, self.max_turns * 6 + 40)
            config = {"configurable": {"thread_id": self.thread_id}, "recursion_limit": rec_limit}
            return app.invoke(initial_state, config=config)
        finally:
            if ckpt_conn is not None:
                ckpt_conn.close()

    def _run_fallback_state_machine(self, initial_state: HuntState) -> HuntState:
        """Exact-semantics deterministic executor when `langgraph` package is absent on host."""
        state: HuntState = dict(initial_state)  # type: ignore[assignment]
        state.update(self.node_stage0(state))
        nxt = self.route_after_stage0(state)
        guard = 0
        max_guard = max(160, self.max_turns * 6 + 40)
        while nxt != "END" and guard < max_guard:
            guard += 1
            if nxt == "triage_scout":
                state.update(self.node_triage_scout(state))
                nxt = self.route_after_triage(state)
            elif nxt == "cache_preserving_context":
                state.update(self.node_context(state))
                state.update(self.node_core_hunter(state))
                nxt = self.route_after_hunter(state)
            elif nxt == "truncation_recover":
                state.update(self.node_truncation_recover(state))
                nxt = self.route_loop_gate(state)
            elif nxt == "tool_exec_and_cache":
                state.update(self.node_tool_exec(state))
                nxt = self.route_loop_gate(state)
            elif nxt == "critic_on_demand_gate":
                state.update(self.node_critic_gate(state))
                nxt = self.route_after_critic_gate(state)
            elif nxt == "independent_critic":
                state.update(self.node_independent_critic(state))
                state.update(self.node_apply_critic_patch(state))
                nxt = "tactic_mapper_gate"
            elif nxt == "tactic_mapper_gate":
                state.update(self.node_tactic_mapper_gate(state))
                nxt = self.route_after_tactic_gate(state)
            elif nxt == "tactic_mapper":
                state.update(self.node_tactic_mapper(state))
                state.update(self.node_apply_tactic_patch(state))
                nxt = "build_and_validate"
            elif nxt == "build_and_validate":
                state.update(self.node_build_and_validate(state))
                state.update(self.node_selected_log_mapper(state))
                state.update(self.node_technique_worker(state))
                state.update(self.node_atomic_submit(state))
                nxt = "END"
            else:
                break
        return state

    def run(self) -> dict[str, Any]:
        """Run end-to-end hunting graph and return validated `predict.json` dict."""
        initial_state: HuntState = {
            "run_id": self.run_id,
            "scenario_id": self.scenario_id,
            "thread_id": self.thread_id,
            "max_turns": self.max_turns,
        }
        try:
            try:
                import langgraph  # type: ignore  # noqa: F401

                final_state = self._run_with_langgraph(initial_state)
            except ImportError:
                final_state = self._run_fallback_state_machine(initial_state)
            return final_state["prediction"]
        finally:
            # Optional late work may still have a paid request to settle. The
            # graph has already written its answer and never consumes it.
            if self._late_investigations:
                wait(self._late_investigations)
            self.evidence_store.close()
