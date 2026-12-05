from __future__ import annotations

import hashlib
import json
import os
from contextlib import closing
import sqlite3
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, TypedDict

from submission_agent.budget_ledger import BudgetLedger
from submission_agent.context_builder import (
    maybe_reset_epoch,
    build_hunter_system_prompt, build_initial_user_message, build_tactic_mapper_messages,
)
from submission_agent.mid_layer import exact_twins
from submission_agent.expansion_review import review_store, review_evidence, STRONG_NATIVE_IDS
from submission_agent.fleet_baseline import lookup_profile
from submission_agent.detectors import scan_linux_logs, scan_web_logs, scan_zeek_logs
from submission_agent.incremental_predictor import select_recovery_refs
from submission_agent.evidence_store import EvidenceStore, ROLE_OPERATIONS, make_op_id
from submission_agent.incremental_predictor import (
    atomic_submit_prediction,
    build_and_validate_prediction,
    validate_prediction_contract,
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
    get_role_tool_schemas,
    run_peer_group_outliers,
    run_rita_zeek_hunting,
    scan_hijack_and_lolbas,
    scan_windows_security_high_signal,
)
from submission_agent.log_store import ScenarioLogStore
from submission_agent.unified_engine import UnifiedScanResult
from submission_agent.zircolite_tool import ZircoliteRunner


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
        max_turns: int = 18,
        time_budget_seconds: float = 300.0,
        enable_critic: bool | None = None,
        zero_a_rules: bool | None = None,
        deadline_monotonic: float | None = None,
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
        self.max_explore_turns = max(1, int(max_turns))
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
        self._has_a_series_tier1: bool = False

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
        self._tier1_ev_ids: list[str] = []
        self.native_behavior_ids: set[str] = set()
        self._tier1_tas: list[str] = []
        self._tier1_ta_map: dict[str, list[str]] = {}
        self.deadline_monotonic = deadline_monotonic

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

    def node_stage0(self, state: dict[str, Any]) -> dict[str, Any]:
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
            return {"done_reason": "deadline_exhausted_before_stage0"}
        t0 = time.monotonic()
        zr = ZircoliteRunner(self.log_store, self.workdir / "stage0_zircolite")

        # 1 & 2. Run Tier-1 unified_engine + Routed Tier-2 Sigma scan CONCURRENTLY!
        def _run_unified() -> Any:
            rem = self._time_remaining()
            if rem <= 0.5:
                return UnifiedScanResult(warnings=["Skipped unified scan due to exhausted deadline"])
            u_timeout = max(1, min(180, int(rem * 0.75)))
            if self.zero_a_rules:
                return zr.unified_engine.run(timeout_seconds=u_timeout, zero_a=True)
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

        # Known complete rule chains initialize the draft. Additional alerts remain visible to the hunter.
        weak_unified = [d for d in tier1_dets if "detection.context" in d.get("tags", ()) or d["title"].split()[0] == "B09"
                        or (self._has_a_series_tier1 and d["title"].startswith("HP "))]
        tier1_dets = [d for d in tier1_dets if d not in weak_unified]
        # The Windows kernel elevation signature checks SYSTEM execution with an abnormal parent.
        # Other Sigma hits participate in context clusters, without blanket promotion by severity.
        strong_sigma = STRONG_NATIVE_IDS
        self.native_behavior_ids = {str(m.get("physical_record_id") or m.get("did")) for d in tier2_dets
                                    if d.get("id") in strong_sigma for m in d.get("matches", [])
                                    if m.get("physical_record_id") or m.get("did")}
        if not self._has_a_series_tier1:
            tier1_dets.extend(d for d in tier2_dets if d.get("id") in strong_sigma)
        tier2_dets = weak_unified + [d for d in tier2_dets if self._has_a_series_tier1 or d.get("id") not in strong_sigma]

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
        preconfirm_evs: list[str] = []
        preconfirm_ta_evs: dict[str, list[str]] = defaultdict(list)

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
                    provenance_ref="STAGE0_T1",
                    rationale=f"High-precision Tier-1 cross-source correlation: {title}",
                )
                ev_list.append(ev)
                if ev not in preconfirm_evs:
                    preconfirm_evs.append(ev)
                for ta in ta_ids:
                    if ta == "TA0004" and det.get("id") in STRONG_NATIVE_IDS:
                        continue
                    if ev not in preconfirm_ta_evs[ta] and len(preconfirm_ta_evs[ta]) < 3:
                        preconfirm_ta_evs[ta].append(ev)
            if ev_list:
                # Show ALL ev_ids (no [:6] truncation!) so Agent sees every pre-confirmed anchor
                tier1_seeds.append({"rule": title, "tas": ta_ids, "count": len(ev_list), "ev_ids": ev_list})

        tier2_seeds: list[dict[str, Any]] = []
        for det in tier2_dets:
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
                    rationale=f"Candidate behavior requiring independent corroboration: {title}",
                )
                ev_list.append(ev)
            if ev_list:
                tier2_seeds.append({"severity":str(det.get("rule_level") or "").lower(),"context":det.get("evidence_class")=="context" or "detection.context" in det.get("tags",[]) or det in weak_unified, "strong_behavior":det.get("id") in STRONG_NATIVE_IDS, "rule": title, "tas": ta_ids, "count": len(ev_list), "ev_ids": ev_list})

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

        from submission_agent.signal_clusters import candidate_clusters
        rare_dids = {hit.get("sample_did") for hit in peer_proc_res.get("outliers", []) if hit.get("host_cnt") == 1}
        clusters = candidate_clusters(self.db_path, tier2_dets, rare_dids)
        for cluster in clusters:
            cluster["ev_ids"]=[self.evidence_store.register_evidence(did) for did in cluster["ids"]]
        self._tier1_ev_ids = list(preconfirm_evs)
        self._tier1_tas = sorted(preconfirm_ta_evs.keys())
        self._tier1_ta_map = {ta: list(evs)[:3] for ta, evs in sorted(preconfirm_ta_evs.items())}
        self.system_prompt = build_hunter_system_prompt(self.available_columns)
        fleet_context = []
        if self.db_path:
            with closing(sqlite3.connect(self.db_path.as_uri()+"?mode=ro", uri=True)) as db:
                fleet_context = [dict(baseline_ubiquitous=True, hosts=k, total_hosts=n, pattern=p, sample_did=did)
                                for p,k,n,did in db.execute("SELECT pattern,hosts,total_hosts,min(did) FROM fleet_background GROUP BY pattern,hosts,total_hosts ORDER BY hosts DESC,pattern LIMIT 20")]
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
            "fleet_baseline": fleet_context,
            "independent_clusters": clusters,
        }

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
        return {"done_reason": ""}

    def skip_investigation(self) -> bool:
        unexplained, _ = has_unexplained_stage0_leads(self.stage0_profile, self._tier1_ev_ids)
        if unexplained or not self._has_a_series_tier1:
            return False
        families = {}
        tactics = set()
        for seed in self.stage0_profile.get("tier1_pre_confirmed", []):
            code = seed["rule"].split()[0]
            if len(code) != 3 or code[0] != "A" or not code[1:].isdigit():
                continue
            families[code] = {self.evidence_store.resolve_ref_to_did(ref) for ref in seed["ev_ids"]}
            tactics.update(seed["tas"])
        if len(families) < 2 or len(tactics) < 2:
            return False
        records = set.union(*families.values()) - {None}
        isolation = self.graph.audit_isolation(sorted(records))
        return len(records) >= 2 and len(isolation["components"]) == 1 and not isolation["isolated_dids"]

    def _check_fleet_confirmations(self, ops):
        if self.db_path is None:
            return ops, []
        store = self.evidence_store
        def references(op):
            refs = op.get("ev_ids") or op.get("ids") or []
            return [refs] if isinstance(refs, str) else refs

        resolved = {ref:store.resolve_ref_to_did(ref) for op in ops if op["op"] == "confirm_ev"
                    for ref in references(op)}
        requested = set(resolved.values()) - {None}
        if not requested:
            return ops, []
        with closing(sqlite3.connect(self.db_path.as_uri()+"?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            flagged = lookup_profile(db, sorted(requested))
        if not flagged:
            return ops, []
        current = {r["did"] for r in store.list_evidence(status="confirmed", limit=None)}
        anchors = [store.resolve_ref_to_did(ref) for ref in self._tier1_ev_ids]
        review = review_evidence(self.db_path, sorted(current | requested), anchors, self.native_behavior_ids)
        denied = set(flagged).intersection(review["excluded_ids"])
        accepted = []
        for op in ops:
            if op["op"] != "confirm_ev":
                accepted.append(op)
                continue
            kept = [ref for ref in references(op) if resolved[ref] not in denied]
            if kept:
                patch = dict(op, ev_ids=kept)
                patch.pop("ids", None)
                accepted.append(patch)
        return accepted, sorted(denied)

    def _run_role(self, role, messages, turns):
        schemas = get_role_tool_schemas(role)
        applied = []
        has_finalize = role in ("hunter", "hunter_flagship", "tactic_mapper")
        def state_for_role():
            if role == "tactic_mapper":
                return self.evidence_store.get_ta_claims()
            return ([row["did"] for row in self.evidence_store.list_evidence(status="confirmed",limit=None)],
                    self.evidence_store.get_attack_steps())
        epoch = 0
        finish_next = False
        finalize_attempts = 0
        retry_finalize = False
        for turn in range(1, turns + 1 + 2 * int(has_finalize)):
            if turn > turns + 1 and not retry_finalize:
                break
            if role=="tactic_mapper" and not finish_next and turn<=turns:
                finish_next=self.llm_client.mapper_needs_finalize(self.scenario_id,messages,schemas)
            finalize = turn > turns or finish_next
            if finalize:
                finalize_attempts += 1
                if finalize_attempts>2:
                    break
                messages.append({"role": "user", "content": "Finalize now. Commit all verified discoveries from the preceding tool results."})
            if role in ("hunter","hunter_flagship") and not finalize:
                rebuilt,epoch,_=maybe_reset_epoch(messages, system_prompt=self.system_prompt,
                    evidence_store=self.evidence_store, active_skill=role, epoch=epoch)
                messages[:]=rebuilt
                if turn==max(2,turns//2):
                    hints=compute_chain_gap_hints(self.db_path,self.evidence_store)
                    if hints:
                        messages.append({"role":"user","content":json.dumps({"chain_gaps":hints})})
            tools = schemas
            if self._time_remaining() <= 0.5:
                break
            if role in ("hunter", "hunter_flagship", "retract_auditor") and not finalize and self.budget_ledger is not None:
                if self.budget_ledger.scenario_remaining_rmb(self.scenario_id, protect_tail=True) < 0.008:
                    print(f"[role-budget] role={role} turn={turn} reason=tail_reserve", file=sys.stderr)
                    if role == "retract_auditor":
                        break
                    continue
            if finalize:
                print(f"[role-finalize] role={role} turn={turn}", file=sys.stderr)
            try:
                response = self.llm_client.chat_completion(messages=list(messages), tools=tools,
                    max_tokens={"hunter":16384,"hunter_flagship":12288,"retract_auditor":8192,"tactic_mapper":8192}[role], role=role, finalize=finalize,
                    scenario_id=self.scenario_id, deadline_monotonic=self._llm_deadline())
            except BudgetExceededError:
                print(f"[role-budget] role={role} turn={turn} reason=reservation_denied", file=sys.stderr)
                if role in ("hunter","hunter_flagship") and not finalize:
                    continue
                break
            before = self.evidence_store.latest_rev_id()
            initial_state = state_for_role() if finalize else None
            reason, content, calls = _extract_choice_info(response)
            def trace(name, ops, error=None):
                with (self.workdir/"tool-trace.jsonl").open("a", encoding="utf8") as log:
                    log.write(json.dumps(dict(role=role, turn=turn, finalize=finalize, tool=name,
                                              ops=ops, error=error, revision=self.evidence_store.latest_rev_id()))+"\n")
            if reason == "length" or not calls:
                trace(None, [], "finish_reason="+reason+"; no complete call")
                retry_finalize = finalize
                messages.extend([{"role": "assistant", "content": content},
                                 {"role": "user", "content": "Return a complete, concise tool call. Partial calls were discarded."}])
                continue
            messages.append({"role": "assistant", "content": content, "tool_calls": calls})
            finished = False
            patch_warning = False
            permitted = {"update_prediction_patch"} if finalize else {t["function"]["name"] for t in tools}
            operations = set(ROLE_OPERATIONS[role])
            for call in calls:
                fn = call["function"]
                verbs = []
                try:
                    args = json.loads(fn["arguments"])
                    if fn["name"] not in permitted:
                        raise ValueError(f"{role} cannot invoke {fn['name']}")
                    if not isinstance(args, dict):
                        raise ValueError("Expected a JSON object")
                    rejected = []
                    denied = []
                    if fn["name"] == "update_prediction_patch":
                        requested = args.get("ops", [])
                        if not isinstance(requested, list) or not all(isinstance(op, dict) for op in requested):
                            raise ValueError("ops must be a list of objects")
                        verbs = [str(op.get("op", ""))[:32] for op in requested]
                        rejected = [op for op in requested if op.get("op") not in operations]
                        args["ops"] = [op for op in requested if op.get("op") in operations]
                        if rejected and not args["ops"]:
                            raise ValueError(f"{role} cannot apply the requested operations")
                        if role in ("hunter","hunter_flagship"):
                            args["ops"], denied = self._check_fleet_confirmations(args["ops"])
                    output, effects = self.executor.execute(fn["name"], args, actor=role,
                        op_id=make_op_id(self.thread_id + ":" + role, turn, call["id"]))
                    if fn["name"] == "update_prediction_patch":
                        applied.extend(args["ops"])
                    if effects.get("patch_applied", {}).get("warnings"):
                        patch_warning = True
                    if rejected:
                        output = json.dumps({"applied": json.loads(output), "denied_operations": rejected})
                    if denied:
                        output = json.dumps({**json.loads(output), "denied_fleet_ids": denied})
                    finished |= bool(effects.get("finish_requested"))
                    trace(fn["name"], verbs, json.loads(output).get("warnings") if fn["name"]=="update_prediction_patch" else None)
                except ValueError as error:
                    trace(fn["name"], verbs, str(error)[:300])
                    output = json.dumps({"error": str(error)})
                messages.append({"role": "tool", "tool_call_id": call["id"], "content": output})
            retry_finalize = finalize and (self.evidence_store.latest_rev_id() == before or
                                           patch_warning and state_for_role() == initial_state)
            if finish_next and finalize and not retry_finalize:
                break
            if finished and not retry_finalize:
                break
        return applied

    def _mid_layer(self):
        store = self.evidence_store
        seeds = [e["did"] for e in store.list_evidence(status="confirmed", limit=None)]
        twins = exact_twins(self.db_path, seeds)
        retracted = store.retracted_dids()
        ops = [{"op": "confirm_ev", "ev_ids": [did], "reason": f"{key} cross-source twin of {anchor}"}
               for did, (anchor, key) in sorted(twins.items()) if did not in retracted]
        if ops:
            store.apply_patch_ops(op_id="mid_twins", actor="mid_layer_corroborator", ops=ops,
                                  valid_did_checker=self.log_store.id_to_loc.__contains__)
        anchors = [store.resolve_ref_to_did(ref) for ref in self._tier1_ev_ids]
        review = review_store(store, self.db_path, anchors, self.native_behavior_ids)
        (self.workdir / "expansion-review.json").write_text(json.dumps(review),encoding="utf8")

    def _audit_risks(self):
        confirmed = self.evidence_store.list_evidence(status="confirmed", limit=None)
        if not confirmed:
            return {}
        isolation = self.graph.audit_isolation([e["did"] for e in confirmed])
        isolation["isolated_ev_ids"] = [self.evidence_store.resolve_did_to_ev_id(did)
                                        for did in isolation.get("isolated_dids", [])]
        risks = compute_evidence_risk_diagnostics(self.db_path, self.evidence_store, isolation, self._tier1_ev_ids)
        if self.db_path:
            with closing(sqlite3.connect(self.db_path.as_uri()+"?mode=ro", uri=True)) as db:
                db.row_factory = sqlite3.Row
                profiles = lookup_profile(db, [e["did"] for e in confirmed])
            if profiles:
                risks["baseline_ubiquitous"] = profiles
        return risks if risks["has_high_risk_non_tier1"] or risks.get("baseline_ubiquitous") else {}

    def node_tactic_mapper(self, state):
        if self.budget_ledger is not None:
            self.budget_ledger.begin_mapper(self.scenario_id)
        messages = build_tactic_mapper_messages(scenario_id=self.scenario_id, evidence_store=self.evidence_store,
            deterministic_report=state.get("deterministic_report"), tier1_tas=self._tier1_tas, db_path=self.db_path, available_columns=self.available_columns)
        ops = self._run_role("tactic_mapper", messages, 4)
        return {"pending_tactic_ops": ops, "applied_count": len(ops)}

    def run(self):
        store = self.evidence_store
        try:
            state = self.node_stage0({})
            self._publish()
            online = self.llm_client.is_configured and not state["done_reason"]
            if online and not self.skip_investigation():
                messages = [{"role": "system", "content": self.system_prompt},
                            {"role": "user", "content": build_initial_user_message(self.stage0_profile)}]
                self._run_role("hunter", messages, self.max_explore_turns)
                gaps = compute_chain_gap_hints(self.db_path,store)
                available = self.budget_ledger and self.budget_ledger.scenario_remaining_rmb(self.scenario_id,protect_tail=True)>=0.25
                if not self._has_a_series_tier1 and available and (len(store.list_evidence(status="confirmed",limit=12))<12 or gaps):
                    self._run_role("hunter_flagship",[
                        {"role":"system","content":self.system_prompt},
                        {"role":"user","content":build_initial_user_message(self.stage0_profile)},
                        {"role":"user","content":json.dumps({"draft":store.compact_draft_view(max_items=60),"chain_gaps":gaps})}],6)
            self._mid_layer()
            if online and self.enable_critic:
                risks = self._audit_risks()
                if risks:
                    self._run_role("retract_auditor", [
                        {"role": "system", "content": "Review only confirmed secondary branches without a causal link, periodic fleet activity, and isolated records outside the core process tree or timeline. Retract proven false positives with retract_ev. Keep directly linked background records."},
                        {"role": "user", "content": json.dumps(risks)}], 4)
            if not store.list_evidence(status="confirmed",limit=1) and not store.retracted_dids():
                candidates=select_recovery_refs(self.stage0_profile,limit=1)
                if candidates:
                    accepted,_=self._check_fleet_confirmations([{"op":"confirm_ev","ev_ids":candidates}])
                    if accepted:
                        store.apply_patch_ops(actor="mid_layer_corroborator",op_id="empty_recovery",ops=accepted)
            store.lock_physical_set()
            from submission_agent.ta_mapper import run_deterministic_ta_mapper
            mapping = run_deterministic_ta_mapper(self.db_path,store,self.log_store,self._tier1_ta_map)
            if online and (mapping["candidate_tas"] or mapping["uncovered_ev_ids"]):
                self.node_tactic_mapper({"deterministic_report":mapping})
            return self._publish()
        finally:
            store.close()

    def _publish(self):
        store=self.evidence_store
        prediction, report = build_and_validate_prediction(evidence_store=store, log_store=self.log_store)
        atomic_submit_prediction(prediction=prediction, validation_report=report, evidence_store=store, output_path=self.output_path)
        if self.checkpoint is not None and self.output_path is not None:
            self.checkpoint.update(run=self.run_id, scenario=self.scenario_id,
                index=hashlib.sha256(self.log_store.index_path.read_bytes()).hexdigest(),
                answer=hashlib.sha256(self.output_path.read_bytes()).hexdigest())
        return prediction
