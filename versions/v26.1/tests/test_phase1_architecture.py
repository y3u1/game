import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from submission_agent.budget_ledger import BudgetLedger, DEFAULT_MODEL_PRICING, resolve_model_pricing
from submission_agent.evidence_store import EvidenceStore
from submission_agent.incremental_predictor import atomic_submit_prediction, build_and_validate_prediction
from submission_agent.langgraph_agent import LangGraphThreatHunter
from submission_agent.llm_client import CompetitionLLMClient
from submission_agent.log_store import ScenarioLogStore
from test_langgraph_framework import _create_synthetic_scenario, _make_mock_response


class ArchitectureTests(TestCase):
    def test_tokens_aliases_floor_and_reservations(self):
        for name in ("deepseek-flash", "deepseek-v4.1-flash", "vendor/DeepSeek-v4.1-flash-2026"):
            self.assertEqual(resolve_model_pricing(name, DEFAULT_MODEL_PRICING).p_cache_read, 0.04)
        for name in ("glm-5.3-flash", "hy4-flash"):
            self.assertEqual(resolve_model_pricing(name+"-01", DEFAULT_MODEL_PRICING).model_id, name)
        with TemporaryDirectory() as td:
            ledger = BudgetLedger(Path(td)/"budget.db", run_id="r", hard_limit_rmb=20, total_scenarios=21)
            self.addCleanup(ledger.close)
            for idx in range(21):
                scenario = str(idx)
                initial = ledger.scenario_remaining_rmb(scenario)
                self.assertGreaterEqual(initial, 0.535 + 0.08)
                tokens = int((initial - 0.50 - 0.00002)*1_000_000 / 8)
                rid, _ = ledger.reserve(scenario_id=scenario, model="deepseek-flash", est_prompt_tokens=1,
                                        max_tokens=tokens, protect_tail=True)
                self.assertIsNotNone(rid)
                denied, _ = ledger.reserve(scenario_id=scenario, model="deepseek-flash", est_prompt_tokens=1,
                                           max_tokens=200, protect_tail=True)
                self.assertIsNone(denied)
                ledger.settle(res_id=rid, scenario_id=scenario, model="deepseek-flash",
                              prompt_tokens=1, completion_tokens=tokens)
                tail, _ = ledger.reserve(scenario_id=scenario, model="deepseek-flash",
                                         est_prompt_tokens=1, max_tokens=9990)
                self.assertIsNotNone(tail)
                ledger.settle(res_id=tail, scenario_id=scenario, model="deepseek-flash",
                              prompt_tokens=1, completion_tokens=9990)
            self.assertLessEqual(ledger.summary()["total_cost_rmb"], 20)

    def test_tenth_exploration_finalization_lock_and_single_publication(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            _, index, data = _create_synthetic_scenario(root)
            logs = ScenarioLogStore("fixture", index, data)
            output = root / "predict.json"
            client = CompetitionLLMClient(available_models=["glm-5.3"], api_key="mock", base_url="mock://local")
            agent = LangGraphThreatHunter(log_store=logs, llm_client=client, workdir=root/"work",
                                         run_id="r", zero_a_rules=True, output_path=output)
            roles = []
            discoveries = []
            def respond(**call):
                names = [t["function"]["name"] for t in call["tools"]]
                role = call["role"]
                roles.append(role)
                if role == "hunter" and len(roles) <= 18:
                    self.assertIn("get_records_by_ids", names)
                    if len(roles) == 18:
                        known = {item["did"] for item in agent.evidence_store.list_evidence(status="confirmed", limit=None)}
                        discoveries.append(next(did for did in sorted(logs.id_to_loc) if did not in known))
                    tool, args = "get_records_by_ids", {"ids":[discoveries[0] if discoveries else "pr-0002"]}
                elif role == "hunter":
                    self.assertTrue(call["finalize"])
                    self.assertIn("get_records_by_ids", names)
                    ref = json.loads(call["messages"][-2]["content"])["records"][0]["ev_id"]
                    self.assertEqual(agent.evidence_store.resolve_ref_to_did(ref), discoveries[0])
                    tool, args = "update_prediction_patch", {"ops":[{"op":"confirm_ev","ev_ids":[discoveries[0]]}], "finish":True}
                elif role == "retract_auditor":
                    tool, args = "update_prediction_patch", {"ops":[], "finish":True}
                else:
                    with self.assertRaisesRegex(ValueError, "locked"):
                        agent.evidence_store.apply_patch_ops(op_id="late",actor="hunter",
                            ops=[{"op":"retract_ev","ev_ids":[discoveries[0]]}])
                    tool, args = "update_prediction_patch", {"ops":[{"op":"set_ta","ta":"TA0011","top_ev_ids":[discoveries[0]]}], "finish":True}
                return _make_mock_response(finish_reason="tool_calls",tool_calls=[(str(len(roles)),tool,args)])
            with patch.object(client, "chat_completion", side_effect=respond), patch(
                    "submission_agent.langgraph_agent.atomic_submit_prediction", wraps=atomic_submit_prediction) as publish:
                predicted = agent.run()
            self.assertEqual(roles.count("hunter"),19)
            self.assertEqual(publish.call_count,2)
            store = EvidenceStore(root/"work/evidence.db", scenario_id="fixture", run_id="r")
            try:
                self.assertEqual(predicted, build_and_validate_prediction(evidence_store=store,log_store=logs)[0])
                self.assertEqual(predicted, json.loads(output.read_bytes()))
                self.assertIn(discoveries[0], predicted["physical_id_set"])
                self.assertEqual(predicted["ta_physical_ids"]["TA0011"], [discoveries[0]])
                for actor, verb in (("hunter","set_ta"),("retract_auditor","confirm_ev"),("mid_layer","confirm_ev"),
                                    ("mid_layer_corroborator","set_ta"),("test","add_step"),("tactic_mapper","retract_ev")):
                    with self.assertRaises(ValueError):
                        store.apply_patch_ops(op_id="denied",actor=actor,ops=[{"op":verb}])
            finally:
                store.close()
