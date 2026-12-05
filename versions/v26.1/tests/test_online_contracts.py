import json
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from submission_agent.langgraph_agent import LangGraphThreatHunter
from submission_agent.llm_client import BudgetExceededError, CompetitionLLMClient
from submission_agent.log_store import ScenarioLogStore
from test_langgraph_framework import _create_synthetic_scenario, _make_mock_response


class OnlineContracts(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        _, idx, data = _create_synthetic_scenario(self.root)
        self.client = CompetitionLLMClient(available_models=["deepseek-flash"], api_key="mock", base_url="mock://local")
        self.agent = LangGraphThreatHunter(log_store=ScenarioLogStore("fixture", idx, data), llm_client=self.client,
                                          workdir=self.root/"work", run_id="accept", max_turns=1, zero_a_rules=True,
                                          output_path=self.root/"predict.json", enable_critic=True)
        self.agent.node_stage0({})
        self.agent.evidence_store.apply_patch_ops(actor="hunter",op_id="anchor",
                                                 ops=[{"op":"confirm_ev","ev_ids":["pr-0001"]}])

    def tool(self, i, name, args):
        return _make_mock_response(finish_reason="tool_calls", tool_calls=[(str(i),name,args)])

    def test_budget_refusal_keeps_tail_and_publishes(self):
        roles = []
        def decline(**req):
            roles.append((req["role"], req["finalize"]))
            raise BudgetExceededError("reservation refused")
        self.agent.budget_ledger = Mock()
        self.agent.budget_ledger.scenario_remaining_rmb.return_value = 1.0
        with patch.object(self.agent,"node_stage0",return_value={"done_reason":""}), patch.object(
                self.agent,"_audit_risks",return_value={"check":True}), patch.object(
                self.client,"chat_completion",side_effect=decline):
            answer = self.agent.run()
        self.assertEqual(roles,[("hunter",False),("hunter",True)]+[("hunter_flagship",False)]*6+[("hunter_flagship",True),("retract_auditor",False),("tactic_mapper",False)])
        checks = self.agent.budget_ledger.scenario_remaining_rmb.call_args_list
        self.assertEqual(len(checks), 9)
        self.assertTrue(all(c.kwargs["protect_tail"] for c in checks))
        self.assertIn("pr-0001",answer["physical_id_set"])
        self.assertEqual(json.loads((self.root/"predict.json").read_bytes()),answer)
        with closing(sqlite3.connect(self.root/"work/evidence.db")) as db:
            self.assertEqual(db.execute("select value from meta where key='physical_locked'").fetchone(),("1",))

    def test_mapper_third_turn_is_patch_only_and_commits(self):
        self.addCleanup(self.agent.evidence_store.close)
        self.agent.evidence_store.lock_physical_set()
        calls = []
        def respond(**req):
            calls.append(req["finalize"])
            if len(calls) <= 4:
                return self.tool(len(calls),"get_records_by_ids",{"ids":["pr-0001"]})
            self.assertIn("get_records_by_ids",[t["function"]["name"] for t in req["tools"]])
            return self.tool(3,"update_prediction_patch",{"ops":[{"op":"set_ta","ta":"TA0002",
                             "top_ev_ids":["pr-0001"]}],"finish":True})
        with patch.object(self.client,"chat_completion",side_effect=respond):
            self.assertEqual(self.agent.node_tactic_mapper({})["applied_count"],1)
        self.assertEqual(calls,[False]*4+[True])
        ref = self.agent.evidence_store.resolve_did_to_ev_id("pr-0001")
        self.assertEqual(self.agent.evidence_store.get_ta_claims()["TA0002"]["top_ev_ids"],[ref])

    def test_mixed_fleet_patch_keeps_valid_ids_and_stage0_deduplicates(self):
        self.addCleanup(self.agent.evidence_store.close)
        self.assertNotIn("hunting_seeds",self.agent.stage0_profile)
        for key in ("independent_clusters","soc_hunting_dossier","peer_outliers","winsec_high_signal","rita_hits","hijack_lolbas_seeds"):
            self.assertIn(key,self.agent.stage0_profile)
        store = self.agent.evidence_store
        bad = store.register_evidence("pr-0004")
        ops = [{"op":"confirm_ev","ev_ids":[bad,"pr-0002"]},{"op":"add_step","step_id":"S1","title":"s","ev_ids":["pr-0002"]}]
        messages = []
        with patch("submission_agent.langgraph_agent.lookup_profile",return_value={"pr-0004":{}}), patch(
                "submission_agent.langgraph_agent.review_evidence",return_value={"excluded_ids":{"pr-0004":"background"}}), patch.object(
                self.client,"chat_completion",return_value=self.tool(1,"update_prediction_patch",{"ops":ops,"finish":True})):
            applied = self.agent._run_role("hunter", messages, 1)
        self.assertEqual(json.loads(messages[-1]["content"])["denied_fleet_ids"],["pr-0004"])
        self.assertEqual(applied[0]["ev_ids"],["pr-0002"])
        self.assertEqual(store.get_attack_steps()[0]["step_id"],"S1")
        ids = {r["did"] for r in store.list_evidence(status="confirmed",limit=None)}
        self.assertIn("pr-0002",ids)
        self.assertNotIn("pr-0004",ids)

    def test_finalize_retry_with_trace_and_stable_schema(self):
        self.addCleanup(self.agent.evidence_store.close)
        self.agent.evidence_store.lock_physical_set()
        schemas = []
        def respond(**req):
            schemas.append(req["tools"])
            i = len(schemas)
            if i < 6:
                return self.tool(i,"get_records_by_ids",{"ids":["pr-0001"]})
            return self.tool(i,"update_prediction_patch",{"finish":True,"ops":[
                {"op":"set_ta","ta":"TA0002","top_ev_ids":["unknown","e001","pr-0001"]}]})
        with patch.object(self.client,"chat_completion",side_effect=respond):
            self.agent.node_tactic_mapper({})
        self.assertEqual(len(schemas),6)
        self.assertTrue(all(schema == schemas[0] for schema in schemas))
        trace=[json.loads(line) for line in (self.agent.workdir/"tool-trace.jsonl").read_text().splitlines()]
        self.assertIn("cannot invoke",trace[-2]["error"])
        self.assertEqual(trace[-1]["ops"],["set_ta"])
        self.assertIn("TA0002",self.agent.evidence_store.get_ta_claims())

    def test_mapper_context_includes_confirmed_log_fields(self):
        from submission_agent.context_builder import build_tactic_mapper_messages
        self.addCleanup(self.agent.evidence_store.close)
        messages=build_tactic_mapper_messages(scenario_id="fixture", evidence_store=self.agent.evidence_store,
                                               db_path=self.agent.db_path)
        rows=json.loads(messages[-1]["content"])["confirmed_evidence"]
        self.assertTrue(rows)
        self.assertTrue(all("dsource" in r and "dkind" in r for r in rows))

    def test_stop_matches_lifetime_but_not_reused_pid(self):
        from submission_agent.mid_layer import exact_twins
        self.addCleanup(self.agent.evidence_store.close)
        path=self.root/"life.db"
        with closing(sqlite3.connect(path)) as db:
            db.execute("create table logs(did,dsource,dkind,dhost,dlogon,dpid,dimg,dms)")
            db.executemany("insert into logs values(?,?,?,'w','session','9','image',?)",[
                ("seed","sysmon","start",100),("end","security","stop",9900),
                ("new","sysmon","start",15000),("unrelated","security","stop",20000)])
            db.commit()
        self.assertEqual(set(exact_twins(path,["seed"])),{"end"})

    def test_stage0_checkpoint_survives_later_exception(self):
        import hashlib
        self.agent.checkpoint={}
        with patch.object(self.agent,"node_stage0",return_value={"done_reason":"offline"}), patch.object(self.agent,"_mid_layer",side_effect=RuntimeError("interrupted")):
            with self.assertRaisesRegex(RuntimeError,"interrupted"):
                self.agent.run()
        data=(self.root/"predict.json").read_bytes()
        self.assertEqual(self.agent.checkpoint["answer"],hashlib.sha256(data).hexdigest())
        self.assertEqual(self.agent.checkpoint["index"],hashlib.sha256(self.agent.log_store.index_path.read_bytes()).hexdigest())
        self.assertIn("pr-0001",json.loads(data)["physical_id_set"])
