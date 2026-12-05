from contextlib import closing
from pathlib import Path
import json
from ipaddress import IPv4Address
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from submission_agent.evidence_store import EvidenceStore
from submission_agent.expansion_review import review_evidence
from submission_agent.fleet_baseline import profile_fleet
from submission_agent.incremental_predictor import select_recovery_refs
from submission_agent.local_tools import MAX_TOOL_RETURN_CHARS, get_role_tool_schemas
from submission_agent.ta_mapper import behaviors,guard,run_deterministic_ta_mapper
from submission_agent.unified_engine import CANONICAL_COLUMNS

def database(path,rows):
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE logs ("+",".join(c+(" INTEGER" if c=="dms" else " TEXT") for c in CANONICAL_COLUMNS)+")")
        for row in rows:
            db.execute("INSERT INTO logs("+",".join(row)+")VALUES("+",".join("?"*len(row))+")",tuple(row.values()))
        profile_fleet(db)
        db.commit()

class JointRepair(TestCase):
    def test_blind_chain_with_long_lifetimes_and_multiple_hosts(self):
        rows=[dict(did="a",dhost="WS.example",dms=0,dproc="parent",dkind="start"),
              dict(did="b",dhost="ws",dms=600001,dproc="child",dparentproc="parent",dkind="start"),
              dict(did="c",dhost="WS",dms=1200000,dproc="grandchild",dparentproc="child",dkind="stop"),
              dict(did="d",dhost="web",dms=1000000,dsource="web",dkind="http"),
              dict(did="e",dhost="linux",dkind="exec"),dict(did="flow",dsource="zeek_conn",dkind="conn")]
        with TemporaryDirectory() as td:
            path=Path(td)/"logs.db";database(path,rows)
            ids=[r["did"] for r in rows]
            self.assertFalse(review_evidence(path,ids,[])["excluded_ids"])
            self.assertFalse(review_evidence(path,ids[:3],["a"])["excluded_ids"])

    def test_hunter_schema_and_last_record_protection(self):
        self.assertEqual(MAX_TOOL_RETURN_CHARS,6000)
        for role in ("hunter","hunter_flagship"):
            tools={t["function"]["name"] for t in get_role_tool_schemas(role)}
            self.assertEqual(len(tools),13)
            self.assertTrue({"trace_process_tree","correlate_host_zeek","trace_lateral_movement"}<=tools)
        with TemporaryDirectory() as td, closing(EvidenceStore(Path(td)/"ev",scenario_id="x",run_id="r")) as store:
            store.apply_patch_ops(actor="hunter_flagship",op_id="h",ops=[dict(op="confirm_ev",ev_ids=["log"])])
            with self.assertRaises(ValueError):
                store.apply_patch_ops(actor="hunter_flagship",op_id="t",ops=[dict(op="set_ta",ta="TA0001",ev_ids=["log"])])
            result=store.apply_patch_ops(actor="retract_auditor",op_id="r",ops=[dict(op="retract_ev",ev_ids=["log"])])
            self.assertTrue(result["warnings"]);self.assertEqual(len(store.list_evidence(status="confirmed")),1)

    def test_mapping_fields_and_uncovered(self):
        self.assertIn("lsass_access",set(behaviors(dict(command="",deid="10",dfile=r"C:\Windows\lsass.exe",dtarget_proc="guid",dgrantedaccess="0x143a"))))
        for row in [dict(command=r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run",dkind="start"),dict(command="",deid="4720",dkind="start"),dict(command="",dkind="write",dfile="/var/www/html/module.php"),dict(command="",dkind="write",dfile="/etc/crontab")]:
            self.assertIsNone(guard("TA0003",[row],[row]))
        self.assertNotIn("driver_alert",set(behaviors(dict(command="",dkind="driver_load"))))
        rows=[dict(did="p",dhost="a",dproc="p",dimg="Services.exe",duser="local",dkind="start"),
              dict(did="c",dhost="a",dparentproc="p",duser="SYSTEM",dkind="start"),
              dict(did="s",dhost="b",dkind="stop")]
        with TemporaryDirectory() as td, closing(EvidenceStore(Path(td)/"ev",scenario_id="x",run_id="r")) as store:
            path=Path(td)/"db";database(path,rows)
            store.apply_patch_ops(actor="hunter",op_id="base",ops=[dict(op="confirm_ev",ev_ids=["p","c","s"])])
            store.lock_physical_set()
            report=run_deterministic_ta_mapper(path,store,None,{})
            self.assertNotIn("TA0004",report["locked_tas"])
            self.assertNotIn("TA0008",report["candidate_tas"]);self.assertEqual(len(report["uncovered_ev_ids"]),3)

    def test_rule_network_bridge_and_negatives(self):
        bank=json.loads((Path(__file__).resolve().parents[1]/"rules/curated/behavioral_unified_rules.json").read_bytes())
        rows=[dict(did="web",dsource="zeek_http",dsrcip="client",ddstip=str(IPv4Address(2**24+1)),duri="/folder/payload.exe?v=1",dms=50),
              dict(did="file",dhost="ws",dkind="write",dfile=r"C:\Downloads\payload.exe",dms=100),
              dict(did="mail",dsource="zeek_smtp",duid="c",ddstip="client",dms=50),
              dict(did="attachment",dsource="zeek_files",dconnuids="|c|",dfile="message.docm"),
              dict(did="delivery",dhost="ws",dimg="outlook.exe",dkind="write",dfile="message.docm",dms=100),
              dict(did="reg",dkind="regset",dfile=r"hklm\winlogon\shell",ddetails="cmd /c job"),
              dict(did="other",dkind="regset",dfile=r"hklm\winlogon\ordinary",dreg_val="cmd.exe"),
              dict(did="text",dkind="start",dcmd="invoke-command -computername target",dimg="powershell.exe")]
        with TemporaryDirectory() as td:
            path=Path(td)/"db";database(path,rows)
            with closing(sqlite3.connect(path)) as db:
                def hits(n):
                    return {r[0] for r in db.execute(bank[n-1]["rule"][0])}
                self.assertFalse(hits(32)|hits(33)|hits(37));self.assertEqual(hits(35),{"reg"})
                db.execute("INSERT INTO logs(did,dhost,dsrcip,dkind,dms) VALUES('bridge','ws','client','connect',51)")
                self.assertEqual(hits(32),{"web"});self.assertEqual(hits(33),{"mail"})

    def test_recovery_requires_eligible_evidence(self):
        alerts=[dict(severity="high",context=True,count=1,ev_ids=["context"]),dict(severity="low",context=False,count=1,ev_ids=["low"])]
        self.assertFalse(select_recovery_refs({"tier2_sigma_seeds":alerts}))
        alerts.append(dict(severity="critical",context=False,count=1,ev_ids=["high"]))
        self.assertEqual(select_recovery_refs({"tier2_sigma_seeds":alerts}),["high"])

    def test_mapper_budget_is_held_across_another_workers_reservation(self):
        from submission_agent.budget_ledger import BudgetLedger
        with TemporaryDirectory() as td, closing(BudgetLedger(Path(td)/"budget",run_id="unit",hard_limit_rmb=19.6,total_scenarios=21)) as ledger:
            r,_=ledger.reserve(scenario_id="first",model="deepseek-flash",est_prompt_tokens=100,max_tokens=1000)
            ledger.settle(res_id=r,scenario_id="first",model="deepseek-flash",prompt_tokens=100,completion_tokens=80)
            ledger.begin_mapper("first")
            held=ledger.scenario_remaining_rmb("first")
            other,_=ledger.reserve(scenario_id="second",model="deepseek-flash",est_prompt_tokens=1000,max_tokens=16000,protect_tail=True)
            self.assertIsNotNone(other)
            self.assertAlmostEqual(held,ledger.scenario_remaining_rmb("first"))
            ledger.release_without_charge(other)
            previous=ledger.scenario_remaining_rmb("second")
            ledger.finish_scenario("first")
            self.assertGreater(ledger.scenario_remaining_rmb("second"),previous)

    def test_unconfirmed_owner_correlates_remote_login(self):
        peer=str(IPv4Address(167772161))
        rows=[dict(did="owner",dhost="from.example",dlocalip=peer,dkind="connect"),
              dict(did="cmd",dhost="FROM",dkind="start"),dict(did="dst",dhost="dest",deid="4624",dlogontype="3",dsrcip=peer,dkind="login")]
        with TemporaryDirectory() as td, closing(EvidenceStore(Path(td)/"ev",scenario_id="x",run_id="r")) as store:
            path=Path(td)/"db";database(path,rows)
            store.apply_patch_ops(actor="hunter",op_id="seed",ops=[dict(op="confirm_ev",ev_ids=["cmd","dst"])])
            store.lock_physical_set()
            report=run_deterministic_ta_mapper(path,store,None,{})
            self.assertEqual(report["locked_tas"]["TA0008"]["top_ev_ids"],[store.resolve_did_to_ev_id("dst")])
            self.assertEqual(report["uncovered_ev_ids"],[store.resolve_did_to_ev_id("cmd")])
