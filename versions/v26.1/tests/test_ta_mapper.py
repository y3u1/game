import sqlite3
from unittest.mock import Mock, patch
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from submission_agent.ta_mapper import RULES, behaviors, guard, run_deterministic_ta_mapper
from submission_agent.evidence_store import EvidenceStore


class TacticMapping(unittest.TestCase):
    def test_single_event_primitives(self):
        cases=[
            ("TA0001",dict(dparent="outlook.exe",dimg="cmd.exe")),
            ("TA0002",dict(command="powershell -nop")),
            ("TA0003",dict(deid="4698")),("TA0004",dict(deid="4732",ddetails="Administrators")),
            ("TA0005",dict(command="rundll32 comsvcs.dll MiniDump")),
            ("TA0006",dict(command="reg export HKLM\\SAM file")),
            ("TA0007",dict(command="whoami /priv")),("TA0008",dict(command="Invoke-Command -ComputerName node")),
            ("TA0009",dict(command="Compress-Archive")),("TA0010",dict(command="curl -T file target")),
            ("TA0011",dict(command="ssh -R port")),("TA0040",dict(command="vssadmin delete shadows")),
            ("TA0112",dict(command="show running-config"))]
        for ta,fields in cases:
            with self.subTest(ta=ta):
                r=dict(command="");r.update(fields)
                b=" ".join(behaviors(r))
                self.assertTrue(any(rule["tactic"]==ta and p.search(b if rule["field"]=="behavior" else r["command"]) for rule,p in RULES))

    def test_sufficiency(self):
        load=dict(dhost="a",dkind="load",command="")
        self.assertTrue(guard("TA0003",[load],[load]))
        self.assertTrue(guard("TA0004",[load],[load]))
        self.assertTrue(guard("TA0003",[dict(load,dkind="write")],[load]))
        self.assertTrue(guard("TA0008",[load],[load]))
        self.assertFalse(guard("TA0008",[load],[load,dict(load,dhost="b")]))

    def test_locked_claims_and_cross_host_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            store=EvidenceStore(root/"evidence.db",scenario_id="unit",run_id="unit")
            self.addCleanup(store.close)
            path=root/"unified.db"
            with closing(sqlite3.connect(path)) as db:
                db.execute("create table logs(did, dhost, dkind, dcmd, deid, dlogontype, dsrcip, dlocalip)")
                db.executemany("insert into logs(did,dhost,dkind,dcmd,deid,dlogontype,dsrcip) values(?,?,?,?,?,?,?)",[
                    ("a","first","start","powershell -nop",None,None,None),
                    ("b","second","start","Get-AADIntSyncCredentials",None,None,None)])
                db.commit()
            store.apply_patch_ops(actor="hunter",op_id="seed",ops=[dict(op="confirm_ev",ev_ids=["a","b"])])
            store.lock_physical_set()
            report=run_deterministic_ta_mapper(path,store,None,{})
            self.assertEqual(set(report["locked_tas"]),{"TA0002","TA0006"})
            self.assertNotIn("TA0008",report["candidate_tas"])
            result=store.apply_patch_ops(actor="tactic_mapper",op_id="delete",ops=[dict(op="remove_ta",ta="TA0002")])
            self.assertTrue(result["warnings"])
            result=store.apply_patch_ops(actor="tactic_mapper",op_id="map",ops=[dict(op="set_ta",ta="TA0008",ev_ids=["b"])])
            self.assertFalse(result["warnings"])

    def test_provider_tool_choice_and_lateral_positive(self):
        from submission_agent.llm_client import CompetitionLLMClient
        client=CompetitionLLMClient(available_models=["deepseek-flash"],api_key="mock",base_url="mock://local")
        sdk=Mock()
        sdk.chat.completions.create.return_value=Mock(usage=None,choices=[])
        with patch.object(client,"_get_client",return_value=sdk):
            for finalize in (False,True):
                client.chat_completion(messages=[{"role":"user","content":"review"}],
                                       tools=[{"type":"function","function":{"name":"update_prediction_patch"}}],
                                       role="hunter",finalize=finalize)
                self.assertEqual(sdk.chat.completions.create.call_args.kwargs["tool_choice"],"auto")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            path=root/"unified.db"
            with closing(sqlite3.connect(path)) as db:
                db.execute("create table logs(did,dhost,dkind,deid,dlogontype,dsrcip,ddstip,dlocalip)")
                db.executemany("insert into logs values(?,?,?,?,?,?,?,?)",[
                    ("src","first","connect",None,None,"10.1.1.1","10.1.1.2","10.1.1.1"),
                    ("dst","second","login","4624","3","10.1.1.1",None,None)])
                db.commit()
            store=EvidenceStore(root/"ev.db",scenario_id="unit",run_id="unit")
            try:
                store.apply_patch_ops(actor="hunter",op_id="base",ops=[dict(op="confirm_ev",ev_ids=["src","dst"])])
                store.lock_physical_set()
                report=run_deterministic_ta_mapper(path,store,None,{})
                self.assertIn("TA0008",report["locked_tas"])
            finally:
                store.close()

    def test_mapping_after_database_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            path=root/"input.db"
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE logs(did,dhost,dkind,dcmd)")
                db.execute("INSERT INTO logs VALUES ('x','single','start','read')")
                db.commit()
            with closing(EvidenceStore(root/"ev.db",scenario_id="case",run_id="unit")) as store:
                store.apply_patch_ops(actor="hunter",op_id="seed",ops=[dict(op="confirm_ev",ev_ids=["x"])])
                store.lock_physical_set()
                run_deterministic_ta_mapper(path,store,None,{})
            with closing(EvidenceStore(root/"ev.db",scenario_id="case",run_id="unit")) as store:
                result=store.apply_patch_ops(actor="tactic_mapper",op_id="reject",ops=[dict(op="set_ta",ta="TA0008",ev_ids=["x"])])
                self.assertTrue(result["warnings"])
                self.assertNotIn("TA0008",store.get_ta_claims())

    def test_network_only_transfer_and_periodic_beacon(self):
        from ipaddress import IPv4Address
        destination=str(IPv4Address(2**24+1))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            path=root/"input.db"
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE logs(did,dsource,dkind,ddstip,dorigbytes,drespbytes)")
                db.execute("INSERT INTO logs VALUES ('flow','zeek_conn','conn',?,550000,120)",(destination,))
                db.commit()
            with closing(EvidenceStore(root/"ev.db",scenario_id="case",run_id="unit")) as store:
                store.register_evidence("flow",semantic_tags=["rita_beacon"])
                store.apply_patch_ops(actor="hunter",op_id="seed",ops=[dict(op="confirm_ev",ev_ids=["flow"])])
                store.lock_physical_set()
                report=run_deterministic_ta_mapper(path,store,None,{})
                self.assertEqual(set(report["locked_tas"]),{"TA0010","TA0011"})
