"""Replay historical confirmed candidates against real, scene-local normalized telemetry."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from types import SimpleNamespace
from test_phase2_schema import event
from submission_agent.langgraph_agent import LangGraphThreatHunter

from submission_agent.evidence_store import EvidenceStore
from submission_agent.expansion_review import review_store, review_evidence, STRONG_NATIVE_IDS
from submission_agent.fleet_baseline import profile_fleet
from submission_agent.unified_engine import CANONICAL_COLUMNS, _parse_windows_xml_event


class PrecisionGuard(unittest.TestCase):
    def replay(self, case, expected_counts, method):
        fixtures = Path(__file__).resolve().parents[1] / "validation/phase3/replay-inputs.json"
        historical = json.loads(fixtures.read_bytes())[case]
        root = Path(os.environ.get("V25_REPLAY_ROOT", "/replay")) / case
        hits = json.loads((root / "scan.json").read_bytes())["hits"]
        native = {did for key, ids in hits.items() if key.split("|", 1)[0] in STRONG_NATIVE_IDS for did in ids}
        self.assertEqual(tuple(map(len, (historical["candidates"], historical["expected_kept"],
                                        historical["expected_retracted"]))), expected_counts)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "evidence.db"
            store = EvidenceStore(path, scenario_id=case, run_id="offline")
            try:
                refs = [store.register_evidence(did) for did in historical["candidates"]]
                store.apply_patch_ops(actor="hunter", op_id="historical", ops=[{"op":"confirm_ev","ev_ids":refs}])
                review = review_store(store, root / "unified.db", historical["tier1_ids"], native)
                kept = {e["did"] for e in store.list_evidence(status="confirmed", limit=None)}
                self.assertEqual(review["anchor_method"], method)
                if method=="hunter_confirmed":
                    self.assertTrue(set(historical["expected_kept"])<=kept)
                    self.assertEqual(set(review["excluded_ids"]),set(historical["candidates"])-kept)
                    self.assertTrue(all(reason=="unlinked_interactive_inventory" or reason.startswith("periodic_fleet") for reason in review["excluded_ids"].values()))
                    return review
                self.assertEqual(set(review["excluded_ids"]), set(historical["expected_retracted"]))
                self.assertEqual(kept, set(historical["expected_kept"]))
                with closing(sqlite3.connect(path)) as log:
                    patch, = log.execute("select patch_ops_json from prediction_revisions where actor='mid_layer'").fetchone()
                    ops = json.loads(patch)
                    self.assertTrue(all(op["op"] == "retract_ev" and op["reason"] for op in ops))
                    self.assertEqual({i for op in ops for i in op["ev_ids"]}, set(review["excluded_ids"]))
                if case == "muddywater":
                    self.assertFalse(set(review["baseline_ubiquitous"]) & set(historical["expected_retracted"]))
                return review
            finally:
                store.close()

    def test_muddywater_online_base(self):
        self.replay("muddywater", (29,19,10), "hunter_confirmed")

    def test_apt29_online_base(self):
        self.replay("apt29-adfs", (47,27,20), "tier1")

    def database(self, path, rows):
        with closing(sqlite3.connect(path)) as db:
            cols = [k + (" INTEGER" if k == "dms" else " TEXT") for k in CANONICAL_COLUMNS]
            db.execute("CREATE TABLE logs (" + ",".join(cols) + ")")
            for row in rows:
                names = ",".join(row)
                marks = ",".join("?" for _ in row)
                db.execute(f"INSERT INTO logs({names}) VALUES({marks})", list(row.values()))
            profile_fleet(db)
            db.commit()

    def test_ip_to_hostname_remote_authentication(self):
        def security(did, host, second, number, **fields):
            raw = event("Security", number, **fields)
            raw.find("System/Computer").text = host
            raw.find("System/TimeCreated").set("SystemTime", f"2024-01-01T00:00:{second:02d}Z")
            normalized = _parse_windows_xml_event(raw, "xml")
            return dict({k:v for k,v in normalized.items() if k in CANONICAL_COLUMNS}, did=did)

        rows = [security("core","web",1,4688,NewProcessName="service.exe"),
                security("out","web",2,4648,TargetUserName="alice",IpAddress="10.0.0.1",TargetServerName="10.0.0.2"),
                security("ip-owner","fs.example",1,5156,Direction="%%14592",SourceAddress="10.0.0.1",
                         DestAddress="10.0.0.2",SourcePort="1025",DestPort="445",Protocol="6")]
        for did, user, second in (("remote","alice",3),("other","bob",3),("late","alice",50)):
            rows.append(security(did,"fs.example",second,4624,LogonType="3",TargetUserName=user,IpAddress="10.0.0.1"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "unified.db"
            self.database(path, rows)
            review = review_evidence(path, ["core","out","remote","other","late"], ["core"])
            self.assertEqual(set(review["excluded_ids"]), {"other","late"})
            self.assertEqual(review["supported_secondary_ids"]["remote"], "anchored_remote_authentication")

    def test_periodic_background_requires_direct_causal_link(self):
        rows = []
        guid = "ed234c67-b107-4877-b0c6-170000001507"
        for host in ("a","b","c"):
            for index in range(3):
                rows.append(dict(did=f"{host}{index}", dhost=host, dkind="start", dms=1000+60000*index,
                                 dimg="updater.exe", dcmd="updater.exe --poll", dproc=guid if host=="a" and index==0 else None))
        rows.append(dict(did="core", dhost="a", dkind="start", dms=2100, dparentproc=guid))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "unified.db"
            self.database(path, rows)
            review = review_evidence(path, ["core","a0","a1","b1"], ["core"])
            self.assertEqual(set(review["excluded_ids"]), {"a1","b1"})
            self.assertEqual(set(review["baseline_ubiquitous"]), {"a0","a1","b1"})
            self.assertEqual(review["baseline_ubiquitous"]["b1"]["hosts"], 3)
            store = EvidenceStore(Path(tmp)/"evidence.db", scenario_id="fleet", run_id="test")
            try:
                seed = store.register_evidence("core")
                store.apply_patch_ops(actor="hunter",op_id="core",ops=[{"op":"confirm_ev","ev_ids":[seed]}])
                with self.assertRaisesRegex(ValueError, "initialization has ended"):
                    store.register_evidence("b1",status="confirmed")
                with self.assertRaisesRegex(ValueError, "authorized patch"):
                    store.register_evidence("core",status="retracted")
                agent = SimpleNamespace(evidence_store=store,db_path=path,_tier1_ev_ids=[seed],native_behavior_ids=set())
                blocked = LangGraphThreatHunter._check_fleet_confirmations(agent,[{"op":"confirm_ev","ev_ids":["b1"]}])
                self.assertEqual(blocked, ([], ["b1"]))
                valid = [{"op":"confirm_ev","ev_ids":["a0"]}]
                self.assertEqual(LangGraphThreatHunter._check_fleet_confirmations(agent,valid), (valid, []))
            finally:
                store.close()
            sparse = Path(tmp) / "two-periodic.db"
            self.database(sparse, [r for r in rows if r["did"] not in ("c1","c2")])
            result = review_evidence(sparse, ["a1","core"], ["core"])
            self.assertFalse(result["baseline_ubiquitous"])
