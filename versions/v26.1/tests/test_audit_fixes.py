import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from submission_agent import runner
from submission_agent.local_tools import run_peer_group_outliers
from submission_agent.log_store import ScenarioLogStore
from submission_agent.unified_engine import _milliseconds, _parse_ecar_event
from submission_agent.zircolite_tool import ZircoliteRunner
from test_langgraph_framework import _create_synthetic_scenario


class AuditFixes(unittest.TestCase):
    def test_peer_sample_belongs_to_host_even_without_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sparse.db"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE logs(dhost TEXT,did TEXT,dimg TEXT)")
                db.executemany("INSERT INTO logs VALUES(?,?,?)", [
                    ("host-a", "z", "rare"), ("host-b", "a", "rare")])
            result = run_peer_group_outliers(path)
            self.assertEqual([(x["sample_host"], x["sample_did"]) for x in result["outliers"]],
                             [("host-b", "a")])

    def test_year_rollover_and_ambiguous_date(self):
        anchor = datetime(2019, 1, 1, tzinfo=timezone.utc)
        self.assertEqual(_milliseconds("Dec 31 23:59:59", (anchor,)),
                         _milliseconds("2018-12-31T23:59:59Z"))
        self.assertIsNone(_milliseconds("Dec 31 23:59:59"))
        self.assertIsNone(_milliseconds("Dec 31 23:59:59", (anchor, anchor.replace(year=2020))))
        self.assertIsNone(_milliseconds("Jun 30 12:00:00", (anchor,)))

    def test_optc_time_and_outbound_fields(self):
        obj = {"timestamp":"2019-09-25T05:47:52.23-04:00", "object":"FLOW", "action":"START",
               "properties":{"direction":"outbound","dest_ip":"192.0.2.1","dest_port":443,"l4protocol":"6"}}
        row = _parse_ecar_event(obj)
        self.assertEqual(row["dms"], _milliseconds("2019-09-25T09:47:52.23Z"))
        self.assertEqual((row["dkind"],row["ddstip"],row["ddport"],row["dprotocol"]),
                         ("connect","192.0.2.1",443,"tcp"))

    def test_one_timed_out_bucket_keeps_successful_matches(self):
        def evaluate(**kw):
            out = kw["output_json"]
            if "ecar_win" in out.name:
                raise subprocess.TimeoutExpired("synthetic",1)
            match = {"id":"example", "matches":[{"physical_record_id":"pr-0007"}]}
            out.write_text(json.dumps([match]))
            out.with_name(f"performance-{out.stem}.json").write_text(json.dumps({"files":[{"rule_errors":{}}]}))
            return 0,""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _,idx,data = _create_synthetic_scenario(root)
            zr = ZircoliteRunner(ScenarioLogStore("fixture",idx,data), root/"work")
            with patch.object(zr, "_invoke_zircolite_cli", side_effect=evaluate):
                result = zr.scan(include_unified=False)
            self.assertTrue(any("TimeoutExpired" in w for w in result.warnings))
            self.assertIn("pr-0007", result.all_matched_physical_ids())
            audit = json.loads(result.output_file.read_bytes())["buckets"]
            self.assertEqual(audit["ecar_win"]["status"], "timeout")
            self.assertEqual(audit["zeek_ssl_x509"]["status"], "completed")

    def test_previous_run_answer_cannot_survive_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _,idx,data = _create_synthetic_scenario(root)
            out = root/"answers"
            pred = out/"test"/"predict.json"
            runner._write_prediction(pred, {"ta_physical_ids":{}, "physical_id_set":["stale"]})
            (out/"done.txt").touch()
            def fail(*args, **kwargs):
                self.assertFalse((out/"done.txt").exists())
                raise ValueError("injected failure before checkpoint")
            with patch.dict(os.environ, {"AGENT_WORK_ROOT":str(root/"work"),"AGENT_MAX_COST_RMB":"0"}), patch.object(runner, "analyze_scenario", side_effect=fail):
                self.assertEqual(runner._run_multi_scenario(out,[("test",idx,data)]),1)
            self.assertEqual(json.loads(pred.read_bytes())["physical_id_set"], [])

    def test_recover_only_matching_checkpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, idx, data = _create_synthetic_scenario(root)
            for fault in ("none", "index", "answer", "run"):
                with self.subTest(fault=fault):
                    out = root/fault/"answers"
                    def fail(name, index, _data, **kw):
                        path = kw["output_path"]
                        runner._write_prediction(path, {"ta_physical_ids":{}, "physical_id_set":["pr-0001"]})
                        kw["checkpoint"].update(run=kw["run_id"], scenario=name,
                                                index=hashlib.sha256(index.read_bytes()).hexdigest(),
                                                answer=hashlib.sha256(path.read_bytes()).hexdigest())
                        if fault != "none":
                            kw["checkpoint"][fault] = "mismatch"
                        raise RuntimeError("injected failure after checkpoint")
                    with patch.dict(os.environ, {"AGENT_WORK_ROOT":str(root/fault/"work"), "AGENT_MAX_COST_RMB":"0"}), patch.object(runner,"analyze_scenario",side_effect=fail):
                        self.assertEqual(runner._run_multi_scenario(out,[("case",idx,data)]),1)
                    self.assertEqual(json.loads((out/"case"/"predict.json").read_bytes())["physical_id_set"],
                                     ["pr-0001"] if fault == "none" else [])

    def test_real_zircolite_certificate_positive_and_negative(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root/"data"
            data.mkdir()
            rows = [{"ts":1700000001,"certificate.subject":"demo","certificate.issuer":"demo",
                     "certificate.sig_alg":"md5WithRSAEncryption","certificate.key_length":bits}
                    for bits in (512,2048)]
            (data/"x509.json").write_text("".join(json.dumps(row)+"\n" for row in rows))
            idx = root/"idx.json"
            idx.write_text(json.dumps({f"pr-{i}":{"filepath":"data/x509.json","linenumber":i} for i in (1,2)}))
            zr = ZircoliteRunner(ScenarioLogStore("fixture",idx,data),root/"work")
            result = zr.scan(include_unified=False)
            hits = [r for r in result.sigma_detections if "legacy signature" in r["title"]]
            self.assertEqual([m["physical_record_id"] for r in hits for m in r["matches"]],["pr-1"], result.warnings)
