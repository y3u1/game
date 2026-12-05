"""Exercise the behavioral bank against the same canonical columns used at runtime."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import unittest
from tempfile import TemporaryDirectory
from submission_agent.pivoting import correlate_host_zeek

from submission_agent.unified_engine import CANONICAL_COLUMNS, json_source, windows_json_row, _parse_zeek_event

ROOT = Path(__file__).resolve().parents[1]


class BehavioralTelemetry(unittest.TestCase):
    def test_attachment_ids_and_signature_status(self):
        mail = _parse_zeek_event({"fuids":["first","second"]},"zeek_smtp")
        self.assertEqual(mail["dfuid"], "|first|second|")
        for event, status in [(6,"Invalid"), (7,"Expired")]:
            _, row = windows_json_row({"System":{"EventID":event,"Channel":"Microsoft-Windows-Sysmon/Operational"},
                                       "EventData":{"Signature":"Publisher","SignatureStatus":status}})
            self.assertEqual((row["dsignature"],row["dsigstatus"]),("Publisher",status))
        self.assertEqual(json_source({"ts":1,"operation":"Bind","endpoint":"service","uid":"u"}),"zeek_dce_rpc")

    def test_rule_contracts(self):
        bank = {r["title"][:3]:r["rule"][0] for r in json.loads((ROOT/"rules/curated/behavioral_unified_rules.json").read_bytes())}
        fixtures = {
            "B29":[dict(dkind="exec",dimg="cmd.exe",dparent="excel.exe")],
            "B30":[dict(dkind="write",dimg="winword.exe",dfile="attachment.vbs")],
            "B31":[dict(dkind="load",dimg="cmstp.exe",dfile="scrobj.dll")],
            "B32":[dict(dkind="exec",dcmd="certutil -urlcache https://invalid/payload")],
            "B33":[dict(dsource="zeek_smtp",duid="mail",dfuid="|one|two|",dhost="a",dms=1),
                   dict(dsource="zeek_files",dfuid="two",dfile="report.docm"),
                   dict(dhost="a",dkind="write",dimg="outlook.exe",dms=2,dfile="report.docm")],
            "B34":[dict(dkind="load",dfile=r"c:\users\public\version.dll",dsigned="false")],
            "B35":[dict(dkind="write",dfile=r"c:\start menu\programs\startup\job.lnk")],
            "B36":[dict(dkind="script_block",dcmd="reg export hkey_local_machine\\sam output")],
            "B37":[dict(dkind="exec",dimg="powershell.exe",dcmd="Invoke-Command -ComputerName peer -EncodedCommand encoded")],
            "B38":[dict(dkind="write",dfile="document.pdf.exe")],
            "B39":[dict(dkind="driver_load",dfile=r"c:\windows\system32\drivers\driver.sys",dsigstatus="Expired")],
            "B40":[dict(dkind="script_block",dcmd="netsh interface portproxy add")],
        }
        for rule, rows in fixtures.items():
            with self.subTest(rule=rule), closing(sqlite3.connect(":memory:")) as db:
                db.execute("CREATE TABLE logs ("+",".join(CANONICAL_COLUMNS)+")")
                for i, row in enumerate(rows+[dict(dkind="write",dfile="notes.txt")]):
                    row = dict(row,did=str(i))
                    db.execute("INSERT INTO logs ("+",".join(row)+") VALUES ("+",".join("?"*len(row))+")",tuple(row.values()))
                matched={dict(zip(CANONICAL_COLUMNS,r))["did"] for r in db.execute(bank[rule])}
                self.assertEqual(matched, {"0"})

    def test_smtp_pivots_each_attachment_in_both_directions(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"unified.db"
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE logs(did TEXT,dfuid TEXT,dms INTEGER)")
                db.executemany("INSERT INTO logs VALUES(?,?,?)",
                               [("mail","|one|two|",1),("a","one",2),("b","two",3),("decoy","tone",4)])
                db.commit()
            mail=correlate_host_zeek(path,"mail")
            self.assertEqual({r["did"] for r in mail["records"]},{"mail","a","b"})
            self.assertEqual(mail["linked_fuids"],["one","two"])
            self.assertIn("mail",{r["did"] for r in correlate_host_zeek(path,"b")["records"]})
