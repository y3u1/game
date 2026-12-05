import sqlite3
import tempfile
import unittest
from pathlib import Path

from submission_agent.selected_log_mapper import FIELDS, map_selected


class SelectedLogMapperTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "unified.db"
        self.rows = []
        image = r"c:\users\alice\downloads\app.bin"
        browser = r"c:\apps\firefox.exe"
        staged = r"c:\programdata\cache\out.bin"
        common = dict(dsource="ecar", dhost="client", dkey="ecar:client:proc", dproc="proc", dimg=image)

        def add(did, kind, ms, **extra):
            row = dict(common, did=did, dkind=kind, dms=ms)
            row.update(extra)
            self.rows.append(row)

        add("browser-fetch", "connect", 10, dkey="ecar:client:browser", dproc="browser", dimg=browser,
            dsrcip="client", ddstip="peer", dsport="1999", ddport="80", dprotocol="tcp")
        add("get", "http", 11, dsource="zeek_http", dkey="", dsrcip="client", ddstip="peer",
            dsport="1999", ddport="80", dmethod="get", dstatus="200")
        add("download", "write", 20, dkey="ecar:client:browser", dproc="browser", dimg=browser, dfile=image)
        add("launch", "start", 30, dparent=browser, dparentproc="browser")
        add("shortcut", "write", 600, dfile=r"c:\users\alice\start menu\programs\startup\app.lnk")
        add("one", "read", 1000, dfile=r"c:\users\alice\a.docx")
        add("two", "read", 1100, dfile=r"c:\users\alice\b.pdf")
        add("stage", "write", 1200, dfile=staged)
        add("readback", "read", 33090, dfile=staged)
        for i in range(4):
            ms = 3100 + i * 10000
            net = dict(dsrcip="client", ddstip="peer", dsport=str(2000+i), ddport="80")
            add("conn"+str(i), "connect", ms, dprotocol="tcp", **net)
            peer = dict(net, dsensor="sensor", duid=f"Uid{i}", dkey="", dhost="")
            add("flow"+str(i), "conn", ms, dsource="zeek_conn", dprotocol="tcp",
                dorigbytes=8192 if i==3 else 100, drespbytes=200, **peer)
            add("http"+str(i), "http", ms+1, dsource="zeek_http", dmethod="post", dstatus="200",
                duri="/sync" if i==3 else "/", dquery="peer", **peer)
        add("registry", "regset", 90, dsource="sysmon", deid="13",
            dfile=r"hkcu\software\microsoft\windows\currentversion\run\demo", ddetails=image.replace("downloads","temp"))

    def run_case(self, exclude=(), original=None):
        with sqlite3.connect(self.db) as db:
            db.execute("DROP TABLE IF EXISTS logs")
            db.execute("CREATE TABLE logs ("+",".join(FIELDS)+")")
            db.executemany("INSERT INTO logs VALUES ("+",".join("?" for _ in FIELDS)+")",
                           [[r.get(c) for c in FIELDS] for r in reversed(self.rows)])
        prediction = dict(physical_id_set=[r["did"] for r in self.rows if r["did"] not in exclude],
                          ta_physical_ids=original or {})
        after, receipt = map_selected(prediction,self.db)
        self.assertEqual(after["physical_id_set"], prediction["physical_id_set"])
        self.assertTrue(all(x["did"] in prediction["physical_id_set"] for x in receipt["links"]))
        return after, {x["technique"] for x in receipt["links"]}

    def test_direct_writes_and_closed_reference_slots(self):
        prior = {"TA0003":["launch","one","two"]}
        result, techniques = self.run_case(original=prior)
        self.assertEqual(techniques, {"T1189","T1105","T1547.001","T1005","T1074.001","T1071.001","T1041"})
        self.assertEqual(result["ta_physical_ids"]["TA0003"], prior["TA0003"])
        self.assertEqual(set(result["ta_physical_ids"]["TA0010"]), {"http3","flow3"})

    def test_unselected_context_and_repeated_same_file(self):
        _,tech = self.run_case(exclude=["shortcut","registry"])
        self.assertEqual(tech,set())
        _,tech = self.run_case(exclude=["get","readback"])
        self.assertFalse({"T1105","T1041"} & tech)
        self.rows[6]["dfile"] = self.rows[5]["dfile"]
        _,tech = self.run_case()
        self.assertFalse({"T1005","T1074.001","T1041"} & tech)

    def test_wrong_sensor_or_outside_window(self):
        next(r for r in self.rows if r["did"]=="flow3")["dsensor"]="another"
        _,tech = self.run_case()
        self.assertNotIn("T1041",tech)
        next(r for r in self.rows if r["did"]=="shortcut")["dms"]=30+1800001
        _,tech = self.run_case()
        self.assertNotIn("T1189",tech)

    def test_reused_process_key_keeps_lifetimes_separate(self):
        # Both incarnations individually satisfy delivery. Each reads just one document.
        common = dict(dsource="ecar", dhost="demo", dkey="reused")
        self.rows = []
        for i, t in enumerate((1000, 11000)):
            for kind, delta, extra in (
                ("start", 0, dict(dparent=r"c:\demo\chrome.exe", dimg=r"c:\users\demo\downloads\app.exe")),
                ("write", 10, dict(dfile=r"c:\start menu\programs\startup\demo.lnk")),
                ("read", 20, dict(dfile=f"{i}.pdf")),
                ("stop", 30, {}),
            ):
                self.rows.append(dict(common, did=f"{i}-{kind}", dkind=kind, dms=t+delta, **extra))
        _, tech = self.run_case()
        self.assertIn("T1189", tech)
        self.assertNotIn("T1005", tech)

    def test_sparse_database(self):
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE logs(did TEXT)")
            db.execute("INSERT INTO logs VALUES('only')")
        pred=dict(physical_id_set=["only","missing"],ta_physical_ids={})
        after,rec=map_selected(pred,self.db)
        self.assertEqual(after,pred)
        self.assertEqual((rec["available_rows"],rec["written"]),(1,[]))
