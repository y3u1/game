from pathlib import Path
import json
import sqlite3
import tempfile
import unittest
from xml.etree import ElementTree as ET

from submission_agent.unified_engine import (
    CANONICAL_COLUMNS, _parse_windows_xml_event, _parse_ecar_event, json_source, windows_json_row,
)
from submission_agent.zircolite_tool import ZircoliteRunner
from submission_agent.log_store import ScenarioLogStore
from submission_agent.local_tools import ProvenanceGraph


def event(channel, number, **fields):
    root = ET.Element("Event")
    system = ET.SubElement(root, "System")
    for key, value in (("Channel",channel),("EventID",str(number)),("Computer","host.example")):
        ET.SubElement(system,key).text = value
    ET.SubElement(system,"TimeCreated", {"SystemTime":"2024-01-01T00:00:00Z"})
    data=ET.SubElement(root,"EventData")
    for key,value in fields.items():
        ET.SubElement(data,"Data",{"Name":key}).text=value
    return root


class SchemaTests(unittest.TestCase):
    def test_windows_routes_and_typed_flow(self):
        for code,kind in {2:"timestomp",6:"driver_load",15:"stream_write",17:"pipe_event",18:"pipe_event",
                          19:"wmi_event",20:"wmi_event",21:"wmi_event",25:"proc_tamper"}.items():
            row=_parse_windows_xml_event(event("Microsoft-Windows-Sysmon/Operational",code),"security")
            self.assertEqual((row["dkind"],row["dsource"]),(kind,"sysmon"))
        flow=_parse_windows_xml_event(event("Security",5156,SourceAddress="192.0.2.1",SourcePort="3141",
                  DestAddress="198.51.100.2",DestPort="443",Protocol="6",Application="Mixed.EXE",ProcessID="0x8"),"xml")
        self.assertEqual((flow["dkind"],flow["dwfpflow"],flow["dprotocol"]),("connect","192.0.2.1|3141|198.51.100.2|443","tcp"))
        self.assertEqual(str(flow["dpid"]),"8")
        row=_parse_windows_xml_event(event("Unrecognized/Operational",42,Description="Preserved"),"sysmon")
        self.assertEqual(row["dkind"],"win_event")
        self.assertIn("Preserved",row["ddetails"])
        src, script=windows_json_row({"Event":{"System":{"Channel":"Microsoft-Windows-PowerShell/Operational","EventID":4104},
                  "EventData":{"ScriptBlockText":"Write-Output MiXeD"}}})
        self.assertEqual((src,script["dcmd_raw"]),("powershell","Write-Output MiXeD"))
        self.assertEqual(json_source({"ts":1,"filter":"ip","node":"worker"}),"zeek_packet_filter")
        self.assertEqual(json_source({"ts":1,"service":"host/service","client":"u","success":True,"cipher":"AES"}),"zeek_kerberos")
        self.assertEqual(json_source({"ts":1,"cipher":"AES","established":True}),"zeek_ssl")
        self.assertEqual(_parse_ecar_event({"object":"SHELL","action":"COMMAND","properties":{"payload":"MiXeD"}})["dcmd"],"MiXeD")

    def test_mixed_xml_native_scanning_and_fixed_db(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); data=root/"data"; data.mkdir()
            alert=event("Microsoft-Windows-Windows Defender/Operational",1116,Path="C:/temp/sample")
            rotated=event("System",7036,ServiceName="normal")
            (data/"renamed.xml").write_text("<Events>"+ET.tostring(rotated,encoding="unicode")+
                                            ET.tostring(alert,encoding="unicode")+"</Events>")
            index=root/"index.json"
            index.write_text(json.dumps({"p1":{"filepath":"data/renamed.xml","linenumber":1},
                                          "p2":{"filepath":"data/renamed.xml","linenumber":2}}))
            zr=ZircoliteRunner(ScenarioLogStore("mixed",index,data),root/"native")
            result=zr.scan(include_unified=False)
            hits={m["physical_record_id"] for r in result.sigma_detections if r["title"]=="Defender threat detection" for m in r["matches"]}
            self.assertEqual(hits,{"p2"},result.warnings)
            parsed=zr.unified_engine.run()
            with sqlite3.connect(parsed.db_path) as db:
                self.assertLessEqual(set(CANONICAL_COLUMNS), {r[1] for r in db.execute("pragma table_info(logs)")})
                self.assertEqual(dict(db.execute("select did,dkind from logs")),{"p1":"service_change","p2":"av_alert"})
            self.assertTrue(ProvenanceGraph(parsed.db_path).built)
