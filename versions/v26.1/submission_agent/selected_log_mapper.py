"""Interpret only the final evidence rows. No rule can add a physical record."""
import json
import sqlite3
from contextlib import closing
from pathlib import Path


FIELDS = (
    "did", "dsource", "dkind", "dhost", "dkey", "dms", "dimg", "dparent", "dproc", "dparentproc",
    "dfile", "ddetails", "dsrcip", "ddstip", "dsport", "ddport", "dprotocol",
    "dsensor", "duid", "dmethod", "dstatus", "duri", "dquery", "dorigbytes",
    "drespbytes", "dcmd", "deid",
)

# All context tables below are built from the already selected rows.
CONTEXT = r"""
CREATE INDEX selected_process ON logs(dkey, dms);
CREATE INDEX selected_flow ON logs(dsrcip, ddstip, dsport, ddport, dms);
CREATE TEMP TABLE startup AS
SELECT * FROM logs WHERE dkind='write' AND lower(dfile) LIKE '%\start menu\programs\startup\%'
AND lower(dfile) GLOB '*.[a-z0-9]*'
AND (lower(dfile) LIKE '%.lnk' OR lower(dfile) LIKE '%.exe' OR lower(dfile) LIKE '%.cmd'
     OR lower(dfile) LIKE '%.bat' OR lower(dfile) LIKE '%.ps1' OR lower(dfile) LIKE '%.vbs');
CREATE TEMP TABLE delivery AS
SELECT p.* FROM logs p WHERE p.dkind='start' AND p.dkey<>'' AND
(lower(p.dparent) LIKE '%\iexplore.exe' OR lower(p.dparent) LIKE '%\msedge.exe'
 OR lower(p.dparent) LIKE '%\chrome.exe' OR lower(p.dparent) LIKE '%\firefox.exe')
AND (lower(p.dimg) LIKE '%\appdata\%' OR lower(p.dimg) LIKE '%\downloads\%'
     OR lower(p.dimg) LIKE '%\users\public\%')
AND EXISTS (SELECT 1 FROM startup s WHERE s.dkey=p.dkey AND s.dhost=p.dhost AND s.dsource=p.dsource
 AND s.dms BETWEEN p.dms AND p.dms+1800000
 AND NOT EXISTS (SELECT 1 FROM logs x WHERE x.dkey=p.dkey AND x.dsource=p.dsource AND x.dhost=p.dhost
 AND x.dkind IN ('start','stop') AND x.dms>p.dms AND x.dms<=s.dms));
CREATE TEMP TABLE tracked AS
SELECT e.*,p.did AS instance_id FROM logs e JOIN delivery p
 ON p.dkey=e.dkey AND p.dsource=e.dsource AND p.dhost=e.dhost
 AND e.dms BETWEEN p.dms AND p.dms+14400000
 WHERE NOT EXISTS (SELECT 1 FROM logs ended WHERE ended.dkey=p.dkey AND ended.dsource=p.dsource
 AND ended.dhost=p.dhost AND ended.dkind IN ('start','stop') AND ended.dms>p.dms AND ended.dms<=e.dms);
CREATE TEMP TABLE docs AS SELECT * FROM tracked
WHERE dkind='read' AND (lower(dfile) LIKE '%.docx' OR lower(dfile) LIKE '%.xlsx'
 OR lower(dfile) LIKE '%.pdf' OR lower(dfile) LIKE '%.csv' OR lower(dfile) LIKE '%.pptx');
CREATE TEMP TABLE collected AS SELECT a.* FROM docs a WHERE EXISTS
(SELECT 1 FROM docs b WHERE b.instance_id=a.instance_id AND b.dfile<>a.dfile AND abs(b.dms-a.dms)<=300000);
CREATE TEMP TABLE staged AS SELECT w.* FROM tracked w WHERE w.dkind='write' AND
(lower(w.dfile) LIKE '%\programdata\%' OR lower(w.dfile) LIKE '%\temp\%' OR lower(w.dfile) LIKE '/tmp/%')
AND 2<=(SELECT count(DISTINCT d.dfile) FROM collected d WHERE d.instance_id=w.instance_id AND d.dfile<>w.dfile
 AND d.dms BETWEEN w.dms-300000 AND w.dms);
CREATE TEMP TABLE web AS
SELECT p.dkey,p.instance_id,p.did AS host_id,h.did AS http_id,z.did AS flow_id,h.dms,h.dmethod,h.duri,h.dquery,
 h.dsensor,h.duid,h.dsrcip,h.ddstip,h.ddport,z.dorigbytes,z.drespbytes
FROM tracked p JOIN logs h ON h.dsource='zeek_http' AND h.dsrcip=p.dsrcip AND h.ddstip=p.ddstip
 AND h.dsport=p.dsport AND h.ddport=p.ddport AND abs(h.dms-p.dms)<=5000
JOIN logs z ON z.dsource='zeek_conn' AND z.dsensor=h.dsensor AND z.duid=h.duid
 AND z.dsrcip=h.dsrcip AND z.ddstip=h.ddstip AND z.dsport=h.dsport AND z.ddport=h.ddport
 AND abs(z.dms-h.dms)<=5000 AND z.dprotocol='tcp'
WHERE p.dkind='connect' AND p.dprotocol='tcp' AND h.duid NOT IN ('','-') AND h.dsensor<>''
 AND h.dmethod IN ('post','put') AND h.dstatus GLOB '2[0-9][0-9]';
CREATE TEMP TABLE repeated AS SELECT a.* FROM web a WHERE 3<=(
 SELECT count(DISTINCT b.duid) FROM web b WHERE a.instance_id=b.instance_id AND a.dsensor=b.dsensor
 AND a.dsrcip=b.dsrcip AND a.ddstip=b.ddstip AND a.ddport=b.ddport
 AND a.dquery=b.dquery AND a.duri=b.duri AND a.dmethod=b.dmethod AND b.dms BETWEEN a.dms-3600000 AND a.dms);
CREATE TEMP TABLE uploads AS
SELECT DISTINCT a.* FROM web a JOIN tracked r ON r.dkind='read' AND r.instance_id=a.instance_id
 AND r.dms BETWEEN a.dms-60000 AND a.dms+2000
WHERE EXISTS (SELECT 1 FROM staged s WHERE s.instance_id=r.instance_id AND s.dfile=r.dfile AND s.dms<=r.dms)
 AND EXISTS (SELECT 1 FROM repeated b WHERE b.instance_id=a.instance_id AND b.dsensor=a.dsensor
 AND b.dsrcip=a.dsrcip AND b.ddstip=a.ddstip AND b.ddport=a.ddport AND b.dquery=a.dquery
 AND b.duid<>a.duid AND b.dms BETWEEN a.dms-3600000 AND a.dms)
 AND cast(a.dorigbytes AS INTEGER)>=4096 AND cast(a.drespbytes AS INTEGER)>=0
 AND cast(a.dorigbytes AS INTEGER)>=3*max(1,cast(a.drespbytes AS INTEGER));
"""

# Tactics follow the playbook's stage where the supporting context is present.
# A client exploitation technique (T1203) cannot be established by a browser child alone.
RULES = (
    ("browser-child-with-startup", "T1189", "TA0001", "SELECT did FROM delivery"),
    ("browser-wrote-executed-child", "T1105", "TA0001", """
        SELECT w.did FROM logs w JOIN delivery p ON p.dparent=w.dimg AND p.dimg=w.dfile
        AND p.dhost=w.dhost AND p.dsource=w.dsource AND w.dms BETWEEN p.dms-120000 AND p.dms
        WHERE w.dkind='write' AND w.dproc=p.dparentproc AND w.dproc<>''
        AND EXISTS (SELECT 1 FROM logs c JOIN logs h ON h.dsource='zeek_http'
        AND h.dsrcip=c.dsrcip AND h.ddstip=c.ddstip AND h.dsport=c.dsport AND h.ddport=c.ddport
        AND abs(h.dms-c.dms)<=5000 AND h.dmethod='get' AND h.dstatus GLOB '2[0-9][0-9]'
        WHERE c.dkey=w.dkey AND c.dhost=w.dhost AND c.dsource=w.dsource AND c.dkind='connect'
        AND c.dprotocol='tcp' AND c.dms BETWEEN w.dms-120000 AND w.dms)"""),
    ("startup-write", "T1547.001", "TA0003", "SELECT did FROM startup"),
    ("run-key-user-path", "T1547.001", "TA0003", r"""
        SELECT did FROM logs WHERE dsource='sysmon' AND deid='13' AND dkind='regset'
        AND (dfile LIKE '%\currentversion\run\%' OR dfile LIKE '%\currentversion\runonce\%')
        AND (ddetails LIKE '%\appdata\%' OR ddetails LIKE '%\users\public\%' OR ddetails LIKE '%\temp\%')"""),
    ("persistent-process-stages-documents", "T1074.001", "TA0003", "SELECT did FROM staged"),
    ("process-reads-distinct-documents", "T1005", "TA0009", "SELECT did FROM collected"),
    ("repeated-http-post-from-tracked-process", "T1071.001", "TA0011",
     "SELECT http_id AS did FROM repeated"),
    ("staged-data-transfer-on-existing-channel", "T1041", "TA0010",
     "SELECT http_id AS did FROM uploads UNION SELECT flow_id AS did FROM uploads"),
)


def map_selected(prediction, db_path):
    """Return the official answer and a separate audit of technique judgments."""
    ids = list(prediction["physical_id_set"])
    prior = prediction["ta_physical_ids"]
    mapped = {ta: list(refs) for ta, refs in prior.items()}
    receipt = {"selected": len(ids), "available_rows": 0, "links": [], "written": []}
    if not ids or not db_path or not Path(db_path).is_file():
        receipt["status"] = "empty_selection" if not ids else "database_unavailable"
        return prediction, receipt

    with closing(sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)) as source:
        available = {r[1] for r in source.execute("PRAGMA table_info(logs)")}
        if "did" not in available:
            receipt["status"] = "missing_physical_id_column"
            return prediction, receipt
        cols = [c for c in FIELDS if c in available]
        with closing(sqlite3.connect(":memory:")) as selected:
            definitions = [c + (" INTEGER" if c in ("dms", "dorigbytes", "drespbytes") else " TEXT") for c in FIELDS]
            selected.execute("CREATE TABLE logs (" + ",".join(definitions) + ", UNIQUE(did))")
            insert = "INSERT INTO logs (" + ",".join(cols) + ") VALUES (" + ",".join("?" for _ in cols) + ")"
            for i in range(0, len(ids), 400):
                batch = ids[i:i + 400]
                sql = "SELECT " + ",".join(cols) + " FROM logs WHERE did IN (" + ",".join("?" for _ in batch) + ")"
                selected.executemany(insert, source.execute(sql, batch))
            receipt["available_rows"] = selected.execute("SELECT count(*) FROM logs").fetchone()[0]
            selected.executescript(CONTEXT)
            for name, technique, tactic, query in RULES:
                for (did,) in selected.execute("SELECT DISTINCT did FROM (" + query + ") ORDER BY did"):
                    receipt["links"].append(dict(rule=name, technique=technique, tactic=tactic, did=did))

    for link in receipt["links"]:
        ta, did = link["tactic"], link["did"]
        refs = mapped.setdefault(ta, [])
        if did not in refs and len(refs) < 3:
            refs.append(did)
            receipt["written"].append(link)
    receipt["status"] = "ok"
    return dict(prediction, ta_physical_ids=mapped), receipt


def persist_receipt(path, receipt):
    target = Path(path) / "selected-log-mapping.json"
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(receipt, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(target)
