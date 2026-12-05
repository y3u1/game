"""Group independent candidate behaviors within observed process, session, or destination context."""
from collections import defaultdict
from contextlib import closing
import re
import sqlite3


def candidate_clusters(database, detections, rare_dids):
    by_record = defaultdict(set)
    for detection in detections:
        title = detection["title"].lower()
        techniques = {tag.lower() for tag in detection.get("tags", []) if re.fullmatch(r"attack\.t\d{4}(?:\.\d{3})?", tag, re.I)}
        family = tuple(sorted(techniques)) if techniques else (re.sub(r"[^a-z0-9]+", " ", title).strip(),)
        for match in detection.get("matches", []):
            did = match.get("physical_record_id") or match.get("did")
            if did:
                by_record[did].add(family)
    groups = defaultdict(dict)
    if not database or not by_record:
        return []
    with closing(sqlite3.connect(database.resolve().as_uri()+"?mode=ro",uri=True)) as db:
        db.row_factory = sqlite3.Row
        ordered = sorted(by_record)
        for start in range(0,len(ordered),400):
            batch = ordered[start:start+400]
            marks = ",".join("?" for _ in batch)
            for row in db.execute(f"SELECT did,dhost,dproc,dparentproc,dlogon,ddstip,dms FROM logs WHERE did IN ({marks})",batch):
                host = row["dhost"]
                if not host or row["dms"] is None:
                    continue
                for kind,col in (("process","dproc"),("process","dparentproc"),("session","dlogon"),("peer","ddstip")):
                    value = row[col]
                    if value not in (None,"","-","0","0x0","127.0.0.1","::1"):
                        groups[(host,kind,value)][row["did"]] = row["dms"]
    clusters = []
    for key, records in groups.items():
        current = []
        for did in sorted(records,key=lambda r:(records[r],r)):
            if current and records[did]-records[current[0]] > 120000:
                current = []
            current.append(did)
            if len(current) < 2:
                continue
            families = set.union(*(by_record[i] for i in current))
            if len(families) >= 2 or rare_dids.intersection(current):
                clusters.append({"host":key[0],"key":key[1],"value":key[2],"ids":current[:5],
                                 "behavior_count":len(families)})
                current = []
    clusters.sort(key=lambda c:(-c["behavior_count"], c["host"],c["key"],c["value"]))
    return clusters[:30]
