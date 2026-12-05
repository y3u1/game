"""Exact cross-sensor corroboration of confirmed events."""
import sqlite3
from collections import defaultdict
from contextlib import closing


def match_keys(row):
    host, kind = row.get("dhost"), row.get("dkind")
    if host and kind and row.get("dproc"):
        yield ("process", host, row["dproc"], kind)
    logon, pid = row.get("dlogon"), row.get("dpid")
    if host and kind and logon not in (None, "", "-", "0", "0x0") and pid:
        yield ("session_pid", host, logon, pid, kind)
    flow = tuple(row.get(field) for field in ("dsrcip", "dsport", "ddstip", "ddport"))
    if all(flow):
        yield ("flow", *flow)


def exact_twins(path, seeds):
    if not path or not seeds:
        return {}
    selected = set(seeds)
    known = defaultdict(list)
    matches = {}
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        columns = {row[1] for row in db.execute("PRAGMA table_info(logs)")}
        fields = ("did", "dsource", "dkind", "dhost", "dproc", "dlogon", "dpid",
                  "dsrcip", "dsport", "ddstip", "ddport", "dms", "dimg", "dfile")
        projection = ",".join(field for field in fields if field in columns)
        sql = "SELECT " + projection + " FROM logs"
        ordered = sorted(selected)
        for start in range(0, len(ordered), 400):
            batch = ordered[start:start+400]
            where = " WHERE did IN (" + ",".join("?" for _ in batch) + ")"
            for record in db.execute(sql + where, batch):
                row = dict(record)
                if row.get("dms") is not None:
                    for key in match_keys(row):
                        known[key].append(row)
        if known:
            for record in db.execute(sql):
                row = dict(record)
                if row["did"] in selected or row.get("dms") is None:
                    continue
                for key in match_keys(row):
                    for seed in known.get(key, ()):
                        if seed["dsource"] == row["dsource"] or abs(seed["dms"] - row["dms"]) > 2000:
                            continue
                        if key[0] != "flow" and any(seed.get(f) and row.get(f) and seed[f] != row[f]
                                                    for f in ("dimg", "dfile")):
                            continue
                        matches[row["did"]] = (seed["did"], key[0])
                        break
                    if row["did"] in matches:
                        break
        starts = [row for batch in known.values() for row in batch if row.get("dkind") in ("start","exec")]
        if starts:
            import bisect
            def process_keys(row):
                host = row.get("dhost")
                guid = str(row.get("dproc") or "").strip("{}").lower()
                if host and len(guid)==36 and guid.replace("-","").strip("0"):
                    yield ("guid",host,guid)
                if host and row.get("dlogon") not in (None,"","-","0","0x0") and row.get("dpid") and row.get("dimg"):
                    yield ("session_image",host,row["dlogon"],row["dpid"],row["dimg"])
            start_ids = {row["did"] for row in starts}
            active_keys = {key for row in starts for key in process_keys(row)}
            lifetimes = defaultdict(list)
            for record in db.execute(sql+" WHERE dkind IN ('start','exec','stop') AND dms IS NOT NULL ORDER BY dms,did"):
                row = dict(record)
                for key in process_keys(row):
                    if key not in active_keys:
                        continue
                    if row["dkind"] != "stop":
                        lifetimes[key].append((row["dms"],row["did"]))
                    elif row["did"] not in selected and lifetimes[key]:
                        last = lifetimes[key][-1][0]
                        pos = bisect.bisect_left(lifetimes[key], (last-2000,""))
                        seed = next((did for _,did in lifetimes[key][pos:] if did in start_ids),None)
                        if seed:
                            matches[row["did"]] = (seed,"process_stop")
    return matches
