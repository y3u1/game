"""Check model expansions against the selected records before tactic mapping."""
from bisect import bisect_left
from collections import defaultdict
from contextlib import closing
from pathlib import Path
import re
import sqlite3


def _flow(row):
    fields = tuple(row.get(k) for k in ("dsrcip", "dsport", "ddstip", "ddport"))
    if all(fields) and row.get("dms") is not None:
        return fields


def _has_flow_peer(row, flows):
    key = _flow(row)
    return key is not None and any(abs(row["dms"] - t) <= 3000 for t in flows.get(key, ()))


def _flow_times(rows):
    times = defaultdict(list)
    for row in rows:
        key = _flow(row)
        if key:
            times[key].append(row["dms"])
    return times


def _persistence_change(row):
    path = str(row.get("dfile") or "").lower().replace("/", "\\")
    cmd = str(row.get("dcmd") or "").lower()
    return (
        str(row.get("deid")) in {"4697", "4698", "4702", "7045"}
        or row.get("dkind") in {"write", "regset"} and any(
            part in path for part in ("\\startup\\", "\\currentversion\\run\\",
                                      "\\currentversion\\runonce\\", "\\systemd\\system\\",
                                      "\\cron.d\\", "\\system32\\tasks\\"))
        or re.search(r"\b(?:schtasks(?:\.exe)?\s+/create|sc(?:\.exe)?\s+create|systemctl\s+enable)\b", cmd)
    )


def _secondary_support(rows, anchor_flows, remote_logins):
    """Classify individual records; never transfer support by host alone."""
    supported = {}
    writes = defaultdict(list)
    for row in rows:
        if _has_flow_peer(row, anchor_flows):
            supported[row["did"]] = "anchor_flow"
        elif row.get("dkind") == "login" and str(row.get("dlogontype")) in {"3", "10"} and row.get("dms") is not None and any(
            0 <= row["dms"] - t <= 30000 for t in remote_logins.get(
                (row.get("dhost"), row.get("duser"), row.get("dsrcip")), ())
        ):
            supported[row["did"]] = "anchored_remote_authentication"
        elif _persistence_change(row) or re.search(
            r"sekurlsa::|lsadump::|comsvcs\.dll.{0,80}minidump", str(row.get("dcmd") or ""), re.I
        ):
            supported[row["did"]] = "independent_host_signal"
        if row.get("dkind") == "write" and row.get("dfile") and row.get("dms") is not None:
            writes[row["dfile"]].append(row)

    for row in rows:
        kind = row.get("dkind")
        if kind not in {"start", "exec", "load"} or row.get("dms") is None:
            continue
        artifact = row.get("dfile") if kind == "load" else row.get("dimg")
        for write in writes.get(artifact, ()):
            if 0 <= row["dms"] - write["dms"] <= 3600000:
                supported.setdefault(write["did"], "written_artifact_executed")
                supported.setdefault(row["did"], "written_artifact_executed")

    # Only direct neighbours of a supported record may inherit its support.
    # process GUIDs are scoped to their source; a reusable PID is insufficient.
    processes = defaultdict(list)
    sessions = defaultdict(list)
    for row in rows:
        when = row.get("dms")
        if row["did"] not in supported or when is None:
            continue
        proc = _guid(row.get("dproc"))
        if proc:
            processes[row.get("dsource"), proc].append(when)
        # A positively linked remote login may corroborate activity using its
        # exact target account and logon ID on this same destination host.
        if row.get("dkind") == "login" and str(row.get("dlogontype")) in {"3", "10"}:
            key = _session(row)
            if key:
                sessions[key].append(when)
    for row in rows:
        if row["did"] in supported or row.get("dms") is None:
            continue
        when = row["dms"]
        for field in ("dproc", "dparentproc"):
            times = processes.get((row.get("dsource"), _guid(row.get(field))), ())
            if any(abs(when - other) <= 300000 for other in times):
                supported[row["did"]] = "linked_process"
                break
        if any(0 <= when - t <= 300000 for t in sessions.get(_session(row), ())):
            supported.setdefault(row["did"], "linked_remote_session")
    return supported


def _guid(value):
    raw = str(value or "").strip("{}").lower()
    if re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", raw) and raw.replace("-", "").strip("0"):
        return raw


def _session(row):
    user, logon = row.get("duser"), row.get("dlogon")
    if user and logon and str(logon).lower() not in {"-", "0", "0x0", "0x3e4", "0x3e5", "0x3e7"}:
        return user, logon


def _unsupported(ta, rows):
    kinds = {r.get("dkind") for r in rows}
    if ta == "TA0004":
        return kinds == {"load"}
    if ta == "TA0001":
        return kinds <= {"start", "login", "session"} and all(
            r.get("dkind") in {"login", "session"} or
            str(r.get("dimg") or "").rsplit("/", 1)[-1] == "login" for r in rows
        ) and not any(r.get("dsrcip") not in (None, "", "-", "0.0.0.0", "::", "127.0.0.1", "::1") for r in rows)
    if ta == "TA0003" and kinds <= {"write", "start", "load", "stop"}:
        if any(_persistence_change(r) for r in rows):
            return False
        # Installation of a recurring trigger can be independently established
        # by other event types. Bare library loads or script staging cannot.
        return ("load" in kinds or
                any(r.get("dkind") == "write" and str(r.get("dfile") or "").endswith(
                    (".bat", ".vbs", ".cmd", ".ps1")) for r in rows))
    return False


def review_expansion(pred, anchor_ids, anchor_tactics, db_path):
    ids = pred["physical_id_set"]
    refs = pred["ta_physical_ids"]
    anchors = set(anchor_ids).intersection(ids)
    receipt = {"excluded_ids": {}, "excluded_tactics": {}}
    if not anchors or not db_path or not Path(db_path).is_file():
        return pred, receipt
    if anchors == set(ids) and set(refs) <= set(anchor_tactics):
        return pred, receipt
    records = {}
    with closing(sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        cols = {r[1] for r in db.execute("pragma table_info(logs)")}
        if not {"did", "dkind", "dhost", "dms", "dimg", "dcmd", "dfile"} <= cols:
            return pred, receipt
        for start in range(0, len(ids), 300):
            batch = ids[start:start + 300]
            for row in db.execute("select * from logs where did in (" + ",".join("?" for _ in batch) + ")", batch):
                records[row["did"]] = dict(row)
    if not anchors <= records.keys():
        return pred, receipt
    anchor_hosts = {records[i]["dhost"] for i in anchors if records[i]["dhost"]}
    branches = defaultdict(list)
    for r in records.values():
        if r["dhost"] and r["dhost"] not in anchor_hosts:
            branches[r["dhost"]].append(r)
    anchor_flows = _flow_times(records[i] for i in anchors)
    removed = receipt["excluded_ids"]
    remote_logins = defaultdict(list)
    for i in anchors:
        row = records[i]
        key = row.get("ddstip"), row.get("duser"), row.get("dsrcip")
        if (row.get("dkind") == "explicit_login" and row.get("dms") is not None
                and all(v and v not in {"-", "0.0.0.0", "::", "127.0.0.1", "::1"} for v in key)):
            remote_logins[key].append(row["dms"])
    for branch in branches.values():
        if not anchor_hosts:
            continue
        supported = _secondary_support(branch, anchor_flows, remote_logins)
        receipt.setdefault("supported_secondary_ids", {}).update(supported)
        for row in branch:
            if row["did"] not in supported and row["did"] not in anchors:
                removed[row["did"]] = "no_independent_or_linked_secondary_evidence"
    # A standalone directory query from an interactive shell hours outside the
    # confirmed activity needs a process link before it enters the attack chain.
    host_times = defaultdict(list)
    processes = defaultdict(set)
    for i in anchors:
        r = records[i]
        if r.get("dms") is not None:
            host_times[r["dhost"]].append(r["dms"])
        if r.get("dproc"):
            processes[r["dhost"]].add(r["dproc"])
    for times in host_times.values():
        times.sort()
    for i, r in records.items():
        times = host_times.get(r["dhost"])
        if i in anchors or not times or r.get("dms") is None:
            continue
        cmd = str(r.get("dcmd") or "")
        if not str(r.get("dparent") or "").endswith("\\explorer.exe") or not re.search(
                r"\bnet(?:\.exe)?\s+(?:user|group)\b.*\s/domain\b", cmd, re.I):
            continue
        pos = bisect_left(times, r["dms"])
        if min(abs(t - r["dms"]) for t in times[max(0, pos - 1):pos + 1]) > 3600000 and not (
                {r.get("dparentproc"), r.get("dproc")} & processes[r["dhost"]]):
            removed[i] = "unlinked_interactive_inventory"
    excluded_flows = _flow_times(records[i] for i in removed)
    kept_flows = _flow_times(r for r in records.values() if r["dhost"] and r["did"] not in removed)
    for i, r in records.items():
        if i not in anchors and not r["dhost"] and _has_flow_peer(r, excluded_flows) and not _has_flow_peer(r, kept_flows):
            removed[i] = "flow_of_excluded_branch"
    anchored_refs = {i for values in anchor_tactics.values() for i in values if i in anchors}
    kept = {}
    for ta, values in refs.items():
        surviving = [i for i in values if i not in removed]
        if ta in anchor_tactics:
            verified = [i for i in anchor_tactics[ta] if i in anchors]
            surviving = list(dict.fromkeys(verified + surviving))[:3]
        elif values and values[0] in removed and surviving and all(i in anchored_refs for i in surviving):
            receipt["excluded_tactics"][ta] = "primary_reference_excluded_only_other_tactic_anchors_remain"
            continue
        if not surviving:
            receipt["excluded_tactics"][ta] = "all_references_excluded"
        elif ta not in anchor_tactics and all(i in records for i in surviving) and _unsupported(ta, [records[i] for i in surviving]):
            receipt["excluded_tactics"][ta] = "references_do_not_establish_tactic"
        else:
            kept[ta] = surviving
    return {"physical_id_set": [i for i in ids if i not in removed], "ta_physical_ids": kept}, receipt
