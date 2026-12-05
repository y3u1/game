"""Check model expansions against the selected records before tactic mapping."""
from bisect import bisect_left
from submission_agent.ta_mapper import REMOTE
from collections import defaultdict
from contextlib import closing
from pathlib import Path
import re
import sqlite3
from submission_agent.fleet_baseline import host_aliases, lookup_profile, short_host


STRONG_NATIVE_IDS = {"3b8d0d19-f8ba-45cd-aa19-0dc945d2b493"}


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
        elif row.get("dkind")=="login" and (str(row.get("dlogontype")) in {"3","10"} or row.get("dsource")=="syslog") and row.get("dms") is not None and any(
            0<=row["dms"]-stamp<=30000 for user in (str(row.get("duser") or "").casefold(),"")
            for stamp in remote_logins.get((short_host(row.get("dhost")),user,row.get("dsrcip")),())
        ):
            supported[row["did"]] = "anchored_remote_authentication"
        elif REMOTE.search(str(row.get("dcmd") or "")):
            supported[row["did"]] = "explicit_remote_execution"
        elif str(row.get("deid")) in ("4648","5140","5145") and row.get("dms") is not None and any(
            abs(row["dms"]-stamp)<=30000 for key,stamps in remote_logins.items()
            if key[0]==short_host(row.get("dhost")) and key[2]==row.get("dsrcip") for stamp in stamps):
            supported[row["did"]]="anchored_remote_authentication"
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


def _effective_seeds(records, tier1_ids, native_ids, background):
    clean = set(records) - set(background)
    tier1 = clean.intersection(tier1_ids)
    if tier1:
        return tier1, "tier1"
    # Every independently confirmed host remains in scope without a Tier-1 core.
    return clean.intersection(native_ids), "hunter_confirmed"


def _remote_sessions(records, core_hosts, aliases):
    sessions=defaultdict(list)
    def resolve(value):
        return aliases.get(str(value),short_host(value))
    for row in records.values():
        host=short_host(row.get("dhost")); kind=row.get("dkind"); stamp=row.get("dms")
        if stamp is None:
            continue
        source=row.get("dsrcip"); user=str(row.get("duser") or "").casefold()
        dest=resolve(row.get("ddstip"))
        if host in core_hosts and dest and kind=="explicit_login" and user and source:
            sessions[dest,user,source].append(stamp)
        if host in core_hosts and dest and source and kind in ("connect","conn") and str(row.get("ddport")) in (
                "22","135","445","3389","5985","5986"):
            sessions[dest,"",source].append(stamp)
        # A login on a core host supplies an independently observed session from
        # its source. A login on the branch under review cannot corroborate itself.
        if host in core_hosts and source and user and kind=="login" and (
                str(row.get("dlogontype")) in ("3","10") or row.get("dsource")=="syslog"):
            sessions[host,user,source].append(stamp)
    return sessions


def _direct_background_link(row, core):
    proc=_guid(row.get("dproc")); parent=_guid(row.get("dparentproc"))
    for seed in core:
        if row["did"]==seed["did"] or row.get("dms") is None or seed.get("dms") is None:
            continue
        delta=abs(row["dms"]-seed["dms"])
        if _flow(row) and _flow(row)==_flow(seed) and delta<=3000:
            return True
        if row.get("dhost") and row["dhost"]==seed.get("dhost") and delta<=300000:
            right={i for i in (_guid(seed.get("dproc")),_guid(seed.get("dparentproc"))) if i}
            if proc and proc in right or parent and parent == _guid(seed.get("dproc")):
                return True
            if seed.get("dkind")=="write" and seed.get("dfile") and seed["dfile"]==row.get("dimg"):
                return True
    return False


def review_evidence(db_path, ids, tier1_ids, native_ids=()):
    receipt={"excluded_ids":{}, "baseline_ubiquitous":{}, "effective_anchors":[]}
    if not ids:
        return receipt
    records={}
    with closing(sqlite3.connect(Path(db_path).resolve().as_uri()+"?mode=ro",uri=True)) as db:
        db.row_factory=sqlite3.Row
        aliases=host_aliases(db)
        background=lookup_profile(db,ids)
        for start in range(0,len(ids),300):
            batch=ids[start:start+300]
            marks=",".join("?" for _ in batch)
            for row in db.execute(f"SELECT * FROM logs WHERE did IN ({marks})",batch):
                records[row["did"]]=dict(row, dhost=short_host(row["dhost"]))
    anchors,method=_effective_seeds(records,tier1_ids,native_ids,background)
    receipt.update(effective_anchors=sorted(anchors),anchor_method=method,baseline_ubiquitous=background)
    anchor_hosts={short_host(records[i]["dhost"]) for i in anchors if records[i].get("dhost")}
    branches=defaultdict(list)
    for row in records.values():
        if row.get("dhost") and short_host(row["dhost"]) not in anchor_hosts:
            branches[short_host(row["dhost"])].append(row)
    anchor_flows=_flow_times(records[i] for i in anchors)
    removed=receipt["excluded_ids"]
    remote_logins=_remote_sessions(records,anchor_hosts,aliases)
    for branch in branches.values():
        if method != "tier1":
            continue
        supported=_secondary_support(branch,anchor_flows,remote_logins)
        receipt.setdefault("supported_secondary_ids",{}).update(supported)
        for row in branch:
            if row["did"] not in supported:
                removed[row["did"]]="no_independent_or_linked_secondary_evidence"
    core=[records[i] for i in (anchors if method=="tier1" else set(records)-set(background))]
    for did,profile in background.items():
        if _direct_background_link(records[did],core):
            removed.pop(did,None)
        else:
            removed[did]=f"periodic_fleet_background_without_direct_link ({profile['hosts']}/{profile['total_hosts']} hosts)"
    # A standalone directory query from an interactive shell hours outside the
    # confirmed activity needs a process link before it enters the attack chain.
    host_times = defaultdict(list)
    processes = defaultdict(set)
    for i in (anchors if method=="tier1" else set(records)-set(background)):
        r = records[i]
        if method!="tier1" and re.search(r"\bnet(?:\.exe)?\s+(?:user|group)\b",str(r.get("dcmd") or ""),re.I):
            continue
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
        if not str(r.get("dparent") or "").lower().endswith("\\explorer.exe") or not re.search(
                r"\bnet(?:\.exe)?\s+(?:user|group)\b.*\s/domain\b", cmd, re.I):
            continue
        pos = bisect_left(times, r["dms"])
        if min(abs(t - r["dms"]) for t in times[max(0, pos - 1):pos + 1]) > 3600000 and not (
                {r.get("dparentproc"), r.get("dproc")} & processes[r["dhost"]]):
            removed[i] = "unlinked_interactive_inventory"
    excluded_flows = _flow_times(records[i] for i in removed)
    kept_flows = _flow_times(r for r in records.values() if r["dhost"] and r["did"] not in removed)
    for i, r in records.items():
        if method == "tier1" and i not in anchors and not r["dhost"] and _has_flow_peer(r, excluded_flows) and not _has_flow_peer(r, kept_flows):
            removed[i] = "flow_of_excluded_branch"
    return receipt


def review_store(store, db_path, tier1_ids, native_ids=()):
    confirmed=[r["did"] for r in store.list_evidence(status="confirmed",limit=None)]
    result=review_evidence(db_path,confirmed,tier1_ids,native_ids)
    if result["excluded_ids"]:
        store.apply_patch_ops(op_id="mid_review",actor="mid_layer",ops=[
            {"op":"retract_ev","ev_ids":[did],"reason":reason} for did,reason in sorted(result["excluded_ids"].items())])
    return result
