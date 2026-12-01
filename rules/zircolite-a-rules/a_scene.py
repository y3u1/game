#!/usr/bin/env python3
"""Prepare A-board logs for Zircolite and recover the indexed evidence from its alerts."""
import argparse
from collections import defaultdict
from datetime import datetime
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

BASH_STAMP = re.compile(r"#[0-9]+")
SYSLOG = re.compile(r"<\d+>\d+ (\S+) (\S+) (\S+) \S+ \S+ \S+ (.*)")
LOGIN = re.compile(r"pam_unix\(login:session\): session opened for user ([^\s(]+)")
NEW_SESSION = re.compile(r"New session (\S+) of user (\S+)\.")
SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


def milliseconds(value):
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000)


def win_pid(value):
    if value:
        return str(int(value, 16 if value.lower().startswith("0x") else 10))
    return None


def host_name(value):
    return value.partition(".")[0].casefold()


def windows(event, source):
    system = event.find("./{*}System")
    fields = {item.get("Name"): item.text for item in event.findall("./{*}EventData/{*}Data")}
    number = system.findtext("./{*}EventID")
    channel = system.findtext("./{*}Channel")
    host = host_name(system.findtext("./{*}Computer"))
    stamp = milliseconds(system.find("./{*}TimeCreated").get("SystemTime"))
    row = {"dhost": host, "dms": stamp}
    if source == "sysmon" and channel == "Microsoft-Windows-Sysmon/Operational":
        row.update(dkind={"1": "start", "5": "stop", "7": "load", "11": "write"}.get(number),
                   dimg=fields.get("Image"), dcmd=fields.get("CommandLine"),
                   dparent=fields.get("ParentImage"),
                   dfile=fields.get("ImageLoaded") or fields.get("TargetFilename"),
                   dproc=fields.get("ProcessGuid"), dpid=win_pid(fields.get("ProcessId")))
    if source == "security" and channel == "Security":
        row.update(dkind={"4624": "login", "4688": "start", "4689": "stop"}.get(number),
                   dimg=fields.get("NewProcessName") or fields.get("ProcessName"),
                   dcmd=fields.get("CommandLine"), dparent=fields.get("ParentProcessName"),
                   dpid=win_pid(fields.get("NewProcessId") or fields.get("ProcessId")),
                   dlogon=(fields.get("TargetLogonId") if fields.get("TargetLogonId") not in
                           {None, "0x0", "-"} else fields.get("SubjectLogonId")),
                   duser=fields.get("TargetUserName"), dlogontype=fields.get("LogonType"))
    return row


def ecar(event):
    props = event.get("properties") or {}
    kind = {
        ("PROCESS", "CREATE"): "start", ("PROCESS", "TERMINATE"): "stop",
        ("MODULE", "LOAD"): "load", ("FILE", "CREATE"): "write",
        ("FILE", "READ"): "read", ("USER_SESSION", "LOGIN"): "login",
        ("FLOW", "CONNECT"): "connect",
    }.get((event.get("object"), event.get("action")))
    proc_field = "objectID" if kind in {"start", "stop"} else "actorID"
    return {
        "dhost": host_name(event.get("hostname", "")), "dms": event.get("timestamp_ms"),
        "dkind": kind, "dproc": event.get(proc_field), "dpid": event.get("pid"),
        "dimg": props.get("image_path"), "dcmd": props.get("command_line"),
        "dparent": props.get("parent_image_path"), "dfile": props.get("file_path"),
        "dlogon": props.get("logon_id"), "dsession": props.get("session_id"),
        "duser": event.get("principal"), "dlogontype": props.get("logon_type"),
        "dsessiontype": props.get("session_type"),
        "dsrcip": props.get("src_ip"), "ddstip": props.get("dst_ip"),
        "dsport": props.get("src_port"), "ddport": props.get("dst_port"),
        "dprotocol": props.get("protocol"),
    }


def zeek(event, source):
    if source not in {"zeek_conn", "zeek_ssl", "zeek_files", "zeek_x509"}:
        return {}
    row = {"dms": round(event["ts"] * 1000) if isinstance(event.get("ts"), (int, float)) else None,
           "duid": event.get("uid"), "dsrcip": event.get("id.orig_h"),
           "ddstip": event.get("id.resp_h"), "dsport": event.get("id.orig_p"),
           "ddport": event.get("id.resp_p"), "dprotocol": event.get("proto"),
           "dfuid": event.get("fuid") or (event.get("id") if source == "zeek_x509" else None),
           "dfingerprint": event.get("fingerprint"), "dmime": event.get("mime_type"),
           "dnetworkservice": event.get("service")}
    uids = event.get("conn_uids")
    if isinstance(uids, list) and all(isinstance(uid, str) for uid in uids):
        row["dconnuids"] = "|" + "|".join(uids) + "|"
    return row


def syslog(line):
    match = SYSLOG.fullmatch(line.rstrip("\r\n"))
    if not match:
        return {}
    stamp, host, app, message = match.groups()
    if app == "login" and (login := LOGIN.match(message)):
        return {"dkind": "login", "dms": milliseconds(stamp),
                "dhost": host_name(host), "duser": login[1]}
    if app == "systemd-logind" and (session := NEW_SESSION.fullmatch(message)):
        return {"dkind": "session", "dms": milliseconds(stamp),
                "dhost": host_name(host), "duser": session[2], "dsession": session[1]}
    return {}


def records(file):
    if file.suffix == ".xml":
        source = {"windows_event_sysmon.xml": "sysmon",
                  "windows_event_security.xml": "security"}.get(file.name, "xml")
        stack = []
        for phase, element in ET.iterparse(file, events=("start", "end")):
            if phase == "start":
                stack.append(element)
                continue
            if element.tag.rsplit("}", 1)[-1] == "Event":
                yield source, windows(element, source) if source != "xml" else {}
                if len(stack) > 1:
                    stack[-2].remove(element)
            stack.pop()
        return
    with file.open(encoding="utf-8") as handle:
        if file.suffix == ".bash_history":
            lines = handle.read().splitlines()
            markers = sum(bool(BASH_STAMP.fullmatch(line)) for line in lines)
            for _ in range(markers or sum(bool(line.strip()) for line in lines)):
                yield "bash_history", {}
            return
        for line in handle:
            if file.name == "ecar.json":
                yield "ecar", ecar(json.loads(line)) if line.strip() else {}
            elif file.suffix == ".json":
                source = f"zeek_{file.stem}"
                yield source, zeek(json.loads(line), source) if line.strip() else {}
            elif file.name == "syslog.log":
                yield "syslog", syslog(line)
            else:
                yield "web" if file.name == "web_access.log" else "text", {}


def prepare(scene, output):
    data = (scene / "data").resolve()
    index = json.loads((scene / "Label_Index.json").read_text(encoding="utf-8"))
    files = defaultdict(dict)
    relative_paths = {}
    for record_id, entry in index.items():
        raw_path = entry["filepath"]
        if raw_path not in relative_paths:
            relative = Path(raw_path)
            if relative.parts[:1] == ("data",):
                relative = Path(*relative.parts[1:])
            file = (data / relative).resolve()
            if relative.is_absolute() or not file.is_relative_to(data):
                raise ValueError(f"Index path leaves data directory: {relative}")
            relative_paths[raw_path] = relative
        relative = relative_paths[raw_path]
        position = entry["linenumber"]
        if type(position) is not int or position < 1 or position in files[relative]:
            raise ValueError(f"Invalid or duplicate record position: {relative}:{position}")
        files[relative][position] = record_id
    temp = output.with_name(output.name + ".tmp")
    count = 0
    with temp.open("x", encoding="utf-8") as handle:
        try:
            for relative, ids in sorted(files.items()):
                found = 0
                for position, (source, row) in enumerate(records(data / relative), 1):
                    if position not in ids:
                        continue
                    found += 1
                    result = {"did": ids[position], "dsource": source}
                    for key, value in row.items():
                        if value is None or value == "":
                            continue
                        if key in {"dpid", "dsport", "ddport", "dsession", "dlogontype"}:
                            value = str(value)
                        if isinstance(value, str) and key not in {"duid", "dfuid", "dconnuids"}:
                            value = value.casefold()
                        result[key] = value
                    if source.startswith("zeek_"):
                        result["dsensor"] = relative.parent.as_posix()
                    if source == "security" and result.get("dpid") and result.get("dlogon"):
                        process = f'{result["dlogon"]}:{result["dpid"]}'
                    else:
                        process = result.get("dproc")
                    if process and result.get("dhost"):
                        result["dkey"] = f'{source}:{result["dhost"]}:{process}'
                    handle.write(json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n")
                if found != len(ids):
                    raise ValueError(f"Read {found} of {len(ids)} indexed records: {relative}")
                count += found
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    temp.replace(output)
    print(f"{count} records -> {output}")


def predict(alerts, output):
    matches = json.loads(alerts.read_text(encoding="utf-8"))
    rankings = defaultdict(dict)
    all_ids = set()
    for alert in matches:
        tags = [tag[7:].upper() for tag in alert.get("tags", []) if re.fullmatch(r"attack\.ta\d{4}", tag)]
        severity = SEVERITY[alert["rule_level"]]
        for event in alert["matches"]:
            record_id = event["did"]
            all_ids.add(record_id)
            order = (-severity, int(event.get("dms", 0)), record_id)
            for tag in tags:
                previous = rankings[tag].get(record_id, order)
                rankings[tag][record_id] = min(previous, order)
    result = {"physical_id_set": sorted(all_ids),
              "ta_physical_ids": {tag: sorted(ranks, key=ranks.__getitem__)[:3]
                                  for tag, ranks in sorted(rankings.items())}}
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    pre = commands.add_parser("prepare")
    pre.add_argument("scene", type=Path)
    pre.add_argument("output", type=Path)
    post = commands.add_parser("predict")
    post.add_argument("alerts", type=Path)
    post.add_argument("output", type=Path)
    post.add_argument("--performance", type=Path)
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args.scene, args.output)
    else:
        if args.performance:
            report = json.loads(args.performance.read_text(encoding="utf-8"))
            if report.get("status") != "complete":
                parser.error(f'Zircolite run status is {report.get("status")!r}; inspect console.log and zircolite.log')
        predict(args.alerts, args.output)


if __name__ == "__main__":
    main()
