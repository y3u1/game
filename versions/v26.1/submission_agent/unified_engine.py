"""Unified cross-source log normalizer and Zircolite SQLite correlation engine.

Covers all 16 competition log types defined in Label_Index_字段说明.md:
- Windows: windows_event_sysmon.xml, windows_event_security.xml, ecar.json
- Linux/Web: syslog.log, web_access.log, bash_history/*.bash_history
- Zeek: conn, dns, http, ssl, files, x509, ocsp, dhcp, smtp, pe (.json)

Normalizes every indexed record into one unified NDJSON + indexed SQLite DB
(`unified.db`) keyed by `did` (physical_record_id) and process/session/flow keys,
runs Zircolite Tier-1 cross-source rules in `--unified-db` mode, and adds
composite SQLite indexes for fast deterministic pivoting and Agent SQL queries.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import xml.etree.ElementTree as ET
from itertools import islice
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from submission_agent.log_store import ScenarioLogStore


BASH_STAMP_RE = re.compile(r"#[0-9]+")
SYSLOG_RFC5424_RE = re.compile(r"<\d+>\d+ (\S+) (\S+) (\S+) \S+ \S+ \S+ (.*)")
SYSLOG_RFC3164_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:\[]+)(?:\[\d+\])?:\s*(.*)$")
LOGIN_RE = re.compile(r"pam_unix\(login:session\): session opened for user ([^\s(]+)")
NEW_SESSION_RE = re.compile(r"New session (\S+) of user (\S+)\.")
SSHD_AUTH_RE = re.compile(r"(Accepted|Failed)\s+\S+\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)(?:\s+port\s+(\d+))?")
SUDO_RE = re.compile(r"^\s*(\S+)\s*:\s*.*COMMAND=(.+)$")
WEB_ACCESS_RE = re.compile(
    r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"\s]+)(?:\s+HTTP/[^"]+)?"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?'
)
TA_TAG_RE = re.compile(r"attack\.(ta\d{4})", re.IGNORECASE)

UNIFIED_INDEX_COLUMNS: tuple[str, ...] = (
    "dsource",
    "dkey",
    "dimg",
    "dlogon",
    "dsession",
    "duid",
    "dfuid",
    "dms",
    "ddstip",
    "did",
)

COMPOSITE_INDEX_SPECS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("idx_comp_host_dms", ("dhost", "dms")),
    ("idx_comp_flow_tuple", ("dsrcip", "ddstip", "ddport")),
    ("idx_comp_source_kind", ("dsource", "dkind")),
    ("idx_comp_parent", ("dparent",)),
    ("idx_comp_user", ("duser",)),
    ("idx_comp_parentproc", ("dparentproc",)),
)


def _milliseconds(value: str | None, anchors: tuple[datetime, ...] = ()) -> int | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return int((parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp() * 1000)
    except ValueError:
        pass
    # Apache/Nginx CLF timestamp: 10/Oct/2024:13:55:36 +0000
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            parsed = datetime.strptime(value, fmt)
            return int((parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp() * 1000)
        except ValueError:
            continue
    # RFC3164 syslog timestamp without year: e.g. "Mar  4 12:34:56"
    collapsed = re.sub(r"\s+", " ", value.strip())
    candidates = set()
    for anchor in anchors:
        for year in (anchor.year - 1, anchor.year, anchor.year + 1):
            try:
                stamp = datetime.strptime(f"{year} {collapsed}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if abs((stamp - anchor).total_seconds()) <= 90 * 86400:
                candidates.add(stamp)
    if len(candidates) == 1:
        return int(candidates.pop().timestamp() * 1000)
    return None


def _scene_anchors(files):
    """Sample dated records without assuming the replay machine's year."""
    days = set()
    for info in files:
        path = info.abs_path
        if not path.is_file() or path.suffix.lower() not in (".json", ".log", ".xml"):
            continue
        try:
            with path.open(encoding="utf-8", errors="replace") as stream:
                for line in islice(stream, 32):
                    stamp = None
                    if path.suffix.lower() == ".json":
                        try:
                            event = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(event, dict):
                            if path.name == "ecar.json":
                                stamp = event.get("timestamp_ms")
                                if stamp is None and isinstance(event.get("timestamp"), str):
                                    stamp = _milliseconds(event["timestamp"])
                            elif isinstance(event.get("ts"), (int, float)):
                                stamp = event["ts"] * 1000
                    else:
                        if path.suffix.lower() == ".xml":
                            match = re.search(r"""<(?:(?:[\w.-]+):)?TimeCreated\s+[^>]*?SystemTime=["']([^"']+)""", line)
                        elif path.name == "syslog.log":
                            match = SYSLOG_RFC5424_RE.match(line.rstrip())
                        elif path.name == "web_access.log":
                            match = re.search(r"^[^\s]+\s+\S+\s+\S+\s+\[([^\]]+)\]", line)
                        else:
                            match = None
                        if match:
                            stamp = _milliseconds(match[1])
                    if isinstance(stamp, (int, float)):
                        dt = datetime.fromtimestamp(stamp / 1000, timezone.utc)
                        days.add(dt.replace(hour=0, minute=0, second=0, microsecond=0))
                        break
        except (OSError, ValueError, OverflowError):
            continue
    return tuple(sorted(days))


def _win_pid(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(int(value, 16 if value.lower().startswith("0x") else 10))
    except ValueError:
        return str(value)


def _host_name(value: str | None) -> str:
    return (value or "").partition(".")[0].casefold()


CANONICAL_COLUMNS = tuple("""
did dms dsource dchannel dprovider dkind dhost duser dlogon dlogontype dproc dparentproc dkey
dpid dppid dimg dparent dcmd_raw dcmd dfile dtarget_proc dreg_key dreg_val dservice dsrcip
ddstip dsport ddport dprotocol dquery duri duid dfuid dconnuids deid dgrantedaccess dsigned
dsignature dsigstatus ddetails dticketenc dauthpkg dsensor dwfpflow
dsession dsessiontype dstatus dorigbytes drespbytes dduration dmethod dmime dnetworkservice
dfingerprint dua dsni dreferrer dsigner dtimestamp_raw dmember_sid dtarget_sid dlocalip
""".split())


def windows_source(channel, provider=""):
    ch = (channel or "").casefold()
    vendor = (provider or "").casefold()
    if ch in ("security", "system", "application"):
        return ch
    for needle, bucket in (("sysmon","sysmon"), ("windows defender","defender"),
                           ("powershell","powershell"), ("taskscheduler","taskscheduler"),
                           ("wmi-activity","wmi")):
        if needle in ch or (not ch and needle in vendor):
            return bucket
    return "other_win"


def _parse_windows_xml_event(event: ET.Element, source: str) -> dict[str, Any]:
    system = event.find("./{*}System")
    if system is None:
        return {}
    fields = {item.get("Name"): item.text for item in event.findall("./{*}EventData/{*}Data")}
    for entry in event.findall("./{*}UserData//*"):
        if not list(entry) and entry.text:
            fields.setdefault(entry.tag.rsplit("}",1)[-1], entry.text)
    number = system.findtext("./{*}EventID")
    channel = system.findtext("./{*}Channel")
    host = _host_name(system.findtext("./{*}Computer"))
    time_el = system.find("./{*}TimeCreated")
    stamp = _milliseconds(time_el.get("SystemTime") if time_el is not None else None)
    row: dict[str, Any] = {"dhost": host, "dms": stamp, "deid": number}
    provider = system.find("./{*}Provider")
    provider_name = provider.get("Name") if provider is not None else None
    source = windows_source(channel, provider_name)
    row.update(dchannel=channel, dprovider=provider_name, dsource=source,
               dtimestamp_raw=time_el.get("SystemTime") if time_el is not None else None)
    if source == "sysmon":
        row.update(
            dkind={
                "1": "start", "2": "timestomp", "6": "driver_load", "15": "stream_write",
                "17": "pipe_event", "18": "pipe_event", "19": "wmi_event", "20": "wmi_event",
                "21": "wmi_event", "25": "proc_tamper",
                "3": "connect",
                "5": "stop",
                "7": "load",
                "8": "inject",
                "10": "open",
                "11": "write",
                "12": "regset",
                "13": "regset",
                "14": "regset",
                "22": "dns",
                "23": "delete",
            }.get(number),
            dimg=fields.get("Image") or fields.get("SourceImage"),
            dcmd=fields.get("CommandLine"),
            dparent=fields.get("ParentImage"),
            dparentproc=fields.get("ParentProcessGuid"),
            dtarget_proc=fields.get("TargetProcessGuid") or fields.get("TargetImage"),
            dreg_key=fields.get("TargetObject"), dreg_val=fields.get("Details"),
            dfile=fields.get("ImageLoaded") or fields.get("TargetFilename") or fields.get("TargetObject") or fields.get("TargetImage"),
            dproc=fields.get("ProcessGuid") or fields.get("SourceProcessGuid"),
            dpid=_win_pid(fields.get("ProcessId") or fields.get("SourceProcessId")),
            dppid=_win_pid(fields.get("ParentProcessId")),
            duser=fields.get("User"),
            dlogon=fields.get("LogonId"),
            dsrcip=fields.get("SourceIp"),
            ddstip=fields.get("DestinationIp"),
            dsport=fields.get("SourcePort"),
            ddport=fields.get("DestinationPort"),
            dprotocol=fields.get("Protocol"),
            dquery=fields.get("QueryName"),
            dgrantedaccess=fields.get("GrantedAccess"),
            dsigned=fields.get("Signed"),
            dsignature=fields.get("Signature"),
            dsigstatus=fields.get("SignatureStatus"),
            ddetails=fields.get("Details"),
        )
    elif source == "security":
        row.update(
            dkind={
                "1102": "audit_clear", "4657": "regset", "4663": "file_access", "4702": "sched_task",
                "4732": "group_add", "4728": "group_add", "4776": "ntlm_auth", "5156": "connect",
                "5140": "smb_share", "5145": "smb_share", "4624": "login",
                "4625": "login_fail",
                "4648": "explicit_login",
                "4662": "ad_access",
                "4672": "priv_logon",
                "4688": "start",
                "4689": "stop",
                "4697": "service_install",
                "4698": "sched_task",
                "4720": "user_create",
                "4768": "kerberos_tgt",
                "4769": "kerberos_tgs",
            }.get(number),
            dimg=fields.get("NewProcessName") or fields.get("ProcessName") or fields.get("ServiceFileName"),
            dcmd=fields.get("CommandLine") or fields.get("TaskContent") or fields.get("Properties"),
            dparent=fields.get("ParentProcessName"),
            dfile=fields.get("ServiceName") or fields.get("TaskName") or fields.get("ObjectName"),
            dpid=_win_pid(fields.get("NewProcessId") or fields.get("ProcessId")),
            dppid=_win_pid(fields.get("ProcessId")) if number == "4688" else None,
            dlogon=(
                fields.get("TargetLogonId")
                if fields.get("TargetLogonId") not in {None, "0x0", "-"}
                else fields.get("SubjectLogonId")
            ),
            duser=fields.get("TargetUserName") or fields.get("SubjectUserName"),
            dlogontype=fields.get("LogonType"),
            dsrcip=fields.get("IpAddress"),
            ddstip=fields.get("TargetServerName"),
            dticketenc=fields.get("TicketEncryptionType"),
            dauthpkg=fields.get("AuthenticationPackageName"),
            dservice=fields.get("ServiceName"),
        )
        row.update(dreg_key=fields.get("ObjectName"), dreg_val=fields.get("NewValue"),
                   dmember_sid=fields.get("MemberSid"), dtarget_sid=fields.get("TargetSid") or fields.get("TargetUserSid"))
        if number == "5156":
            parts = [fields.get(k) for k in ("SourceAddress","SourcePort","DestAddress","DestPort")]
            proto = fields.get("Protocol")
            row.update(dsrcip=parts[0], dsport=parts[1], ddstip=parts[2], ddport=parts[3],
                       dprotocol={"6":"tcp","17":"udp"}.get(proto, proto), dimg=fields.get("Application"),
                       dpid=_win_pid(fields.get("ProcessID")), dwfpflow="|".join(parts) if all(parts) else None)
    elif source == "system":
        row.update(dkind={"7045":"service_install","7036":"service_change","7040":"service_change","104":"audit_clear"}.get(number),
                   dservice=fields.get("ServiceName") or fields.get("param1"),
                   dimg=fields.get("ImagePath"), dcmd=fields.get("ImagePath"), duser=fields.get("AccountName"))
    elif source == "defender":
        row.update(dkind={"1116":"av_alert","1117":"av_alert","5001":"av_tamper","5007":"av_tamper"}.get(number),
                   dfile=fields.get("Path"), dcmd=fields.get("Threat Name"),
                   dimg=fields.get("Process Name"), duser=fields.get("Detection User"))
    elif source == "powershell" and number in ("4103","4104","400","800"):
        row.update(dkind="script_block", dcmd=fields.get("ScriptBlockText") or fields.get("Payload") or
                   fields.get("HostApplication") or " ".join(item.text or "" for item in event.findall("./{*}EventData/{*}Data")),
                   dfile=fields.get("Path"), dproc=fields.get("ScriptBlockId"))
    elif source == "taskscheduler" and number in ("106","140","200"):
        row.update(dkind="sched_task", dfile=fields.get("TaskName"), dcmd=fields.get("ActionName"), duser=fields.get("UserContext"))
    elif source == "wmi" and number in ("5857","5858","5861"):
        row.update(dkind="wmi_event", dcmd=fields.get("Operation"), duser=fields.get("User"))
    if not row.get("dkind"):
        row.update(dkind="win_event", ddetails=json.dumps(fields, ensure_ascii=False))
    if source == "sysmon" and number=="3":
        initiated=(fields.get("Initiated") or "").casefold()
        row["dlocalip"]=row.get("dsrcip") if initiated=="true" else row.get("ddstip") if initiated=="false" else None
    if source=="security" and number=="5156":
        direction=fields.get("Direction")
        if direction in ("%%14593","Outbound","outbound"):
            row["dlocalip"]=row.get("dsrcip")
        elif direction in ("%%14592","Inbound","inbound"):
            row["dlocalip"]=row.get("ddstip")
    if source in ("security", "defender") and not row.get("ddetails"):
        row["ddetails"] = json.dumps(fields, ensure_ascii=False)
    row["dcmd_raw"] = row.get("dcmd")
    return row


def _parse_ecar_event(event: dict[str, Any]) -> dict[str, Any]:
    props = event.get("properties") or {}
    kind = {
        ("PROCESS", "CREATE"): "start",
        ("PROCESS", "TERMINATE"): "stop",
        ("PROCESS", "OPEN"): "open",
        ("MODULE", "LOAD"): "load",
        ("FILE", "CREATE"): "write",
        ("FILE", "WRITE"): "write",
        ("FILE", "READ"): "read",
        ("FILE", "DELETE"): "delete",
        ("USER_SESSION", "LOGIN"): "login",
        ("USER_SESSION", "LOGOUT"): "logout",
        ("FLOW", "CONNECT"): "connect",
        ("REGISTRY", "MODIFY"): "regset",
        ("THREAD", "REMOTE_CREATE"): "inject",
        ("SHELL", "COMMAND"): "exec",
        ("FLOW", "START"): "connect",
    }.get((event.get("object"), event.get("action")))
    timestamp = event.get("timestamp_ms")
    if timestamp is None and isinstance(event.get("timestamp"), str):
        timestamp = _milliseconds(event["timestamp"])
    protocol = props.get("protocol") or props.get("l4protocol")
    proc_field = "objectID" if kind in {"start", "stop"} else "actorID"
    parent_proc = event.get("actorID") if kind == "start" else None
    return {
        "dhost": _host_name(event.get("hostname", "")),
        "dms": timestamp,
        "dkind": kind or "ecar_event",
        "dtimestamp_raw": event.get("timestamp"),
        "dproc": event.get(proc_field),
        "dparentproc": parent_proc,
        "dpid": event.get("pid"),
        "dppid": event.get("ppid"),
        "dimg": props.get("image_path"),
        "dcmd": props.get("command_line") or (props.get("payload") if kind == "exec" else None),
        "dparent": props.get("parent_image_path"),
        "dfile": props.get("file_path") or props.get("key") or props.get("target_path") or props.get("module_path"),
        "dlogon": props.get("logon_id"),
        "dsession": props.get("session_id"),
        "duser": event.get("principal"),
        "dlogontype": props.get("logon_type"),
        "dsessiontype": props.get("session_type"),
        "dlocalip": (props.get("src_ip") if props.get("direction")=="outbound" else
                     (props.get("dst_ip") or props.get("dest_ip")) if props.get("direction")=="inbound" else None),
        "dsrcip": props.get("src_ip"),
        "ddstip": props.get("dst_ip") or props.get("dest_ip"),
        "dsport": props.get("src_port"),
        "ddport": props.get("dst_port") or props.get("dest_port"),
        "dprotocol": {"6": "tcp", "17": "udp"}.get(str(protocol), protocol),
        "ddetails": props.get("value") or props.get("data"),
    }


def json_source(event):
    if "Event" in event or isinstance(event.get("System"), dict):
        return "windows_json"
    if {"object", "action"} <= event.keys():
        return "ecar"
    if "service" in event and ("success" in event or "request_type" in event or "cipher_type" in event):
        return "zeek_kerberos"
    if {"endpoint", "operation"} <= event.keys():
        return "zeek_dce_rpc"
    signatures = (
        ("conn_uids","files"), ("cert_chain_fuids","ssl"), ("validation_status","ssl"),
        ("certificate.issuer","x509"), ("certificate.serial","x509"), ("analyzer_kind","analyzer"), ("filter","packet_filter"), ("share_type","smb_mapping"),
        ("notice","weird"), ("cipher","ssl"), ("server_name","ssl"), ("certificate.subject","x509"),
        ("certificate.key_length","x509"), ("qtype_name","dns"), ("query","dns"), ("uri","http"),
        ("conn_state","conn"), ("orig_bytes","conn"), ("resp_bytes","conn"), ("tx_hosts","files"),
        ("seen_bytes","files"), ("mailfrom","smtp"), ("fuids","smtp"), ("is_exe","pe"),
        ("assigned_addr","dhcp"), ("cert_status","ocsp"), ("client_addr","dhcp"),
        ("cipher_type","kerberos"), ("request_type","kerberos"),
        ("analyzer_name","analyzer"), ("rcptto","smtp"), ("trans_depth","http"),
        ("is_64bit","pe"), ("requested_addr","dhcp"), ("fuid","files"), ("fingerprint","x509"),
    )
    for field, family in signatures:
        if field in event:
            return "zeek_" + family
    if "ts" in event and ("uid" in event or "id.orig_h" in event):
        return "zeek_event"
    return "json_event"


def windows_json_row(value):
    event = value.get("Event", value)
    sysdata = event["System"]
    root = ET.Element("Event"); system = ET.SubElement(root, "System")
    for field in ("Channel", "Computer", "EventID"):
        raw = sysdata.get(field)
        if isinstance(raw, dict):
            raw = raw.get("#text") or raw.get("Value")
        if raw is not None:
            ET.SubElement(system, field).text = str(raw)
    for field, attr in (("Provider","Name"), ("TimeCreated","SystemTime")):
        raw = sysdata.get(field, {})
        val = raw.get(attr) or raw.get("@"+attr) if isinstance(raw,dict) else raw
        if val:
            ET.SubElement(system, field, {attr:str(val)})
    data = ET.SubElement(root, "EventData")
    fields = event.get("EventData", {})
    if isinstance(fields, dict) and "Data" in fields:
        fields = fields["Data"]
    if isinstance(fields, list):
        fields = {r.get("Name") or r.get("@Name"): r.get("#text") or r.get("Value") for r in fields if isinstance(r,dict)}
    if isinstance(fields, dict):
        for key, val in fields.items():
            if key and val is not None:
                ET.SubElement(data, "Data", {"Name":key}).text = str(val)
    row = _parse_windows_xml_event(root, "")
    return row["dsource"], row


def _parse_zeek_event(event: dict[str, Any], source: str) -> dict[str, Any]:
    stamp = event.get("ts")
    ts_val = float(stamp) if isinstance(stamp, (str, float, int)) and str(stamp).replace(".", "", 1).isdigit() else None
    row: dict[str, Any] = {
        "dms": round(ts_val * 1000) if isinstance(ts_val, (int, float)) else None,
        "dkind": source.removeprefix("zeek_"),
        "ddetails": json.dumps(event,ensure_ascii=False) if source in (
            "json_event","zeek_event","zeek_analyzer","zeek_kerberos","zeek_packet_filter","zeek_smb_mapping","zeek_dce_rpc","zeek_weird") else None,
        "dtimestamp_raw": stamp,
        "duid": event.get("uid"),
        "dsrcip": event.get("id.orig_h") or event.get("client_addr") or event.get("assigned_addr"),
        "ddstip": event.get("id.resp_h") or event.get("server_addr"),
        "dsport": event.get("id.orig_p"),
        "ddport": event.get("id.resp_p"),
        "dprotocol": event.get("proto"),
        "dfuid": event.get("fuid") or event.get("file_id") or (event.get("id") if source in ("zeek_x509", "zeek_pe") else None),
        "dfingerprint": event.get("fingerprint") or event.get("sha256") or event.get("md5"),
        "dmime": event.get("mime_type"),
        "dnetworkservice": event.get("service"),
    }

    if source == "zeek_conn":
        row["dkind"] = "conn"
        row["dstatus"] = event.get("conn_state")
        row["dorigbytes"] = event.get("orig_bytes")
        row["drespbytes"] = event.get("resp_bytes")
        row["dduration"] = event.get("duration")
    elif source == "zeek_dns":
        row["dkind"] = "dns"
        row["dquery"] = event.get("query")
        row["dstatus"] = event.get("rcode_name")
    elif source == "zeek_http":
        row["dkind"] = "http"
        row["dmethod"] = event.get("method")
        row["dquery"] = event.get("host")
        row["duri"] = event.get("uri")
        row["dua"] = event.get("user_agent")
        row["dstatus"] = event.get("status_code")
    elif source == "zeek_ssl":
        row["dkind"] = "ssl"
        row["dquery"] = event.get("server_name")
        row["dstatus"] = event.get("validation_status")
    elif source == "zeek_files":
        row["dkind"] = "file_transfer"
        row["dfile"] = event.get("filename")
        uids = event.get("conn_uids")
        if isinstance(uids, list) and all(isinstance(uid, str) for uid in uids):
            row["dconnuids"] = "|" + "|".join(uids) + "|"
    elif source == "zeek_x509":
        row["dkind"] = "x509"
        row["dquery"] = event.get("certificate.subject")
        row["dfile"] = event.get("certificate.issuer")
    elif source == "zeek_ocsp":
        row["dkind"] = "ocsp"
        row["dstatus"] = event.get("cert_status")
    elif source == "zeek_dhcp":
        row["dkind"] = "dhcp"
        row["dhost"] = _host_name(event.get("host_name")) or None
        row["dfile"] = event.get("mac")
    elif source == "zeek_smtp":
        row["dkind"] = "smtp"
        row["duser"] = event.get("mailfrom")
        rcpt = event.get("rcptto")
        if isinstance(rcpt, list):
            row["dquery"] = ",".join(str(x) for x in rcpt[:5])
        elif rcpt:
            row["dquery"] = str(rcpt)
        row["dcmd"] = event.get("subject")
        fuids = event.get("fuids")
        if isinstance(fuids, list) and fuids:
            row["dfuid"] = "|" + "|".join(map(str, fuids)) + "|"
    elif source == "zeek_pe":
        row["dkind"] = "pe"
        row["dfile"] = event.get("subsystem") or event.get("os")
        row["dstatus"] = f"exe={event.get('is_exe')},64={event.get('is_64bit')}"
    return row


def _parse_syslog_line(line: str, fallback_host: str = "", anchors: tuple[datetime, ...] = ()) -> dict[str, Any]:
    raw = line.rstrip("\r\n")
    stamp_str: str | None = None
    host = fallback_host
    app = ""
    message = raw

    m5424 = SYSLOG_RFC5424_RE.fullmatch(raw)
    if m5424:
        stamp_str, host, app, message = m5424.groups()
    else:
        m3164 = SYSLOG_RFC3164_RE.match(raw)
        if m3164:
            stamp_str, host, app, message = m3164.groups()

    h = _host_name(host) or fallback_host
    dms = _milliseconds(stamp_str, anchors)
    if app == "login" and (login := LOGIN_RE.match(message)):
        return {"dkind": "login", "dms": dms, "dhost": h, "duser": login[1], "dcmd": message[:300]}
    if app == "systemd-logind" and (session := NEW_SESSION_RE.fullmatch(message)):
        return {"dkind": "session", "dms": dms, "dhost": h, "duser": session[2], "dsession": session[1], "dcmd": message[:300]}
    if app == "sshd" and (ssh := SSHD_AUTH_RE.search(message)):
        action, user, src_ip, sport = ssh.groups()
        return {
            "dkind": "login" if action == "Accepted" else "login_fail",
            "dms": dms,
            "dhost": h,
            "duser": user,
            "dsrcip": src_ip,
            "dsport": sport,
            "dcmd": message[:300],
        }
    if app == "sudo" and (sd := SUDO_RE.match(message)):
        return {"dkind": "sudo", "dms": dms, "dhost": h, "duser": sd[1], "dcmd": sd[2][:400]}
    if m5424 or app:
        return {"dkind": "syslog", "dms": dms, "dhost": h, "dimg": app, "dcmd": message[:300]}
    return {}


def _parse_web_access_line(line: str, fallback_host: str = "") -> dict[str, Any]:
    raw = line.rstrip("\r\n")
    m = WEB_ACCESS_RE.match(raw)
    if not m:
        return {"dkind": "web", "dhost": fallback_host, "dcmd": raw[:300]} if raw.strip() else {}
    src_ip, user, ts_str, method, uri, status, _size, _referer, ua = m.groups()
    row: dict[str, Any] = {
        "dkind": "web",
        "dhost": fallback_host,
        "dms": _milliseconds(ts_str),
        "dsrcip": src_ip,
        "dmethod": method,
        "duri": uri[:500],
        "dstatus": status,
        "dua": (ua or "")[:240],
    }
    if user and user != "-":
        row["duser"] = user
    return row


def _iter_file_normalized(
    file: Path,
    host_hint: str = "",
    warnings: list[str] | None = None,
    line_map: dict[int, str] | None = None,
    anchors: tuple[datetime, ...] = (),
) -> Iterator[tuple[str, dict[str, Any]]]:
    if not file.is_file():
        if warnings is not None:
            warnings.append(f"Missing log file skipped: {file}")
        return
    if file.suffix == ".xml":
        source = "other_win"
        stack: list[ET.Element] = []
        try:
            for phase, element in ET.iterparse(file, events=("start", "end")):
                if phase == "start":
                    stack.append(element)
                    continue
                if element.tag.rsplit("}", 1)[-1] == "Event":
                    try:
                        row = _parse_windows_xml_event(element, "")
                        yield row["dsource"], row
                    except Exception as exc:
                        if warnings is not None:
                            warnings.append(f"XML event parse error in {file.name}: {exc}")
                        yield source, {}
                    if len(stack) > 1:
                        stack[-2].remove(element)
                stack.pop()
        except ET.ParseError as exc:
            if warnings is not None:
                warnings.append(f"XML truncated/corrupt in {file.name}: {exc}")
        return

    with file.open(encoding="utf-8", errors="replace") as handle:
        if file.suffix == ".bash_history":
            records: list[tuple[int | None, str]] = []
            ts: int | None = None
            cmds: list[str] = []
            pending: list[str] = []
            for raw in handle:
                text = raw.rstrip("\r\n")
                if BASH_STAMP_RE.fullmatch(text):
                    if ts is not None:
                        records.append((ts, "\n".join(cmds)))
                    ts = int(text[1:])
                    cmds = []
                elif ts is None:
                    pending.append(text)
                else:
                    cmds.append(text)
            if ts is not None:
                records.append((ts, "\n".join(cmds)))
            if not records:
                for line in pending:
                    if line.strip():
                        records.append((None, line))
            elif pending:
                records[0] = (
                    records[0][0],
                    "\n".join(pending) + ("\n" + records[0][1] if records[0][1] else ""),
                )
            host = _host_name(file.parent.parent.name) or host_hint
            user = file.stem.casefold()
            for rts, cmd in records:
                yield "bash_history", {
                    "dkind": "bash",
                    "dhost": host,
                    "duser": user,
                    "dms": rts * 1000 if rts is not None else None,
                    "dcmd": cmd,
                }
            return

        for pos, line in enumerate(handle, 1):
            if file.suffix.lower() in (".json", ".jsonl", ".ndjson"):
                try:
                    event = json.loads(line)
                except json.JSONDecodeError as exc:
                    if warnings is not None:
                        did = line_map.get(pos) if line_map else None
                        warnings.append(f"Bad JSON in {file.name} line={pos} did={did}: {exc}")
                    yield "json_event", {}
                    continue
                if not isinstance(event, dict):
                    yield "json_event", {}
                    continue
                source = json_source(event)
                if source == "windows_json":
                    yield windows_json_row(event)
                elif source == "ecar":
                    yield source, _parse_ecar_event(event)
                else:
                    yield source, _parse_zeek_event(event, source)
            elif file.name == "syslog.log":
                yield "syslog", _parse_syslog_line(line, fallback_host=host_hint, anchors=anchors)
            elif file.name == "web_access.log":
                yield "web", _parse_web_access_line(line, fallback_host=host_hint)
            else:
                yield "text", {"dhost": host_hint, "dcmd": line.rstrip("\r\n")[:300]} if line.strip() else {}


@dataclass
class UnifiedScanResult:
    events_count: int = 0
    detections: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    db_path: Path | None = None
    alerts_path: Path | None = None

    def all_matched_physical_ids(self) -> list[str]:
        seen: dict[str, None] = {}
        for det in self.detections:
            for m in det.get("matches", []):
                pid = m.get("physical_record_id") or m.get("did")
                if pid:
                    seen[pid] = None
        return list(seen.keys())


class UnifiedZircoliteEngine:
    """Builds a unified cross-source SQLite DB via Zircolite and runs correlated rules."""

    def __init__(
        self,
        log_store: ScenarioLogStore,
        workdir: Path,
        *,
        rules_dir: Path | None = None,
    ) -> None:
        self.log_store = log_store
        self.workdir = workdir
        self.rules_dir = rules_dir or self._resolve_rules_dir()
        self.db_path: Path | None = None
        self.ndjson_path: Path | None = None

    @staticmethod
    def _resolve_rules_dir() -> Path | None:
        env_dir = os.environ.get("RULES_DIR", "").strip()
        candidates = [Path(env_dir)] if env_dir else []
        candidates.extend(
            [
                Path("/opt/contest/rules"),
                Path(__file__).resolve().parent.parent / "rules",
            ]
        )
        for p in candidates:
            if p.is_dir():
                return p
        return None

    def discover_unified_rules(self) -> tuple[list[Path], Path | None]:
        if self.rules_dir is None:
            return [], None
        curated_dir = self.rules_dir / "curated"
        rules: list[Path] = []
        fields_cfg: Path | None = None

        if (curated_dir / "unified_rules.json").is_file():
            rules.append(curated_dir / "unified_rules.json")
        elif (self.rules_dir / "zircolite-a-rules" / "rules_a_board.json").is_file():
            rules.append(self.rules_dir / "zircolite-a-rules" / "rules_a_board.json")

        if (curated_dir / "behavioral_unified_rules.json").is_file():
            rules.append(curated_dir / "behavioral_unified_rules.json")

        for candidate in (
            curated_dir / "unified_fields.json",
            self.rules_dir / "zircolite-a-rules" / "fields.json",
        ):
            if candidate.is_file():
                fields_cfg = candidate
                break
        return rules, fields_cfg

    def prepare_ndjson(self, output: Path) -> int:
        """Stream all 16 indexed log types into one normalized NDJSON file."""
        output.parent.mkdir(parents=True, exist_ok=True)
        temp = output.with_name(output.name + ".tmp")
        count = 0
        prep_warnings: list[str] = []
        coverage = []
        anchors = _scene_anchors(self.log_store.files) if any(
            info.abs_path.name == "syslog.log" for info in self.log_store.files
        ) else ()
        with temp.open("w", encoding="utf-8") as handle:
            for info in self.log_store.files:
                line_map = self.log_store.file_line_to_id[info.filepath]
                rel = Path(info.filepath)
                if rel.parts[:1] == ("data",):
                    rel = Path(*rel.parts[1:])
                host_hint = _host_name(rel.parts[0]) if rel.parts else ""
                record = {"file": info.filepath, "indexed": len(line_map), "normalized": 0,
                          "empty_or_unsupported": 0, "missing_time": 0, "sources": {}}
                coverage.append(record)
                try:
                    for position, (source, row) in enumerate(
                        _iter_file_normalized(info.abs_path, host_hint=host_hint, warnings=prep_warnings, line_map=line_map, anchors=anchors),
                        1,
                    ):
                        pid = line_map.get(position)
                        if pid is None:
                            continue
                        if not row:
                            record["empty_or_unsupported"] += 1
                            continue
                        if not row.get("dkind"):
                            row["dkind"] = "text_event" if source == "text" else source + "_event"
                        result = dict.fromkeys(CANONICAL_COLUMNS)
                        result.update(did=pid, dsource=source)
                        if row.get("dcmd") is not None:
                            row["dcmd_raw"] = row["dcmd"]
                        for key, value in row.items():
                            if value is None or value == "":
                                continue
                            if key in {"dpid", "dppid", "dsport", "ddport", "dsession", "dlogontype", "deid", "dstatus"}:
                                value = str(value)
                            if isinstance(value, str) and key not in {"duid", "dfuid", "dconnuids", "dcmd_raw", "dtimestamp_raw", "dchannel", "dprovider"}:
                                value = value.casefold()
                            result[key] = value
                        if source.startswith("zeek_"):
                            result["dsensor"] = rel.parent.as_posix()
                        if source == "security" and result.get("dpid") and result.get("dlogon"):
                            process = f'{result["dlogon"]}:{result["dpid"]}'
                        else:
                            process = result.get("dproc")
                        if process and result.get("dhost"):
                            result["dkey"] = f'{source}:{result["dhost"]}:{process}'
                        handle.write(json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n")
                        count += 1
                        record["normalized"] += 1
                        record["missing_time"] += int(result.get("dms") is None)
                        record["sources"][source] = record["sources"].get(source, 0) + 1
                except Exception as exc:
                    record["error"] = str(exc)
                    prep_warnings.append(f"File normalization error in {info.filepath}: {exc}")
                record["unread_index_positions"] = len(line_map) - record["normalized"] - record["empty_or_unsupported"]
                if not info.abs_path.is_file():
                    record["error"] = "missing_file"
        output.with_name("ingestion-coverage.json").write_text(json.dumps({
            "indexed": len(self.log_store.id_to_loc), "normalized": count, "files": coverage,
            "date_anchors_utc": [a.date().isoformat() for a in anchors],
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        temp.replace(output)
        self.ndjson_path = output
        self.prep_warnings = prep_warnings
        return count

    @staticmethod
    def _ensure_composite_indexes(db_path: Path) -> None:
        """Create composite SQLite indexes on existing columns for fast pivoting."""
        try:
            conn = sqlite3.connect(str(db_path), timeout=15.0)
            cols = {row[1] for row in conn.execute("PRAGMA table_info(logs)").fetchall()}
            for idx_name, idx_cols in COMPOSITE_INDEX_SPECS:
                if all(c in cols for c in idx_cols):
                    col_sql = ", ".join(f'"{c}"' for c in idx_cols)
                    conn.execute(f'CREATE INDEX IF NOT EXISTS "{idx_name}" ON logs ({col_sql})')
            conn.commit()
            conn.close()
        except Exception as exc:
            print(f"[unified] warning creating composite indexes: {exc}", file=sys.stderr)

    def _build_database(self, ndjson_path: Path, db_path: Path) -> None:
        """Materialize the canonical schema before native rule evaluation."""
        fields = list(CANONICAL_COLUMNS)
        with ndjson_path.open(encoding="utf8") as handle:
            for line in handle:
                fields.extend(field for field in json.loads(line) if field not in fields)
        definitions = ", ".join(f'"{field}" ' + ("INTEGER" if field == "dms" else "TEXT") for field in fields)
        names = ", ".join(f'"{field}"' for field in fields)
        placeholders = ",".join("?" for _ in fields)
        db_path.unlink(missing_ok=True)
        from contextlib import closing
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute(f"CREATE TABLE logs (row_id INTEGER PRIMARY KEY, {definitions})")
            with ndjson_path.open(encoding="utf8") as handle:
                rows = (json.loads(line) for line in handle)
                conn.executemany(f"INSERT INTO logs ({names}) VALUES ({placeholders})",
                    ([json.dumps(row[k]) if isinstance(row.get(k),(dict,list)) else row.get(k) for k in fields] for row in rows))
            from submission_agent.fleet_baseline import profile_fleet
            profile_fleet(conn)
            for field in UNIFIED_INDEX_COLUMNS:
                if field in fields:
                    conn.execute(f'CREATE INDEX idx_{field} ON logs ("{field}")')
        self._ensure_composite_indexes(db_path)

    def run(self, timeout_seconds: int = 180, skip_rules: bool = False, *, zero_a: bool = False) -> UnifiedScanResult:
        """Normalize scenario, build unified SQLite DB via Zircolite, and run unified rules."""
        res = UnifiedScanResult()
        rulesets, fields_cfg = ([], None) if skip_rules else self.discover_unified_rules()
        run_dir = self.workdir / "unified"
        run_dir.mkdir(parents=True, exist_ok=True)

        if zero_a:
            blocked = {f"A{i:02d}" for i in range(1,21)} | {"B27","B28"}
            blind_rulesets = []
            for ruleset in rulesets:
                rules = [r for r in json.loads(ruleset.read_bytes()) if r["title"].split()[0] not in blocked]
                if rules:
                    path = run_dir / ("blind_" + ruleset.name)
                    path.write_text(json.dumps(rules))
                    blind_rulesets.append(path)
            rulesets = blind_rulesets

        ndjson_path = run_dir / "events.ndjson"
        db_path = run_dir / "unified.db"
        alerts_path = run_dir / "alerts.json"
        log_path = run_dir / "zircolite.log"
        perf_path = run_dir / "performance.json"

        try:
            res.events_count = self.prepare_ndjson(ndjson_path)
            if getattr(self, "prep_warnings", None):
                res.warnings.extend(self.prep_warnings[:20])
        except Exception as exc:
            res.warnings.append(f"Unified preparation failed: {exc}")
            return res

        self._build_database(ndjson_path, db_path)
        self.db_path = res.db_path = db_path
        if not rulesets:
            return res

        if fields_cfg is None:
            fields_cfg = run_dir / "empty_fields.json"
            fields_cfg.write_text(
                json.dumps({"mappings": {}, "exclusions": [], "useless": [], "alias": {}, "split": {}, "transforms": {}}),
                encoding="utf-8",
            )

        cmd = [
            sys.executable, "-m", "zircolite", "--events", str(db_path), "--db-input",
            "--config", str(fields_cfg), "--no-event-filter", "--rule-prefilter", "off",
            "--outfile",
            str(alerts_path),
            "--performance-json",
            str(perf_path),
            "--logfile",
            str(log_path),
            "--quiet",
        ]
        for rs in rulesets:
            cmd.extend(["--ruleset", str(rs)])

        env = os.environ.copy()
        env["ZIRCOLITE_NO_CACHE"] = "1"
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(run_dir),
                env=env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError("Native unified rule evaluation timed out") from exc
        if proc.returncode:
            raise RuntimeError(f"Native unified scan failed ({proc.returncode}): {proc.stderr[-500:]}")

        if not alerts_path.is_file():
            return res

        res.alerts_path = alerts_path
        try:
            raw_alerts = json.loads(alerts_path.read_text(encoding="utf-8"))
        except Exception as exc:
            res.warnings.append(f"Failed to parse unified alerts.json: {exc}")
            return res

        if not isinstance(raw_alerts, list):
            return res

        for det in raw_alerts:
            if not isinstance(det, dict):
                continue
            tags = det.get("tags") or []
            ta_ids: list[str] = []
            for t in tags:
                m = TA_TAG_RE.fullmatch(str(t).strip())
                if m:
                    ta = m.group(1).upper()
                    if ta not in ta_ids:
                        ta_ids.append(ta)

            enriched_matches: list[dict[str, Any]] = []
            for m in det.get("matches", []) or []:
                if not isinstance(m, dict):
                    continue
                pid = m.get("did")
                if not pid or not self.log_store.is_valid_id(str(pid)):
                    continue
                rel_fp, ln = self.log_store.id_to_loc[str(pid)]
                item = dict(m)
                item["physical_record_id"] = str(pid)
                item["filepath"] = rel_fp
                item["linenumber"] = ln
                enriched_matches.append(item)

            if enriched_matches:
                res.detections.append(
                    {
                        "id": det.get("id"),
                        "title": det.get("title"),
                        "description": det.get("description"),
                        "rule_level": det.get("rule_level", "high"),
                        "tags": tags,
                        "ta_ids": ta_ids,
                        "tier": "unified",
                        "count": len(enriched_matches),
                        "matches": enriched_matches,
                    }
                )
        return res

    # -- Read-only SQL & lifecycle helpers over unified.db --

    def get_columns(self) -> set[str]:
        if self.db_path is None or not self.db_path.is_file():
            return set()
        try:
            conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, timeout=5.0)
            cols = {row[1] for row in conn.execute("PRAGMA table_info(logs)").fetchall()}
            conn.close()
            return cols
        except Exception:
            return set()

    def query_sql(self, sql: str, max_rows: int = 60) -> str:
        """Execute a read-only SELECT query on the scenario's unified.db."""
        if self.db_path is None or not self.db_path.is_file():
            return "Error: unified.db has not been built yet."
        cleaned = sql.strip().rstrip(";")
        if not re.match(r"^(?:SELECT|WITH)\b", cleaned, re.IGNORECASE):
            return "Error: only read-only SELECT / WITH queries are permitted."
        if any(
            kw in cleaned.upper()
            for kw in ("INSERT ", "UPDATE ", "DELETE ", "DROP ", "ALTER ", "ATTACH ", "PRAGMA ")
        ):
            return "Error: write/DDL statements are forbidden."

        max_rows = max(1, min(int(max_rows), 150))
        uri = f"file:{self.db_path}?mode=ro"
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=10.0)
            conn.row_factory = sqlite3.Row
            cur = conn.execute(cleaned)
            rows = [dict(r) for r in cur.fetchmany(max_rows + 1)]
            conn.close()
        except Exception as exc:
            return f"SQL Error: {exc}"

        truncated = len(rows) > max_rows
        shown = rows[:max_rows]
        compact = [{k: v for k, v in r.items() if v is not None and v != ""} for r in shown]
        return json.dumps(
            {"row_count": len(compact), "truncated": truncated, "rows": compact},
            ensure_ascii=False,
            indent=2,
        )

    def expand_lifecycle(self, physical_id: str, window_ms: int = 300_000, max_rows: int = 60) -> str:
        """Pivot from one physical_record_id to correlated cross-source lifecycle records."""
        if self.db_path is None or not self.db_path.is_file():
            return "Error: unified.db has not been built yet."
        uri = f"file:{self.db_path}?mode=ro"
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=10.0)
            conn.row_factory = sqlite3.Row
            seed = conn.execute("SELECT * FROM logs WHERE did = ? LIMIT 1", (physical_id,)).fetchone()
            if seed is None:
                conn.close()
                return f"Record {physical_id} not found in unified.db."
            seed_d = {k: v for k, v in dict(seed).items() if v is not None and v != ""}

            related: dict[str, dict[str, Any]] = {physical_id: seed_d}

            def _collect(query: str, params: tuple[Any, ...]) -> None:
                try:
                    for row in conn.execute(query, params).fetchmany(max_rows):
                        rd = {k: v for k, v in dict(row).items() if v is not None and v != ""}
                        did = rd.get("did")
                        if did and did not in related and len(related) < max_rows:
                            related[did] = rd
                except sqlite3.OperationalError:
                    pass

            if seed_d.get("dkey"):
                _collect("SELECT * FROM logs WHERE dkey = ? ORDER BY dms", (seed_d["dkey"],))
            if seed_d.get("dhost") and seed_d.get("dimg") and seed_d.get("dms") is not None:
                dms = int(seed_d["dms"])
                _collect(
                    "SELECT * FROM logs WHERE dhost = ? AND dimg = ? AND dms BETWEEN ? AND ? ORDER BY dms",
                    (seed_d["dhost"], seed_d["dimg"], dms - window_ms, dms + window_ms),
                )
            if seed_d.get("ddstip") and seed_d.get("dms") is not None:
                dms = int(seed_d["dms"])
                _collect(
                    "SELECT * FROM logs WHERE ddstip = ? AND dms BETWEEN ? AND ? ORDER BY dms",
                    (seed_d["ddstip"], dms - 30_000, dms + 30_000),
                )
            if seed_d.get("duid"):
                _collect(
                    "SELECT * FROM logs WHERE duid = ? OR instr(COALESCE(dconnuids,''), ?) > 0 ORDER BY dms",
                    (seed_d["duid"], f"|{seed_d['duid']}|"),
                )
            for fuid in filter(None,str(seed_d.get("dfuid") or "").split("|")):
                _collect("SELECT * FROM logs WHERE dfuid=? OR instr(dfuid,?)>0 ORDER BY dms",(fuid,"|"+fuid+"|"))
            if seed_d.get("dhost") and seed_d.get("dsession") and seed_d.get("dms") is not None:
                dms = int(seed_d["dms"])
                _collect(
                    "SELECT * FROM logs WHERE dhost = ? AND dsession = ? AND dms BETWEEN ? AND ? ORDER BY dms",
                    (seed_d["dhost"], seed_d["dsession"], dms - window_ms, dms + window_ms),
                )
            conn.close()
        except Exception as exc:
            return f"Error expanding lifecycle: {exc}"

        ordered = sorted(related.values(), key=lambda r: (r.get("dms") or 0, r.get("dsource") or "", r.get("did") or ""))
        return json.dumps(
            {"seed_id": physical_id, "correlated_count": len(ordered), "records": ordered},
            ensure_ascii=False,
            indent=2,
        )
