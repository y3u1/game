"""Offline MITRE ATT&CK tactic knowledge base and deterministic prediction guardrails."""

from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from submission_agent.log_store import ScenarioLogStore


TACTIC_RE = re.compile(r"^TA\d{4}$")


@lru_cache(maxsize=4)
def _load_tactic_disambiguation() -> dict[str, Any]:
    kb_dir = Path(os.environ.get("DATA_KB_DIR", str(Path(__file__).resolve().parent.parent / "data_kb")))
    p = kb_dir / "tactic_disambiguation.json"
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}

ATTACK_TACTICS: dict[str, dict[str, Any]] = {
    "TA0043": {
        "name": "Reconnaissance",
        "description": "Active/passive external scanning and gathering target information before initial access.",
        "log_signals": ["External port/web scanning in web_access.log or Zeek conn/http prior to compromise."],
        "techniques": ["T1595", "T1592", "T1589"],
    },
    "TA0042": {
        "name": "Resource Development",
        "description": "Establishing infrastructure, accounts, or capabilities for targeting.",
        "log_signals": ["Rarely directly observed in internal host logs."],
        "techniques": ["T1583", "T1587", "T1588"],
    },
    "TA0001": {
        "name": "Initial Access",
        "description": "Entry vectors used to gain an initial foothold in the network.",
        "log_signals": [
            "Phishing attachment/link in Zeek smtp/http/dns, initial download from external site.",
            "Public-facing web exploitation (SQLi, RCE, JNDI, path traversal) in web_access.log / Zeek http.",
            "External valid account login or VPN/exposed service compromise.",
        ],
        "techniques": ["T1566", "T1190", "T1133", "T1078", "T1189"],
    },
    "TA0002": {
        "name": "Execution",
        "description": "Running adversary-controlled code on a local or remote system.",
        "log_signals": [
            "Sysmon EID 1 / Security 4688 / ECAR PROCESS CREATE running malicious binaries, scripts (cmd, powershell, vbs, bat, sh, python, java).",
            "User execution of downloaded executable/script, malicious bash_history commands.",
            "Note: DLL sideloading execution often overlaps with TA0005 (Defense Evasion).",
        ],
        "techniques": ["T1059", "T1204", "T1106", "T1047", "T1053"],
    },
    "TA0003": {
        "name": "Persistence",
        "description": "Maintaining foothold across restarts, credential changes, or interruptions.",
        "log_signals": [
            "Registry Run/RunOnce/TypedPaths/Service/IFEO keys (Sysmon 13 / ECAR REGISTRY MODIFY).",
            "Scheduled tasks (Security 4698 / schtasks), Windows services (4697 / sc create), Startup folder drops.",
            "Linux crontab, systemd unit enable, ~/.ssh/authorized_keys, new local user creation, webshell drop.",
            "DLL search order hijacking in persistent services (e.g. AD FS) or appliance boot/config persistence.",
        ],
        "techniques": ["T1547", "T1053", "T1543", "T1505.003", "T1136", "T1574"],
    },
    "TA0004": {
        "name": "Privilege Escalation",
        "description": "Gaining higher-level permissions (SYSTEM, Administrator, root).",
        "log_signals": [
            "Sudo abuse, SUID exploitation, token manipulation, UAC bypass, local kernel exploit, DLL hijack into privileged service.",
        ],
        "techniques": ["T1548", "T1068", "T1134", "T1574"],
    },
    "TA0005": {
        "name": "Defense Evasion",
        "description": "Avoiding detection by security controls or analysts.",
        "log_signals": [
            "DLL side-loading / search order hijacking (Sysmon 7 / ECAR MODULE LOAD from non-system dirs, e.g. Downloads, AD FS).",
            "Masquerading, hiding files/extensions, modifying Defender exclusions, disabling eBPF/AV sensors, clearing logs/history, obfuscated/encoded commands.",
            "Replacing Windows system resources (e.g. PRI time-zone resources) or crash dump abuse.",
        ],
        "techniques": ["T1574.002", "T1027", "T1036", "T1070", "T1562", "T1218"],
    },
    "TA0006": {
        "name": "Credential Access",
        "description": "Stealing account names, passwords, hashes, tickets, or secrets.",
        "log_signals": [
            "LSASS process access (Sysmon 10) or unsigned DLL loaded into LSASS (Sysmon 7), Mimikatz, SAM/NTDS dump.",
            "SSH brute force, reading /etc/shadow or SSH private keys, Kerberoasting / Golden/Silver ticket, appliance config/credential dump.",
        ],
        "techniques": ["T1003", "T1110", "T1555", "T1558", "T1552"],
    },
    "TA0007": {
        "name": "Discovery",
        "description": "Learning about the internal environment, accounts, network, and files.",
        "log_signals": [
            "Running whoami, ipconfig, nltest, net group/user, dsquery, systeminfo, uname, id, ps, ss/netstat, arp, find.",
        ],
        "techniques": ["T1082", "T1087", "T1016", "T1057", "T1083", "T1482"],
    },
    "TA0008": {
        "name": "Lateral Movement",
        "description": "Moving through the environment from one host to another.",
        "log_signals": [
            "Windows Security 4624 (LogonType 3/10) or 4648 across hosts, SMB (445)/RDP (3389)/WinRM (5985)/SSH (22) connections.",
            "Remote service creation, PsExec, WMI remote execution, Pass-the-Hash/Ticket to another host.",
        ],
        "techniques": ["T1021", "T1570", "T1550", "T1047"],
    },
    "TA0009": {
        "name": "Collection",
        "description": "Gathering data of interest to the adversary goal.",
        "log_signals": [
            "Archiving files (tar/zip/7z/rar), staging data into temp directories, capturing clipboard/screen/email.",
        ],
        "techniques": ["T1560", "T1005", "T1074", "T1119"],
    },
    "TA0011": {
        "name": "Command and Control",
        "description": "Communicating with compromised systems to control them.",
        "log_signals": [
            "Outbound C2 connections in Sysmon EID 3 / ECAR FLOW CONNECT matched to Zeek conn/ssl/x509/files/http/dns.",
            "Periodic beaconing, self-signed IP certificates, DNS tunneling, reverse shells, non-browser HTTP beacons.",
        ],
        "techniques": ["T1071", "T1573", "T1105", "T1572", "T1095"],
    },
    "TA0010": {
        "name": "Exfiltration",
        "description": "Stealing data out of the target network.",
        "log_signals": [
            "Large outbound uploads via HTTP POST, FTP, SFTP, SCP, curl/wget upload, DNS exfiltration to external IPs.",
        ],
        "techniques": ["T1041", "T1048", "T1567"],
    },
    "TA0040": {
        "name": "Impact",
        "description": "Manipulating, interrupting, or destroying systems and data.",
        "log_signals": [
            "Ransomware encryption, shadow copy deletion (vssadmin delete shadows), service stop, data wipe/defacement.",
        ],
        "techniques": ["T1486", "T1490", "T1489", "T1485"],
    },
    "TA0112": {
        "name": "Appliance / Network Device Configuration & Collection",
        "description": "Network appliance / firewall configuration inspection or modification (observed in appliance scenarios).",
        "log_signals": [
            "Appliance CLI config queries (e.g. `/usr/bin/show configuration`) and firewall binary (`lina`) interaction.",
        ],
        "techniques": [],
    },
}


def lookup_tactic_guidance(query: str) -> dict[str, Any]:
    """Look up ATT&CK tactic definitions, technique mappings, and disambiguation rules offline."""
    q = (query or "").strip()
    upper = q.upper()
    disamb = _load_tactic_disambiguation()
    boundaries = disamb.get("per_tactic_boundaries") or {}
    pairs = disamb.get("confusion_pairs") or {}

    def _enrich_ta(ta_id: str, info: dict[str, Any]) -> dict[str, Any]:
        out = dict(info)
        if ta_id in boundaries:
            out["boundaries"] = boundaries[ta_id]
        rel_pairs = {
            pk: pv
            for pk, pv in pairs.items()
            if isinstance(pv, dict) and ta_id in (pv.get("tas") or [])
        }
        if rel_pairs:
            out["confusion_pairs"] = rel_pairs
        return out

    if upper in ATTACK_TACTICS:
        return {upper: _enrich_ta(upper, ATTACK_TACTICS[upper])}

    extracted_tas = [ta for ta in dict.fromkeys(re.findall(r"\bTA\d{4}\b", upper)) if ta in ATTACK_TACTICS]
    if extracted_tas:
        return {ta: _enrich_ta(ta, ATTACK_TACTICS[ta]) for ta in extracted_tas}

    # Match by technique ID (e.g. T1574), confusion pair key, or keyword
    lower = q.lower()
    matches: dict[str, Any] = {}
    for ta_id, info in ATTACK_TACTICS.items():
        if upper and any(upper.startswith(t) or t.startswith(upper) for t in info["techniques"]):
            matches[ta_id] = _enrich_ta(ta_id, info)
            continue
        blob = (
            info["name"]
            + " "
            + info["description"]
            + " "
            + " ".join(info["log_signals"])
        ).lower()
        if lower and lower in blob:
            matches[ta_id] = _enrich_ta(ta_id, info)

    matched_pairs = {
        pk: pv
        for pk, pv in pairs.items()
        if lower and (lower in pk.lower() or lower in json.dumps(pv, ensure_ascii=False).lower())
    }
    if matched_pairs:
        matches["confusion_pairs"] = matched_pairs

    if not matches:
        return {
            "note": f"No exact match for {query!r}. Listing all tactic IDs and names.",
            "tactics": {k: v["name"] for k, v in ATTACK_TACTICS.items()},
        }
    return matches


def verify_and_format_prediction(
    ta_physical_ids: dict[str, Any],
    physical_id_set: list[str],
    log_store: ScenarioLogStore,
) -> tuple[dict[str, Any] | None, str]:
    """Deterministic hard guardrail validating and formatting predict.json."""
    if not isinstance(ta_physical_ids, dict) or not isinstance(physical_id_set, list):
        return None, "Error: ta_physical_ids must be a JSON object and physical_id_set must be a JSON array."

    invalid_tactics: list[str] = []
    unknown_ids: list[str] = []
    cleaned_ta: dict[str, list[str]] = {}
    cleaned_set: dict[str, None] = {}

    for pid in physical_id_set:
        if not isinstance(pid, str) or not pid.strip():
            continue
        pid = pid.strip()
        if log_store.is_valid_id(pid):
            cleaned_set[pid] = None
        else:
            unknown_ids.append(pid)

    for ta, raw_val in ta_physical_ids.items():
        ta_key = str(ta).strip().upper()
        if not TACTIC_RE.fullmatch(ta_key):
            invalid_tactics.append(str(ta))
            continue
        vals = raw_val if isinstance(raw_val, list) else [raw_val]
        valid_vals: list[str] = []
        for v in vals:
            if not isinstance(v, str) or not v.strip():
                continue
            pid = v.strip()
            if not log_store.is_valid_id(pid):
                unknown_ids.append(pid)
                continue
            if pid not in valid_vals and len(valid_vals) < 3:
                valid_vals.append(pid)
            # Independent scoring guarantee: every TA evidence ID must also appear in physical_id_set
            cleaned_set[pid] = None
        if valid_vals:
            cleaned_ta[ta_key] = valid_vals

    if invalid_tactics:
        return (
            None,
            f"Error: invalid ATT&CK tactic keys {invalid_tactics}. Keys must match ^TA\\d{{4}}$ (e.g. TA0002).",
        )

    formatted = {
        "ta_physical_ids": cleaned_ta,
        "physical_id_set": list(cleaned_set.keys()),
    }
    note = f" (Dropped {len(unknown_ids)} invalid ID(s): {unknown_ids[:5]})" if unknown_ids else ""
    msg = (
        f"Prediction verified: {len(cleaned_ta)} TA stage(s), "
        f"{len(cleaned_set)} unique physical_record_id(s).{note}"
    )
    return formatted, msg
