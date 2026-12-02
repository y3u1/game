"""Pure-local offline detectors, statistical anomaly tools, and payload decoder.

Provides deterministic Stage 0 seed generators and Agent tools for log types
where Windows-oriented Sigma rules have blind spots:
- Web access logs (`web_access.log`)
- Linux host logs (`bash_history`, `syslog.log`)
- Zeek network logs (`x509`, `ssl`, `http`, `files`, `pe`, `smtp`, `dns`, `conn`)
- Statistical anomaly detection (`find_rare_entities`, `detect_beaconing`)
- Recursive payload decoding + Shannon entropy (`decode_payload`)
"""

from __future__ import annotations

import base64
import binascii
import gzip
import ipaddress
import json
import math
import re
import sqlite3
import urllib.parse
import zlib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from submission_agent.log_store import ScenarioLogStore


# ---- 1. Web Log Scanner ----

WEB_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("Webshell / Eval Execution", "TA0003", re.compile(r"\.(?:php|jsp|jspx|asp|aspx|ashx|cfm)\b.*?(?:cmd=|exec=|system\(|eval\(|passthru|shell_exec|base64)", re.I)),
    ("Web Command Injection", "TA0002", re.compile(r"(?:;|\||%7c|`|\$\()\s*(?:id|whoami|uname|cat\s+/etc/passwd|bash|sh|nc\b|curl\b|wget\b|powershell)", re.I)),
    ("SQL Injection Attempt", "TA0001", re.compile(r"(?:union(?:\+|%20|\s)+select|'\s*or\s*'1'='1|xp_cmdshell|information_schema|sleep\(\d+\)|benchmark\()", re.I)),
    ("Path Traversal / LFI", "TA0001", re.compile(r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f).*(?:etc/passwd|win\.ini|boot\.ini|shadow|proc/self|web\.config)", re.I)),
    ("JNDI / Deserialization Exploit", "TA0001", re.compile(r"(?:\$\{jndi:|java\.lang\.Runtime|ProcessBuilder|rO0ABX)", re.I)),
    ("Suspicious Web Shell / Upload POST", "TA0003", re.compile(r'"POST\s+/[^"\s]*(?:upload|shell|cmd|webshell|backdoor|manager/html|invoker/JMXInvokerServlet)[^"\s]*', re.I)),
)


def scan_web_logs(log_store: ScenarioLogStore, max_hits: int = 40) -> list[dict[str, Any]]:
    """Scan all `web_access.log` files for exploitation, webshell, and injection patterns."""
    hits: list[dict[str, Any]] = []
    for info in log_store.files:
        if info.abs_path.name != "web_access.log":
            continue
        lines = log_store._cached_lines(info.abs_path)
        line_map = log_store.file_line_to_id[info.filepath]
        for ln, pid in sorted(line_map.items()):
            if ln - 1 >= len(lines):
                continue
            raw = lines[ln - 1].rstrip("\r\n")
            decoded = urllib.parse.unquote(raw)
            for rule_name, ta, regex in WEB_PATTERNS:
                if regex.search(raw) or (decoded != raw and regex.search(decoded)):
                    hits.append(
                        {
                            "physical_record_id": pid,
                            "filepath": info.filepath,
                            "linenumber": ln,
                            "rule": rule_name,
                            "suggested_ta": ta,
                            "snippet": raw[:280],
                        }
                    )
                    break
            if len(hits) >= max_hits:
                return hits
    return hits


# ---- 2. Linux Behavior Scanner ----

LINUX_BASH_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("Reverse Shell Command", "TA0011", re.compile(r"(?:/dev/tcp/|bash\s+-i\s+>&|nc\s+.*-e\s+/bin/|mkfifo\s+/tmp/|python3?\s+-c\s+.*socket|socat\s+.*exec)", re.I)),
    ("Download and Execute Pipeline", "TA0002", re.compile(r"(?:curl|wget)\s+[^|;\n]*https?://[^|;\n]*\|\s*(?:sh|bash|python|perl)", re.I)),
    ("Staging Execution from /tmp or /dev/shm", "TA0002", re.compile(r"(?:chmod\s+\+x\s+|(?:^|[;&|]\s*)(?:\./)?(?:/tmp|/dev/shm|/var/tmp)/[^\s;|&]+)", re.I)),
    ("Credential / Shadow Access", "TA0006", re.compile(r"(?:/etc/shadow|mimipenguin|linpeas|lazagne|grep\s+.*password|cat\s+.*\.ssh/id_rsa)", re.I)),
    ("Linux Persistence (Cron / SSH Key / Systemd)", "TA0003", re.compile(r"(?:crontab\s+-|/etc/cron|authorized_keys|systemctl\s+enable|/etc/rc\.local|useradd\s|usermod\s+-aG)", re.I)),
    ("Anti-Forensics / Log Clearing", "TA0005", re.compile(r"(?:history\s+-c|unset\s+HISTFILE|shred\s+|rm\s+-rf?\s+/var/log|>\s*/var/log/|truncate\s+-s\s*0\s+/var/log)", re.I)),
    ("Privilege Escalation Attempt", "TA0004", re.compile(r"(?:sudo\s+-l|find\s+/\s+.*-perm\s+[-/]4000|pkexec|chmod\s+[u+]*s\s)", re.I)),
)

LINUX_SYSLOG_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("SSH Accepted Root or Suspicious Publickey/Password", "TA0008", re.compile(r"sshd\[\d+\]:\s+Accepted\s+(?:password|publickey)\s+for\s+root\s+from\s+", re.I)),
    ("Sudo Suspicious Command Execution", "TA0004", re.compile(r"sudo:.*COMMAND=.*(?:/bin/sh|/bin/bash|/tmp/|curl|wget|nc\b|chmod|useradd|passwd|visudo)", re.I)),
    ("New User / Group / Password Modification", "TA0003", re.compile(r"(?:useradd|adduser|usermod|passwd)\[\d+\]:\s+(?:new user|add .* to group|password changed)", re.I)),
    ("Reverse Shell / Suspicious Cron Execution", "TA0003", re.compile(r"CRON\[\d+\]:.*CMD\s*\(.*(?:curl|wget|/tmp/|/dev/shm/|base64|python|bash\s+-i)", re.I)),
)


LINUX_BENIGN_NOISE_RE = re.compile(r"(?:/tmp/go-build-cache/|/tmp/pip-|/tmp/npm-|/tmp/pytest-)", re.I)


def scan_linux_logs(log_store: ScenarioLogStore, max_hits: int = 50) -> list[dict[str, Any]]:
    """Scan `bash_history` and `syslog.log` files for Linux post-exploitation TTPs."""
    hits: list[dict[str, Any]] = []
    seen_cmd_sig: set[tuple[str, str]] = set()
    ssh_fails: dict[tuple[str, str], list[tuple[str, str, int, str]]] = defaultdict(list)

    for info in log_store.files:
        if info.suffix == ".bash_history":
            records = log_store._cached_bash_records(info.abs_path)
            line_map = log_store.file_line_to_id[info.filepath]
            for ln, pid in sorted(line_map.items()):
                if ln - 1 >= len(records):
                    continue
                cmd = "\n".join(records[ln - 1]["command_lines"]).strip()
                if not cmd or LINUX_BENIGN_NOISE_RE.search(cmd):
                    continue
                sig = (info.filepath, cmd[:120].lower())
                if sig in seen_cmd_sig:
                    continue
                for rule_name, ta, regex in LINUX_BASH_PATTERNS:
                    if regex.search(cmd):
                        seen_cmd_sig.add(sig)
                        hits.append(
                            {
                                "physical_record_id": pid,
                                "filepath": info.filepath,
                                "linenumber": ln,
                                "rule": rule_name,
                                "suggested_ta": ta,
                                "snippet": cmd[:260],
                            }
                        )
                        break
                if len(hits) >= max_hits:
                    return hits

        elif info.abs_path.name == "syslog.log":
            lines = log_store._cached_lines(info.abs_path)
            line_map = log_store.file_line_to_id[info.filepath]
            for ln, pid in sorted(line_map.items()):
                if ln - 1 >= len(lines):
                    continue
                raw = lines[ln - 1].rstrip("\r\n")
                # Track SSH brute force bursts
                m_fail = re.search(r"sshd\[\d+\]:\s+Failed\s+\S+\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)", raw)
                if m_fail:
                    ssh_fails[(info.filepath, m_fail.group(2))].append((pid, info.filepath, ln, raw))
                    continue
                for rule_name, ta, regex in LINUX_SYSLOG_PATTERNS:
                    if regex.search(raw):
                        hits.append(
                            {
                                "physical_record_id": pid,
                                "filepath": info.filepath,
                                "linenumber": ln,
                                "rule": rule_name,
                                "suggested_ta": ta,
                                "snippet": raw[:260],
                            }
                        )
                        break
                if len(hits) >= max_hits:
                    return hits

    # Surface SSH brute-force bursts (>= 10 failed logins from same IP)
    for (_fp, src_ip), events in ssh_fails.items():
        if len(events) >= 10 and len(hits) < max_hits:
            pid, fp, ln, raw = events[0]
            hits.append(
                {
                    "physical_record_id": pid,
                    "filepath": fp,
                    "linenumber": ln,
                    "rule": f"SSH Brute Force Burst ({len(events)} failures from {src_ip})",
                    "suggested_ta": "TA0006",
                    "snippet": raw[:260],
                }
            )
    return hits


# ---- 3. Zeek Network Scanner ----

IP_CN_RE = re.compile(r"CN=\d{1,3}(?:\.\d{1,3}){3}\b")
SUSPICIOUS_UA_RE = re.compile(r"(?:curl/|python-requests|powershell|wget/|go-http-client|sqlmap|nikto|nmap|cobalt|meterpreter|certutil)", re.I)
SUSPICIOUS_HTTP_URI_RE = re.compile(r"\.(?:exe|dll|ps1|bat|vbs|hta|scr|sh|elf|bin|zip|7z)\b|(?:stage|beacon|payload|shell|implant)", re.I)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
)


def _is_private_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return True
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        if ip.is_multicast or ip.is_unspecified:
            return True
        return any(ip in net for net in RFC1918_NETS if ip.version == net.version)
    except ValueError:
        return False


BENIGN_DNS_APEX = frozenset(
    {
        "amazonaws.com",
        "microsoft.com",
        "office.com",
        "office365.com",
        "windowsupdate.com",
        "windows.net",
        "azure.com",
        "live.com",
        "msedge.net",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "cloudflare.com",
        "cloudfront.net",
        "akadns.net",
        "akamaiedge.net",
        "akamai.net",
        "github.com",
        "githubusercontent.com",
        "docker.io",
        "docker.com",
        "example.local",
        "in-addr.arpa",
        "ip6.arpa",
        "ubuntu.com",
        "debian.org",
    }
)


def scan_zeek_logs(log_store: ScenarioLogStore, max_hits: int = 50) -> list[dict[str, Any]]:
    """Scan Zeek x509, pe, smtp, http, and dns logs (high-signal files prioritized first)."""
    hits: list[dict[str, Any]] = []
    seen_fingerprints: set[str] = set()
    seen_dns_apex: set[str] = set()
    dns_hits_count = 0

    priority = {"x509.json": 0, "pe.json": 1, "smtp.json": 2, "http.json": 3, "dns.json": 4}
    ordered_files = sorted(
        (info for info in log_store.files if info.abs_path.name in priority),
        key=lambda info: (priority[info.abs_path.name], info.filepath),
    )

    for info in ordered_files:
        name = info.abs_path.name
        lines = log_store._cached_lines(info.abs_path)
        line_map = log_store.file_line_to_id[info.filepath]

        for ln, pid in sorted(line_map.items()):
            if ln - 1 >= len(lines):
                continue
            raw = lines[ln - 1].strip()
            if not raw:
                continue
            try:
                ev = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(ev, dict):
                continue

            if name == "x509.json":
                subj = str(ev.get("certificate.subject") or "")
                issuer = str(ev.get("certificate.issuer") or "")
                fp = str(ev.get("fingerprint") or pid)
                if fp in seen_fingerprints:
                    continue
                if subj and issuer and subj == issuer and (IP_CN_RE.search(subj) or "localhost" in subj.lower() or "self" in subj.lower() or "unknown" in subj.lower()):
                    seen_fingerprints.add(fp)
                    hits.append(
                        {
                            "physical_record_id": pid,
                            "filepath": info.filepath,
                            "linenumber": ln,
                            "rule": "Zeek Self-Signed IP/Anomalous X509 Certificate",
                            "suggested_ta": "TA0011",
                            "snippet": f"id={ev.get('id')} subject={subj} issuer={issuer} fp={fp[:24]}",
                        }
                    )

            elif name == "http.json":
                uri = str(ev.get("uri") or "")
                ua = str(ev.get("user_agent") or "")
                host = str(ev.get("host") or ev.get("id.resp_h") or "")
                if SUSPICIOUS_HTTP_URI_RE.search(uri) or SUSPICIOUS_UA_RE.search(ua):
                    sig = f"http:{host}:{uri[:60]}"
                    if sig in seen_fingerprints:
                        continue
                    seen_fingerprints.add(sig)
                    hits.append(
                        {
                            "physical_record_id": pid,
                            "filepath": info.filepath,
                            "linenumber": ln,
                            "rule": "Zeek Suspicious HTTP Download or Non-Browser UA",
                            "suggested_ta": "TA0011",
                            "snippet": f"uid={ev.get('uid')} {ev.get('method')} {host}{uri[:120]} ua={ua[:80]} status={ev.get('status_code')}",
                        }
                    )

            elif name == "pe.json":
                # Suppress routine Windows Update PE transfer noise when >10 PEs exist; cap to 3 unique
                if len(line_map) > 10 or sum(1 for h in hits if "PE Binary" in h.get("rule", "")) >= 3:
                    continue
                fuid = str(ev.get("id") or pid)
                if fuid in seen_fingerprints:
                    continue
                seen_fingerprints.add(fuid)
                hits.append(
                    {
                        "physical_record_id": pid,
                        "filepath": info.filepath,
                        "linenumber": ln,
                        "rule": "Zeek PE Binary Observed in Network Traffic",
                        "suggested_ta": "TA0011",
                        "snippet": f"fuid={ev.get('id')} os={ev.get('os')} subsys={ev.get('subsystem')} exe={ev.get('is_exe')}",
                    }
                )

            elif name == "smtp.json":
                subj = str(ev.get("subject") or "")
                fuids = ev.get("fuids") or []
                if fuids or re.search(r"(?:invoice|urgent|password|macro|document|payment|reset)", subj, re.I):
                    hits.append(
                        {
                            "physical_record_id": pid,
                            "filepath": info.filepath,
                            "linenumber": ln,
                            "rule": "Zeek Suspicious SMTP Email / Attachment",
                            "suggested_ta": "TA0001",
                            "snippet": f"uid={ev.get('uid')} from={ev.get('mailfrom')} to={ev.get('rcptto')} subj={subj[:100]} fuids={fuids}",
                        }
                    )

            elif name == "dns.json":
                if dns_hits_count >= 5:
                    continue
                query = str(ev.get("query") or "").strip(".").lower()
                labels = query.split(".")
                if len(labels) >= 3:
                    apex = ".".join(labels[-2:])
                    if apex in BENIGN_DNS_APEX or apex in seen_dns_apex:
                        continue
                    sub = ".".join(labels[:-2])
                    if len(sub) >= 32 and shannon_entropy(sub) >= 4.0:
                        seen_dns_apex.add(apex)
                        dns_hits_count += 1
                        hits.append(
                            {
                                "physical_record_id": pid,
                                "filepath": info.filepath,
                                "linenumber": ln,
                                "rule": "Zeek High-Entropy Long Subdomain (DNS Tunneling)",
                                "suggested_ta": "TA0011",
                                "snippet": f"uid={ev.get('uid')} query={query[:160]} entropy={shannon_entropy(sub):.2f}",
                            }
                        )

            if len(hits) >= max_hits:
                return hits
    return hits


# ---- 4. Statistical Anomaly Detection (Unified DB) ----

ANOMALOUS_EXEC_PATH_RE = re.compile(
    r"(?:\\users\\[^\\]+\\(?:downloads|appdata\\local\\temp|appdata\\roaming\\microsoft\\windows\\templates|desktop|public)\\|\\windows\\temp\\|\\perflogs\\|^/tmp/|^/dev/shm/|^/var/tmp/|^/usr/local/bin/)",
    re.I,
)


def find_rare_entities(db_path: Path | None, host: str | None = None, limit: int = 20) -> dict[str, Any]:
    """Identify rare (parent, image) pairs, anomalous-path executions, and rare external IPs."""
    if db_path is None or not db_path.is_file():
        return {"error": "unified.db not available"}
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    cols = {r[1] for r in conn.execute("PRAGMA table_info(logs)").fetchall()}
    host_filter = " AND dhost = ?" if (host and "dhost" in cols) else ""
    host_params: tuple[Any, ...] = (host.casefold(),) if (host and "dhost" in cols) else ()

    result: dict[str, Any] = {
        "anomalous_path_processes": [],
        "rare_parent_child_pairs": [],
        "rare_external_destinations": [],
    }

    try:
        # 1. Rare executions from staging/user-writable paths
        if {"dimg", "dkind", "did"}.issubset(cols):
            q = (
                f"SELECT dimg, dparent, dhost, COUNT(*) AS cnt, MIN(did) AS sample_id, MIN(dcmd) AS sample_cmd "
                f"FROM logs WHERE dkind = 'start' AND dimg IS NOT NULL {host_filter} "
                f"GROUP BY dimg, dparent, dhost HAVING cnt <= 6 ORDER BY cnt ASC LIMIT 200"
            )
            for row in conn.execute(q, host_params).fetchall():
                dimg = str(row["dimg"] or "")
                if ANOMALOUS_EXEC_PATH_RE.search(dimg):
                    result["anomalous_path_processes"].append(
                        {
                            "sample_id": row["sample_id"],
                            "dhost": row["dhost"],
                            "dimg": dimg,
                            "dparent": row["dparent"],
                            "sample_cmd": str(row["sample_cmd"] or "")[:200],
                            "count": row["cnt"],
                        }
                    )
                    if len(result["anomalous_path_processes"]) >= limit:
                        break

        # 2. Ultra-rare parent->child pairs involving shells/interpreters/LOLBins
        if {"dimg", "dparent", "dkind", "did"}.issubset(cols):
            q = (
                f"SELECT dparent, dimg, dhost, COUNT(*) AS cnt, MIN(did) AS sample_id, MIN(dcmd) AS sample_cmd "
                f"FROM logs WHERE dkind = 'start' AND dparent IS NOT NULL AND dimg IS NOT NULL {host_filter} "
                f"AND (dimg LIKE '%cmd.exe' OR dimg LIKE '%powershell%' OR dimg LIKE '%rundll32%' "
                f"OR dimg LIKE '%mshta%' OR dimg LIKE '%wscript%' OR dimg LIKE '%cscript%' "
                f"OR dimg LIKE '%certutil%' OR dimg LIKE '%bitsadmin%' OR dimg LIKE '%/bash' "
                f"OR dimg LIKE '%/sh' OR dimg LIKE '%/curl' OR dimg LIKE '%/wget' OR dimg LIKE '%/python%') "
                f"GROUP BY dparent, dimg, dhost HAVING cnt <= 3 ORDER BY cnt ASC LIMIT ?"
            )
            for row in conn.execute(q, (*host_params, limit)).fetchall():
                result["rare_parent_child_pairs"].append(
                    {
                        "sample_id": row["sample_id"],
                        "dhost": row["dhost"],
                        "dparent": row["dparent"],
                        "dimg": row["dimg"],
                        "sample_cmd": str(row["sample_cmd"] or "")[:200],
                        "count": row["cnt"],
                    }
                )

        # 3. Rare external destination IPs with process or Zeek context
        if {"ddstip", "ddport", "did"}.issubset(cols):
            q = (
                f"SELECT ddstip, ddport, dsource, COUNT(*) AS cnt, MIN(did) AS sample_id, MIN(dimg) AS sample_img "
                f"FROM logs WHERE ddstip IS NOT NULL AND ddstip != '-' {host_filter} "
                f"GROUP BY ddstip, ddport, dsource HAVING cnt <= 10 ORDER BY cnt ASC LIMIT 200"
            )
            for row in conn.execute(q, host_params).fetchall():
                ip = str(row["ddstip"] or "")
                if not _is_private_ip(ip):
                    result["rare_external_destinations"].append(
                        {
                            "sample_id": row["sample_id"],
                            "dsource": row["dsource"],
                            "ddstip": ip,
                            "ddport": row["ddport"],
                            "sample_img": row["sample_img"],
                            "count": row["cnt"],
                        }
                    )
                    if len(result["rare_external_destinations"]) >= limit:
                        break
    except sqlite3.OperationalError as exc:
        result["warning"] = str(exc)
    finally:
        conn.close()
    return result


def detect_beaconing(db_path: Path | None, min_connections: int = 5, max_cv: float = 0.35, limit: int = 15) -> list[dict[str, Any]]:
    """Detect periodic C2 beaconing in Zeek conn / host connect flows via interval CV."""
    if db_path is None or not db_path.is_file():
        return []
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(logs)").fetchall()}
    if not {"dsrcip", "ddstip", "ddport", "dms", "did", "dsource"}.issubset(cols):
        conn.close()
        return []

    grouped: dict[tuple[str, str, str, str], list[tuple[int, str]]] = defaultdict(list)
    try:
        q = (
            "SELECT dsource, dsrcip, ddstip, ddport, dms, did FROM logs "
            "WHERE dsource IN ('zeek_conn', 'ecar', 'sysmon') "
            "AND dkind IN ('conn', 'connect') AND ddstip IS NOT NULL AND dms IS NOT NULL "
            "ORDER BY dms ASC"
        )
        for dsource, src, dst, dport, dms, did in conn.execute(q):
            if _is_private_ip(dst):
                continue
            grouped[(str(dsource or ""), str(src or ""), str(dst), str(dport or ""))].append((int(dms), str(did)))
    except sqlite3.OperationalError:
        conn.close()
        return []
    conn.close()

    candidates: list[dict[str, Any]] = []
    for (dsource, src, dst, dport), points in grouped.items():
        if len(points) < min_connections:
            continue
        deltas = [points[i][0] - points[i - 1][0] for i in range(1, len(points)) if points[i][0] > points[i - 1][0]]
        if len(deltas) < min_connections - 1:
            continue
        mean = sum(deltas) / len(deltas)
        if mean < 1000:  # Ignore sub-second burst traffic
            continue
        variance = sum((d - mean) ** 2 for d in deltas) / len(deltas)
        std = math.sqrt(variance)
        cv = std / mean if mean > 0 else 999.0
        if cv <= max_cv:
            candidates.append(
                {
                    "source": dsource,
                    "src_ip": src,
                    "dst_ip": dst,
                    "dst_port": dport,
                    "connection_count": len(points),
                    "mean_interval_sec": round(mean / 1000.0, 2),
                    "cv": round(cv, 4),
                    "sample_ids": [p[1] for p in points[:5]],
                }
            )

    candidates.sort(key=lambda item: (item["cv"], -item["connection_count"]))
    return candidates[:limit]


# ---- 5. Offline Payload Decoder ----

PS_ENC_RE = re.compile(r"(?:-(?:e|ec|en|enc|enco|encodedcommand)\s+)([A-Za-z0-9+/=]{16,})", re.I)
B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
HEX_TOKEN_RE = re.compile(r"(?:0x)?([0-9a-fA-F]{24,})")


def _try_decode_bytes(raw: bytes) -> str | None:
    if raw.startswith(b"\x1f\x8b"):
        try:
            raw = gzip.decompress(raw)
        except Exception:
            pass
    else:
        try:
            if raw[:1] == b"\x78":
                raw = zlib.decompress(raw)
        except Exception:
            pass

    # Try UTF-16LE first if every second byte is NUL (PowerShell -enc standard)
    if len(raw) >= 4 and len(raw) % 2 == 0 and raw[1::2].count(0) > len(raw) // 4:
        try:
            text = raw.decode("utf-16le")
            if sum(c.isprintable() or c in "\r\n\t" for c in text) / max(1, len(text)) > 0.85:
                return text
        except UnicodeDecodeError:
            pass

    try:
        text = raw.decode("utf-8")
        if sum(c.isprintable() or c in "\r\n\t" for c in text) / max(1, len(text)) > 0.85:
            return text
    except UnicodeDecodeError:
        pass
    return None


def decode_payload(text: str, max_depth: int = 3) -> dict[str, Any]:
    """Recursively decode PowerShell -enc, Base64, URL, Hex, and Gzip payloads offline."""
    findings: list[dict[str, str]] = []
    current = text.strip()
    entropy = round(shannon_entropy(current), 3)

    # URL decode check
    unquoted = urllib.parse.unquote(current)
    if unquoted != current:
        findings.append({"layer": "url_decode", "decoded": unquoted[:1000]})
        current = unquoted

    # PowerShell -EncodedCommand extraction
    for m in PS_ENC_RE.finditer(current):
        token = m.group(1)
        pad = "=" * ((4 - len(token) % 4) % 4)
        try:
            raw = base64.b64decode(token + pad)
            dec = _try_decode_bytes(raw)
            if dec:
                findings.append({"layer": "powershell_utf16_b64", "decoded": dec[:1500]})
        except Exception:
            pass

    # Recursive Base64 / Gzip / Hex passes
    frontier = [current] + [f["decoded"] for f in findings]
    seen = set(frontier)
    for depth in range(1, max_depth + 1):
        next_frontier: list[str] = []
        for candidate in frontier:
            for m in B64_TOKEN_RE.finditer(candidate):
                tok = m.group(0)
                if len(tok) > 8192:
                    continue
                pad = "=" * ((4 - len(tok) % 4) % 4)
                try:
                    raw = base64.b64decode(tok + pad, validate=False)
                except Exception:
                    continue
                dec = _try_decode_bytes(raw)
                if dec and dec not in seen and len(dec.strip()) >= 6:
                    seen.add(dec)
                    findings.append({"layer": f"base64_d{depth}", "decoded": dec[:1500]})
                    next_frontier.append(dec)

            for m in HEX_TOKEN_RE.finditer(candidate):
                tok = m.group(1)
                if len(tok) % 2 != 0 or len(tok) > 4096:
                    continue
                try:
                    raw = binascii.unhexlify(tok)
                except Exception:
                    continue
                dec = _try_decode_bytes(raw)
                if dec and dec not in seen and len(dec.strip()) >= 6:
                    seen.add(dec)
                    findings.append({"layer": f"hex_d{depth}", "decoded": dec[:1500]})
                    next_frontier.append(dec)
        if not next_frontier:
            break
        frontier = next_frontier

    return {
        "input_length": len(text),
        "shannon_entropy": entropy,
        "decoded_layers": findings[:10],
    }
