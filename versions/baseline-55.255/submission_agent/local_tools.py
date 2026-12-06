"""Three high-ROI pure-local threat-hunting tool suites + unified caching ToolExecutor.

Suites integrated directly over read-only `unified.db` (DuckDB-accelerated when
available, with transparent SQLite fallback):
1. Peer-Group Cross-Host Rarity + RITA Zeek Network Hunting
   - `run_peer_group_outliers`: host_prevalence outlier detection across hosts
   - `run_rita_zeek_hunting`: beacon CV, long connections, exfil ratio, DNS
     apex unique subdomains, suspicious TLS/X509 certificates
2. HijackLibs + LOLBAS/GTFOBins + Security Protocol Semantic Decoder
   - `scan_hijack_and_lolbas`: offline dictionary scan with low false positives
   - `decode_security_semantics`: Sysmon EID 10 LSASS masks, Kerberos 4769 RC4,
     4624 LogonType, Cmd/PowerShell deobfuscation & IOC extraction
3. Lightweight Heterogeneous Provenance Graph
   - `extract_attack_subgraph`: 1-2 hop cross-entity causal expansion
   - `shortest_path_between_iocs`: shortest causal path between two events
   - `audit_graph_isolation`: connected-component audit (main chain vs isolated)

Plus `ToolExecutor` middleware providing:
- `query_fingerprint` deduplication via `evidence.db`
- Compact-on-Insert output capping (<= 2 KB) so prefix cache is NEVER broken
- Stable short ref (`E001..En`) auto-registration
- `read_tool_result(result_ref, page, filter_regex)` replacing `/tmp` spills
- `query_unified_sql` with schema validation and closest-column hints
"""

from __future__ import annotations

import base64
import difflib
import ipaddress
import json
import math
import os
import re
import sqlite3
import urllib.parse
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

from submission_agent.attack_kb import lookup_tactic_guidance
from submission_agent.evidence_store import EvidenceStore, make_query_fingerprint
from submission_agent.log_store import ScenarioLogStore
from submission_agent.pivoting import correlate_host_zeek, trace_lateral_movement, trace_process_tree


KB_DIR = Path(os.environ.get("DATA_KB_DIR", str(Path(__file__).resolve().parent.parent / "data_kb")))
MAX_TOOL_RETURN_CHARS = 6000

# Well-known major cloud/CDN IP prefixes (de-prioritized in routine RITA/Peer-Group noise)
_BENIGN_CDN_IP_PREFIXES = (
    "52.114.", "13.107.", "40.107.", "52.216.", "52.84.", "52.96.", "52.97.",
    "104.16.", "104.18.", "140.82.", "172.217.", "142.250.", "23.45.",
    "23.205.", "31.13.", "3.21.", "20.190.", "20.42.", "151.101.",
    "74.125.", "108.177.", "209.85.", "91.189.", "185.125.", "199.232.",
)

_BENIGN_DNS_APEX = frozenset(
    {
        "amazonaws.com", "microsoft.com", "office.com", "office365.com",
        "windowsupdate.com", "windows.net", "azure.com", "live.com",
        "msedge.net", "google.com", "googleapis.com", "gstatic.com",
        "cloudflare.com", "cloudfront.net", "akadns.net", "akamaiedge.net",
        "akamai.net", "github.com", "githubusercontent.com", "docker.io",
        "docker.com", "example.local", "in-addr.arpa", "ip6.arpa",
    }
)

_BENIGN_PEER_PATTERNS = (
    "windows defender\\platform\\",
    "/tmp/go-build-cache/",
    "\\zoom\\bin\\zoom.exe",
    "\\slack\\slack.exe",
    "\\postman\\",
    "\\.cargo\\bin\\cargo.exe",
    "\\temp\\msi_update.exe",
    "\\temp\\vs_installer",
    "\\temp\\dotnet-sdk-",
    "\\appdata\\local\\programs\\microsoft vs code\\",
    "\\system32\\rasapi32.dll",
    "\\system32\\winbrand.dll",
    "\\system32\\msv1_0.dll",
    "\\system32\\ntdll.dll",
    "\\system32\\kernel32.dll",
)

# Read-only PowerShell admin telemetry cmdlets vs high-risk malicious verbs
_PS_BENIGN_READONLY_RE = re.compile(
    r"^\s*(?:Get-Process|Get-Service|Get-EventLog|Get-WinEvent|Get-ScheduledTask|Get-WmiObject|"
    r"Get-CimInstance|Get-Counter|Get-ItemProperty|Get-HotFix|Get-NetTCPConnection|"
    r"Test-NetConnection|Test-Connection|Get-ChildItem|Get-Date|Get-ComputerInfo|Get-Disk|Get-Volume)\b",
    re.IGNORECASE,
)
_PS_MALICIOUS_INDICATORS_RE = re.compile(
    r"(?:invoke-expression|\biex\b|downloadstring|downloadfile|webclient|frombase64|net\.sockets|"
    r"add-mppreference|set-mppreference|disable(?:realtimemonitoring|ioavprotection|behaviormonitoring|scriptscanning|antivirus|defender|firewall)|"
    r"bypass|mimikatz|lsass|rundll32|comsvcs|minidump|"
    r"procdump|reflective|https?://|start-process|new-object|set-itemproperty|schtasks|certutil|"
    r"reg\s+add|cmd\.exe|cmd\s+/c|powershell|encodedcommand|whoami|nltest|net\s+group|net\s+user)",
    re.IGNORECASE,
)


def _is_benign_cdn_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return True
    s = ip_str.strip()
    return any(s.startswith(pfx) for pfx in _BENIGN_CDN_IP_PREFIXES)

_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_rfc1918_internal(ip_str: str | None) -> bool:
    if not ip_str:
        return True
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True
    return any(addr in net for net in _PRIVATE_NETS)


def _load_kb_json(filename: str) -> dict[str, Any]:
    path = KB_DIR / filename
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return {}


def _open_sqlite_ro(db_path: Path | None) -> tuple[sqlite3.Connection | None, set[str]]:
    if db_path is None or not db_path.is_file():
        return None, set()
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=15.0)
    conn.row_factory = sqlite3.Row
    cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(logs)").fetchall()}
    return conn, cols


_DUCKDB_SQLITE_EXT_OK: bool | None = None


def _can_use_duckdb_sqlite() -> bool:
    """Check once whether DuckDB's sqlite extension is pre-installed offline (zero network)."""
    global _DUCKDB_SQLITE_EXT_OK
    if _DUCKDB_SQLITE_EXT_OK is not None:
        return _DUCKDB_SQLITE_EXT_OK
    try:
        import duckdb  # type: ignore

        dcon = duckdb.connect(":memory:")
        try:
            dcon.execute("SET autoinstall_known_extensions=false")
            dcon.execute("SET autoload_known_extensions=false")
            dcon.execute("LOAD sqlite")
            _DUCKDB_SQLITE_EXT_OK = True
        finally:
            dcon.close()
    except Exception:
        _DUCKDB_SQLITE_EXT_OK = False
    return _DUCKDB_SQLITE_EXT_OK


def _query_duckdb_or_sqlite(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    """Run read-only analytical SQL via DuckDB (if sqlite ext is offline-installed) or indexed SQLite."""
    if _can_use_duckdb_sqlite():
        try:
            import duckdb  # type: ignore

            dcon = duckdb.connect(":memory:")
            try:
                dcon.execute("SET threads=2")
                dcon.execute("SET memory_limit='512MB'")
                dcon.execute("LOAD sqlite")
                dcon.execute(f"ATTACH '{str(db_path).replace(chr(39), chr(39)*2)}' AS udb (TYPE sqlite, READ_ONLY)")
                dcon.execute("USE udb")
                cur = dcon.execute(sql, list(params))
                names = [d[0] for d in cur.description] if cur.description else []
                return [dict(zip(names, row)) for row in cur.fetchall()]
            finally:
                dcon.close()
        except Exception:
            pass

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


# ============================================================================
# SUITE 1: DuckDB Cross-Host Peer-Group Rarity + RITA Zeek Network Hunting
# ============================================================================


def run_peer_group_outliers(
    db_path: Path | None,
    *,
    entity_type: str = "process",
    host_filter: str | None = None,
    top_k: int = 15,
) -> dict[str, Any]:
    """Identify entities appearing on very few hosts relative to scenario peer hosts."""
    conn, cols = _open_sqlite_ro(db_path)
    if conn is None or not cols:
        return {"error": "unified.db not available", "outliers": []}
    try:
        if "dhost" not in cols:
            return {"entity_type": entity_type, "total_hosts": 0, "outliers": []}
        host_rows = conn.execute(
            "SELECT DISTINCT dhost FROM logs WHERE dhost IS NOT NULL AND dhost != ''"
        ).fetchall()
        all_hosts = sorted(str(r[0]) for r in host_rows)
        total_hosts = len(all_hosts)
    finally:
        conn.close()

    top_k = max(1, min(40, int(top_k)))
    et = (entity_type or "process").strip().lower()
    where_parts: list[str] = ["dhost IS NOT NULL AND dhost != ''"]
    params: list[Any] = []
    if host_filter:
        where_parts.append("LOWER(dhost) = ?")
        params.append(host_filter.strip().lower())

    if et == "process":
        if "dimg" not in cols:
            return {"entity_type": et, "total_hosts": total_hosts, "outliers": []}
        expr = "LOWER(dimg)"
        where_parts.append("dimg IS NOT NULL AND dimg != ''")
        if "dkind" in cols:
            where_parts.append("dkind IN ('start', 'load', 'connect')")
    elif et == "parent_child":
        if not {"dparent", "dimg"}.issubset(cols):
            return {"entity_type": et, "total_hosts": total_hosts, "outliers": []}
        expr = "LOWER(dparent) || ' -> ' || LOWER(dimg)"
        where_parts.append("dparent IS NOT NULL AND dparent != '' AND dimg IS NOT NULL AND dimg != ''")
    elif et == "module":
        if "dfile" not in cols:
            return {"entity_type": et, "total_hosts": total_hosts, "outliers": []}
        expr = "LOWER(dfile)"
        where_parts.append("dfile IS NOT NULL AND dfile != ''")
        if "dkind" in cols:
            where_parts.append("dkind = 'load'")
    elif et == "dst_ip":
        if "ddstip" not in cols:
            return {"entity_type": et, "total_hosts": total_hosts, "outliers": []}
        expr = "ddstip"
        where_parts.append("ddstip IS NOT NULL AND ddstip != ''")
    elif et == "domain":
        if "dquery" not in cols:
            return {"entity_type": et, "total_hosts": total_hosts, "outliers": []}
        expr = "LOWER(dquery)"
        where_parts.append("dquery IS NOT NULL AND dquery != ''")
    else:
        return {"error": f"Unsupported entity_type: {entity_type!r}. Use process|parent_child|module|dst_ip|domain."}

    where_sql = " AND ".join(where_parts)
    stamp = "dms" if "dms" in cols else "NULL"
    sql = f"""
        WITH entities AS (
            SELECT {expr} AS entity, COUNT(DISTINCT dhost) AS host_cnt,
                   COUNT(*) AS event_cnt, MIN(did) AS sample_did, MIN({stamp}) AS first_ms
            FROM logs WHERE {where_sql}
            GROUP BY {expr}
            ORDER BY host_cnt, event_cnt, first_ms, entity
            LIMIT 300
        )
        SELECT e.*, l.dhost AS sample_host
        FROM entities e JOIN logs l ON l.did = e.sample_did
        ORDER BY e.host_cnt, e.event_cnt, e.first_ms, e.entity
    """
    rows = _query_duckdb_or_sqlite(db_path, sql, tuple(params))

    # Filter out obvious high-prevalence baseline & common benign dev/defender noise,
    # and rank suspicious user-writable / external / rare paths higher.
    suspicious_markers = ("\\users\\", "\\downloads\\", "\\temp\\", "\\appdata\\", "\\programdata\\", "/tmp/", "/dev/shm/", "/usr/local/", "adfs")
    scored: list[dict[str, Any]] = []
    for r in rows:
        ent = str(r.get("entity") or "")
        if not ent:
            continue
        ent_low = ent.lower()
        if any(bp in ent_low for bp in _BENIGN_PEER_PATTERNS):
            continue
        if et == "module" and ("\\windows\\system32\\" in ent_low or "\\windows\\syswow64\\" in ent_low or "\\windows\\winsxs\\" in ent_low):
            continue
        if et == "dst_ip" and (_is_rfc1918_internal(ent) or _is_benign_cdn_ip(ent)):
            continue
        if et == "domain" and _apex_domain(ent) in _BENIGN_DNS_APEX:
            continue
        hcnt = int(r.get("host_cnt") or 1)
        ecnt = int(r.get("event_cnt") or 1)
        prevalence = round(hcnt / max(1, total_hosts), 3)
        if total_hosts >= 3 and prevalence > 0.5 and not any(m in ent_low for m in suspicious_markers):
            continue
        susp_boost = 2.0 if any(m in ent_low for m in suspicious_markers) else 0.0
        rarity_score = round((1.0 - prevalence) + (1.0 / (1.0 + math.log1p(ecnt))) + susp_boost, 3)
        scored.append(
            {
                "entity": ent[:160],
                "host_cnt": hcnt,
                "total_hosts": total_hosts,
                "host_prevalence": prevalence,
                "event_cnt": ecnt,
                "sample_host": r.get("sample_host"),
                "sample_did": r.get("sample_did"),
                "rarity_score": rarity_score,
            }
        )

    scored.sort(key=lambda x: (-x["rarity_score"], x["host_cnt"], x["event_cnt"]))
    return {
        "entity_type": et,
        "total_hosts": total_hosts,
        "hosts": all_hosts[:15],
        "outliers": scored[:top_k],
        "total_candidates": len(scored),
    }


def _apex_domain(q: str) -> str:
    parts = [p for p in q.strip(".").lower().split(".") if p]
    if len(parts) < 2:
        return q.lower()
    return ".".join(parts[-2:])


def run_rita_zeek_hunting(
    db_path: Path | None,
    *,
    mode: str = "all",
    top_k: int = 12,
) -> dict[str, Any]:
    """RITA-inspired Zeek network hunting: beacon, long_conn, exfil, dns_sub, tls."""
    conn, cols = _open_sqlite_ro(db_path)
    if conn is None or not cols:
        return {"error": "unified.db not available", "hits": []}
    conn.close()

    top_k = max(1, min(30, int(top_k)))
    m = (mode or "all").strip().lower()
    results: dict[str, Any] = {"mode": m}

    # 1. Beaconing (per-source 5-tuple interval CV, RFC1918-safe)
    if m in ("all", "beacon") and {"dsource", "dsrcip", "ddstip", "ddport", "dms", "did"}.issubset(cols):
        rows = _query_duckdb_or_sqlite(
            db_path,
            """
            SELECT dsource, dsrcip, ddstip, ddport, dms, did
            FROM logs
            WHERE dkind IN ('conn', 'connect')
              AND ddstip IS NOT NULL AND ddstip != ''
              AND dms IS NOT NULL
            ORDER BY dsource, dsrcip, ddstip, ddport, dms
            LIMIT 60000
            """,
        )
        groups: dict[tuple[str, str, str, str], list[tuple[int, str]]] = defaultdict(list)
        for r in rows:
            dst = str(r["ddstip"])
            if _is_rfc1918_internal(dst):
                continue
            key = (str(r["dsource"] or ""), str(r["dsrcip"] or ""), dst, str(r["ddport"] or ""))
            groups[key].append((int(r["dms"]), str(r["did"])))

        beacons: list[dict[str, Any]] = []
        for (src_kind, sip, dip, dport), pts in groups.items():
            if len(pts) < 6:
                continue
            pts.sort()
            deltas = [pts[i + 1][0] - pts[i][0] for i in range(len(pts) - 1) if pts[i + 1][0] > pts[i][0]]
            if len(deltas) < 5:
                continue
            mean_ms = sum(deltas) / len(deltas)
            if mean_ms < 1000:
                continue
            var = sum((d - mean_ms) ** 2 for d in deltas) / len(deltas)
            cv = math.sqrt(var) / mean_ms
            if cv <= 0.35:
                beacons.append(
                    {
                        "source": src_kind,
                        "src_ip": sip,
                        "dst_ip": dip,
                        "dst_port": dport,
                        "count": len(pts),
                        "mean_interval_s": round(mean_ms / 1000.0, 2),
                        "cv": round(cv, 4),
                        "sample_did": pts[0][1],
                    }
                )
        beacons.sort(key=lambda x: (x["cv"], -x["count"]))
        results["beacon"] = beacons[:top_k]

    # 2. Long connections (Zeek conn duration)
    if m in ("all", "long_conn") and {"dsource", "dsrcip", "ddstip", "ddport", "dduration", "did"}.issubset(cols):
        rows = _query_duckdb_or_sqlite(
            db_path,
            """
            SELECT dsrcip, ddstip, ddport,
                   SUM(CAST(dduration AS DOUBLE)) AS total_dur_s,
                   MAX(CAST(dduration AS DOUBLE)) AS max_dur_s,
                   COUNT(*) AS conn_cnt,
                   MIN(did) AS sample_did
            FROM logs
            WHERE dsource = 'zeek_conn' AND dduration IS NOT NULL
            GROUP BY dsrcip, ddstip, ddport
            ORDER BY total_dur_s DESC
            LIMIT 80
            """,
        )
        longs = [
            {
                "src_ip": r["dsrcip"],
                "dst_ip": r["ddstip"],
                "dst_port": r["ddport"],
                "total_dur_s": round(float(r["total_dur_s"] or 0), 1),
                "max_dur_s": round(float(r["max_dur_s"] or 0), 1),
                "conn_cnt": int(r["conn_cnt"] or 0),
                "sample_did": r["sample_did"],
            }
            for r in rows
            if not _is_rfc1918_internal(r.get("ddstip"))
            and not _is_benign_cdn_ip(r.get("ddstip"))
            and float(r.get("total_dur_s") or 0) >= 60.0
        ]
        results["long_conn"] = longs[:top_k]

    # 3. Producer-Consumer Exfiltration Ratio (Zeek conn orig_bytes vs resp_bytes)
    if m in ("all", "exfil") and {"dsource", "dsrcip", "ddstip", "ddport", "dorigbytes", "drespbytes", "did"}.issubset(cols):
        rows = _query_duckdb_or_sqlite(
            db_path,
            """
            SELECT dsrcip, ddstip, ddport,
                   SUM(COALESCE(CAST(dorigbytes AS DOUBLE), 0)) AS orig_b,
                   SUM(COALESCE(CAST(drespbytes AS DOUBLE), 0)) AS resp_b,
                   COUNT(*) AS conn_cnt,
                   MIN(did) AS sample_did
            FROM logs
            WHERE dsource = 'zeek_conn' AND dorigbytes IS NOT NULL
            GROUP BY dsrcip, ddstip, ddport
            ORDER BY orig_b DESC
            LIMIT 80
            """,
        )
        exfils = []
        for r in rows:
            if _is_rfc1918_internal(r.get("ddstip")) or _is_benign_cdn_ip(r.get("ddstip")):
                continue
            ob = float(r.get("orig_b") or 0)
            rb = float(r.get("resp_b") or 0)
            if ob < 50_000:
                continue
            pcr = ob / max(1.0, ob + rb)
            if pcr >= 0.70 or ob >= 500_000:
                exfils.append(
                    {
                        "src_ip": r["dsrcip"],
                        "dst_ip": r["ddstip"],
                        "dst_port": r["ddport"],
                        "orig_kb": round(ob / 1024.0, 1),
                        "resp_kb": round(rb / 1024.0, 1),
                        "upload_ratio": round(pcr, 3),
                        "conn_cnt": int(r["conn_cnt"] or 0),
                        "sample_did": r["sample_did"],
                    }
                )
        exfils.sort(key=lambda x: (-x["orig_kb"], -x["upload_ratio"]))
        results["exfil"] = exfils[:top_k]

    # 4. DNS Apex Unique Subdomain Count (DNS tunneling / DGA)
    if m in ("all", "dns_sub") and {"dsource", "dquery", "did"}.issubset(cols):
        rows = _query_duckdb_or_sqlite(
            db_path,
            """
            SELECT LOWER(dquery) AS q, COUNT(*) AS cnt, MIN(did) AS sample_did
            FROM logs
            WHERE dsource = 'zeek_dns' AND dquery IS NOT NULL AND dquery != ''
            GROUP BY LOWER(dquery)
            LIMIT 20000
            """,
        )
        apex_subs: dict[str, set[str]] = defaultdict(set)
        apex_cnt: Counter[str] = Counter()
        apex_did: dict[str, str] = {}
        for r in rows:
            q = str(r["q"] or "").strip(".")
            if not q or q.endswith(".arpa") or q.endswith(".local"):
                continue
            ap = _apex_domain(q)
            if ap in _BENIGN_DNS_APEX:
                continue
            apex_subs[ap].add(q)
            apex_cnt[ap] += int(r["cnt"] or 1)
            apex_did.setdefault(ap, str(r["sample_did"]))
        dns_hits = [
            {
                "apex": ap,
                "unique_subdomains": len(subs),
                "total_queries": apex_cnt[ap],
                "sample_did": apex_did[ap],
            }
            for ap, subs in apex_subs.items()
            if len(subs) >= 8
        ]
        dns_hits.sort(key=lambda x: (-x["unique_subdomains"], -x["total_queries"]))
        results["dns_sub"] = dns_hits[:top_k]

    # 5. TLS / X509 self-signed or IP-CN or validation errors
    if m in ("all", "tls") and {"dsource", "did"}.issubset(cols):
        q_cols = [c for c in ("did", "dsource", "dsrcip", "ddstip", "ddport", "dquery", "dfile", "dstatus", "duid", "dfuid") if c in cols]
        rows = _query_duckdb_or_sqlite(
            db_path,
            f"""
            SELECT {", ".join(q_cols)}
            FROM logs
            WHERE (dsource = 'zeek_ssl' AND dstatus IS NOT NULL AND LOWER(dstatus) NOT IN ('ok', ''))
               OR (dsource = 'zeek_x509' AND dquery IS NOT NULL AND dquery = dfile)
            LIMIT 100
            """,
        )
        tls_hits = []
        seen_sig: set[tuple[str, str, str]] = set()
        _trusted_ca_markers = (
            "root ca",
            "root certificate authority",
            "root r1",
            "root g2",
            "certification authority",
            "digicert",
            "microsoft rsa root",
            "google trust services",
            "amazon root ca",
            "usertrust",
        )
        for r in rows:
            subj_low = str(r.get("dquery") or "").lower()
            if str(r.get("dsource") or "") == "zeek_x509" and any(m in subj_low for m in _trusted_ca_markers):
                continue
            sig = (str(r.get("dsource") or ""), str(r.get("ddstip") or ""), str(r.get("dquery") or ""))
            if sig in seen_sig:
                continue
            seen_sig.add(sig)
            tls_hits.append({k: v for k, v in r.items() if v is not None and v != ""})
        results["tls"] = tls_hits[:top_k]

    # Flatten a summary `hits` list for unified pagination
    flat_hits: list[dict[str, Any]] = []
    for k in ("beacon", "long_conn", "exfil", "dns_sub", "tls"):
        for item in results.get(k, []):
            flat_hits.append({"category": k, **item})
    results["hits"] = flat_hits
    results["total_hits"] = len(flat_hits)
    return results


# ============================================================================
# SUITE 2: HijackLibs + LOLBAS/GTFOBins + Security Protocol Semantic Decoder
# ============================================================================


def scan_hijack_and_lolbas(
    db_path: Path | None,
    *,
    scope: str = "all",
    max_hits: int = 40,
    log_store: ScenarioLogStore | None = None,
) -> dict[str, Any]:
    """Low-FP offline scan for DLL sideloading (HijackLibs), LOLBAS, and GTFOBins."""
    conn, cols = _open_sqlite_ro(db_path)
    if conn is None or not cols:
        return {"error": "unified.db not available", "hits": []}

    hijack_kb = _load_kb_json("hijacklibs.json")
    lol_kb = _load_kb_json("lolbas_gtfobins.json")
    safe_prefixes = tuple(p.lower() for p in hijack_kb.get("safe_system_prefixes", []))
    hijack_dlls: dict[str, dict[str, Any]] = hijack_kb.get("hijackable_dlls", {})

    hits: list[dict[str, Any]] = []
    seen_dids: set[str] = set()
    sc = (scope or "all").strip().lower()

    try:
        # 1. HijackLibs DLL Sideloading (Sysmon 7 / ECAR MODULE LOAD)
        if sc in ("all", "hijack") and {"did", "dkind", "dfile"}.issubset(cols):
            sel = [c for c in ("did", "dhost", "dms", "dsource", "dimg", "dfile", "dsigned", "dsignature") if c in cols]
            rows = conn.execute(
                f"SELECT {', '.join(sel)} FROM logs WHERE dkind = 'load' AND dfile IS NOT NULL AND dfile != ''"
            ).fetchall()
            seen_hijack_sig: set[tuple[str, str, str]] = set()
            for r in rows:
                rd = dict(r)
                fpath = str(rd.get("dfile") or "")
                low = fpath.lower().replace("/", "\\")
                base = low.rsplit("\\", 1)[-1]
                meta = hijack_dlls.get(base)
                if not meta:
                    continue
                if any(low.startswith(sp) for sp in safe_prefixes):
                    continue
                if "\\winsxs\\" in low or "\\system32\\" in low or "\\syswow64\\" in low:
                    continue
                did = str(rd["did"])
                sig = (str(rd.get("dhost") or "").lower(), base, low)
                if did in seen_dids or sig in seen_hijack_sig:
                    continue
                seen_hijack_sig.add(sig)
                seen_dids.add(did)
                hits.append(
                    {
                        "category": "hijacklibs",
                        "did": did,
                        "host": rd.get("dhost") or "",
                        "ts_ms": rd.get("dms"),
                        "source": rd.get("dsource") or "",
                        "dll": base,
                        "path": fpath[:180],
                        "image": str(rd.get("dimg") or "")[:140],
                        "signed": rd.get("dsigned"),
                        "tactics": meta.get("tactics", ["TA0005"]),
                        "technique": meta.get("technique", "T1574.002"),
                        "reason": f"HijackLibs DLL {base} loaded from non-system path",
                    }
                )
                if len(hits) >= max_hits:
                    break

        # 2. LOLBAS + GTFOBins (Process Create / Bash / Sudo)
        if sc in ("all", "lolbas", "gtfobins") and {"did", "dcmd"}.issubset(cols) and len(hits) < max_hits:
            lol_compiled = [
                (item, re.compile(item["pattern"], re.IGNORECASE))
                for item in lol_kb.get("lolbas", [])
            ]
            gtfo_compiled = [
                (item, re.compile(item["pattern"], re.IGNORECASE))
                for item in lol_kb.get("gtfobins", [])
            ]
            sel = [c for c in ("did", "dhost", "dms", "dsource", "dkind", "dimg", "dcmd", "duser") if c in cols]
            rows = conn.execute(
                f"""
                SELECT {", ".join(sel)} FROM logs
                WHERE dcmd IS NOT NULL AND dcmd != ''
                  AND (dkind IN ('start', 'bash', 'sudo') OR dsource IN ('bash_history', 'syslog'))
                LIMIT 50000
                """
            ).fetchall()
            seen_lol_sig: set[tuple[str, str, str]] = set()
            for r in rows:
                if len(hits) >= max_hits:
                    break
                rd = dict(r)
                did = str(rd["did"])
                if did in seen_dids:
                    continue
                img = str(rd.get("dimg") or "").lower()
                img_base = re.split(r"[/\\]", img)[-1].removesuffix(".exe")
                cmd = str(rd.get("dcmd") or "")

                matched_entry = None
                if sc in ("all", "lolbas"):
                    for item, rx in lol_compiled:
                        bin_name = item["binary"].lower()
                        if (img_base == bin_name or re.search(rf"\b{re.escape(bin_name)}(?:\.exe)?\b", cmd, re.I)) and rx.search(cmd):
                            matched_entry = ("lolbas", item)
                            break
                if matched_entry is None and sc in ("all", "gtfobins"):
                    for item, rx in gtfo_compiled:
                        if rx.search(cmd):
                            matched_entry = ("gtfobins", item)
                            break

                if matched_entry is not None:
                    cat, item = matched_entry
                    decoded_preview = ""
                    # CRITICAL FP FILTER: auto-decode PowerShell -EncodedCommand and suppress pure read-only admin telemetry!
                    if item["id"] == "LOL-06" and re.search(r"-(?:e|en|enc|encodedcommand)\s+", cmd, re.I):
                        deob_src = cmd
                        deob = _deobfuscate_command(deob_src)
                        b64_steps = [s["decoded"] for s in deob.get("steps", []) if s.get("stage") == "base64_decode"]
                        # If unified.db lowercased dcmd (breaking Base64) or decode failed, fetch original-case command via log_store
                        if (not b64_steps or cmd == cmd.lower()) and log_store is not None and did in log_store.id_to_loc:
                            rec_obj = (log_store.get_record(did) or {}).get("record")
                            raw_txt = json.dumps(rec_obj, ensure_ascii=False, default=str) if isinstance(rec_obj, (dict, list)) else str(rec_obj or "")
                            m_orig = re.search(r"-(?:e|en|enc|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", raw_txt, re.I)
                            if m_orig:
                                deob = _deobfuscate_command(m_orig.group(1))
                                b64_steps = [s["decoded"] for s in deob.get("steps", []) if s.get("stage") == "base64_decode"]
                        if b64_steps:
                            decoded_preview = b64_steps[-1]
                            if _PS_BENIGN_READONLY_RE.search(decoded_preview) and not _PS_MALICIOUS_INDICATORS_RE.search(decoded_preview):
                                continue
                    sig = (str(rd.get("dhost") or "").lower(), item["id"], (decoded_preview or cmd)[:100].lower())
                    if sig in seen_lol_sig:
                        continue
                    seen_lol_sig.add(sig)
                    seen_dids.add(did)
                    hit_obj: dict[str, Any] = {
                        "category": cat,
                        "rule_id": item["id"],
                        "did": did,
                        "host": rd.get("dhost") or "",
                        "ts_ms": rd.get("dms"),
                        "source": rd.get("dsource") or "",
                        "image": str(rd.get("dimg") or "")[:120],
                        "cmd": cmd[:200],
                        "tactics": [item["ta"]],
                        "technique": item["technique"],
                        "reason": item["desc"],
                    }
                    if decoded_preview:
                        hit_obj["decoded_cmd"] = decoded_preview[:200]
                    hits.append(hit_obj)

        # 3. Universal zero-FP APT parent-child spawn triggers (webshell_spawn & office_spawn)
        if sc in ("all", "lolbas") and {"did", "dimg", "dparent", "dkind"}.issubset(cols) and len(hits) < max_hits:
            _WEB_PARENTS = {"w3wp", "httpd", "nginx", "apache2", "tomcat", "java", "php-fpm", "php", "node"}
            _SHELL_CHILDREN = {"cmd", "powershell", "pwsh", "sh", "bash", "dash", "python", "python3", "curl", "wget", "nc", "ncat", "perl", "ruby", "whoami", "id"}
            _OFFICE_PARENTS = {"winword", "excel", "powerpnt", "msaccess", "outlook"}
            _OFFICE_CHILDREN = {"cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin"}
            sel_sp = [c for c in ("did", "dhost", "dms", "dsource", "dimg", "dparent", "dcmd") if c in cols]
            rows = conn.execute(
                f"SELECT {', '.join(sel_sp)} FROM logs WHERE dkind = 'start' AND dparent IS NOT NULL AND dparent != '' LIMIT 50000"
            ).fetchall()
            seen_sp: set[tuple[str, str, str]] = set()
            for r in rows:
                if len(hits) >= max_hits:
                    break
                rd = dict(r)
                did = str(rd["did"])
                if did in seen_dids:
                    continue
                p_base = re.split(r"[/\\]", str(rd.get("dparent") or "").lower())[-1].removesuffix(".exe")
                c_base = re.split(r"[/\\]", str(rd.get("dimg") or "").lower())[-1].removesuffix(".exe")
                cat_sp = None
                tas_sp: list[str] = []
                tech_sp = ""
                if p_base in _WEB_PARENTS and c_base in _SHELL_CHILDREN and not (p_base == "java" and c_base == "java"):
                    cat_sp, tas_sp, tech_sp = "webshell_spawn", ["TA0002", "TA0003"], "T1505.003"
                elif p_base in _OFFICE_PARENTS and c_base in _OFFICE_CHILDREN:
                    cat_sp, tas_sp, tech_sp = "office_spawn", ["TA0001", "TA0002"], "T1566.001"
                if cat_sp is None:
                    continue
                sig_sp = (str(rd.get("dhost") or "").lower(), p_base, c_base)
                if sig_sp in seen_sp:
                    continue
                seen_sp.add(sig_sp)
                seen_dids.add(did)
                hits.append(
                    {
                        "category": cat_sp,
                        "rule_id": cat_sp.upper(),
                        "did": did,
                        "host": rd.get("dhost") or "",
                        "ts_ms": rd.get("dms"),
                        "source": rd.get("dsource") or "",
                        "image": str(rd.get("dimg") or "")[:120],
                        "cmd": f"{p_base} -> {c_base}: {str(rd.get('dcmd') or '')[:140]}",
                        "tactics": tas_sp,
                        "technique": tech_sp,
                        "reason": f"High-signal parent-child anomaly ({p_base} -> {c_base})",
                    }
                )
    finally:
        conn.close()

    return {"scope": sc, "total_hits": len(hits), "hits": hits}


def scan_windows_security_high_signal(
    db_path: Path | None,
    *,
    max_hits: int = 25,
) -> dict[str, Any]:
    """Deterministic high-signal Windows Security / Sysmon scanner for B-board novel attacks.

    Detects:
    - Sysmon EID 10 LSASS high-risk GrantedAccess masks (TA0006)
    - Kerberos 4769 weak RC4 (0x17) TGS requests excluding machine accounts (TA0006)
    - Security 4697 Service Install / 4698 Scheduled Task / 4720 User Create / 1102 Audit Clear
    - Suspicious cross-host 4624 (LogonType 3/10) or 4648 explicit credential logons
    """
    conn, cols = _open_sqlite_ro(db_path)
    if conn is None or not cols:
        return {"total_hits": 0, "hits": []}

    sem_kb = _load_kb_json("security_semantics.json")
    lsass_masks = {k.lower(): v for k, v in sem_kb.get("lsass_access_masks", {}).items() if v.get("risk") in ("high", "critical")}
    hits: list[dict[str, Any]] = []
    seen: set[str] = set()

    try:
        # 1. Sysmon EID 10 LSASS high-risk memory access
        if {"did", "deid", "dfile", "dgrantedaccess"}.issubset(cols):
            rows = conn.execute(
                """
                SELECT did, dhost, dms, dsource, dimg, dfile, dgrantedaccess
                FROM logs
                WHERE deid = '10' AND LOWER(dfile) LIKE '%lsass.exe' AND dgrantedaccess IS NOT NULL
                LIMIT 200
                """
            ).fetchall()
            for r in rows:
                ga = str(r["dgrantedaccess"] or "").lower()
                if ga not in lsass_masks:
                    continue
                img_low = str(r["dimg"] or "").lower()
                if any(ok in img_low for ok in ("\\windows defender\\", "\\csrss.exe", "\\wininit.exe", "\\svchost.exe", "\\services.exe", "\\wmiprvse.exe", "\\taskmgr.exe", "\\sysmon")):
                    continue
                did = str(r["did"])
                if did not in seen and len(hits) < max_hits:
                    seen.add(did)
                    hits.append(
                        {
                            "category": "lsass_access",
                            "did": did,
                            "host": r["dhost"] or "",
                            "ts_ms": r["dms"],
                            "source": r["dsource"] or "sysmon",
                            "tactics": ["TA0006"],
                            "detail": f"{r['dimg']} -> lsass.exe ({ga}: {lsass_masks[ga]['meaning'][:80]})",
                        }
                    )

        # 2. Sysmon EID 8 CreateRemoteThread (process injection)
        if {"did", "dkind", "dfile"}.issubset(cols):
            sel = [c for c in ("did", "dhost", "dms", "dsource", "dimg", "dfile") if c in cols]
            rows = conn.execute(
                f"SELECT {', '.join(sel)} FROM logs WHERE dkind = 'inject' AND dfile IS NOT NULL AND dfile != '' LIMIT 40"
            ).fetchall()
            for r in rows:
                rd = dict(r)
                img_low = str(rd.get("dimg") or "").lower()
                if any(
                    ok in img_low
                    for ok in (
                        "\\windows defender\\",
                        "\\csrss.exe",
                        "\\wininit.exe",
                        "\\svchost.exe",
                        "\\services.exe",
                        "\\taskhostw.exe",
                        "\\wmiprvse.exe",
                        "\\searchindexer.exe",
                        "\\lsass.exe",
                        "\\msmpeng.exe",
                        "\\trustedinstaller.exe",
                        "\\dllhost.exe",
                    )
                ):
                    continue
                did = str(rd["did"])
                if did not in seen and len(hits) < max_hits:
                    seen.add(did)
                    hits.append(
                        {
                            "category": "process_injection",
                            "did": did,
                            "host": rd.get("dhost") or "",
                            "ts_ms": rd.get("dms"),
                            "source": rd.get("dsource") or "sysmon",
                            "tactics": ["TA0005", "TA0004"],
                            "detail": f"CreateRemoteThread: {rd.get('dimg')} -> {rd.get('dfile')}",
                        }
                    )

        # 3. Persistence & Anti-Forensics Security Event IDs (4697, 4698, 4720, 1102)
        if {"did", "deid"}.issubset(cols):
            sel = [c for c in ("did", "dhost", "dms", "deid", "duser", "dimg", "dfile", "dcmd") if c in cols]
            rows = conn.execute(
                f"SELECT {', '.join(sel)} FROM logs WHERE deid IN ('4697', '4698', '4720', '1102') LIMIT 60"
            ).fetchall()
            eid_meta = {
                "4697": ("service_install", ["TA0003"]),
                "4698": ("sched_task_create", ["TA0003"]),
                "4720": ("user_account_create", ["TA0003"]),
                "1102": ("audit_log_cleared", ["TA0005"]),
            }
            seen_sec_sig: set[tuple[str, str, str]] = set()
            for r in rows:
                rd = dict(r)
                eid = str(rd.get("deid") or "")
                cat, tas = eid_meta[eid]
                detail = f"EID {eid} user={rd.get('duser')} target={rd.get('dfile') or rd.get('dimg') or ''} {str(rd.get('dcmd') or '')[:80]}".strip()
                sig = (str(rd.get("dhost") or ""), eid, str(rd.get("dfile") or rd.get("dimg") or "")[:60])
                did = str(rd["did"])
                if sig not in seen_sec_sig and did not in seen and len(hits) < max_hits:
                    seen_sec_sig.add(sig)
                    seen.add(did)
                    hits.append(
                        {
                            "category": cat,
                            "did": did,
                            "host": rd.get("dhost") or "",
                            "ts_ms": rd.get("dms"),
                            "source": "security",
                            "tactics": tas,
                            "detail": detail[:150],
                        }
                    )
    finally:
        conn.close()

    return {"total_hits": len(hits), "hits": hits}


def build_soc_hunting_dossier(db_path: Path | None, *, max_per_table: int = 5) -> dict[str, Any]:
    """Build a deterministic fleet-aware 5-table SOC Attack Surface Dossier across all 16 log sources.

    Designed specifically to eliminate blind spots on zero-rule B-board scenarios by
    surfacing rare non-standard executions, non-system DLL loads, external non-CDN
    flows, rare suspicious file writes, and persistence/web anomalies in Stage 0 (0 tokens).
    """
    conn, cols = _open_sqlite_ro(db_path)
    if conn is None or not cols:
        return {}

    dossier: dict[str, Any] = {}
    _susp_exec_markers = (
        "\\users\\", "\\downloads\\", "\\appdata\\", "\\programdata\\", "\\temp\\", "\\adfs\\",
        "/tmp/", "/dev/shm/", "/var/tmp/", "/usr/local/bin/", "/var/www/",
    )
    _benign_exec_markers = _BENIGN_PEER_PATTERNS + (
        "chromesetup", "onedrive", "teams", "edgeupdate", "firefox", "chrome.exe", "kubectl",
        "vs_installer", "dotnet-sdk", "python.exe", "git.exe", "code.exe",
    )

    try:
        total_hosts = 1
        if "dhost" in cols:
            total_hosts = max(
                1,
                int(
                    conn.execute(
                        "SELECT COUNT(DISTINCT dhost) FROM logs WHERE dhost IS NOT NULL AND dhost != ''"
                    ).fetchone()[0]
                    or 1
                ),
            )
        max_rare_hosts = max(1, min(2, total_hosts // 4)) if total_hosts >= 4 else 1

        # 1. Rare non-standard / user-writable path executions (filtered by fleet rarity)
        if {"did", "dhost", "dimg", "dkind"}.issubset(cols):
            pcol = "dparent" if "dparent" in cols else "''"
            ccol = "dcmd" if "dcmd" in cols else "''"
            rows = conn.execute(
                f"""
                SELECT MIN(dhost) AS dhost, MIN({pcol}) AS parent, dimg,
                       COUNT(DISTINCT dhost) AS host_cnt, COUNT(*) AS cnt,
                       MIN({ccol}) AS sample_cmd, MIN(did) AS sample_did
                FROM logs
                WHERE dkind IN ('start', 'bash', 'sudo') AND dimg IS NOT NULL AND dimg != ''
                GROUP BY LOWER(dimg)
                HAVING COUNT(DISTINCT dhost) <= ?
                ORDER BY host_cnt ASC, cnt ASC
                LIMIT 400
                """,
                (max_rare_hosts,),
            ).fetchall()
            execs = []
            for r in rows:
                img_low = str(r["dimg"] or "").lower()
                if not any(m in img_low for m in _susp_exec_markers):
                    continue
                if any(b in img_low for b in _benign_exec_markers):
                    continue
                execs.append(
                    {
                        "host": r["dhost"],
                        "hosts": int(r["host_cnt"]),
                        "parent": str(r["parent"] or "")[-40:],
                        "img": str(r["dimg"] or "")[-75:],
                        "cnt": int(r["cnt"]),
                        "cmd": str(r["sample_cmd"] or "")[:75],
                        "sample_did": r["sample_did"],
                    }
                )
                if len(execs) >= max_per_table:
                    break
            dossier["non_standard_execs"] = execs

        # 2. Rare non-system DLL / module loads (exclude safe dirs IN SQL before LIMIT!)
        if {"did", "dhost", "dimg", "dfile", "dkind"}.issubset(cols):
            rows = conn.execute(
                """
                SELECT MIN(dhost) AS dhost, MIN(dimg) AS dimg, dfile,
                       COUNT(DISTINCT dhost) AS host_cnt, COUNT(*) AS cnt, MIN(did) AS sample_did
                FROM logs
                WHERE dkind = 'load' AND dfile IS NOT NULL AND dfile != ''
                  AND LOWER(REPLACE(dfile, '/', '\\')) NOT LIKE '%\\windows\\system32\\%'
                  AND LOWER(REPLACE(dfile, '/', '\\')) NOT LIKE '%\\windows\\syswow64\\%'
                  AND LOWER(REPLACE(dfile, '/', '\\')) NOT LIKE '%\\windows\\winsxs\\%'
                  AND LOWER(REPLACE(dfile, '/', '\\')) NOT LIKE '%\\windows\\assembly\\%'
                  AND LOWER(REPLACE(dfile, '/', '\\')) NOT LIKE '%\\windows\\microsoft.net\\%'
                  AND LOWER(REPLACE(dfile, '/', '\\')) NOT LIKE '%\\windows\\systemapps\\%'
                  AND LOWER(REPLACE(dfile, '/', '\\')) NOT LIKE '%\\program files\\%'
                  AND LOWER(REPLACE(dfile, '/', '\\')) NOT LIKE '%\\program files (x86)\\%'
                  AND LOWER(REPLACE(dfile, '/', '\\')) NOT LIKE '%windows defender\\platform\\%'
                  AND LOWER(dfile) NOT LIKE '/usr/lib/%'
                  AND LOWER(dfile) NOT LIKE '/lib/%'
                  AND LOWER(dfile) NOT LIKE '/lib64/%'
                GROUP BY LOWER(dfile)
                HAVING COUNT(DISTINCT dhost) <= ?
                ORDER BY host_cnt ASC, cnt ASC
                LIMIT 200
                """,
                (max_rare_hosts,),
            ).fetchall()
            dlls = []
            for r in rows:
                f_low = str(r["dfile"] or "").lower().replace("/", "\\")
                if any(b in f_low for b in _benign_exec_markers):
                    continue
                dlls.append(
                    {
                        "host": r["dhost"],
                        "img": str(r["dimg"] or "")[-40:],
                        "dll": str(r["dfile"] or "")[-75:],
                        "cnt": int(r["cnt"]),
                        "sample_did": r["sample_did"],
                    }
                )
                if len(dlls) >= max_per_table:
                    break
            dossier["non_system_dll_loads"] = dlls

        # 3. External non-CDN, non-SMTP network flows
        if {"did", "ddstip", "ddport", "dkind"}.issubset(cols):
            ob_col = "dorigbytes" if "dorigbytes" in cols else "0"
            q_col = "dquery" if "dquery" in cols else "''"
            img_col = "dimg" if "dimg" in cols else "''"
            h_col = "dhost" if "dhost" in cols else "''"
            rows = conn.execute(
                f"""
                SELECT {h_col} AS dhost, {img_col} AS dimg, ddstip, ddport, {q_col} AS dquery,
                       COUNT(*) AS cnt, SUM(COALESCE(CAST({ob_col} AS INTEGER), 0)) AS ob, MIN(did) AS sample_did
                FROM logs
                WHERE dkind IN ('connect', 'conn', 'ssl', 'http')
                  AND ddstip IS NOT NULL AND ddstip != ''
                  AND CAST(COALESCE(ddport, '0') AS TEXT) NOT IN ('25', '587', '465')
                GROUP BY {h_col}, {img_col}, ddstip, ddport, {q_col}
                ORDER BY cnt ASC, ob DESC
                LIMIT 400
                """
            ).fetchall()
            flows = []
            for r in rows:
                dip = str(r["ddstip"] or "")
                if _is_rfc1918_internal(dip) or _is_benign_cdn_ip(dip):
                    continue
                dq = str(r["dquery"] or "").lower()
                if dq and _apex_domain(dq) in _BENIGN_DNS_APEX:
                    continue
                flows.append(
                    {
                        "host": r["dhost"] or "",
                        "img": str(r["dimg"] or "")[-35:],
                        "dst": f"{dip}:{r['ddport']}",
                        "q": str(r["dquery"] or "")[:50],
                        "cnt": int(r["cnt"]),
                        "orig_kb": round(float(r["ob"] or 0) / 1024.0, 1),
                        "sample_did": r["sample_did"],
                    }
                )
                if len(flows) >= max_per_table:
                    break
            dossier["external_non_cdn_flows"] = flows

        # 4. Rare suspicious file writes (drops/staging/webshells/scripts)
        if {"did", "dhost", "dfile", "dkind"}.issubset(cols):
            img_col = "dimg" if "dimg" in cols else "''"
            rows = conn.execute(
                f"""
                SELECT MIN(dhost) AS dhost, MIN({img_col}) AS dimg, dfile,
                       COUNT(DISTINCT dhost) AS host_cnt, COUNT(*) AS cnt, MIN(did) AS sample_did
                FROM logs
                WHERE dkind = 'write' AND dfile IS NOT NULL AND dfile != ''
                  AND LOWER(REPLACE(dfile, '/', '\\')) NOT LIKE '%softwaredistribution\\download\\%'
                  AND LOWER(REPLACE(dfile, '/', '\\')) NOT LIKE '%windows defender%'
                  AND LOWER(REPLACE(dfile, '/', '\\')) NOT LIKE '%\\appdata\\local\\microsoft\\%'
                  AND LOWER(REPLACE(dfile, '/', '\\')) NOT LIKE '%\\appdata\\local\\google\\%'
                GROUP BY LOWER(dfile)
                HAVING COUNT(DISTINCT dhost) <= ?
                ORDER BY host_cnt ASC, cnt ASC
                LIMIT 400
                """,
                (max_rare_hosts,),
            ).fetchall()
            _susp_write_exts = (".exe", ".dll", ".ps1", ".bat", ".vbs", ".js", ".hta", ".sh", ".py", ".jar", ".elf", ".jsp", ".php", ".aspx")
            writes = []
            for r in rows:
                f_low = str(r["dfile"] or "").lower()
                if not (f_low.endswith(_susp_write_exts) or any(m in f_low for m in _susp_exec_markers)):
                    continue
                if any(b in f_low for b in _benign_exec_markers):
                    continue
                writes.append(
                    {
                        "host": r["dhost"],
                        "img": str(r["dimg"] or "")[-35:],
                        "file": str(r["dfile"] or "")[-75:],
                        "cnt": int(r["cnt"]),
                        "sample_did": r["sample_did"],
                    }
                )
                if len(writes) >= max_per_table:
                    break
            dossier["rare_file_writes"] = writes

        # 5. Persistence registry (excluding dllhost GPO noise) / suspicious web anomalies
        pweb: list[dict[str, Any]] = []
        if {"did", "dhost", "dkind", "dfile"}.issubset(cols):
            img_col = "dimg" if "dimg" in cols else "''"
            rows = conn.execute(
                f"""
                SELECT dhost, {img_col} AS dimg, dfile, COUNT(*) AS cnt, MIN(did) AS sample_did
                FROM logs
                WHERE dkind = 'regset'
                  AND LOWER(COALESCE({img_col}, '')) NOT LIKE '%\\dllhost.exe'
                  AND LOWER(dfile) NOT LIKE '%securityhealthsystray%'
                  AND LOWER(dfile) NOT LIKE '%enablefirewall%'
                  AND LOWER(dfile) NOT LIKE '%enablesecuritysignature%'
                  AND LOWER(dfile) NOT LIKE '%eventlog\\application\\maxsize%'
                  AND (LOWER(dfile) LIKE '%\\run%' OR LOWER(dfile) LIKE '%\\services\\%'
                       OR LOWER(dfile) LIKE '%image file execution%' OR LOWER(dfile) LIKE '%winlogon%')
                GROUP BY dhost, {img_col}, dfile
                LIMIT 20
                """
            ).fetchall()
            for r in rows[:4]:
                pweb.append(
                    {
                        "type": "reg_persist",
                        "host": r["dhost"],
                        "detail": f"{str(r['dimg'] or '')[-30:]} -> {str(r['dfile'] or '')[-65:]}",
                        "cnt": int(r["cnt"]),
                        "sample_did": r["sample_did"],
                    }
                )
        if {"did", "dhost", "dkind", "duri"}.issubset(cols):
            rows = conn.execute(
                """
                SELECT dhost, dsrcip, dmethod, duri, dstatus, COUNT(*) AS cnt, MIN(did) AS sample_did
                FROM logs
                WHERE dkind = 'web'
                  AND (
                    CAST(COALESCE(dstatus, '200') AS INTEGER) >= 400
                    OR LOWER(duri) LIKE '%.php%' OR LOWER(duri) LIKE '%.jsp%'
                    OR LOWER(duri) LIKE '%.asp%' OR LOWER(duri) LIKE '%upload%'
                    OR LOWER(duri) LIKE '%shell%' OR LOWER(duri) LIKE '%cmd%'
                    OR LOWER(duri) LIKE '%..%' OR LOWER(duri) LIKE '%eval%'
                  )
                GROUP BY dhost, dsrcip, dmethod, duri, dstatus
                ORDER BY cnt ASC
                LIMIT 20
                """
            ).fetchall()
            for r in rows[:4]:
                pweb.append(
                    {
                        "type": "web",
                        "host": r["dhost"],
                        "detail": f"{r['dsrcip']} {r['dmethod']} {str(r['duri'] or '')[:55]} ({r['dstatus']})",
                        "cnt": int(r["cnt"]),
                        "sample_did": r["sample_did"],
                    }
                )
        dossier["persistence_and_web"] = pweb
    finally:
        conn.close()

    return dossier


def _deobfuscate_command(text: str) -> dict[str, Any]:
    """Recursive caret-strip, URL-decode, UTF-16LE/UTF-8 Base64 decode & IOC extraction."""
    raw = (text or "").strip()
    steps: list[dict[str, str]] = []
    cur = raw

    # Caret obfuscation (cmd.exe p^o^w^e^r^s^h^e^l^l)
    if cur.count("^") >= 3:
        no_caret = cur.replace("^", "")
        steps.append({"stage": "caret_strip", "decoded": no_caret[:400]})
        cur = no_caret

    # URL decode
    if "%" in cur:
        unq = urllib.parse.unquote(cur)
        if unq != cur:
            steps.append({"stage": "url_decode", "decoded": unq[:400]})
            cur = unq

    # Base64 candidates (including PowerShell -EncodedCommand UTF-16LE)
    for b64_match in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", cur)[:3]:
        padded = b64_match + "=" * (-len(b64_match) % 4)
        try:
            raw_bytes = base64.b64decode(padded, validate=False)
        except Exception:
            continue
        decoded_str = ""
        # Check UTF-16LE first (lots of null bytes in odd positions)
        if len(raw_bytes) >= 8 and raw_bytes[1::2].count(0) > len(raw_bytes) * 0.35:
            try:
                decoded_str = raw_bytes.decode("utf-16-le", errors="ignore").strip("\x00 ")
            except Exception:
                pass
        if not decoded_str:
            try:
                cand = raw_bytes.decode("utf-8", errors="ignore").strip()
                printable = sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in cand)
                if len(cand) >= 6 and printable / max(1, len(cand)) > 0.75:
                    decoded_str = cand
            except Exception:
                pass
        if decoded_str:
            steps.append({"stage": "base64_decode", "decoded": decoded_str[:500]})
            cur = decoded_str

    all_text = raw + "\n" + "\n".join(s["decoded"] for s in steps)
    iocs = {
        "urls": sorted(set(re.findall(r"https?://[^\s'\"<>]+", all_text)))[:10],
        "ips": sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", all_text)))[:10],
        "paths": sorted(set(re.findall(r"(?:[A-Za-z]:\\[^\s'\"]{3,}|/(?:tmp|var|etc|opt|usr|home|dev/shm)/[^\s'\"]{2,})", all_text)))[:10],
    }
    return {"steps": steps, "iocs": iocs}


def decode_security_semantics(
    db_path: Path | None,
    log_store: ScenarioLogStore | None,
    *,
    physical_ids: list[str] | None = None,
    raw_text: str | None = None,
) -> dict[str, Any]:
    """Decode LSASS GrantedAccess masks, Kerberos 4769 RC4, 4624 LogonTypes, & obfuscated cmds."""
    sem_kb = _load_kb_json("security_semantics.json")
    lsass_masks: dict[str, Any] = sem_kb.get("lsass_access_masks", {})
    krb_encs: dict[str, Any] = sem_kb.get("kerberos_encryption_types", {})
    logon_types: dict[str, str] = sem_kb.get("windows_logon_types", {})
    ad_guids: dict[str, Any] = sem_kb.get("ad_object_guids", {})
    sec_eids: dict[str, Any] = sem_kb.get("windows_security_event_ids", {})
    zeek_states: dict[str, str] = sem_kb.get("zeek_conn_states", {})
    krb_statuses: dict[str, str] = sem_kb.get("kerberos_status_codes", {})

    decoded_items: list[dict[str, Any]] = []
    if raw_text:
        decoded_items.append({"type": "raw_text", **_deobfuscate_command(raw_text)})

    pids = [str(p).strip() for p in (physical_ids or []) if str(p).strip()][:15]
    if pids and db_path is not None and db_path.is_file():
        conn, cols = _open_sqlite_ro(db_path)
        if conn is not None:
            try:
                placeholders = ",".join("?" for _ in pids)
                rows = conn.execute(f"SELECT * FROM logs WHERE did IN ({placeholders})", pids).fetchall()
                for r in rows:
                    rd = {k: v for k, v in dict(r).items() if v is not None and v != ""}
                    did = str(rd.get("did") or "")
                    findings: list[dict[str, Any]] = []

                    # 1. LSASS Sysmon EID 10 / GrantedAccess
                    gacc = str(rd.get("dgrantedaccess") or "").lower()
                    target = str(rd.get("dfile") or "").lower()
                    if gacc and "lsass.exe" in target:
                        info = lsass_masks.get(gacc)
                        findings.append(
                            {
                                "signal": "lsass_access",
                                "granted_access": gacc,
                                "risk": info["risk"] if info else "medium",
                                "ta": info["ta"] if info else "TA0006",
                                "meaning": info["meaning"] if info else f"LSASS process open with mask {gacc}",
                            }
                        )

                    # 2. Kerberos 4769 encryption type
                    tenc = str(rd.get("dticketenc") or "").lower()
                    if tenc:
                        kinfo = krb_encs.get(tenc)
                        if kinfo:
                            findings.append(
                                {
                                    "signal": "kerberos_encryption",
                                    "enc_type": tenc,
                                    **kinfo,
                                }
                            )

                    # 3. Windows 4624/4625 LogonType & Security EventID
                    lt = str(rd.get("dlogontype") or "")
                    if lt in logon_types:
                        findings.append({"signal": "logon_type", "logon_type": lt, "meaning": logon_types[lt]})
                    deid = str(rd.get("deid") or "")
                    if str(rd.get("dsource") or "") == "security" and deid in sec_eids:
                        findings.append({"signal": "security_event_id", "event_id": deid, **sec_eids[deid]})

                    # 3b. Zeek conn_state & Kerberos status
                    dstat = str(rd.get("dstatus") or "")
                    if str(rd.get("dsource") or "") == "zeek_conn" and dstat.upper() in zeek_states:
                        st_u = dstat.upper()
                        findings.append({"signal": "zeek_conn_state", "state": st_u, "meaning": zeek_states[st_u]})
                    elif dstat.lower() in krb_statuses:
                        findings.append({"signal": "kerberos_status", "status": dstat.lower(), "meaning": krb_statuses[dstat.lower()]})

                    # 4. CommandLine deobfuscation (prefer original-case raw record for Base64!) & AD 4662 GUIDs
                    raw_str_orig = ""
                    if log_store is not None and did in log_store.id_to_loc:
                        rec_orig = log_store.get_record(did) or {}
                        ro = rec_orig.get("record") if rec_orig.get("record") is not None else rec_orig.get("content", "")
                        raw_str_orig = (json.dumps(ro, ensure_ascii=False, default=str) if isinstance(ro, (dict, list)) else str(ro))[:3000]
                    cmd = str(rd.get("dcmd") or "")
                    cmd_for_deob = raw_str_orig if (raw_str_orig and re.search(r"-(?:e|en|enc|encodedcommand)\s+", raw_str_orig, re.I)) else cmd
                    if cmd_for_deob:
                        deob = _deobfuscate_command(cmd_for_deob)
                        if deob["steps"] or any(deob["iocs"].values()):
                            findings.append({"signal": "command_deobfuscation", **deob})

                    guid_hay = (cmd + " " + raw_str_orig).lower()
                    for g_id, g_info in ad_guids.items():
                        if g_id in guid_hay:
                            findings.append({"signal": "ad_object_guid", "guid": g_id, **g_info})

                    # 4b. Benign baseline hint
                    from submission_agent.judgment_helpers import match_benign_baseline
                    b_matches = match_benign_baseline(rd)
                    if b_matches:
                        findings.append({"signal": "benign_baseline_hint", "matches": b_matches})

                    # 5. If raw XML/JSON contains GrantedAccess or TicketEncryptionType not indexed
                    if not findings and log_store is not None and did in log_store.id_to_loc:
                        rec = log_store.get_record(did) or {}
                        raw_obj = rec.get("record") if rec.get("record") is not None else rec.get("content", "")
                        raw_str = (json.dumps(raw_obj, ensure_ascii=False, default=str) if isinstance(raw_obj, (dict, list)) else str(raw_obj))[:2500]
                        m_ga = re.search(r"GrantedAccess['\"]?>\s*(0x[0-9a-fA-F]+)", raw_str)
                        if m_ga and "lsass.exe" in raw_str.lower():
                            ga = m_ga.group(1).lower()
                            info = lsass_masks.get(ga, {"risk": "medium", "ta": "TA0006", "meaning": f"LSASS mask {ga}"})
                            findings.append({"signal": "lsass_access", "granted_access": ga, **info})
                        m_kt = re.search(r"TicketEncryptionType['\"]?>\s*(0x[0-9a-fA-F]+)", raw_str)
                        if m_kt:
                            kt = m_kt.group(1).lower()
                            if kt in krb_encs:
                                findings.append({"signal": "kerberos_encryption", "enc_type": kt, **krb_encs[kt]})

                    decoded_items.append(
                        {
                            "did": did,
                            "host": rd.get("dhost", ""),
                            "source": rd.get("dsource", ""),
                            "kind": rd.get("dkind", ""),
                            "findings": findings,
                        }
                    )
            finally:
                conn.close()

    return {"decoded_count": len(decoded_items), "items": decoded_items}


# ============================================================================
# SUITE 3: Lightweight Heterogeneous Provenance Graph Engine
# ============================================================================


class ProvenanceGraph:
    """Pure-Python heterogeneous provenance graph built from `unified.db`.

    Connects Process, File, Network (5-tuple / uid / fuid), and UserSession nodes
    through edges labeled with `(did, dms, dsource, dkind)`.
    """

    def __init__(self, db_path: Path | None) -> None:
        self.db_path = db_path
        self.adj: dict[str, list[tuple[str, str, int, str, str]]] = defaultdict(list)
        # did -> (node_u, node_v, dms, dhost, dsource, dkind, summary)
        self.did_edges: dict[str, tuple[str, str, int, str, str, str, str]] = {}
        self.did_nodes: dict[str, set[str]] = defaultdict(set)
        self.built = False
        if db_path is not None and db_path.is_file():
            self._build()

    @staticmethod
    def _norm_file(path: str) -> str:
        return path.strip().lower().replace("/", "\\")

    def _add_edge(self, u: str, v: str, did: str, dms: int, dsource: str, dkind: str, dhost: str, summary: str) -> None:
        if not u or not v or u == v:
            return
        self.adj[u].append((v, did, dms, dsource, dkind))
        self.adj[v].append((u, did, dms, dsource, dkind))
        self.did_nodes[did].add(u)
        self.did_nodes[did].add(v)
        if did not in self.did_edges:
            self.did_edges[did] = (u, v, dms, dhost, dsource, dkind, summary)

    def _build(self) -> None:
        conn, cols = _open_sqlite_ro(self.db_path)
        if conn is None or not cols:
            return
        want = [
            c
            for c in (
                "did", "dhost", "dms", "dsource", "dkind", "dkey", "dproc",
                "dparentproc", "dimg", "dfile", "duser", "dlogon", "dsession",
                "dsrcip", "ddstip", "ddport", "duid", "dfuid", "dconnuids", "dquery", "dcmd",
            )
            if c in cols
        ]
        try:
            # Cap scan at 250k high-signal structural rows for fast O(1)s build even on huge scenarios
            cur = conn.execute(
                f"""
                SELECT {", ".join(want)} FROM logs
                WHERE dkind IN ('start', 'stop', 'load', 'write', 'delete', 'regset', 'inject', 'open',
                                'connect', 'conn', 'login', 'explicit_login', 'sudo', 'bash',
                                'web', 'http', 'ssl', 'x509', 'file_transfer', 'pe', 'dns', 'smtp',
                                'service_install', 'sched_task', 'kerberos_tgs')
                LIMIT 250000
                """
            )
            for r in cur:
                rd = dict(r)
                did = str(rd.get("did") or "")
                if not did:
                    continue
                host = str(rd.get("dhost") or "").lower()
                dms = int(rd.get("dms") or 0)
                src = str(rd.get("dsource") or "")
                kind = str(rd.get("dkind") or "")
                proc = str(rd.get("dproc") or "")
                dkey_raw = str(rd.get("dkey") or "")
                pproc = str(rd.get("dparentproc") or "")
                img = str(rd.get("dimg") or "")
                fpath = str(rd.get("dfile") or "")
                user = str(rd.get("duser") or "").lower()
                logon = str(rd.get("dlogon") or "")
                sip = str(rd.get("dsrcip") or "")
                dip = str(rd.get("ddstip") or "")
                dport = str(rd.get("ddport") or "")
                uid = str(rd.get("duid") or "")
                fuid = str(rd.get("dfuid") or "")
                query = str(rd.get("dquery") or "").lower()
                cmd = str(rd.get("dcmd") or "")

                def _canon_proc(raw_val: str) -> str:
                    if not raw_val:
                        return ""
                    prefix = f"{src}:{host}:"
                    return raw_val[len(prefix):] if raw_val.startswith(prefix) else raw_val

                proc_tok = proc or _canon_proc(dkey_raw)
                pproc_tok = _canon_proc(pproc)
                summary = f"{host}:{src}/{kind} {img or fpath or query or dip} {cmd[:60]}".strip()[:140]
                proc_node = f"proc:{host}:{src}:{proc_tok}" if proc_tok else (f"img:{host}:{self._norm_file(img)}" if img else "")
                parent_node = f"proc:{host}:{src}:{pproc_tok}" if pproc_tok else ""

                # 1. Parent -> Child process creation
                if parent_node and proc_node:
                    self._add_edge(parent_node, proc_node, did, dms, src, kind, host, summary)
                # 2. Process -> Image binary (bridges Sysmon/Security/ECAR by image path on same host)
                if proc_node and img and proc:
                    img_node = f"img:{host}:{self._norm_file(img)}"
                    self._add_edge(proc_node, img_node, did, dms, src, kind, host, summary)
                # 3. Process -> File / Module / Registry / Target
                if proc_node and fpath:
                    f_node = f"file:{host}:{self._norm_file(fpath)}"
                    self._add_edge(proc_node, f_node, did, dms, src, kind, host, summary)
                # 4. Process -> Network flow (include sip when present so unrelated hosts never merge)
                if proc_node and dip and dport:
                    net_node = f"flow:{sip}:{dip}:{dport}" if sip else f"net:{dip}:{dport}"
                    self._add_edge(proc_node, net_node, did, dms, src, kind, host, summary)
                # 5. Zeek UID / FUID / Flow bridges
                if uid and dip and dport:
                    flow_node = f"flow:{sip}:{dip}:{dport}" if sip else f"net:{dip}:{dport}"
                    self._add_edge(f"uid:{uid}", flow_node, did, dms, src, kind, host, summary)
                if uid and sip:
                    self._add_edge(f"uid:{uid}", f"ip:{sip}", did, dms, src, kind, host, summary)
                if fuid and uid:
                    self._add_edge(f"fuid:{fuid}", f"uid:{uid}", did, dms, src, kind, host, summary)
                if rd.get("dconnuids") and fuid:
                    for cuid in str(rd["dconnuids"]).strip("|").split("|"):
                        if cuid:
                            self._add_edge(f"fuid:{fuid}", f"uid:{cuid}", did, dms, src, kind, host, summary)
                if uid and query:
                    self._add_edge(f"uid:{uid}", f"dom:{query[:100]}", did, dms, src, kind, host, summary)
                # 6. Process / Login -> UserSession & lateral IP bridge
                if logon and proc_node:
                    self._add_edge(proc_node, f"logon:{host}:{logon}", did, dms, src, kind, host, summary)
                if kind in ("login", "explicit_login") and user:
                    u_node = f"user:{user}"
                    h_node = f"host:{host}" if host else ""
                    if h_node:
                        self._add_edge(u_node, h_node, did, dms, src, kind, host, summary)
                    if sip:
                        self._add_edge(f"ip:{sip}", u_node, did, dms, src, kind, host, summary)
                    if logon and host:
                        self._add_edge(u_node, f"logon:{host}:{logon}", did, dms, src, kind, host, summary)
                # 7. Host-IP bridge for web/bash/sudo
                if kind in ("bash", "sudo") and user and host:
                    self._add_edge(f"user:{user}", f"host:{host}", did, dms, src, kind, host, summary)
                if kind == "web" and sip and host:
                    self._add_edge(f"ip:{sip}", f"host:{host}", did, dms, src, kind, host, summary)
        finally:
            conn.close()
        self.built = True

    def extract_subgraph(
        self,
        seed_dids: list[str],
        *,
        max_hops: int = 2,
        window_ms: int = 600_000,
        max_edges: int = 60,
    ) -> dict[str, Any]:
        """BFS causal expansion from seed physical IDs within `window_ms`."""
        max_hops = max(1, min(3, int(max_hops)))
        seed_set = [s for s in seed_dids if s in self.did_nodes]
        if not seed_set:
            return {"seed_count": len(seed_dids), "found_seeds": 0, "edges": [], "related_dids": []}

        seed_times = [self.did_edges[s][2] for s in seed_set if s in self.did_edges and self.did_edges[s][2] > 0]
        t_min = min(seed_times) - window_ms if seed_times else 0
        t_max = max(seed_times) + window_ms if seed_times else 10**18

        visited_nodes: set[str] = set()
        q: deque[tuple[str, int]] = deque()
        for s in seed_set:
            for n in self.did_nodes[s]:
                if n not in visited_nodes:
                    visited_nodes.add(n)
                    q.append((n, 0))

        collected_dids: dict[str, dict[str, Any]] = {}
        for s in seed_set:
            u, v, dms, host, src, kind, summ = self.did_edges[s]
            collected_dids[s] = {"did": s, "hop": 0, "host": host, "dms": dms, "source": src, "kind": kind, "summary": summ}

        # Avoid exploding through ultra-high-degree hub nodes (e.g. generic svchost / SYSTEM)
        # AND avoid jumping across broad `user:` nodes that pull unrelated routine SSH/admin sessions!
        MAX_HUB_DEGREE = 120

        while q and len(collected_dids) < max_edges:
            node, hop = q.popleft()
            if hop >= max_hops:
                continue
            neighbors = self.adj.get(node, [])
            if node.startswith("user:") and (hop > 0 or len(neighbors) > 12):
                continue
            if node.startswith("host:") and hop > 0:
                continue
            if len(neighbors) > MAX_HUB_DEGREE and hop > 0:
                continue
            for nxt, did, dms, src, kind in neighbors:
                if dms > 0 and not (t_min <= dms <= t_max):
                    continue
                if did not in collected_dids:
                    u, v, _dms, host, _s, _k, summ = self.did_edges[did]
                    collected_dids[did] = {
                        "did": did,
                        "hop": hop + 1,
                        "host": host,
                        "dms": dms,
                        "source": src,
                        "kind": kind,
                        "summary": summ,
                    }
                    if len(collected_dids) >= max_edges:
                        break
                if nxt not in visited_nodes:
                    visited_nodes.add(nxt)
                    q.append((nxt, hop + 1))

        ordered = sorted(collected_dids.values(), key=lambda x: (x["hop"], x["dms"], x["did"]))
        return {
            "seed_count": len(seed_dids),
            "found_seeds": len(seed_set),
            "edge_count": len(ordered),
            "related_dids": [x["did"] for x in ordered],
            "edges": ordered,
        }

    def shortest_path(self, did_a: str, did_b: str, *, max_hops: int = 4) -> dict[str, Any]:
        """Find shortest causal entity path between two physical record IDs."""
        if did_a not in self.did_nodes or did_b not in self.did_nodes:
            return {"connected": False, "reason": "One or both IDs have no graph entities", "path": []}
        if did_a == did_b:
            return {"connected": True, "hops": 0, "path": [{"did": did_a}]}

        targets = self.did_nodes[did_b]
        q: deque[tuple[str, list[tuple[str, str]]]] = deque()
        visited: set[str] = set()
        for start_n in self.did_nodes[did_a]:
            visited.add(start_n)
            q.append((start_n, []))

        MAX_HUB_DEGREE = 200
        while q:
            node, path = q.popleft()
            if node in targets:
                steps = [
                    {
                        "did": e_did,
                        "via_node": via_n,
                        "summary": self.did_edges[e_did][6] if e_did in self.did_edges else "",
                    }
                    for via_n, e_did in path
                ]
                return {"connected": True, "hops": len(steps), "path": steps}
            if len(path) >= max_hops:
                continue
            neighbors = self.adj.get(node, [])
            if len(neighbors) > MAX_HUB_DEGREE:
                continue
            for nxt, e_did, _dms, _src, _kind in neighbors:
                if nxt not in visited:
                    visited.add(nxt)
                    q.append((nxt, path + [(nxt, e_did)]))
        return {"connected": False, "hops": -1, "path": []}

    def audit_isolation(self, candidate_dids: list[str], *, max_bridge_hops: int = 2) -> dict[str, Any]:
        """Group candidate IDs into connected components (within <=2 graph hops).

        Identifies main attack subgraph(s) vs. isolated singleton candidates so
        Agent / Critic can inspect isolated items for FP pruning without blindly
        deleting standalone high-confidence alerts.
        """
        unique_dids = list(dict.fromkeys(d for d in candidate_dids if d))
        if not unique_dids:
            return {"total": 0, "components": [], "isolated_dids": [], "isolated_ratio": 0.0}

        # Build induced proximity adjacency among candidate_dids via <= max_bridge_hops
        parent = {d: d for d in unique_dids}

        def find(x: str) -> str:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(a: str, b: str) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        # Map each graph node to candidate dids touching it (0-hop / 1-hop)
        node_to_cands: dict[str, list[str]] = defaultdict(list)
        for d in unique_dids:
            for n in self.did_nodes.get(d, ()):
                node_to_cands[n].append(d)
                # Also 1-hop neighbor nodes (skip mega hubs)
                nbrs = self.adj.get(n, [])
                if len(nbrs) <= 120:
                    for nxt, _ed, _dms, _s, _k in nbrs:
                        node_to_cands[nxt].append(d)

        for cands in node_to_cands.values():
            if len(cands) > 1:
                first = cands[0]
                for other in cands[1:]:
                    union(first, other)

        comp_map: dict[str, list[str]] = defaultdict(list)
        for d in unique_dids:
            comp_map[find(d)].append(d)

        comps_sorted = sorted(comp_map.values(), key=len, reverse=True)
        components = [
            {
                "component_id": idx + 1,
                "size": len(members),
                "dids": members,
                "hosts": sorted({self.did_edges[d][3] for d in members if d in self.did_edges and self.did_edges[d][3]}),
                "sources": sorted({self.did_edges[d][4] for d in members if d in self.did_edges and self.did_edges[d][4]}),
            }
            for idx, members in enumerate(comps_sorted)
        ]
        isolated = [c["dids"][0] for c in components if c["size"] == 1] if len(unique_dids) > 1 else []
        return {
            "total": len(unique_dids),
            "component_count": len(components),
            "components": components,
            "isolated_dids": isolated,
            "isolated_ratio": round(len(isolated) / max(1, len(unique_dids)), 3),
        }


# ============================================================================
# Unified Compact-on-Insert ToolExecutor + Fixed Tool Definitions (Cache-Safe)
# ============================================================================


def get_fixed_tool_schemas() -> list[dict[str, Any]]:
    """Return the streamlined FIXED 9-tool OpenAI schema list (Graph & Corroboration FIRST for 100% Prefix Cache)."""
    return [
        {
            "type": "function",
            "function": {
                "name": "extract_attack_subgraph",
                "description": "PRIMARY TOOL: Expand heterogeneous provenance graph (process/file/reg/net/session) 1-2 hops from seed E00x/pr-ids to chain attack steps.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "seed_ids": {"type": "array", "items": {"type": "string"}},
                        "max_hops": {"type": "integer", "default": 2},
                        "window_ms": {"type": "integer", "default": 600000},
                    },
                    "required": ["seed_ids"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "expand_exact_corroboration",
                "description": "HIGH-ROI CORROBORATION: For verified malicious E00x IDs, pull exact cross-source twins (same process key or same host+image/file within +-3s across ECAR/Sysmon/Security, or exact 5-tuple/UID/FUID in Zeek within +-5s) to maximize ID_F1 & StepRecall.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "ids": {"type": "array", "items": {"type": "string"}, "description": "Verified malicious E00x IDs (<=20)."},
                    },
                    "required": ["ids"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "get_records_by_ids",
                "description": "Inspect structured log fields & decoded commands for up to 20 evidence refs (E001) or physical IDs (pr-...) in ONE call.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "ids": {"type": "array", "items": {"type": "string"}, "description": "List of E00x or pr-... IDs (<=20)."},
                    },
                    "required": ["ids"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "sweep_hypothesis_rules",
                "description": "Ephemeral scenario-local rule sweeper with built-in anti-FP baseline checks. Test 1-5 hypotheses in one call; broad/fleet-wide rules are auto-flagged and high-SNR hits are registered as E00x.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "rules": {
                            "type": "array",
                            "description": "Up to 5 hypothesis rules: {name, dsource?, dkind?, host?, contains_any?: [str], exclude_contains?: [str], max_samples?: int}",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string"},
                                    "dsource": {"type": "string"},
                                    "dkind": {"type": "string"},
                                    "host": {"type": "string"},
                                    "contains_any": {"type": "array", "items": {"type": "string"}},
                                    "exclude_contains": {"type": "array", "items": {"type": "string"}},
                                    "max_samples": {"type": "integer", "default": 5},
                                },
                                "required": ["name"],
                            },
                        }
                    },
                    "required": ["rules"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "decode_security_semantics",
                "description": "Decode LSASS GrantedAccess hex masks, Kerberos 4769 RC4, 4624 LogonType, and Cmd/PowerShell Base64/caret obfuscation.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "ids": {"type": "array", "items": {"type": "string"}, "description": "E00x or pr-... IDs to decode (<=12)."},
                        "raw_text": {"type": "string", "description": "Optional obfuscated command or Base64 string."},
                    },
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "shortest_path_between_iocs",
                "description": "Find shortest causal provenance path linking two E00x/pr-id events to fill missing attack chain steps.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "id_a": {"type": "string"},
                        "id_b": {"type": "string"},
                        "max_hops": {"type": "integer", "default": 4},
                    },
                    "required": ["id_a", "id_b"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "audit_graph_isolation",
                "description": "Check provenance graph connectivity of candidate/confirmed E00x IDs to flag isolated potential false positives.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "ids": {"type": "array", "items": {"type": "string"}, "description": "Optional E00x list; defaults to current confirmed evidence."},
                    },
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "query_unified_sql",
                "description": "Run read-only SELECT/WITH SQL on unified.db `logs` table (prefer GROUP BY aggregations over raw pagination). Full result persists under result_ref.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "sql": {"type": "string", "description": "Read-only SELECT/WITH query over `logs`."},
                        "page": {"type": "integer", "default": 1},
                        "page_size": {"type": "integer", "default": 20},
                    },
                    "required": ["sql"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "read_tool_result",
                "description": "Read next page or regex-filtered rows of a persisted tool output by its result_ref (e.g. R003).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "result_ref": {"type": "string", "description": "Reference ID like R001."},
                        "page": {"type": "integer", "default": 1},
                        "page_size": {"type": "integer", "default": 15},
                        "filter_regex": {"type": "string", "description": "Optional case-insensitive regex filter."},
                    },
                    "required": ["result_ref"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "update_prediction_patch",
                "description": "Incrementally update confirmed evidence, retractions, attack steps, and ATT&CK TA top-3 claims using short E00x refs. Set finish=true when complete.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "ops": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "op": {"type": "string", "enum": ["confirm_ev", "retract_ev", "set_ta", "remove_ta", "add_step"]},
                                    "ev_ids": {"type": "array", "items": {"type": "string"}},
                                    "top_ev_ids": {"type": "array", "items": {"type": "string"}},
                                    "ta": {"type": "string"},
                                    "step": {"type": "string"},
                                    "title": {"type": "string"},
                                    "reason": {"type": "string"},
                                },
                                "required": ["op"],
                            },
                        },
                        "finish": {"type": "boolean", "default": False, "description": "Set true when investigation is complete; Python will finalize & submit."},
                    },
                    "required": ["ops"],
                },
            },
        },
    ]


def _get_pivoting_tool_schemas() -> list[dict[str, Any]]:
    """Deterministic pivoting tool schemas for Chain Investigator."""
    return [
        {
            "type": "function",
            "function": {
                "name": "trace_process_tree",
                "description": "Trace parent/child process ancestry and associated file/network events for a process E00x or pr-... ID.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "physical_id": {"type": "string", "description": "E00x or pr-... physical_record_id of a process event."},
                    },
                    "required": ["physical_id"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "correlate_host_zeek",
                "description": "Correlate a host network/connect E00x or pr-... event with matching Zeek conn/ssl/x509/files/http/dns records.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "physical_id": {"type": "string", "description": "E00x or pr-... physical_record_id of a host network/connect event."},
                    },
                    "required": ["physical_id"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "trace_lateral_movement",
                "description": "Trace lateral movement logons, service installs, and remote execution across hosts for a user, IP, or host entity.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "entity": {"type": "string", "description": "Username, source/dest IP, or hostname to trace across hosts."},
                    },
                    "required": ["entity"],
                },
            },
        },
    ]


def get_adjudicator_tool_schemas() -> list[dict[str, Any]]:
    """Full 10-tool suite for Stage 3 Flagship Precision Auditor (non-TA mutations only)."""
    tools: list[dict[str, Any]] = []
    for t in get_fixed_tool_schemas():
        if t["function"]["name"] == "update_prediction_patch":
            cloned = json.loads(json.dumps(t))
            cloned["function"]["description"] = (
                "Update confirmed evidence, retractions, and attack steps using short E00x refs "
                "(confirm_ev / retract_ev / add_step ONLY; TA claims are handled by Tactic Mapper). Set finish=true when complete."
            )
            cloned["function"]["parameters"]["properties"]["ops"]["items"]["properties"]["op"]["enum"] = [
                "confirm_ev",
                "retract_ev",
                "add_step",
            ]
            tools.append(cloned)
        else:
            tools.append(t)
    return tools


def get_triage_scout_tool_schemas(*, investigation_tasks: bool = False) -> list[dict[str, Any]]:
    """Focused 6-tool suite for Stage 1 Triage Scout."""
    keep = {
        "get_records_by_ids",
        "sweep_hypothesis_rules",
        "query_unified_sql",
        "extract_attack_subgraph",
        "decode_security_semantics",
    }
    tools = [t for t in get_fixed_tool_schemas() if t["function"]["name"] in keep]
    tools.append(
        {
            "type": "function",
            "function": {
                "name": "submit_triage_brief",
                "description": "Lock verified anchor E00x IDs, suspected hosts, and attack hypothesis to hand off to Chain Investigator (or set tier1_clean_only=true if Tier-1 baseline is already complete).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "anchor_ev_ids": {"type": "array", "items": {"type": "string"}, "description": "Top verified malicious E00x anchor IDs (1-12)."},
                        "suspected_hosts": {"type": "array", "items": {"type": "string"}},
                        "attack_hypothesis": {"type": "string", "description": "Detailed attack chain hypothesis."},
                        "tier1_clean_only": {"type": "boolean", "default": False, "description": "True ONLY if pre_confirmed_count > 0 and no unlinked compromise exists."},
                        "background_noise_notes": {"type": "string"},
                    },
                    "required": ["anchor_ev_ids", "attack_hypothesis"],
                },
            },
        }
    )
    if investigation_tasks:
        from submission_agent.skills import INVESTIGATION_SKILLS

        properties = tools[-1]["function"]["parameters"]["properties"]
        properties["investigation_tasks"] = {
            "type": "array",
            "maxItems": 2,
            "items": {
                "type": "object",
                "properties": {
                    "skill": {"type": "string", "enum": list(INVESTIGATION_SKILLS)},
                    "anchor_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 3},
                    "question": {"type": "string"},
                    "support": {"type": "string"},
                    "weaken": {"type": "string"},
                },
                "required": ["skill", "anchor_ids", "question", "support", "weaken"],
            },
        }
    return tools


def get_chain_investigator_tool_schemas() -> list[dict[str, Any]]:
    """Full 13-tool suite for Stage 2 Chain Investigator (10 fixed + 3 deterministic pivoting tools)."""
    return list(get_fixed_tool_schemas()) + _get_pivoting_tool_schemas()


def get_tactic_mapper_tool_schemas() -> list[dict[str, Any]]:
    """Focused 6-tool suite for Stage 4 ATT&CK Tactic Mapper (strictly TA-scoped mutations)."""
    keep = {"get_records_by_ids", "decode_security_semantics", "query_unified_sql", "read_tool_result"}
    base = [t for t in get_fixed_tool_schemas() if t["function"]["name"] in keep]
    base.append(
        {
            "type": "function",
            "function": {
                "name": "lookup_tactic_guidance",
                "description": "Look up ATT&CK TAxxxx definitions and disambiguation rules.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Tactic ID (e.g. TA0005) or behavior keyword."},
                    },
                    "required": ["query"],
                },
            },
        }
    )
    base.append(
        {
            "type": "function",
            "function": {
                "name": "update_prediction_patch",
                "description": "Set or remove ATT&CK TAxxxx top-3 E00x mappings ONLY (set_ta / remove_ta). Set finish=true when done.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "ops": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "op": {"type": "string", "enum": ["set_ta", "remove_ta"]},
                                    "ta": {"type": "string"},
                                    "top_ev_ids": {"type": "array", "items": {"type": "string"}},
                                    "ev_ids": {
                                        "type": "array",
                                        "items": {"type": "string"},
                                        "description": "For remove_ta on a protected claim, cite confirmed E00x records that contradict it.",
                                    },
                                    "reason": {"type": "string"},
                                },
                                "required": ["op", "ta"],
                            },
                        },
                        "finish": {"type": "boolean", "default": False},
                    },
                    "required": ["ops"],
                },
            },
        }
    )
    return base


class LocalToolExecutor:
    """Executes all read-only & control tools with caching, persistence, and <=2KB capping."""

    def __init__(
        self,
        *,
        db_path: Path | None,
        log_store: ScenarioLogStore,
        evidence_store: EvidenceStore,
        provenance_graph: ProvenanceGraph,
        available_columns: list[str],
    ) -> None:
        self.db_path = db_path
        self.log_store = log_store
        self.evidence_store = evidence_store
        self.graph = provenance_graph
        self.available_columns = sorted(available_columns)

    def _cap_json_with_meta(self, obj: dict[str, Any], max_chars: int = MAX_TOOL_RETURN_CHARS) -> tuple[str, bool]:
        raw = json.dumps(obj, ensure_ascii=False, default=str)
        if len(raw) <= max_chars:
            return raw, False
        # Progressively shrink any list fields inside obj
        shrunk = dict(obj)
        for k in list(shrunk.keys()):
            if isinstance(shrunk[k], list) and len(shrunk[k]) > 5:
                shrunk[k] = shrunk[k][:5]
                shrunk["truncated_in_preview"] = True
        raw2 = json.dumps(shrunk, ensure_ascii=False, default=str)
        if len(raw2) <= max_chars:
            return raw2, True
        return raw2[: max_chars - 40] + '...","note":"truncated; use read_tool_result"}', True

    def _cap_json(self, obj: dict[str, Any], max_chars: int = MAX_TOOL_RETURN_CHARS) -> str:
        rendered, _ = self._cap_json_with_meta(obj, max_chars=max_chars)
        return rendered

    def _resolve_ids(self, refs: list[str]) -> list[str]:
        out: list[str] = []
        for r in refs:
            did = self.evidence_store.resolve_ref_to_did(r)
            if did and did not in out:
                out.append(did)
        return out

    def _register_and_tag(self, did: str, *, host: str = "", ts_ms: int | None = None, source: str = "", kind: str = "", summary: str = "", tags: list[str] | None = None, provenance_ref: str = "") -> str:
        if did and did in self.log_store.id_to_loc:
            return self.evidence_store.register_evidence(
                did,
                host=host,
                ts_ms=ts_ms,
                source=source,
                kind=kind,
                summary=summary,
                semantic_tags=tags,
                provenance_ref=provenance_ref,
            )
        return did

    def execute(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        epoch: int = 1,
        op_id: str | None = None,
        actor: str = "core_hunter",
        skill_loader: Any = None,
    ) -> tuple[str, dict[str, Any]]:
        """Execute one tool call; returns `(compact_json_str, control_effects)`."""
        effects: dict[str, Any] = {}
        args = args if isinstance(args, dict) else {}

        # ---- Control tools (never cached by query_fingerprint) ----
        if tool_name == "switch_skill":
            target = str(args.get("target_skill") or "").strip()
            reason = str(args.get("reason") or "").strip()
            if skill_loader is not None:
                res = skill_loader(target, reason)
            else:
                res = {"active_skill": target, "note": "Skill switched."}
            effects["switched_skill"] = res.get("active_skill")
            return self._cap_json(res), effects

        if tool_name == "update_prediction_patch":
            ops = args.get("ops") or []
            if not isinstance(ops, list):
                ops = []
            patch_res = self.evidence_store.apply_patch_ops(
                op_id=op_id or make_query_fingerprint("patch", args, str(epoch)),
                actor=actor,
                ops=ops,
                valid_did_checker=lambda did: did in self.log_store.id_to_loc,
            )
            effects["patch_applied"] = patch_res
            if bool(args.get("finish")):
                effects["finish_requested"] = True
            rendered, was_trunc = self._cap_json_with_meta(patch_res)
            effects["out_chars"] = len(rendered)
            effects["truncated"] = was_trunc
            return rendered, effects

        if tool_name == "read_tool_result":
            res = self.evidence_store.read_tool_result(
                str(args.get("result_ref") or ""),
                page=int(args.get("page") or 1),
                page_size=int(args.get("page_size") or 15),
                filter_regex=args.get("filter_regex"),
            )
            effects["result_ref"] = str(args.get("result_ref") or "").upper()
            effects["total_rows"] = int(res.get("filtered_total") or 0) if isinstance(res, dict) else 0
            if isinstance(res, dict) and res.get("error"):
                effects["error"] = str(res["error"])[:180]
            rendered, was_trunc = self._cap_json_with_meta(res)
            effects["out_chars"] = len(rendered)
            effects["truncated"] = was_trunc
            return rendered, effects

        # ---- Read-only analytical tools: Query-Fingerprint Cache Lookup ----
        fp = make_query_fingerprint(tool_name, args, self.evidence_store.db_version)
        cached = self.evidence_store.lookup_cached_tool_run(fp)
        if cached is not None:
            effects["cache_hit"] = True
            effects["result_ref"] = cached["result_ref"]
            effects["total_rows"] = cached["total_rows"]
            if cached["shown_in_epoch"] == epoch:
                rendered, was_trunc = self._cap_json_with_meta(
                    {
                        "cached_hit": True,
                        "result_ref": cached["result_ref"],
                        "total_rows": cached["total_rows"],
                        "note": f"Identical query already executed and shown in this session ({cached['result_ref']}). Use read_tool_result(result_ref='{cached['result_ref']}', page=2) or refine filters.",
                    }
                )
                effects["out_chars"] = len(rendered)
                effects["truncated"] = was_trunc
                return rendered, effects
            self.evidence_store.mark_result_shown(cached["result_ref"], epoch)
            rendered, was_trunc = self._cap_json_with_meta({"cached_hit": True, "result_ref": cached["result_ref"], **cached["summary"]})
            effects["out_chars"] = len(rendered)
            effects["truncated"] = was_trunc
            return rendered, effects

        # ---- Dispatch execution ----
        full_payload: Any
        summary: dict[str, Any]
        total_rows = 0

        if tool_name == "query_unified_sql":
            full_payload, summary, total_rows = self._exec_sql(args)
        elif tool_name == "get_records_by_ids":
            full_payload, summary, total_rows = self._exec_get_records(args)
        elif tool_name == "run_peer_group_outliers":
            full_payload = run_peer_group_outliers(
                self.db_path,
                entity_type=str(args.get("entity_type") or "process"),
                host_filter=args.get("host_filter"),
                top_k=int(args.get("top_k") or 15),
            )
            outliers = full_payload.get("outliers", [])
            for item in outliers:
                if item.get("sample_did"):
                    item["ev_id"] = self._register_and_tag(
                        item["sample_did"],
                        host=str(item.get("sample_host") or ""),
                        summary=f"PeerGroup({full_payload.get('entity_type')}): {item['entity']} ({item['host_cnt']}/{item['total_hosts']} hosts)",
                        tags=["peer_group_outlier"],
                    )
            total_rows = len(outliers)
            summary = {
                "entity_type": full_payload.get("entity_type"),
                "total_hosts": full_payload.get("total_hosts"),
                "top_outliers": [
                    {
                        "ev_id": o.get("ev_id"),
                        "entity": o["entity"][:90],
                        "hosts": f"{o['host_cnt']}/{o['total_hosts']}",
                        "cnt": o["event_cnt"],
                        "host": o.get("sample_host"),
                    }
                    for o in outliers[:10]
                ],
                "total_rows": total_rows,
            }
        elif tool_name == "run_rita_zeek_hunting":
            full_payload = run_rita_zeek_hunting(
                self.db_path,
                mode=str(args.get("mode") or "all"),
                top_k=int(args.get("top_k") or 12),
            )
            hits = full_payload.get("hits", [])
            for h in hits:
                did = h.get("sample_did") or h.get("did")
                if did:
                    h["ev_id"] = self._register_and_tag(
                        str(did),
                        source="zeek",
                        kind=str(h.get("category") or ""),
                        summary=f"RITA({h.get('category')}): {h.get('dst_ip') or h.get('apex') or h.get('dquery')}",
                        tags=[f"rita_{h.get('category')}"],
                    )
            total_rows = len(hits)
            summary = {"mode": full_payload.get("mode"), "total_hits": total_rows, "hits": hits[:10]}
        elif tool_name == "scan_hijack_and_lolbas":
            full_payload = scan_hijack_and_lolbas(
                self.db_path,
                scope=str(args.get("scope") or "all"),
                log_store=self.log_store,
            )
            hits = full_payload.get("hits", [])
            for h in hits:
                h["ev_id"] = self._register_and_tag(
                    h["did"],
                    host=str(h.get("host") or ""),
                    ts_ms=h.get("ts_ms"),
                    source=str(h.get("source") or ""),
                    summary=f"{h['category']}: {h.get('dll') or h.get('rule_id')} {h.get('path') or h.get('cmd', '')[:80]}",
                    tags=[h["category"], h.get("technique", "")],
                )
            total_rows = len(hits)
            summary = {
                "scope": full_payload.get("scope"),
                "total_hits": total_rows,
                "hits": [
                    {
                        "ev_id": h["ev_id"],
                        "cat": h["category"],
                        "host": h.get("host"),
                        "tactics": h.get("tactics"),
                        "detail": (h.get("path") or h.get("cmd") or "")[:100],
                    }
                    for h in hits[:10]
                ],
            }
        elif tool_name == "decode_security_semantics":
            dids = self._resolve_ids(args.get("ids") or [])
            full_payload = decode_security_semantics(
                self.db_path,
                self.log_store,
                physical_ids=dids,
                raw_text=args.get("raw_text"),
            )
            items = full_payload.get("items", [])
            for it in items:
                if it.get("did"):
                    it["ev_id"] = self.evidence_store.resolve_did_to_ev_id(it["did"]) or self._register_and_tag(it["did"])
            total_rows = len(items)
            summary = {"decoded_count": total_rows, "items": items[:6]}
        elif tool_name == "extract_attack_subgraph":
            dids = self._resolve_ids(args.get("seed_ids") or [])
            full_payload = self.graph.extract_subgraph(
                dids,
                max_hops=int(args.get("max_hops") or 2),
                window_ms=int(args.get("window_ms") or 600_000),
            )
            edges = full_payload.get("edges", [])
            for e in edges:
                e["ev_id"] = self._register_and_tag(
                    e["did"],
                    host=str(e.get("host") or ""),
                    ts_ms=e.get("dms"),
                    source=str(e.get("source") or ""),
                    kind=str(e.get("kind") or ""),
                    summary=str(e.get("summary") or ""),
                    tags=["subgraph_connected"],
                )
            total_rows = len(edges)
            summary = {
                "found_seeds": full_payload.get("found_seeds"),
                "edge_count": total_rows,
                "edges": [
                    {"ev_id": e["ev_id"], "hop": e["hop"], "host": e["host"], "src": e["source"], "kind": e["kind"], "sum": e["summary"][:80]}
                    for e in edges[:20]
                ],
            }
        elif tool_name == "shortest_path_between_iocs":
            da = self.evidence_store.resolve_ref_to_did(str(args.get("id_a") or "")) or ""
            db = self.evidence_store.resolve_ref_to_did(str(args.get("id_b") or "")) or ""
            full_payload = self.graph.shortest_path(da, db, max_hops=int(args.get("max_hops") or 4))
            for st in full_payload.get("path", []):
                if st.get("did"):
                    st["ev_id"] = self._register_and_tag(st["did"], summary=st.get("summary", ""), tags=["path_bridge"])
            total_rows = len(full_payload.get("path", []))
            summary = full_payload
        elif tool_name == "audit_graph_isolation":
            raw_ids = args.get("ids") or [e["ev_id"] for e in self.evidence_store.list_evidence(status="confirmed")]
            dids = self._resolve_ids(raw_ids)
            full_payload = self.graph.audit_isolation(dids)
            # Annotate evidence_items with graph_component_id and translate did -> ev_id
            for comp in full_payload.get("components", []):
                cid = comp["component_id"]
                ev_list = []
                for d in comp["dids"]:
                    ev = self._register_and_tag(d)
                    self.evidence_store.register_evidence(d, graph_component_id=cid)
                    ev_list.append(ev)
                comp["ev_ids"] = ev_list
            full_payload["isolated_ev_ids"] = [
                self.evidence_store.resolve_did_to_ev_id(d) or d for d in full_payload.get("isolated_dids", [])
            ]
            total_rows = full_payload.get("total", 0)
            summary = {
                "total": total_rows,
                "component_count": full_payload.get("component_count", 0),
                "isolated_ratio": full_payload.get("isolated_ratio", 0.0),
                "isolated_ev_ids": full_payload.get("isolated_ev_ids", [])[:15],
                "components": [
                    {"comp": c["component_id"], "size": c["size"], "hosts": c["hosts"], "sources": c["sources"], "ev_ids": c["ev_ids"][:8]}
                    for c in full_payload.get("components", [])[:6]
                ],
            }
        elif tool_name == "expand_exact_corroboration":
            full_payload, summary, total_rows = self._exec_exact_corroboration(args)
        elif tool_name == "sweep_hypothesis_rules":
            full_payload, summary, total_rows = self._exec_sweep_hypothesis_rules(args)
        elif tool_name == "lookup_tactic_guidance":
            full_payload = lookup_tactic_guidance(str(args.get("query") or ""))
            total_rows = len(full_payload)
            summary = full_payload
        elif tool_name == "trace_process_tree":
            did = self.evidence_store.resolve_ref_to_did(str(args.get("physical_id") or "")) or ""
            full_payload = trace_process_tree(self.db_path, did)
            tl = full_payload.get("timeline", [])
            for item in tl:
                if item.get("did"):
                    item["ev_id"] = self._register_and_tag(item["did"], host=str(item.get("dhost") or ""), source=str(item.get("dsource") or ""), kind=str(item.get("dkind") or ""))
            total_rows = len(tl)
            summary = {"node_count": total_rows, "timeline": [{"ev_id": x.get("ev_id"), "kind": x.get("dkind"), "img": str(x.get("dimg") or "")[-40:], "cmd": str(x.get("dcmd") or "")[:70]} for x in tl[:10]]}
        elif tool_name == "correlate_host_zeek":
            did = self.evidence_store.resolve_ref_to_did(str(args.get("physical_id") or "")) or ""
            full_payload = correlate_host_zeek(self.db_path, did)
            recs = full_payload.get("records") or []
            compact_recs: list[dict[str, Any]] = []
            for r in recs:
                rdid = str(r.get("did") or "")
                ev = self.evidence_store.resolve_did_to_ev_id(rdid) or self._register_and_tag(
                    rdid,
                    host=str(r.get("dhost") or ""),
                    ts_ms=r.get("dms") if isinstance(r.get("dms"), int) else None,
                    source=str(r.get("dsource") or ""),
                    kind=str(r.get("dkind") or ""),
                    summary=f"ZeekCorr: {r.get('dsource')} {r.get('ddstip') or r.get('dquery') or r.get('duri') or ''}"[:110],
                    tags=["zeek_corroborated"],
                )
                r["ev_id"] = ev
                if len(compact_recs) < 15:
                    compact_recs.append(
                        {
                            k: (str(v)[:140] if isinstance(v, str) else v)
                            for k, v in {
                                "ev_id": ev,
                                "dsource": r.get("dsource"),
                                "dkind": r.get("dkind"),
                                "dsrcip": r.get("dsrcip"),
                                "ddstip": r.get("ddstip"),
                                "ddport": r.get("ddport"),
                                "dquery": r.get("dquery"),
                                "duri": r.get("duri"),
                                "dfile": r.get("dfile"),
                                "dorigbytes": r.get("dorigbytes"),
                                "drespbytes": r.get("drespbytes"),
                            }.items()
                            if v is not None and v != ""
                        }
                    )
            total_rows = len(recs)
            summary = {
                "seed_id": full_payload.get("seed_id"),
                "linked_uids": list(full_payload.get("linked_uids") or [])[:10],
                "linked_fuids": list(full_payload.get("linked_fuids") or [])[:10],
                "record_count": total_rows,
                "records": compact_recs,
            }
        elif tool_name == "trace_lateral_movement":
            full_payload = trace_lateral_movement(self.db_path, str(args.get("entity") or ""))
            edges = full_payload.get("edges") or []
            compact_edges: list[dict[str, Any]] = []
            for e in edges:
                edid = str(e.get("did") or "")
                ev = self.evidence_store.resolve_did_to_ev_id(edid) or self._register_and_tag(
                    edid,
                    ts_ms=e.get("dms") if isinstance(e.get("dms"), int) else None,
                    kind=str(e.get("type") or ""),
                    summary=f"Lateral({e.get('type')}): {e.get('src')} -> {e.get('dst')} user={e.get('user') or ''}"[:110],
                    tags=["lateral_movement"],
                )
                e["ev_id"] = ev
                if len(compact_edges) < 15:
                    compact_edges.append(
                        {
                            k: v
                            for k, v in {
                                "ev_id": ev,
                                "type": e.get("type"),
                                "src": e.get("src"),
                                "dst": e.get("dst"),
                                "user": e.get("user"),
                                "logontype": e.get("logontype"),
                                "img": str(e.get("img") or "")[-60:] if e.get("img") else None,
                                "dms": e.get("dms"),
                            }.items()
                            if v is not None and v != ""
                        }
                    )
            total_rows = len(edges)
            summary = {
                "seed": full_payload.get("seed"),
                "edge_count": total_rows,
                "edges": compact_edges,
            }
        else:
            return self._cap_json({"error": f"Unknown tool: {tool_name}"}), effects

        result_ref = self.evidence_store.save_tool_run(
            tool_name=tool_name,
            args=args,
            query_fingerprint=fp,
            total_rows=total_rows,
            summary=summary,
            full_payload=full_payload,
            op_id=op_id,
            epoch=epoch,
        )
        out = {"result_ref": result_ref, **summary}
        if total_rows > 12:
            out["pagination_hint"] = f"Full {total_rows} items stored at {result_ref}; call read_tool_result(result_ref='{result_ref}', page=2) if needed."
        rendered, was_trunc = self._cap_json_with_meta(out)
        effects["result_ref"] = result_ref
        effects["total_rows"] = total_rows
        effects["out_chars"] = len(rendered)
        effects["truncated"] = was_trunc
        if isinstance(summary, dict) and summary.get("error"):
            effects["error"] = str(summary["error"])[:180]
        return rendered, effects

    def _exec_sql(self, args: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], int]:
        sql = str(args.get("sql") or "").strip().rstrip(";")
        page = max(1, int(args.get("page") or 1))
        page_size = max(1, min(40, int(args.get("page_size") or 25)))

        if not re.match(r"^(?:SELECT|WITH)\b", sql, re.IGNORECASE):
            err = {"error": "Only read-only SELECT/WITH queries are allowed."}
            return err, err, 0
        sql_no_strings = re.sub(r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"", "''", sql)
        if re.search(r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|ATTACH|DETACH|PRAGMA|CREATE)\b", sql_no_strings, re.IGNORECASE):
            err = {"error": "Write/DDL statements are forbidden."}
            return err, err, 0

        conn, cols = _open_sqlite_ro(self.db_path)
        if conn is None:
            err = {"error": "unified.db not available"}
            return err, err, 0
        try:
            exec_sql = sql
            if "ev_id" not in cols and re.search(r"\bev_id\b", sql_no_strings, re.IGNORECASE):
                exec_sql = re.sub(
                    r"('(?:''|[^'])*'|\"(?:\"\"|[^\"])*\")|\bev_id\b",
                    lambda m: m.group(1) if m.group(1) else "did",
                    exec_sql,
                    flags=re.IGNORECASE,
                )
            # Auto-inject `did` on non-aggregate, non-DISTINCT direct `FROM logs` queries so returned rows get E00x refs
            is_select = bool(re.match(r"^\s*SELECT\b", exec_sql, re.IGNORECASE))
            is_distinct = bool(re.match(r"^\s*SELECT\s+DISTINCT\b", exec_sql, re.IGNORECASE))
            is_agg = bool(re.search(r"\b(?:GROUP\s+BY|COUNT\s*\(|SUM\s*\(|MIN\s*\(|MAX\s*\(|AVG\s*\()", exec_sql, re.IGNORECASE))
            is_direct_logs = bool(re.search(r"\bFROM\s+logs\b", exec_sql, re.IGNORECASE)) and not bool(
                re.search(r"\bFROM\s*\(", exec_sql, re.IGNORECASE)
            )
            if (
                is_select
                and not is_agg
                and not is_distinct
                and is_direct_logs
                and "did" in cols
                and not re.search(r"\bdid\b|\*", exec_sql.split("FROM")[0], re.IGNORECASE)
            ):
                exec_sql = re.sub(r"^(\s*SELECT\s+)", r"\1did, ", exec_sql, count=1, flags=re.IGNORECASE)
            # Fix `OFFSET` without `LIMIT` (invalid SQLite syntax)
            if re.search(r"\bOFFSET\s+\d+", exec_sql, re.IGNORECASE) and not re.search(r"\bLIMIT\s+\d+", exec_sql, re.IGNORECASE):
                exec_sql = re.sub(r"\bOFFSET\b", "LIMIT 100 OFFSET", exec_sql, count=1, flags=re.IGNORECASE)
            capped_sql = exec_sql if re.search(r"\bLIMIT\s+\d+", exec_sql, re.IGNORECASE) else f"{exec_sql} LIMIT 5000"
            raw_rows = conn.execute(capped_sql).fetchall()
            rows = [{k: v for k, v in dict(r).items() if v is not None and v != ""} for r in raw_rows]
        except sqlite3.OperationalError as exc:
            msg = str(exc)
            hint = ""
            m_col = re.search(r"no such column:\s*(\S+)", msg, re.IGNORECASE)
            if m_col:
                bad = m_col.group(1)
                close = difflib.get_close_matches(bad, self.available_columns, n=4, cutoff=0.4)
                hint = f" Did you mean: {close}? Available columns: {', '.join(self.available_columns)}"
            err = {"error": f"SQL Error: {msg}.{hint}"}
            return err, err, 0
        finally:
            conn.close()

        # Auto-register `did` values on the requested page as short `ev_id`s
        start = (page - 1) * page_size
        page_rows = rows[start : start + page_size]
        for r in page_rows:
            if r.get("did"):
                r["ev_id"] = self._register_and_tag(
                    str(r["did"]),
                    host=str(r.get("dhost") or ""),
                    ts_ms=r.get("dms") if isinstance(r.get("dms"), int) else None,
                    source=str(r.get("dsource") or ""),
                    kind=str(r.get("dkind") or ""),
                    summary=f"{r.get('dimg') or r.get('dfile') or r.get('dquery') or r.get('dcmd') or ''}"[:100],
                )
                r.pop("did", None)  # Keep LLM working with 4-char ev_id!
        full = {"rows": rows, "total_rows": len(rows)}
        summ = {
            "total_rows": len(rows),
            "page": page,
            "has_more": start + page_size < len(rows),
            "rows": page_rows[:20],
        }
        return full, summ, len(rows)

    def _exec_exact_corroboration(self, args: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], int]:
        """Pull exact cross-source twins for verified malicious IDs (high precision, zero user-hub leakage)."""
        dids = self._resolve_ids([str(x) for x in (args.get("ids") or [])[:20]])
        conn, cols = _open_sqlite_ro(self.db_path)
        if conn is None or not dids:
            empty = {"twins": [], "count": 0}
            return empty, empty, 0

        sel = [c for c in ("did", "dhost", "dms", "dsource", "dkind", "dkey", "dproc", "dimg", "dfile", "dcmd", "dsrcip", "dsport", "ddstip", "ddport", "duid", "dfuid", "dquery") if c in cols]
        twins: dict[str, dict[str, Any]] = {}
        try:
            ph = ",".join("?" for _ in dids)
            seeds = [dict(r) for r in conn.execute(f"SELECT {', '.join(sel)} FROM logs WHERE did IN ({ph})", dids).fetchall()]
            for sd in seeds:
                sd_did = str(sd["did"])
                host = sd.get("dhost")
                dms = sd.get("dms")
                dkey = sd.get("dkey")
                dimg = sd.get("dimg")
                dfile = sd.get("dfile")
                dsrcip = sd.get("dsrcip")
                dsport = sd.get("dsport")
                ddstip = sd.get("ddstip")
                ddport = sd.get("ddport")
                duid = sd.get("duid")
                dfuid = sd.get("dfuid")

                def _add(rows: list[sqlite3.Row], match_type: str) -> None:
                    for rr in rows:
                        rd = {k: v for k, v in dict(rr).items() if v is not None and v != ""}
                        tdid = str(rd.get("did") or "")
                        if not tdid or tdid == sd_did or tdid in twins or len(twins) >= 60:
                            continue
                        ev_id = self._register_and_tag(
                            tdid,
                            host=str(rd.get("dhost") or ""),
                            ts_ms=rd.get("dms") if isinstance(rd.get("dms"), int) else None,
                            source=str(rd.get("dsource") or ""),
                            kind=str(rd.get("dkind") or ""),
                            summary=f"{rd.get('dsource')}/{rd.get('dkind')} {rd.get('dimg') or rd.get('dfile') or rd.get('ddstip') or ''}"[:110],
                            tags=["exact_corroboration", match_type],
                        )
                        twins[tdid] = {
                            "ev_id": ev_id,
                            "match": match_type,
                            "host": rd.get("dhost", ""),
                            "src": rd.get("dsource", ""),
                            "kind": rd.get("dkind", ""),
                            "detail": (rd.get("dfile") or rd.get("dcmd") or rd.get("dimg") or rd.get("dquery") or f"{rd.get('ddstip')}:{rd.get('ddport')}")[:90],
                        }

                # 1. Same process key (dkey) — exact Sysmon/Security/ECAR lifecycle twin
                if dkey and "dkey" in cols:
                    _add(
                        conn.execute(
                            f"SELECT {', '.join(sel)} FROM logs WHERE dkey = ? AND dkind != 'stop' ORDER BY dms LIMIT 15",
                            (dkey,),
                        ).fetchall(),
                        "same_dkey",
                    )
                # 2. Same host + exact file/module path within +-3s across sources
                if host and dfile and isinstance(dms, int) and {"dhost", "dfile", "dms"}.issubset(cols):
                    _add(
                        conn.execute(
                            f"SELECT {', '.join(sel)} FROM logs WHERE dhost = ? AND LOWER(dfile) = LOWER(?) AND dms BETWEEN ? AND ? LIMIT 12",
                            (host, dfile, dms - 3000, dms + 3000),
                        ).fetchall(),
                        "same_file_3s",
                    )
                # 3. Same host + exact image within +-3s across sources (e.g. ECAR <-> Sysmon <-> Security 4688)
                if host and dimg and isinstance(dms, int) and {"dhost", "dimg", "dms"}.issubset(cols):
                    _add(
                        conn.execute(
                            f"SELECT {', '.join(sel)} FROM logs WHERE dhost = ? AND LOWER(dimg) = LOWER(?) AND dms BETWEEN ? AND ? AND dkind IN ('start', 'load', 'write', 'connect', 'regset') LIMIT 12",
                            (host, dimg, dms - 3000, dms + 3000),
                        ).fetchall(),
                        "same_img_3s",
                    )
                # 4. Exact network flow (strict 4-tuple/3-tuple with dsrcip when available) within +-5s bridging Host <-> Zeek
                if ddstip and ddport and isinstance(dms, int) and {"ddstip", "ddport", "dms"}.issubset(cols):
                    if dsrcip and dsport and {"dsrcip", "dsport"}.issubset(cols):
                        _add(
                            conn.execute(
                                f"SELECT {', '.join(sel)} FROM logs WHERE dsrcip = ? AND dsport = ? AND ddstip = ? AND ddport = ? AND dms BETWEEN ? AND ? LIMIT 15",
                                (dsrcip, dsport, ddstip, ddport, dms - 5000, dms + 5000),
                            ).fetchall(),
                            "same_flow_5s",
                        )
                    elif dsrcip and "dsrcip" in cols:
                        _add(
                            conn.execute(
                                f"SELECT {', '.join(sel)} FROM logs WHERE dsrcip = ? AND ddstip = ? AND ddport = ? AND dms BETWEEN ? AND ? LIMIT 15",
                                (dsrcip, ddstip, ddport, dms - 5000, dms + 5000),
                            ).fetchall(),
                            "same_flow_5s",
                        )
                    else:
                        _add(
                            conn.execute(
                                f"SELECT {', '.join(sel)} FROM logs WHERE ddstip = ? AND ddport = ? AND dms BETWEEN ? AND ? LIMIT 15",
                                (ddstip, ddport, dms - 5000, dms + 5000),
                            ).fetchall(),
                            "same_flow_5s",
                        )
                # 5. Exact Zeek UID / FUID links (conn <-> ssl <-> x509 <-> files <-> pe)
                if duid and "duid" in cols:
                    q_uid = f"SELECT {', '.join(sel)} FROM logs WHERE duid = ?" + (" OR instr(COALESCE(dconnuids,''), ?) > 0" if "dconnuids" in cols else "") + " LIMIT 15"
                    p_uid = (duid, f"|{duid}|") if "dconnuids" in cols else (duid,)
                    _add(conn.execute(q_uid, p_uid).fetchall(), "zeek_uid")
                if dfuid and "dfuid" in cols:
                    _add(conn.execute(f"SELECT {', '.join(sel)} FROM logs WHERE dfuid = ? LIMIT 15", (dfuid,)).fetchall(), "zeek_fuid")
        finally:
            conn.close()

        twin_list = list(twins.values())
        full = {"twins": twin_list, "count": len(twin_list)}
        summ = {"count": len(twin_list), "twins": twin_list[:25]}
        return full, summ, len(twin_list)

    def _exec_get_records(self, args: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], int]:
        """Return compact structured digests for ALL <=20 requested IDs in ONE response (no paging waste!)."""
        refs = (args.get("ids") or [])[:20]
        dids = self._resolve_ids([str(x) for x in refs])

        # First pull normalized fields from unified.db (compact & information-dense!)
        norm_by_did: dict[str, dict[str, Any]] = {}
        conn, cols = _open_sqlite_ro(self.db_path)
        if conn is not None and dids:
            sel = [
                c
                for c in (
                    "did", "dhost", "dms", "dsource", "dkind", "deid", "dimg", "dparent",
                    "dcmd", "dfile", "duser", "dlogontype", "dsrcip", "ddstip", "ddport",
                    "dquery", "duri", "dstatus", "dgrantedaccess", "dticketenc", "dorigbytes", "drespbytes",
                )
                if c in cols
            ]
            try:
                ph = ",".join("?" for _ in dids)
                for r in conn.execute(f"SELECT {', '.join(sel)} FROM logs WHERE did IN ({ph})", dids).fetchall():
                    rd = {k: v for k, v in dict(r).items() if v is not None and v != ""}
                    if rd.get("did"):
                        norm_by_did[str(rd["did"])] = rd
            finally:
                conn.close()

        records: list[dict[str, Any]] = []
        full_records: list[dict[str, Any]] = []
        for did in dids:
            rec = self.log_store.get_record(did) or {}
            ev_id = self.evidence_store.resolve_did_to_ev_id(did) or self._register_and_tag(did)
            raw_obj = rec.get("record") if rec.get("record") is not None else rec.get("content", "")
            raw_txt = json.dumps(raw_obj, ensure_ascii=False, default=str) if isinstance(raw_obj, (dict, list)) else str(raw_obj)
            full_records.append(
                {
                    "ev_id": ev_id,
                    "filepath": rec.get("filepath"),
                    "linenumber": rec.get("linenumber"),
                    "content": raw_txt[:3000],
                }
            )
            nd = norm_by_did.get(did)
            if nd:
                digest: dict[str, Any] = {"ev_id": ev_id}
                for k, v in nd.items():
                    if k == "did":
                        continue
                    digest[k] = str(v)[:600] if isinstance(v, str) else v
                # Auto-attach decoded Base64 command using original-case raw record (unified.db casefolds dcmd)
                raw_cmd = ""
                if isinstance(raw_obj, dict):
                    raw_cmd = str(
                        raw_obj.get("CommandLine")
                        or raw_obj.get("command")
                        or raw_obj.get("cmd")
                        or raw_obj.get("dcmd")
                        or ""
                    )
                if not raw_cmd:
                    raw_cmd = raw_txt if re.search(r"-(?:e|en|enc|encodedcommand)\s+", raw_txt, re.I) else str(nd.get("dcmd") or "")
                if re.search(r"-(?:e|en|enc|encodedcommand)\s+", raw_cmd, re.I):
                    deob = _deobfuscate_command(raw_cmd)
                    b64s = [s["decoded"] for s in deob.get("steps", []) if s.get("stage") == "base64_decode"]
                    if b64s:
                        digest["decoded_cmd"] = b64s[-1][:600]
                records.append(digest)
            else:
                records.append({"ev_id": ev_id, "filepath": rec.get("filepath"), "content": raw_txt[:600]})

        full = {"records": full_records}
        summ = {"count": len(records), "records": records}
        return full, summ, len(records)

    def _exec_sweep_hypothesis_rules(self, args: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], int]:
        """Run up to 5 ephemeral scenario-local hypothesis rules with automatic anti-FP gating."""
        rules = list(args.get("rules") or [])[:5]
        if not rules:
            err = {"error": "No rules provided"}
            return err, err, 0
        conn, cols = _open_sqlite_ro(self.db_path)
        if conn is None or not cols:
            err = {"error": "unified.db not available"}
            return err, err, 0

        text_cols = [c for c in ("dimg", "dparent", "dcmd", "dfile", "duri", "dquery", "ddstip", "duser") if c in cols]
        total_hosts = 1
        if "dhost" in cols:
            total_hosts = max(
                1,
                int(conn.execute("SELECT COUNT(DISTINCT dhost) FROM logs WHERE dhost IS NOT NULL AND dhost != ''").fetchone()[0] or 1),
            )

        results: list[dict[str, Any]] = []
        total_registered = 0
        try:
            for idx, r in enumerate(rules):
                if not isinstance(r, dict):
                    continue
                rname = str(r.get("name") or f"hyp_{idx+1}")[:48]
                clauses: list[str] = ["1=1"]
                params: list[Any] = []
                if r.get("dsource") and "dsource" in cols:
                    clauses.append("dsource = ?")
                    params.append(str(r["dsource"]).strip())
                if r.get("dkind") and "dkind" in cols:
                    clauses.append("dkind = ?")
                    params.append(str(r["dkind"]).strip())
                if r.get("host") and "dhost" in cols:
                    clauses.append("LOWER(dhost) = LOWER(?)")
                    params.append(str(r["host"]).strip())

                contains_any = [str(x).strip() for x in (r.get("contains_any") or []) if str(x).strip()][:8]
                if contains_any and text_cols:
                    any_parts = []
                    for pat in contains_any:
                        col_ors = [f"LOWER(COALESCE({tc}, '')) LIKE ?" for tc in text_cols]
                        any_parts.append("(" + " OR ".join(col_ors) + ")")
                        params.extend([f"%{pat.lower()}%"] * len(text_cols))
                    clauses.append("(" + " OR ".join(any_parts) + ")")

                excludes = [str(x).strip() for x in (r.get("exclude_contains") or []) if str(x).strip()][:6]
                if excludes and text_cols:
                    for pat in excludes:
                        col_ands = [f"LOWER(COALESCE({tc}, '')) NOT LIKE ?" for tc in text_cols]
                        clauses.append("(" + " AND ".join(col_ands) + ")")
                        params.extend([f"%{pat.lower()}%"] * len(text_cols))

                where_sql = " AND ".join(clauses)
                h_expr = "COUNT(DISTINCT dhost)" if "dhost" in cols else "1"
                cnt_row = conn.execute(f"SELECT COUNT(*) AS cnt, {h_expr} AS hcnt FROM logs WHERE {where_sql}", params).fetchone()
                total_hits = int(cnt_row["cnt"] or 0)
                distinct_hosts = int(cnt_row["hcnt"] or 0)

                if total_hits == 0:
                    results.append({"name": rname, "status": "NO_MATCH", "total_hits": 0, "distinct_hosts": 0, "samples": []})
                    continue
                if total_hits > 150:
                    results.append({"name": rname, "status": "TOO_BROAD_FP_RISK", "total_hits": total_hits, "distinct_hosts": distinct_hosts, "samples": []})
                    continue

                max_samp = max(1, min(8, int(r.get("max_samples") or 5)))
                sel_cols = [c for c in ("did", "dhost", "dms", "dsource", "dkind", "dimg", "dcmd", "dfile", "duri", "ddstip") if c in cols]
                sample_rows = conn.execute(
                    f"SELECT {', '.join(sel_cols)} FROM logs WHERE {where_sql} LIMIT ?",
                    [*params, max_samp],
                ).fetchall()
                samples: list[dict[str, Any]] = []
                sources_seen: set[str] = set()
                for sr in sample_rows:
                    sd = dict(sr)
                    did = str(sd.get("did") or "")
                    if not did:
                        continue
                    src = str(sd.get("dsource") or "")
                    if src:
                        sources_seen.add(src)
                    snip = " ".join(str(sd.get(k) or "") for k in ("dimg", "dcmd", "dfile", "duri", "ddstip") if sd.get(k))[:120]
                    ev_id = self._register_and_tag(
                        did,
                        host=str(sd.get("dhost") or ""),
                        ts_ms=sd.get("dms") if isinstance(sd.get("dms"), int) else None,
                        source=src,
                        kind=str(sd.get("dkind") or ""),
                        summary=f"Hyp[{rname}]: {snip}",
                        tags=["hypothesis_sweep", rname],
                        provenance_ref=f"HYP_{rname}",
                    )
                    samples.append({"ev_id": ev_id, "host": sd.get("dhost"), "src": src, "kind": sd.get("dkind"), "snippet": snip[:90]})
                    total_registered += 1

                entry: dict[str, Any] = {
                    "name": rname,
                    "status": "OK",
                    "total_hits": total_hits,
                    "distinct_hosts": distinct_hosts,
                    "sources": sorted(sources_seen),
                    "samples": samples,
                }
                if total_hosts >= 5 and distinct_hosts >= 3:
                    entry["warning"] = "FLEET_WIDE_NOISE_RISK"
                results.append(entry)
        finally:
            conn.close()

        full = {"rules_tested": len(results), "results": results}
        return full, full, total_registered
