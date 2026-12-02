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
MAX_TOOL_RETURN_CHARS = 2200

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
    sql = f"""
        SELECT
            {expr} AS entity,
            COUNT(DISTINCT dhost) AS host_cnt,
            COUNT(*) AS event_cnt,
            MIN(dhost) AS sample_host,
            MIN(did) AS sample_did,
            MIN(dms) AS first_ms
        FROM logs
        WHERE {where_sql}
        GROUP BY {expr}
        ORDER BY host_cnt ASC, event_cnt ASC, first_ms ASC
        LIMIT 300
    """
    rows = _query_duckdb_or_sqlite(db_path, sql, tuple(params))

    # Filter out obvious high-prevalence baseline noise when multiple hosts exist,
    # and rank suspicious user-writable / external / rare paths higher.
    suspicious_markers = ("\\users\\", "\\downloads\\", "\\temp\\", "\\appdata\\", "\\programdata\\", "/tmp/", "/dev/shm/", "/usr/local/", "adfs")
    scored: list[dict[str, Any]] = []
    for r in rows:
        ent = str(r.get("entity") or "")
        if not ent:
            continue
        if et == "dst_ip" and _is_rfc1918_internal(ent):
            continue
        hcnt = int(r.get("host_cnt") or 1)
        ecnt = int(r.get("event_cnt") or 1)
        prevalence = round(hcnt / max(1, total_hosts), 3)
        if total_hosts >= 3 and prevalence > 0.5 and not any(m in ent for m in suspicious_markers):
            continue
        susp_boost = 2.0 if any(m in ent for m in suspicious_markers) else 0.0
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
            if not _is_rfc1918_internal(r.get("ddstip")) and float(r.get("total_dur_s") or 0) >= 60.0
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
            if _is_rfc1918_internal(r.get("ddstip")):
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
        for r in rows:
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
                    seen_dids.add(did)
                    hits.append(
                        {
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
                    )
    finally:
        conn.close()

    return {"scope": sc, "total_hits": len(hits), "hits": hits}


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

                    # 3. Windows 4624/4625 LogonType
                    lt = str(rd.get("dlogontype") or "")
                    if lt in logon_types:
                        findings.append({"signal": "logon_type", "logon_type": lt, "meaning": logon_types[lt]})

                    # 4. CommandLine deobfuscation
                    cmd = str(rd.get("dcmd") or "")
                    if cmd:
                        deob = _deobfuscate_command(cmd)
                        if deob["steps"] or any(deob["iocs"].values()):
                            findings.append({"signal": "command_deobfuscation", **deob})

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
                WHERE dkind IN ('start', 'load', 'write', 'delete', 'regset', 'inject', 'open',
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
                proc = str(rd.get("dkey") or rd.get("dproc") or "")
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

                summary = f"{host}:{src}/{kind} {img or fpath or query or dip} {cmd[:60]}".strip()[:140]
                proc_node = f"proc:{host}:{proc}" if proc else (f"img:{host}:{self._norm_file(img)}" if img else "")
                parent_node = f"proc:{host}:{pproc}" if pproc else ""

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
                # 4. Process -> Network 3-tuple (bridges Host <-> Zeek!)
                if proc_node and dip and dport:
                    net_node = f"net:{dip}:{dport}"
                    self._add_edge(proc_node, net_node, did, dms, src, kind, host, summary)
                # 5. Zeek UID / FUID / Flow bridges
                if uid and dip and dport:
                    self._add_edge(f"uid:{uid}", f"net:{dip}:{dport}", did, dms, src, kind, host, summary)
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
        MAX_HUB_DEGREE = 150

        while q and len(collected_dids) < max_edges:
            node, hop = q.popleft()
            if hop >= max_hops:
                continue
            neighbors = self.adj.get(node, [])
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
    """Return the FIXED 12-tool OpenAI schema list (immutable order for 100% Prefix Cache)."""
    return [
        {
            "type": "function",
            "function": {
                "name": "query_unified_sql",
                "description": "Run read-only SELECT/WITH SQL on unified.db `logs` table. Full result (<=5000 rows) persists under result_ref; returns <=20 rows per page.",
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
                "name": "get_records_by_ids",
                "description": "Inspect raw log contents for up to 12 evidence refs (E001) or physical IDs (pr-...).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "ids": {"type": "array", "items": {"type": "string"}, "description": "List of E00x or pr-... IDs (<=12)."},
                    },
                    "required": ["ids"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "run_peer_group_outliers",
                "description": "Cross-host peer-group rarity scan (DuckDB) to find unknown malware/entities present on only 1-2 hosts.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "entity_type": {"type": "string", "enum": ["process", "parent_child", "module", "dst_ip", "domain"]},
                        "host_filter": {"type": "string", "description": "Optional single hostname filter."},
                        "top_k": {"type": "integer", "default": 15},
                    },
                    "required": ["entity_type"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "run_rita_zeek_hunting",
                "description": "RITA Zeek network hunting: periodic beacon, long connections, exfil upload ratio, DNS subdomain tunneling, suspicious TLS/X509.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "mode": {"type": "string", "enum": ["all", "beacon", "long_conn", "exfil", "dns_sub", "tls"], "default": "all"},
                        "top_k": {"type": "integer", "default": 12},
                    },
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "scan_hijack_and_lolbas",
                "description": "Low-FP offline dictionary scan for HijackLibs DLL sideloading, Windows LOLBAS, and Linux GTFOBins.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "scope": {"type": "string", "enum": ["all", "hijack", "lolbas", "gtfobins"], "default": "all"},
                    },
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
                "name": "extract_attack_subgraph",
                "description": "Expand heterogeneous provenance graph (process/file/reg/net/session) 1-2 hops from seed E00x/pr-ids to chain attack steps.",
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
                "name": "switch_skill",
                "description": "Load on-demand analytical guidance for a specific hunting phase without resetting context cache.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target_skill": {
                            "type": "string",
                            "enum": ["host_hunting", "network_and_lateral_hunting", "attack_chain_synthesis", "precision_adjudication"],
                        },
                        "reason": {"type": "string"},
                    },
                    "required": ["target_skill"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "update_prediction_patch",
                "description": "Incrementally update confirmed evidence, retractions, attack steps, and ATT&CK TA top-3 claims using short E00x refs. Call frequently as you verify findings!",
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

    def _cap_json(self, obj: dict[str, Any], max_chars: int = MAX_TOOL_RETURN_CHARS) -> str:
        raw = json.dumps(obj, ensure_ascii=False, default=str)
        if len(raw) <= max_chars:
            return raw
        # Progressively shrink any list fields inside obj
        shrunk = dict(obj)
        for k in list(shrunk.keys()):
            if isinstance(shrunk[k], list) and len(shrunk[k]) > 5:
                shrunk[k] = shrunk[k][:5]
                shrunk["truncated_in_preview"] = True
        raw2 = json.dumps(shrunk, ensure_ascii=False, default=str)
        if len(raw2) <= max_chars:
            return raw2
        return raw2[: max_chars - 40] + '...","note":"truncated; use read_tool_result"}'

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
            return self._cap_json(patch_res), effects

        if tool_name == "read_tool_result":
            res = self.evidence_store.read_tool_result(
                str(args.get("result_ref") or ""),
                page=int(args.get("page") or 1),
                page_size=int(args.get("page_size") or 15),
                filter_regex=args.get("filter_regex"),
            )
            return self._cap_json(res), effects

        # ---- Read-only analytical tools: Query-Fingerprint Cache Lookup ----
        fp = make_query_fingerprint(tool_name, args, self.evidence_store.db_version)
        cached = self.evidence_store.lookup_cached_tool_run(fp)
        if cached is not None:
            effects["cache_hit"] = True
            if cached["shown_in_epoch"] == epoch:
                return (
                    self._cap_json(
                        {
                            "cached_hit": True,
                            "result_ref": cached["result_ref"],
                            "total_rows": cached["total_rows"],
                            "note": f"Identical query already executed and shown in this session ({cached['result_ref']}). Use read_tool_result(result_ref='{cached['result_ref']}', page=2) or refine filters.",
                        }
                    ),
                    effects,
                )
            self.evidence_store.mark_result_shown(cached["result_ref"], epoch)
            return self._cap_json({"cached_hit": True, "result_ref": cached["result_ref"], **cached["summary"]}), effects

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
            full_payload = scan_hijack_and_lolbas(self.db_path, scope=str(args.get("scope") or "all"))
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
                    for e in edges[:12]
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
            total_rows = int(full_payload.get("matched_count") or 0)
            summary = full_payload
        elif tool_name == "trace_lateral_movement":
            full_payload = trace_lateral_movement(self.db_path, str(args.get("entity") or ""))
            total_rows = len(full_payload.get("events", []))
            summary = full_payload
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
        return self._cap_json(out), effects

    def _exec_sql(self, args: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], int]:
        sql = str(args.get("sql") or "").strip().rstrip(";")
        page = max(1, int(args.get("page") or 1))
        page_size = max(1, min(30, int(args.get("page_size") or 20)))

        if not re.match(r"^(?:SELECT|WITH)\b", sql, re.IGNORECASE):
            err = {"error": "Only read-only SELECT/WITH queries are allowed."}
            return err, err, 0
        if re.search(r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|ATTACH|DETACH|PRAGMA|CREATE)\b", sql, re.IGNORECASE):
            err = {"error": "Write/DDL statements are forbidden."}
            return err, err, 0

        conn, cols = _open_sqlite_ro(self.db_path)
        if conn is None:
            err = {"error": "unified.db not available"}
            return err, err, 0
        try:
            capped_sql = sql if re.search(r"\bLIMIT\s+\d+", sql, re.IGNORECASE) else f"{sql} LIMIT 5000"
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
            "rows": page_rows[:12],
        }
        return full, summ, len(rows)

    def _exec_get_records(self, args: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], int]:
        refs = (args.get("ids") or [])[:12]
        dids = self._resolve_ids([str(x) for x in refs])
        records: list[dict[str, Any]] = []
        for did in dids:
            rec = self.log_store.get_record(did) or {}
            ev_id = self.evidence_store.resolve_did_to_ev_id(did) or self._register_and_tag(did)
            raw_obj = rec.get("record") if rec.get("record") is not None else rec.get("content", "")
            raw_txt = json.dumps(raw_obj, ensure_ascii=False, default=str) if isinstance(raw_obj, (dict, list)) else str(raw_obj)
            records.append(
                {
                    "ev_id": ev_id,
                    "filepath": rec.get("filepath"),
                    "linenumber": rec.get("linenumber"),
                    "content": raw_txt[:600],
                }
            )
        full = {"records": records}
        summ = {"count": len(records), "records": records[:6]}
        return full, summ, len(records)
