"""Deterministic cross-source pivoting & storyline clustering tools over unified.db.

Replaces error-prone ad-hoc SQL with fast, deterministic graph operations:
- `trace_process_tree`: walk ancestors & descendants + file/registry/network side-effects
- `correlate_host_zeek`: bridge host connect flows to Zeek conn -> ssl/http/files/x509/pe/ocsp
- `trace_lateral_movement`: pivot across Windows 4624/4648, SSH/SMB/RDP/WinRM, shared accounts
- `cluster_attack_storyline`: Union-Find clustering of candidate IDs into ordered attack steps
"""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any


LATERAL_PORTS = ("22", "135", "139", "445", "3389", "5985", "5986")


def _compact_row(row: sqlite3.Row) -> dict[str, Any]:
    return {k: v for k, v in dict(row).items() if v is not None and v != ""}


def _open_ro(db_path: Path | None) -> tuple[sqlite3.Connection, set[str]] | tuple[None, set[str]]:
    if db_path is None or not db_path.is_file():
        return None, set()
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    cols = {r[1] for r in conn.execute("PRAGMA table_info(logs)").fetchall()}
    return conn, cols


def trace_process_tree(
    db_path: Path | None,
    physical_id: str,
    *,
    window_ms: int = 600_000,
    max_nodes: int = 80,
) -> dict[str, Any]:
    """Trace a process upward to its parent/root and downward to children + side-effects."""
    conn, cols = _open_ro(db_path)
    if conn is None:
        return {"error": "unified.db not available"}
    try:
        seed_row = conn.execute("SELECT * FROM logs WHERE did = ? LIMIT 1", (physical_id,)).fetchone()
        if seed_row is None:
            return {"error": f"{physical_id} not found in unified.db"}
        seed = _compact_row(seed_row)
        host = seed.get("dhost")
        dms = int(seed["dms"]) if seed.get("dms") is not None else None

        collected: dict[str, dict[str, Any]] = {physical_id: seed}
        visited_procs: set[str] = set()
        frontier_procs: list[str] = []

        if seed.get("dproc"):
            frontier_procs.append(str(seed["dproc"]))

        def _add_rows(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
            added: list[dict[str, Any]] = []
            for r in rows:
                rd = _compact_row(r)
                did = rd.get("did")
                if did and did not in collected and len(collected) < max_nodes:
                    collected[did] = rd
                    added.append(rd)
            return added

        # 1. Pull all events sharing seed's dkey (same process lifecycle)
        if seed.get("dkey") and "dkey" in cols:
            _add_rows(conn.execute("SELECT * FROM logs WHERE dkey = ? ORDER BY dms", (seed["dkey"],)).fetchmany(max_nodes))

        # 2. Walk UP ancestors via dparentproc (up to 4 hops)
        cur_parent_proc = seed.get("dparentproc")
        for _ in range(4):
            if not cur_parent_proc or "dproc" not in cols or len(collected) >= max_nodes:
                break
            if str(cur_parent_proc) in visited_procs:
                break
            visited_procs.add(str(cur_parent_proc))
            q = "SELECT * FROM logs WHERE dproc = ?"
            params: list[Any] = [str(cur_parent_proc)]
            if host and "dhost" in cols:
                q += " AND dhost = ?"
                params.append(host)
            q += " ORDER BY dms"
            rows = conn.execute(q, params).fetchmany(20)
            added = _add_rows(rows)
            next_parent = None
            for rd in added:
                if rd.get("dparentproc"):
                    next_parent = rd["dparentproc"]
                    break
            cur_parent_proc = next_parent

        # 3. Walk DOWN descendants via dparentproc (BFS up to 4 hops) + side-effects via dproc
        for _ in range(4):
            if not frontier_procs or len(collected) >= max_nodes:
                break
            next_frontier: list[str] = []
            for proc_id in frontier_procs:
                if proc_id in visited_procs:
                    continue
                visited_procs.add(proc_id)
                # All events where actor/process == proc_id (write, load, regset, connect, stop)
                if "dproc" in cols:
                    q = "SELECT * FROM logs WHERE dproc = ?"
                    params = [proc_id]
                    if host and "dhost" in cols:
                        q += " AND dhost = ?"
                        params.append(host)
                    _add_rows(conn.execute(q + " ORDER BY dms", params).fetchmany(30))

                # Child processes spawned by proc_id
                if "dparentproc" in cols:
                    q = "SELECT * FROM logs WHERE dparentproc = ?"
                    params = [proc_id]
                    if host and "dhost" in cols:
                        q += " AND dhost = ?"
                        params.append(host)
                    added = _add_rows(conn.execute(q + " ORDER BY dms", params).fetchmany(30))
                    for rd in added:
                        if rd.get("dproc") and str(rd["dproc"]) not in visited_procs:
                            next_frontier.append(str(rd["dproc"]))
            frontier_procs = next_frontier

        # 4. Cross-source bridge (Sysmon <-> Security <-> ECAR) on same host + image within time window
        if host and seed.get("dimg") and dms is not None and {"dhost", "dimg", "dms"}.issubset(cols):
            _add_rows(
                conn.execute(
                    "SELECT * FROM logs WHERE dhost = ? AND dimg = ? AND dms BETWEEN ? AND ? ORDER BY dms",
                    (host, seed["dimg"], dms - window_ms, dms + window_ms),
                ).fetchmany(30)
            )
    finally:
        conn.close()

    ordered = sorted(collected.values(), key=lambda r: (r.get("dms") or 0, r.get("dsource") or "", r.get("did") or ""))
    return {
        "seed_id": physical_id,
        "host": host,
        "node_count": len(ordered),
        "timeline": ordered,
    }


def correlate_host_zeek(
    db_path: Path | None,
    physical_id: str,
    *,
    window_ms: int = 30_000,
    max_rows: int = 60,
) -> dict[str, Any]:
    """Bridge host network events to Zeek conn -> ssl/http/dns/files/x509/pe/ocsp via 5-tuple & UID/FUID."""
    conn, cols = _open_ro(db_path)
    if conn is None:
        return {"error": "unified.db not available"}
    try:
        seed_row = conn.execute("SELECT * FROM logs WHERE did = ? LIMIT 1", (physical_id,)).fetchone()
        if seed_row is None:
            return {"error": f"{physical_id} not found in unified.db"}
        seed = _compact_row(seed_row)
        collected: dict[str, dict[str, Any]] = {physical_id: seed}
        uids: set[str] = set()
        fuids: set[str] = set()

        if seed.get("duid"):
            uids.add(str(seed["duid"]))
        if seed.get("dfuid"):
            fuids.update(filter(None, str(seed["dfuid"]).split("|")))

        def _collect(query: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            try:
                for r in conn.execute(query, params).fetchmany(max_rows):
                    rd = _compact_row(r)
                    did = rd.get("did")
                    if did and did not in collected and len(collected) < max_rows:
                        collected[did] = rd
                        out.append(rd)
                        if rd.get("duid"):
                            uids.add(str(rd["duid"]))
                        if rd.get("dfuid"):
                            fuids.update(filter(None, str(rd["dfuid"]).split("|")))
            except sqlite3.OperationalError:
                pass
            return out

        # 1. If seed is host-side flow (or Zeek without uid), match 5-tuple / (dstip, dport, ts)
        dstip = seed.get("ddstip")
        srcip = seed.get("dsrcip")
        dport = seed.get("ddport")
        sport = seed.get("dsport")
        dms = int(seed["dms"]) if seed.get("dms") is not None else None

        if dstip and dms is not None and {"ddstip", "dms"}.issubset(cols):
            if srcip and sport and dport and {"dsrcip", "dsport", "ddport"}.issubset(cols):
                _collect(
                    "SELECT * FROM logs WHERE dsrcip = ? AND ddstip = ? AND dsport = ? AND ddport = ? "
                    "AND dms BETWEEN ? AND ? ORDER BY dms",
                    (srcip, dstip, str(sport), str(dport), dms - window_ms, dms + window_ms),
                )
            if len(collected) <= 1 and dport and "ddport" in cols:
                _collect(
                    "SELECT * FROM logs WHERE ddstip = ? AND ddport = ? AND dms BETWEEN ? AND ? ORDER BY dms",
                    (dstip, str(dport), dms - window_ms, dms + window_ms),
                )
            if len(collected) <= 1:
                _collect(
                    "SELECT * FROM logs WHERE ddstip = ? AND dms BETWEEN ? AND ? ORDER BY dms",
                    (dstip, dms - window_ms, dms + window_ms),
                )

        # 2. Expand all Zeek records sharing discovered UIDs (conn -> ssl, http, dns, smtp, files)
        for uid in list(uids):
            if "duid" in cols:
                _collect("SELECT * FROM logs WHERE duid = ? ORDER BY dms", (uid,))
            if "dconnuids" in cols:
                _collect(
                    "SELECT * FROM logs WHERE instr(COALESCE(dconnuids,''), ?) > 0 ORDER BY dms",
                    (f"|{uid}|",),
                )

        # 3. Expand all Zeek records sharing discovered FUIDs (files -> x509, pe, ocsp)
        for fuid in list(fuids):
            if "dfuid" in cols:
                _collect("SELECT * FROM logs WHERE dfuid = ? OR instr(dfuid, ?) > 0 ORDER BY dms", (fuid, "|" + fuid + "|"))
    finally:
        conn.close()

    ordered = sorted(collected.values(), key=lambda r: (r.get("dms") or 0, r.get("dsource") or "", r.get("did") or ""))
    return {
        "seed_id": physical_id,
        "linked_uids": sorted(uids),
        "linked_fuids": sorted(fuids),
        "record_count": len(ordered),
        "records": ordered,
    }


def trace_lateral_movement(
    db_path: Path | None,
    seed: str,
    *,
    max_rows: int = 60,
) -> dict[str, Any]:
    """Trace cross-host lateral movement around a host name, username, or source IP."""
    conn, cols = _open_ro(db_path)
    if conn is None:
        return {"error": "unified.db not available"}

    key = seed.strip().casefold()
    edges: list[dict[str, Any]] = []
    evidence: dict[str, dict[str, Any]] = {}

    try:
        def _run(query: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            try:
                for r in conn.execute(query, params).fetchmany(max_rows):
                    rd = _compact_row(r)
                    did = rd.get("did")
                    if did and did not in evidence and len(evidence) < max_rows:
                        evidence[did] = rd
                        out.append(rd)
            except sqlite3.OperationalError:
                pass
            return out

        # 1. Windows 4624 (LogonType 3 Network / 10 RDP) & 4648 (Explicit Creds) & SSH logins
        if {"dkind", "dhost"}.issubset(cols):
            # Match by host, user, or source IP
            clauses = []
            params: list[Any] = []
            if "dhost" in cols:
                clauses.append("dhost = ?")
                params.append(key)
            if "duser" in cols:
                clauses.append("duser = ?")
                params.append(key)
            if "dsrcip" in cols:
                clauses.append("dsrcip = ?")
                params.append(key)
            if clauses:
                where_seed = " OR ".join(clauses)
                rows = _run(
                    f"SELECT * FROM logs WHERE ({where_seed}) AND ("
                    f"dkind IN ('explicit_login') "
                    f"OR (dkind = 'login' AND (dlogontype IN ('3','10') OR dsource = 'syslog'))"
                    f") ORDER BY dms",
                    tuple(params),
                )
                for rd in rows:
                    edges.append(
                        {
                            "did": rd.get("did"),
                            "type": rd.get("dkind"),
                            "src": rd.get("dsrcip") or rd.get("dhost"),
                            "dst": rd.get("ddstip") or rd.get("dhost"),
                            "user": rd.get("duser"),
                            "logontype": rd.get("dlogontype"),
                            "dms": rd.get("dms"),
                        }
                    )

        # 2. Lateral protocol connections (SMB 445, RDP 3389, WinRM 5985/5986, SSH 22, RPC 135)
        if {"ddport", "dsrcip", "ddstip"}.issubset(cols):
            port_placeholders = ",".join("?" for _ in LATERAL_PORTS)
            rows = _run(
                f"SELECT * FROM logs WHERE ddport IN ({port_placeholders}) "
                f"AND (dhost = ? OR dsrcip = ? OR ddstip = ? OR duser = ?) ORDER BY dms",
                (*LATERAL_PORTS, key, key, key, key),
            )
            for rd in rows:
                edges.append(
                    {
                        "did": rd.get("did"),
                        "type": f"port_{rd.get('ddport')}",
                        "src": rd.get("dsrcip") or rd.get("dhost"),
                        "dst": rd.get("ddstip"),
                        "img": rd.get("dimg"),
                        "dms": rd.get("dms"),
                    }
                )
    finally:
        conn.close()

    return {
        "seed": seed,
        "edge_count": len(edges),
        "edges": edges[:max_rows],
        "evidence_ids": list(evidence.keys()),
    }


def cluster_attack_storyline(
    db_path: Path | None,
    candidate_ids: list[str],
    *,
    gap_ms: int = 300_000,
) -> dict[str, Any]:
    """Group candidate physical_record_ids into ordered attack-step clusters via Union-Find."""
    unique_ids = list(dict.fromkeys(str(i).strip() for i in candidate_ids if str(i).strip()))
    if not unique_ids:
        return {"cluster_count": 0, "clusters": []}

    conn, _cols = _open_ro(db_path)
    records: dict[str, dict[str, Any]] = {}
    if conn is not None:
        try:
            # Fetch in chunks to respect SQLite bind parameter limits
            for offset in range(0, len(unique_ids), 200):
                batch = unique_ids[offset : offset + 200]
                placeholders = ",".join("?" for _ in batch)
                for r in conn.execute(f"SELECT * FROM logs WHERE did IN ({placeholders})", batch):
                    rd = _compact_row(r)
                    if rd.get("did"):
                        records[str(rd["did"])] = rd
        finally:
            conn.close()

    parent = {pid: pid for pid in unique_ids}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    # Group by shared strong entities (process key, Zeek uid/fuid, session, dstip)
    entity_buckets: dict[str, list[str]] = defaultdict(list)
    for pid in unique_ids:
        rd = records.get(pid, {})
        if rd.get("dkey"):
            entity_buckets[f"dkey:{rd['dkey']}"].append(pid)
        if rd.get("duid"):
            entity_buckets[f"duid:{rd['duid']}"].append(pid)
        for fuid in filter(None, str(rd.get("dfuid") or "").split("|")):
            entity_buckets[f"dfuid:{fuid}"].append(pid)
        if rd.get("dhost") and rd.get("dimg") and rd.get("dms") is not None:
            bucket_t = int(rd["dms"]) // max(1, gap_ms)
            entity_buckets[f"img:{rd['dhost']}:{rd['dimg']}:{bucket_t}"].append(pid)
        if rd.get("dhost") and rd.get("dsession"):
            entity_buckets[f"sess:{rd['dhost']}:{rd['dsession']}"].append(pid)
        if rd.get("ddstip") and rd.get("ddstip") != "-":
            entity_buckets[f"dstip:{rd['ddstip']}"].append(pid)

    for bucket in entity_buckets.values():
        if len(bucket) > 1:
            first = bucket[0]
            for other in bucket[1:]:
                union(first, other)

    grouped: dict[str, list[str]] = defaultdict(list)
    for pid in unique_ids:
        grouped[find(pid)].append(pid)

    clusters: list[dict[str, Any]] = []
    for members in grouped.values():
        members_sorted = sorted(members, key=lambda p: (records.get(p, {}).get("dms") or 0, p))
        times = [int(records[p]["dms"]) for p in members_sorted if p in records and records[p].get("dms") is not None]
        hosts = sorted({str(records[p]["dhost"]) for p in members_sorted if p in records and records[p].get("dhost")})
        sources = sorted({str(records[p]["dsource"]) for p in members_sorted if p in records and records[p].get("dsource")})
        images = sorted({str(records[p]["dimg"]) for p in members_sorted if p in records and records[p].get("dimg")})[:5]
        clusters.append(
            {
                "start_ms": min(times) if times else None,
                "end_ms": max(times) if times else None,
                "hosts": hosts,
                "sources": sources,
                "images": images,
                "record_count": len(members_sorted),
                "physical_ids": members_sorted,
            }
        )

    clusters.sort(key=lambda c: (c["start_ms"] if c["start_ms"] is not None else 10**18, -c["record_count"]))
    for idx, c in enumerate(clusters, start=1):
        c["step_cluster"] = f"C{idx}"
    return {"cluster_count": len(clusters), "clusters": clusters}
