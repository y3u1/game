"""Deterministic P0 agent-judgment helpers for gating, chain-gap detection, risk diagnostics, and TA auditing."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from functools import lru_cache
from pathlib import Path
from typing import Any

from submission_agent.evidence_store import EvidenceStore


_LATERAL_RE = re.compile(r"(?:psexec|wmic|winrm|ssh|rdp|smb|4624|4648|7045|lateral)", re.IGNORECASE)
_ATTACK_CMD_RE = re.compile(r"(?:encodedcommand|minidump|sekurlsa|lsadump|/dev/tcp/|bash\s+-i|nc\s+-e|comsvcs\.dll)", re.IGNORECASE)


@lru_cache(maxsize=4)
def _load_benign_baseline() -> dict[str, Any]:
    kb_dir = Path(os.environ.get("DATA_KB_DIR", str(Path(__file__).resolve().parent.parent / "data_kb")))
    p = kb_dir / "benign_baseline.json"
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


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


def match_benign_baseline(record: dict[str, Any]) -> list[str]:
    """Match a normalized or compact evidence record against data_kb/benign_baseline.json."""
    kb = _load_benign_baseline()
    if not kb:
        return []
    matches: list[str] = []
    img = str(record.get("dimg") or "").strip().lower()
    parent = str(record.get("dparent") or "").strip().lower()
    cmd = str(record.get("dcmd") or record.get("decoded_cmd") or record.get("summary") or "").strip()
    query = str(record.get("dquery") or record.get("dfile") or "").strip().lower()

    if _ATTACK_CMD_RE.search(cmd):
        return []

    img_base = img.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    parent_base = parent.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    for p_pat, c_pat in kb.get("benign_parent_child_pairs") or []:
        if parent_base == str(p_pat).lower() and img_base == str(c_pat).lower():
            matches.append("benign_parent_child")
            break

    for rx in kb.get("benign_command_regexes") or []:
        try:
            if cmd and re.search(rx, cmd):
                matches.append("benign_readonly_cmd")
                break
        except re.error:
            continue

    for prefix in kb.get("trusted_root_ca_prefixes") or []:
        if query and query.startswith(str(prefix).lower()):
            matches.append("trusted_root_ca")
            break

    if img and img in {str(x).lower() for x in (kb.get("benign_system_images") or [])}:
        if "benign_system_image" not in matches:
            matches.append("benign_system_image")

    return matches

_TA_SIGNAL_PATTERNS: dict[str, tuple[str, ...]] = {
    "TA0001": ("web", "http", "smtp", "phish", "download", "exploit", "webshell", "upload", "macro", "lnk", "initial", "post "),
    "TA0002": ("exec", "start", "bash", "powershell", "cmd", "python", "java", "wscript", "cscript", "mshta", "rundll32", "script"),
    "TA0003": ("service", "sched_task", "registry", "autorun", "run", "cron", "systemd", "startup", "bashrc", "authorized_keys", "dll", "sideload", "persistence", "7045", "4697", "account"),
    "TA0004": ("sudo", "priv", "uac", "token", "impersonat", "escalat", "4672", "setuid"),
    "TA0005": ("sideload", "hijack", "encoded", "obfuscat", "bypass", "clear", "1102", "wevtutil", "defender", "exclusion", "crash", "dump", "tzres", "masquerad", "unsigned", "evasion", "version.dll", "windowscodecs"),
    "TA0006": ("lsass", "kerberos", "4769", "4662", "ntds", "sam", "shadow", "mimikatz", "dcsync", "minidump", "comsvcs", "passwd", "credential", "keytab", "history", "adfs", "config"),
    "TA0008": ("login", "explicit_login", "4624", "4648", "7045", "psexec", "winrm", "wmic", "ssh", "rdp", "smb", "lateral"),
    "TA0011": ("zeek_", "connect", "http", "dns", "ssl", "x509", "beacon", "c2", "curl", "wget", "443", "tcp"),
}


def has_unexplained_stage0_leads(
    stage0_profile: dict[str, Any],
    tier1_ev_ids: list[str],
) -> tuple[bool, list[str]]:
    """Return (has_unexplained, summaries) for Stage-0 leads not already covered by Tier-1."""
    tier1_set = {str(x).strip().upper() for x in (tier1_ev_ids or []) if str(x).strip()}
    unexplained: list[str] = []
    seen: set[str] = set()

    def _add(label: str, ev_id: str) -> None:
        ev = str(ev_id or "").strip().upper()
        if not ev or ev in tier1_set:
            return
        msg = f"{label}({ev})"
        if msg not in seen:
            seen.add(msg)
            unexplained.append(msg)

    for s in stage0_profile.get("tier2_sigma_seeds") or []:
        if not isinstance(s, dict):
            continue
        title = str(s.get("rule") or s.get("title") or "sigma")[:40]
        for ev in s.get("ev_ids") or []:
            _add(f"tier2_sigma:{title}", str(ev))
        if s.get("ev_id"):
            _add(f"tier2_sigma:{title}", str(s["ev_id"]))

    for s in stage0_profile.get("hayabusa_takajo_seeds") or []:
        if not isinstance(s, dict):
            continue
        engine = str(s.get("engine") or "hayabusa").lower()
        level = str(s.get("level") or "").lower()
        if engine != "takajo" and level not in ("critical", "high"):
            continue
        title = str(s.get("rule") or s.get("title") or engine)[:40]
        for ev in s.get("ev_ids") or []:
            _add(f"{engine}:{title}", str(ev))
        if s.get("ev_id"):
            _add(f"{engine}:{title}", str(s["ev_id"]))

    for bucket_key, prefix in (
        ("rita_hits", "rita"),
    ):
        for item in stage0_profile.get(bucket_key) or []:
            if not isinstance(item, dict):
                continue
            detail = str(item.get("rule") or item.get("cat") or item.get("title") or prefix)[:36]
            if item.get("ev_id"):
                _add(f"{prefix}:{detail}", str(item["ev_id"]))
            for ev in item.get("ev_ids") or []:
                _add(f"{prefix}:{detail}", str(ev))

    return (len(unexplained) > 0, unexplained[:8])


def compute_chain_gap_hints(
    db_path: Path | None,
    evidence_store: EvidenceStore,
) -> list[dict[str, Any]]:
    """Detect structural attack-chain gaps across confirmed evidence and recorded steps."""
    confirmed = evidence_store.list_evidence(status="confirmed", limit=None)
    if not confirmed:
        return []
    steps = evidence_store.get_attack_steps()
    hints: list[dict[str, Any]] = []

    hosts = sorted({str(e.get("host") or "").strip().lower() for e in confirmed if str(e.get("host") or "").strip()})
    sources = {str(e.get("source") or "").strip().lower() for e in confirmed if str(e.get("source") or "").strip()}
    kinds = {str(e.get("kind") or "").strip().lower() for e in confirmed if str(e.get("kind") or "").strip()}
    ts_vals = [int(e["ts_ms"]) for e in confirmed if isinstance(e.get("ts_ms"), int) and int(e["ts_ms"]) > 0]
    win_start = (min(ts_vals) - 300_000) if ts_vals else None
    win_end = (max(ts_vals) + 300_000) if ts_vals else None

    has_lateral = bool(kinds & {"login", "explicit_login", "service_install", "sched_task", "kerberos_tgs"}) or any(
        _LATERAL_RE.search(str(e.get("summary") or "")) for e in confirmed
    )
    if len(hosts) >= 2 and not has_lateral:
        hints.append(
            {
                "gap": "missing_lateral_bridge",
                "hosts": hosts[:8],
                "window_ms": [win_start, win_end],
                "suggestion": "Multiple hosts confirmed without lateral-movement/logon bridge; query Security 4624/4648/7045, sshd, or SMB/WinRM in this window.",
            }
        )

    has_net_or_web = any(s.startswith("zeek_") or s == "web" for s in sources)
    has_host_proc = bool(sources & {"ecar", "sysmon", "security", "bash_history", "syslog"})
    if has_net_or_web and not has_host_proc:
        hints.append(
            {
                "gap": "missing_host_origin",
                "sources": sorted(sources),
                "suggestion": "Network/Web evidence confirmed without host process origin; use `expand_exact_corroboration` or query `ecar`/`sysmon`/`bash_history`.",
            }
        )

    has_connect = any(
        str(e.get("source") or "").lower() in ("ecar", "sysmon") and str(e.get("kind") or "").lower() == "connect"
        for e in confirmed
    )
    has_zeek = any(s.startswith("zeek_") for s in sources)
    if has_connect and not has_zeek and db_path is not None and db_path.is_file():
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
            has_zeek_in_db = conn.execute(
                "SELECT 1 FROM logs WHERE dsource LIKE 'zeek_%' LIMIT 1"
            ).fetchone() is not None
            conn.close()
        except Exception:
            has_zeek_in_db = False
        if has_zeek_in_db:
            hints.append(
                {
                    "gap": "missing_network_corroboration",
                    "suggestion": "Host outbound connect confirmed without Zeek twins; call `expand_exact_corroboration` on connect E00x IDs.",
                }
            )

    if len(confirmed) >= 3 and len(steps) == 0:
        hints.append(
            {
                "gap": "missing_attack_steps",
                "confirmed_count": len(confirmed),
                "suggestion": "Record chronological attack steps (`add_step`) via `update_prediction_patch` to protect the 50% Attack_Step score.",
            }
        )

    return hints[:4]


def compute_evidence_risk_diagnostics(
    db_path: Path | None,
    evidence_store: EvidenceStore,
    isolation_report: dict[str, Any],
    tier1_ev_ids: list[str],
) -> dict[str, Any]:
    """Compute host prevalence, graph isolation, and cross-source corroboration diagnostics."""
    confirmed = evidence_store.list_evidence(status="confirmed", limit=None)
    tier1_set = {str(x).strip().upper() for x in (tier1_ev_ids or []) if str(x).strip()}
    isolated_set = {str(x).strip().upper() for x in (isolation_report.get("isolated_ev_ids") or []) if str(x).strip()}

    host_sources: dict[str, set[str]] = {}
    for item in confirmed:
        h = str(item.get("host") or "").strip().lower()
        s = str(item.get("source") or "").strip().lower()
        if h and s:
            host_sources.setdefault(h, set()).add(s)

    total_hosts = 0
    db_info: dict[str, dict[str, Any]] = {}
    artifact_stats: dict[tuple[str, str], tuple[int, int]] = {}
    if db_path is not None and db_path.is_file() and confirmed:
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
            conn.row_factory = sqlite3.Row
            cols = {r[1] for r in conn.execute("PRAGMA table_info(logs)").fetchall()}
            if "dhost" in cols:
                total_hosts = int(
                    conn.execute("SELECT COUNT(DISTINCT dhost) FROM logs WHERE dhost IS NOT NULL AND dhost != ''").fetchone()[0]
                    or 0
                )
            dids = [str(item["did"]) for item in confirmed if item.get("did")]
            sel = [c for c in ("did", "dhost", "dsource", "dkind", "dimg", "dparent", "dcmd", "dfile", "dquery", "ddstip") if c in cols]
            if dids and "did" in sel:
                ph = ",".join("?" for _ in dids)
                for row in conn.execute(f"SELECT {', '.join(sel)} FROM logs WHERE did IN ({ph})", dids).fetchall():
                    rd = dict(row)
                    db_info[str(rd["did"])] = rd

                for rd in db_info.values():
                    for col in ("dimg", "dfile"):
                        val = str(rd.get(col) or "").strip()
                        if val and (col, val) not in artifact_stats and "dhost" in cols:
                            cnt, hcnt = conn.execute(
                                f"SELECT COUNT(*), COUNT(DISTINCT dhost) FROM logs WHERE {col} = ?",
                                (val,),
                            ).fetchone()
                            artifact_stats[(col, val)] = (int(cnt or 0), int(hcnt or 0))
            conn.close()
        except Exception:
            pass

    flagged_items: list[dict[str, Any]] = []
    has_high_risk_non_tier1 = False

    for item in confirmed:
        ev_id = str(item.get("ev_id") or "").upper()
        did = str(item.get("did") or "")
        rd = db_info.get(did, {})
        host = str(rd.get("dhost") or item.get("host") or "").strip().lower()
        source = str(rd.get("dsource") or item.get("source") or "").strip().lower()

        is_tier1 = ev_id in tier1_set
        is_isolated = ev_id in isolated_set
        cross_corr = len(host_sources.get(host, set())) >= 2 if host else False

        art_count = 0
        art_hosts = 0
        for col in ("dimg", "dfile"):
            val = str(rd.get(col) or "").strip()
            if val and (col, val) in artifact_stats:
                c, hc = artifact_stats[(col, val)]
                if hc > art_hosts or (hc == art_hosts and c > art_count):
                    art_count, art_hosts = c, hc

        high_prev = bool(
            not is_tier1
            and total_hosts >= 3
            and (art_hosts / max(1, total_hosts)) >= 0.5
            and art_count > 20
        )
        weak_single = bool(not is_tier1 and source in ("syslog", "text", "zeek_dns") and not cross_corr)
        benign_hits = match_benign_baseline(rd if rd else item) if not is_tier1 else []

        if not is_tier1 and (is_isolated or high_prev or weak_single or benign_hits):
            has_high_risk_non_tier1 = True
        if not is_tier1 or is_isolated:
            entry: dict[str, Any] = {
                "ev_id": ev_id,
                "host": host,
                "source": source,
                "tier1_protected": is_tier1,
                "isolated_in_graph": is_isolated,
                "high_host_prevalence": high_prev,
                "artifact_hosts": art_hosts,
                "artifact_count": art_count,
                "cross_source_corroborated": cross_corr,
                "single_weak_source": weak_single,
            }
            if benign_hits:
                entry["benign_baseline_match"] = benign_hits
            flagged_items.append(entry)

    return {
        "total_hosts": total_hosts,
        "flagged_items": flagged_items[:20],
        "has_high_risk_non_tier1": has_high_risk_non_tier1,
    }


def audit_ta_evidence_consistency(
    evidence_store: EvidenceStore,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Audit claimed ATT&CK TAs against linked confirmed evidence & detect missing candidates."""
    del db_path  # Reserved for future DB-level enrichment
    confirmed = evidence_store.list_evidence(status="confirmed", limit=None)
    if not confirmed:
        return []
    by_ev = {str(e["ev_id"]).upper(): e for e in confirmed}
    ta_claims = evidence_store.get_ta_claims()
    warnings: list[dict[str, Any]] = []

    hosts = {str(e.get("host") or "").strip().lower() for e in confirmed if str(e.get("host") or "").strip()}

    def _ev_blob(ev: dict[str, Any]) -> str:
        tags = " ".join(str(t) for t in (ev.get("semantic_tags") or []))
        return " ".join(
            [
                str(ev.get("source") or ""),
                str(ev.get("kind") or ""),
                str(ev.get("summary") or ""),
                str(ev.get("rationale") or ""),
                tags,
            ]
        ).lower()

    disamb = _load_tactic_disambiguation()
    boundaries = disamb.get("per_tactic_boundaries") or {}
    pairs = disamb.get("confusion_pairs") or {}

    for ta_id, claim in sorted(ta_claims.items()):
        ta_norm = str(ta_id).strip().upper()
        patterns = _TA_SIGNAL_PATTERNS.get(ta_norm)
        if not patterns:
            continue
        top_refs = [str(r).upper() for r in (claim.get("top_ev_ids") or [])]
        linked = [by_ev[r] for r in top_refs if r in by_ev]
        blobs = [_ev_blob(e) for e in (linked if linked else confirmed)]
        joined = " ".join(blobs)

        matched = any(p in joined for p in patterns)
        if ta_norm == "TA0008" and len(hosts) >= 2:
            matched = True
        if not matched:
            w_entry: dict[str, Any] = {
                "ta": ta_norm,
                "issue": "weak_or_mismatched_evidence",
                "detail": f"Claimed {ta_norm} has no matching {ta_norm} signal in linked evidence ({top_refs[:3]}).",
            }
            if ta_norm in boundaries:
                w_entry["do_not_claim_when"] = boundaries[ta_norm].get("do_not_claim_when", "")
            warnings.append(w_entry)

    # Detect overlapping TA inflation (e.g., TA0003 duplicating TA0005 DLL-sideloading anchors without persistence proof)
    norm_claims = {str(k).upper(): [str(x).upper() for x in (v.get("top_ev_ids") or [])] for k, v in ta_claims.items()}
    if "TA0003" in norm_claims and "TA0005" in norm_claims:
        ta3_refs = set(norm_claims["TA0003"])
        ta5_refs = set(norm_claims["TA0005"])
        if ta3_refs and ta3_refs.issubset(ta5_refs):
            ta3_blob = " ".join(_ev_blob(by_ev[r]) for r in ta3_refs if r in by_ev)
            has_persist_kw = any(
                kw in ta3_blob
                for kw in ("service", "sched_task", "7045", "4697", "4698", "cron", "systemd", "autorun", "runkey", "authorized_keys", "adfs")
            )
            if not has_persist_kw:
                w_inf: dict[str, Any] = {
                    "ta": "TA0003",
                    "issue": "overlapping_ta_inflation",
                    "detail": "TA0003 shares the exact same anchor(s) as TA0005 without an independent persistence artifact.",
                }
                if "TA0005_vs_TA0003" in pairs:
                    w_inf["disambiguation"] = pairs["TA0005_vs_TA0003"].get("rule", "")
                warnings.append(w_inf)

    # Check obvious missing candidate TAs
    all_blob = " ".join(_ev_blob(e) for e in confirmed)
    all_sources = {str(e.get("source") or "").strip().lower() for e in confirmed}
    has_c2_proof = bool(
        ("zeek_ssl" in all_sources and "zeek_x509" in all_sources)
        or "beacon" in all_blob
        or ("rita" in all_blob and "c2" in all_blob)
    )
    if has_c2_proof and "TA0011" not in {k.upper() for k in ta_claims}:
        warnings.append(
            {
                "ta": "TA0011",
                "issue": "missing_candidate_ta",
                "detail": "Confirmed evidence includes Zeek SSL+X509 or RITA C2 beacon signals, but TA0011 is not claimed.",
            }
        )

    return warnings[:8]
