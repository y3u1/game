"""Dual-engine Zircolite integration (Unified Cross-Source + Curated Sigma).

Engine 1 (Tier 1 - Unified):
    Normalizes Sysmon XML, Security XML, ECAR JSON, Zeek JSON, Syslog, and Bash
    history into one indexed SQLite database (`unified.db`) via Zircolite
    `--unified-db` and runs high-precision cross-source rules (`unified_rules.json`).

Engine 2 (Tier 2 - Curated Sigma):
    Runs curated low-FP Sigma rules (`sigma_high_precision.json`) across Windows
    XML, ECAR-enriched JSONL, and Zeek JSONL, mapping every hit back to its exact
    `physical_record_id` from `Label_Index.json`.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import uuid
import xml.etree.ElementTree as ET
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.log_store import ScenarioLogStore
from submission_agent.unified_engine import UnifiedZircoliteEngine, WEB_ACCESS_RE


# Mapping from Sigma ATT&CK tactic tag names to MITRE ATT&CK TA IDs
SIGMA_TACTIC_TO_TA: dict[str, str] = {
    "reconnaissance": "TA0043",
    "resource_development": "TA0042",
    "initial_access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege_escalation": "TA0004",
    "defense_evasion": "TA0005",
    "credential_access": "TA0006",
    "discovery": "TA0007",
    "lateral_movement": "TA0008",
    "collection": "TA0009",
    "command_and_control": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
}

TA_TAG_RE = re.compile(r"^attack\.(ta\d{4})$", re.IGNORECASE)
XML_EVENT_RECORD_ID_RE = re.compile(r"<EventRecordID[^>]*>(\d+)</EventRecordID>")

LEVEL_PRIORITY: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "informational": 0,
}

# ECAR (object, action) -> (Channel, Sysmon/Security EventID) mapping so general
# Sigma rules also match ECAR events without losing raw ECAR fields.
ECAR_TO_WINDOWS_EVENT: dict[tuple[str, str], tuple[str, int]] = {
    ("PROCESS", "CREATE"): ("Microsoft-Windows-Sysmon/Operational", 1),
    ("FILE", "WRITE"): ("Microsoft-Windows-Sysmon/Operational", 11),
    ("FLOW", "START"): ("Microsoft-Windows-Sysmon/Operational", 3),
    ("SHELL", "COMMAND"): ("Microsoft-Windows-Sysmon/Operational", 1),
    ("FLOW", "CONNECT"): ("Microsoft-Windows-Sysmon/Operational", 3),
    ("PROCESS", "TERMINATE"): ("Microsoft-Windows-Sysmon/Operational", 5),
    ("MODULE", "LOAD"): ("Microsoft-Windows-Sysmon/Operational", 7),
    ("THREAD", "REMOTE_CREATE"): ("Microsoft-Windows-Sysmon/Operational", 8),
    ("PROCESS", "OPEN"): ("Microsoft-Windows-Sysmon/Operational", 10),
    ("FILE", "CREATE"): ("Microsoft-Windows-Sysmon/Operational", 11),
    ("REGISTRY", "MODIFY"): ("Microsoft-Windows-Sysmon/Operational", 13),
    ("FILE", "DELETE"): ("Microsoft-Windows-Sysmon/Operational", 23),
    ("USER_SESSION", "LOGIN"): ("Security", 4624),
    ("USER_SESSION", "LOGOUT"): ("Security", 4634),
}

SUMMARY_EVENT_FIELDS: tuple[str, ...] = (
    "SystemTime",
    "UtcTime",
    "dms",
    "dsource",
    "dkind",
    "dhost",
    "dimg",
    "dcmd",
    "dparent",
    "dfile",
    "duser",
    "ddstip",
    "ddport",
    "duid",
    "dfuid",
    "Computer",
    "Channel",
    "EventID",
    "Image",
    "ParentImage",
    "CommandLine",
    "ImageLoaded",
    "TargetFilename",
    "TargetObject",
    "DestinationIp",
    "DestinationPort",
    "query",
)


def extract_ta_ids_from_tags(tags: list[str] | None) -> list[str]:
    """Extract canonical ATT&CK TAxxxx IDs from Sigma/Zircolite rule tags."""
    if not tags:
        return []
    found: list[str] = []
    for raw_tag in tags:
        tag = str(raw_tag).strip().lower()
        m = TA_TAG_RE.match(tag)
        if m:
            ta = m.group(1).upper()
            if ta not in found:
                found.append(ta)
            continue
        if tag.startswith("attack."):
            name = tag.removeprefix("attack.").replace("-", "_")
            ta = SIGMA_TACTIC_TO_TA.get(name)
            if ta and ta not in found:
                found.append(ta)
    return found


def resolve_zircolite_home() -> Path | None:
    """Locate Zircolite installation directory containing config/config.yaml."""
    candidates = []
    env_home = os.environ.get("ZIRCOLITE_HOME", "").strip()
    if env_home:
        candidates.append(Path(env_home))
    candidates.extend(
        [
            Path("/opt/zircolite"),
            Path(__file__).resolve().parent.parent / "third_party" / "zircolite",
        ]
    )
    for path in candidates:
        if (path / "config" / "config.yaml").is_file():
            return path
    return None


def resolve_rules_dir() -> Path | None:
    """Locate the custom rules directory."""
    candidates = []
    env_dir = os.environ.get("RULES_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.extend(
        [
            Path("/opt/contest/rules"),
            Path(__file__).resolve().parent.parent / "rules",
        ]
    )
    for path in candidates:
        if path.is_dir():
            return path
    return None


def is_zircolite_ruleset_json(path: Path) -> bool:
    """Return True if ``path`` is a valid compiled Zircolite JSON ruleset."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return False
    return (
        isinstance(data, list)
        and bool(data)
        and isinstance(data[0], dict)
        and "rule" in data[0]
        and "title" in data[0]
    )


def _is_unified_schema_ruleset(path: Path) -> bool:
    """Detect rulesets written against the unified `dsource`/`dkind`/`did` schema."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list) and data and isinstance(data[0], dict):
            sql = " ".join(str(x) for x in (data[0].get("rule") or []))
            return "dsource" in sql and "dkind" in sql
    except Exception:
        pass
    return False


def discover_rulesets(rules_dir: Path | None = None) -> list[Path]:
    """Discover standard Sigma/Zircolite rulesets (preferring curated low-FP rules)."""
    root = rules_dir or resolve_rules_dir()
    if root is None or not root.is_dir():
        return []

    # 1. Prefer verified 0-FP generalizable final_rules.json (SigmaHQ + Zircolite),
    #    merged with curated/sigma_high_precision.json when both exist.
    merged: list[Path] = []
    for preferred in (
        root / "final_rules.json",
        root / "curated" / "sigma_high_precision.json",
    ):
        if preferred.is_file() and is_zircolite_ruleset_json(preferred):
            merged.append(preferred)
    if merged:
        return merged

    # 2. Otherwise discover valid non-unified Zircolite JSON rulesets
    json_rulesets: list[Path] = []
    for json_file in sorted(root.rglob("*.json")):
        if json_file.name == "release-manifest.json":
            continue
        if is_zircolite_ruleset_json(json_file) and not _is_unified_schema_ruleset(json_file):
            json_rulesets.append(json_file)

    yaml_files = sorted(
        f
        for f in (list(root.rglob("*.yml")) + list(root.rglob("*.yaml")))
        if not (json_rulesets and "original-yaml" in f.parts)
    )

    rulesets: list[Path] = list(json_rulesets)
    if yaml_files:
        yaml_dirs = sorted({f.parent for f in yaml_files})
        selected_dirs: list[Path] = []
        for d in yaml_dirs:
            if d == root:
                for yf in yaml_files:
                    if yf.parent == root:
                        rulesets.append(yf)
            elif not any(d.is_relative_to(existing) for existing in selected_dirs):
                selected_dirs.append(d)
        rulesets.extend(selected_dirs)
    return rulesets


_ROUTED_CACHE_LOCK = threading.Lock()
_ROUTED_RULESET_CACHE: dict[tuple[str, ...], dict[str, Path]] = {}


def classify_sigma_rule_bucket(rule: dict[str, Any]) -> list[str]:
    """Classify a compiled Zircolite JSON rule into 10 active log-type buckets by logsource & channel."""
    ls = rule.get("logsource") or {}
    product = str(ls.get("product") or "").strip().lower()
    category = str(ls.get("category") or "").strip().lower()
    service = str(ls.get("service") or "").strip().lower()
    raw_ch = rule.get("channel") or []
    channels = [str(c).strip().lower() for c in (raw_ch if isinstance(raw_ch, list) else [raw_ch]) if str(c).strip()]

    from submission_agent.unified_engine import windows_source
    if product == "windows":
        recognized = {windows_source(ch) for ch in channels} - {"other_win", "application"}
        if recognized:
            return sorted(recognized)
        services = {"system":"system", "defender":"defender", "windefend":"defender", "powershell":"powershell",
                    "powershell-classic":"powershell", "taskscheduler":"taskscheduler", "wmi":"wmi", "other_win":"other_win"}
        if service in services:
            return [services[service]]
    if service == "security" or "security" in channels:
        return ["security"]
    if product == "windows":
        return ["sysmon"]
    if product == "linux":
        if service in ("auth", "sshd", "sudo", "syslog"):
            return ["linux_auth"]
        return ["linux"]
    if category == "webserver":
        return ["web"]
    if category == "proxy":
        return ["web", "zeek_http"]
    if service == "dns" or category == "dns":
        return ["zeek_dns"]
    if service == "http":
        return ["zeek_http"]
    if product == "zeek":
        if service in ("ssl", "x509"):
            return ["zeek_ssl_x509"]
        if service == "smtp":
            return ["zeek_smtp"]
        if service in ("files", "pe"):
            return ["zeek_files_pe"]
        return [f"zeek_{service or 'other'}"]
    return ["sysmon"]


CERTIFICATE_FIELDS = {
    "certificate.subject": "zeekcertsubject", "certificate.issuer": "zeekcertissuer",
    "certificate.sig_alg": "zeekcertsigalg", "certificate.key_length": "zeekcertkeylength",
}


def split_rulesets_by_log_type(ruleset_paths: list[Path], out_dir: Path) -> dict[str, Path]:
    """Split compiled Zircolite JSON rulesets once into deduplicated per-log-type bucket files."""
    cache_key = tuple(str(p.resolve()) for p in ruleset_paths) + (str(out_dir.resolve()),)
    with _ROUTED_CACHE_LOCK:
        cached = _ROUTED_RULESET_CACHE.get(cache_key)
        if cached is not None and all(p.is_file() for p in cached.values()):
            return dict(cached)

    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    seen_keys: set[tuple[str, str]] = set()
    for rs in ruleset_paths:
        try:
            data = json.loads(rs.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, list):
            continue
        for rule in data:
            if not isinstance(rule, dict):
                continue
            r_id = str(rule.get("id") or rule.get("title") or "")
            for b in classify_sigma_rule_bucket(rule):
                dedup_key = (b, r_id)
                if r_id and dedup_key in seen_keys:
                    continue
                if r_id:
                    seen_keys.add(dedup_key)
                compiled = rule
                if b == "zeek_ssl_x509" and isinstance(rule.get("rule"), list):
                    queries = []
                    for query in rule["rule"]:
                        for original, column in CERTIFICATE_FIELDS.items():
                            query = query.replace(f"`{original}`", f"`{column}`")
                        queries.append(query)
                    compiled = dict(rule, rule=queries)
                buckets[b].append(compiled)

    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for b_name, r_list in sorted(buckets.items()):
        if not r_list:
            continue
        bp = out_dir / f"rules_{b_name}.json"
        bp.write_text(json.dumps(r_list, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        written[b_name] = bp

    with _ROUTED_CACHE_LOCK:
        _ROUTED_RULESET_CACHE[cache_key] = dict(written)
    return written


def _is_linux_ecar_event(obj: dict[str, Any]) -> bool:
    props = obj.get("properties")
    if isinstance(props, dict):
        for k in ("image_path", "file_path", "parent_image_path"):
            val = str(props.get(k) or "")
            if val.startswith("/"):
                return True
            if ":\\" in val:
                return False
    host = str(obj.get("hostname") or "").lower()
    return any(tok in host for tok in ("lnx", "linux", "ubuntu", "centos", "debian"))


def enrich_ecar_for_sigma(obj: dict[str, Any]) -> dict[str, Any]:
    """Add Sigma/Sysmon/Linux-compatible alias fields to an ECAR JSON event."""
    props = obj.get("properties")
    if not isinstance(props, dict):
        return obj
    key = (str(obj.get("object", "")), str(obj.get("action", "")))
    mapping = ECAR_TO_WINDOWS_EVENT.get(key)
    out = dict(obj)
    if mapping is not None:
        channel, eid = mapping
        out.setdefault("Channel", channel)
        out.setdefault("EventID", eid)
    else:
        eid = 0
    if obj.get("hostname"):
        out.setdefault("Computer", obj["hostname"])
    if obj.get("principal"):
        out.setdefault("User", obj["principal"])
        out.setdefault("TargetUserName", obj["principal"])
    if props.get("image_path"):
        out.setdefault("Image", props["image_path"])
        out.setdefault("NewProcessName", props["image_path"])
    command = props.get("command_line") or (props.get("payload") if key == ("SHELL", "COMMAND") else None)
    if command:
        out.setdefault("CommandLine", command)
    if props.get("parent_image_path"):
        out.setdefault("ParentImage", props["parent_image_path"])
        out.setdefault("ParentProcessName", props["parent_image_path"])
    if props.get("file_path"):
        if eid == 7:
            out.setdefault("ImageLoaded", props["file_path"])
        elif eid == 13:
            out.setdefault("TargetObject", props["file_path"])
        else:
            out.setdefault("TargetFilename", props["file_path"])
    if props.get("dst_ip"):
        out.setdefault("DestinationIp", props["dst_ip"])
    if props.get("dst_port") is not None:
        p_val = str(props["dst_port"])
        out.setdefault("DestinationPort", int(p_val) if p_val.isdigit() else props["dst_port"])
    if props.get("src_ip"):
        out.setdefault("SourceIp", props["src_ip"])
        out.setdefault("IpAddress", props["src_ip"])
    if props.get("logon_type") is not None:
        lt_str = str(props["logon_type"]).strip()
        out.setdefault("LogonType", int(lt_str) if lt_str.isdigit() else lt_str)
    return out


@dataclass
class ZircoliteRunResult:
    """Combined output of Tier-1 (Unified) and Tier-2 (Curated Sigma) scans."""

    files_scanned: list[str] = field(default_factory=list)
    rulesets_used: list[str] = field(default_factory=list)
    unified_detections: list[dict[str, Any]] = field(default_factory=list)
    sigma_detections: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    output_file: Path | None = None
    unified_db_path: Path | None = None

    @property
    def detections(self) -> list[dict[str, Any]]:
        return [*self.unified_detections, *self.sigma_detections]

    def all_matched_physical_ids(self) -> list[str]:
        seen: dict[str, None] = {}
        for det in self.detections:
            for m in det.get("matches", []):
                pid = m.get("physical_record_id")
                if pid:
                    seen[pid] = None
        return list(seen.keys())

    def synthesize_fallback_prediction(self) -> dict[str, Any]:
        """Build a high-precision predict.json without drowning in noisy alerts.

        Priority:
        1. If Tier-1 unified cross-source rules matched, use them directly (ranked
           by severity, timestamp, id; top 3 per TA) for maximum precision.
        2. Otherwise (unseen B-board scenario with no Tier-1 hit), keep ONLY
           high/critical curated Sigma rules with <= 15 hits per rule to preserve
           Precision (which contributes to StepScore and physical F1).
        """
        if self.unified_detections:
            rankings: dict[str, dict[str, tuple[int, int, str]]] = defaultdict(dict)
            all_ids: set[str] = set()
            for det in self.unified_detections:
                ta_ids = det.get("ta_ids") or extract_ta_ids_from_tags(det.get("tags"))
                sev = LEVEL_PRIORITY.get(str(det.get("rule_level", "")).lower(), 2)
                for m in det.get("matches", []):
                    pid = m.get("physical_record_id")
                    if not pid:
                        continue
                    all_ids.add(pid)
                    dms = int(m.get("dms") or 0)
                    order = (-sev, dms, pid)
                    for ta in ta_ids:
                        prev = rankings[ta].get(pid, order)
                        rankings[ta][pid] = min(prev, order)
            return {
                "ta_physical_ids": {
                    ta: sorted(ranks, key=ranks.__getitem__)[:3]
                    for ta, ranks in sorted(rankings.items())
                    if ranks
                },
                "physical_id_set": sorted(all_ids),
            }

        # Fallback for unseen scenarios without Tier-1 hits: strict precision filter
        ranked_sigma = sorted(
            self.sigma_detections,
            key=lambda d: (
                -LEVEL_PRIORITY.get(str(d.get("rule_level", "")).lower(), 0),
                len(d.get("matches", [])),
            ),
        )
        ta_candidates: dict[str, list[str]] = {}
        physical_ids: dict[str, None] = {}
        for det in ranked_sigma:
            lvl = str(det.get("rule_level", "")).lower()
            matches = [m for m in det.get("matches", []) if m.get("physical_record_id")]
            # Avoid noisy rules ruining precision in unattended fallback mode
            if lvl not in ("critical", "high") or len(matches) > 15:
                continue
            ta_ids = det.get("ta_ids") or extract_ta_ids_from_tags(det.get("tags"))
            for m in matches:
                pid = m["physical_record_id"]
                physical_ids[pid] = None
                for ta in ta_ids:
                    bucket = ta_candidates.setdefault(ta, [])
                    if pid not in bucket and len(bucket) < 3:
                        bucket.append(pid)

        return {
            "ta_physical_ids": {ta: pids for ta, pids in sorted(ta_candidates.items()) if pids},
            "physical_id_set": list(physical_ids.keys()),
        }

    def format_summary_for_agent(self, max_rules: int = 40, max_matches_per_rule: int = 8) -> str:
        lines = [
            f"Zircolite dual-engine scan complete: "
            f"Tier-1 (Unified Cross-Source)={len(self.unified_detections)} rule(s), "
            f"Tier-2 (Curated Sigma)={len(self.sigma_detections)} rule(s).",
            f"Unified SQLite DB: {self.unified_db_path or '(not built)'}",
            f"Full enriched JSON: {self.output_file}",
        ]
        if self.warnings:
            lines.append("Warnings: " + "; ".join(self.warnings[:5]))

        def _render_section(label: str, items: list[dict[str, Any]]) -> None:
            if not items:
                lines.append(f"\n=== {label}: 0 detections ===")
                return
            ranked = sorted(
                items,
                key=lambda d: (
                    -LEVEL_PRIORITY.get(str(d.get("rule_level", "")).lower(), 0),
                    len(d.get("matches", [])),
                ),
            )
            lines.append(f"\n=== {label}: {len(ranked)} rule(s) matched ===")
            for idx, det in enumerate(ranked[:max_rules], start=1):
                title = det.get("title", "Untitled")
                level = str(det.get("rule_level", "unknown")).upper()
                ta_ids = det.get("ta_ids", [])
                matches = det.get("matches", [])
                lines.append(
                    f"[{idx}] [{level}] {title} | TA={ta_ids} | matches={len(matches)}"
                )
                for m in matches[:max_matches_per_rule]:
                    pid = m.get("physical_record_id") or "<unmapped>"
                    fp = m.get("filepath") or ""
                    ln = m.get("linenumber")
                    brief = {
                        k: str(m[k])[:140]
                        for k in SUMMARY_EVENT_FIELDS
                        if k in m and m[k] not in (None, "")
                    }
                    lines.append(
                        f"    - id={pid} ({fp}:{ln}) {json.dumps(brief, ensure_ascii=False)}"
                    )
                if len(matches) > max_matches_per_rule:
                    extra_pids = [
                        m["physical_record_id"]
                        for m in matches[max_matches_per_rule:]
                        if m.get("physical_record_id")
                    ]
                    lines.append(
                        f"    ... +{len(matches) - max_matches_per_rule} more matches "
                        f"(sample IDs: {extra_pids[:15]})"
                    )

        _render_section("TIER 1: UNIFIED CROSS-SOURCE CORRELATIONS (HIGH PRECISION)", self.unified_detections)
        _render_section("TIER 2: CURATED HIGH-PRECISION SIGMA LEADS (VERIFY & CORRELATE)", self.sigma_detections)
        return "\n".join(lines)


def rule_run_status(output, detections, rules_path):
    """Preserve rule evaluation failures separately from successful empty scans."""
    perf_path = output.with_name(f"performance-{output.stem}.json")
    try:
        files = json.loads(perf_path.read_text(encoding="utf-8"))["files"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return {"status": "unverified", "detail": str(exc)}
    errors = {title: why for entry in files for title, why in entry.get("rule_errors", {}).items()}
    hits = {r.get("id") or r.get("title") for r in detections if isinstance(r, dict)}
    rules = json.loads(rules_path.read_text(encoding="utf-8"))
    statuses = {}
    for rule in rules:
        key = rule.get("id") or rule.get("title")
        status = "no_reported_match"
        if rule.get("title") in errors:
            status = "error"
        elif key in hits:
            status = "matched"
        statuses[key] = status
    partial = bool(errors) or any(row.get("status") not in (None, "ok", "complete", "completed", "success") for row in files)
    return {"status": "partial" if partial else "completed", "rules": statuses, "errors": errors,
            "prefilter_pruned": sum(row.get("pruned_rules", 0) or 0 for row in files)}


class ZircoliteRunner:
    """Runs Unified Cross-Source + Curated Sigma Zircolite scans."""

    def __init__(
        self,
        log_store: ScenarioLogStore,
        workdir: Path,
        *,
        zircolite_home: Path | None = None,
        rules_dir: Path | None = None,
    ) -> None:
        self.log_store = log_store
        self.workdir = workdir
        self.zircolite_home = zircolite_home or resolve_zircolite_home()
        self.rules_dir = rules_dir or resolve_rules_dir()
        self.unified_engine = UnifiedZircoliteEngine(
            log_store=self.log_store,
            workdir=self.workdir,
            rules_dir=self.rules_dir,
        )
        self._xml_record_id_index: dict[str, dict[str, int]] = {}

    def _build_xml_record_id_map(self, rel_fp: str) -> dict[str, int]:
        if rel_fp not in self._xml_record_id_index:
            mapping: dict[str, int] = {}
            abs_path = self.log_store.rel_to_abs[rel_fp]
            blocks = self.log_store._cached_xml_events(abs_path)
            for idx, block in enumerate(blocks, start=1):
                m = XML_EVENT_RECORD_ID_RE.search(block)
                if m:
                    mapping[m.group(1)] = idx
            self._xml_record_id_index[rel_fp] = mapping
        return self._xml_record_id_index[rel_fp]

    def _stage_jsonl_with_ids(self, rel_fp: str, stage_dir: Path) -> Path:
        """Stage a JSONL copy injecting physical_record_id (and Sigma aliases for ECAR)."""
        stage_dir.mkdir(parents=True, exist_ok=True)
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", rel_fp)
        staged_path = stage_dir / safe_name
        abs_path = self.log_store.rel_to_abs[rel_fp]
        is_ecar = abs_path.name == "ecar.json"
        line_map = self.log_store.file_line_to_id[rel_fp]
        lines = self.log_store._cached_lines(abs_path)

        with staged_path.open("w", encoding="utf-8") as out:
            for ln, pid in sorted(line_map.items()):
                if ln - 1 >= len(lines):
                    continue
                raw = lines[ln - 1].strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    if is_ecar:
                        obj = enrich_ecar_for_sigma(obj)
                    obj["physical_record_id"] = pid
                    obj["__source_filepath__"] = rel_fp
                    obj["__source_linenumber__"] = ln
                    out.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
        return staged_path

    def _windows_records(self, rel_files):
        _int_fields = {"LogonType", "ProcessId", "ParentProcessId", "DestinationPort", "SourcePort"}
        for rel_fp in rel_files:
            abs_path = self.log_store.rel_to_abs[rel_fp]
            if abs_path.suffix.lower() != ".xml":
                records = self.log_store._cached_lines(abs_path)
                for ln, pid in sorted(self.log_store.file_line_to_id[rel_fp].items()):
                    if ln > len(records):
                        continue
                    try:
                        raw = json.loads(records[ln-1])
                    except json.JSONDecodeError:
                        continue
                    event = raw.get("Event", raw)
                    system = event.get("System", {})
                    number = system.get("EventID")
                    if isinstance(number, dict):
                        number = number.get("#text") or number.get("Value")
                    fields = event.get("EventData", {})
                    if isinstance(fields,dict) and "Data" in fields:
                        fields = fields["Data"]
                    if isinstance(fields,list):
                        fields = {r.get("Name") or r.get("@Name"): r.get("#text") or r.get("Value")
                                  for r in fields if isinstance(r,dict)}
                    rec = dict(fields) if isinstance(fields,dict) else {}
                    rec.update(physical_record_id=pid, Channel=system.get("Channel"), Computer=system.get("Computer"),
                               EventID=int(number) if str(number).isdigit() else number,
                               __source_filepath__=rel_fp,__source_linenumber__=ln)
                    yield rel_fp, rec
                continue
            blocks = self.log_store._cached_xml_events(abs_path)
            line_map = self.log_store.file_line_to_id[rel_fp]
            for ln, pid in sorted(line_map.items()):
                if ln - 1 >= len(blocks):
                    continue
                try:
                    root = ET.fromstring(blocks[ln - 1])
                except ET.ParseError:
                    continue
                sys_el = root.find("./{*}System")
                if sys_el is None:
                    continue
                rec: dict[str, Any] = {
                    "physical_record_id": pid,
                    "__source_filepath__": rel_fp,
                    "__source_linenumber__": ln,
                }
                provider = sys_el.find("./{*}Provider")
                if provider is not None:
                    rec["Provider"] = provider.get("Name")
                ch = sys_el.findtext("./{*}Channel")
                if ch:
                    rec["Channel"] = ch
                comp = sys_el.findtext("./{*}Computer")
                if comp:
                    rec["Computer"] = comp
                eid_txt = sys_el.findtext("./{*}EventID")
                if eid_txt is not None:
                    rec["EventID"] = int(eid_txt) if eid_txt.isdigit() else eid_txt
                erid_txt = sys_el.findtext("./{*}EventRecordID")
                if erid_txt is not None:
                    rec["EventRecordID"] = int(erid_txt) if erid_txt.isdigit() else erid_txt
                t_el = sys_el.find("./{*}TimeCreated")
                if t_el is not None and t_el.get("SystemTime"):
                    rec["SystemTime"] = t_el.get("SystemTime")
                for d_el in root.findall("./{*}EventData/{*}Data"):
                    k = d_el.get("Name")
                    v = d_el.text
                    if k and v is not None:
                        rec[k] = int(v) if (k in _int_fields and v.isdigit()) else v
                yield rel_fp, rec

    def _stage_windows_channels(self, rel_files, stage_dir):
        from contextlib import ExitStack
        from submission_agent.unified_engine import windows_source
        stage_dir.mkdir(parents=True, exist_ok=True)
        paths, sources, handles = {}, defaultdict(set), {}
        with ExitStack() as opened:
            for rel, record in self._windows_records(rel_files):
                channel = windows_source(record.get("Channel"), record.get("Provider"))
                if channel == "application":
                    channel = "other_win"
                if channel not in handles:
                    paths[channel] = stage_dir / f"bucket_{channel}.jsonl"
                    handles[channel] = opened.enter_context(paths[channel].open("w", encoding="utf8"))
                sources[channel].add(rel)
                handles[channel].write(json.dumps(record, ensure_ascii=False) + "\n")
        return [(channel, path, sorted(sources[channel])) for channel, path in paths.items()]

    def _stage_ecar_buckets_jsonl(
        self,
        ecar_files: list[str],
        bash_files: list[str],
        win_path: Path,
        linux_path: Path,
    ) -> tuple[int, int]:
        """Route ECAR + bash_history events into merged Windows & Linux JSONL buckets."""
        win_path.parent.mkdir(parents=True, exist_ok=True)
        win_cnt = 0
        lnx_cnt = 0
        with win_path.open("w", encoding="utf-8") as w_out, linux_path.open("w", encoding="utf-8") as l_out:
            for rel_fp in ecar_files:
                abs_path = self.log_store.rel_to_abs[rel_fp]
                lines = self.log_store._cached_lines(abs_path)
                line_map = self.log_store.file_line_to_id[rel_fp]
                for ln, pid in sorted(line_map.items()):
                    if ln - 1 >= len(lines):
                        continue
                    raw = lines[ln - 1].strip()
                    if not raw:
                        continue
                    try:
                        obj = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    is_lnx = _is_linux_ecar_event(obj)
                    enriched = enrich_ecar_for_sigma(obj)
                    enriched["physical_record_id"] = pid
                    enriched["__source_filepath__"] = rel_fp
                    enriched["__source_linenumber__"] = ln
                    line_s = json.dumps(enriched, ensure_ascii=False, separators=(",", ":")) + "\n"
                    if is_lnx:
                        l_out.write(line_s)
                        lnx_cnt += 1
                    else:
                        w_out.write(line_s)
                        win_cnt += 1

            for rel_fp in bash_files:
                abs_path = self.log_store.rel_to_abs[rel_fp]
                records = self.log_store._cached_bash_records(abs_path)
                line_map = self.log_store.file_line_to_id[rel_fp]
                user_stem = abs_path.stem
                for ln, pid in sorted(line_map.items()):
                    if ln - 1 >= len(records):
                        continue
                    cmd = "\n".join(records[ln - 1]["command_lines"]).strip()
                    if not cmd:
                        continue
                    rec = {
                        "Image": "/bin/bash",
                        "CommandLine": cmd,
                        "User": user_stem,
                        "physical_record_id": pid,
                        "__source_filepath__": rel_fp,
                        "__source_linenumber__": ln,
                    }
                    l_out.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
                    lnx_cnt += 1
        return win_cnt, lnx_cnt

    def _stage_web_bucket_jsonl(self, rel_files: list[str], out_path: Path) -> int:
        """Parse web_access.log CLF lines into Sigma webserver/proxy JSONL."""
        out_path.parent.mkdir(parents=True, exist_ok=True)
        count = 0
        with out_path.open("w", encoding="utf-8") as out:
            for rel_fp in rel_files:
                abs_path = self.log_store.rel_to_abs[rel_fp]
                lines = self.log_store._cached_lines(abs_path)
                line_map = self.log_store.file_line_to_id[rel_fp]
                host_guess = abs_path.parent.name.lower()
                for ln, pid in sorted(line_map.items()):
                    if ln - 1 >= len(lines):
                        continue
                    raw = lines[ln - 1].rstrip("\r\n")
                    m = WEB_ACCESS_RE.match(raw)
                    if not m:
                        continue
                    src_ip, _user, _ts, method, uri, status_s, _bytes_s, referer, ua = m.groups()
                    stem, _, q = uri.partition("?")
                    rec = {
                        "c-ip": src_ip,
                        "cs-host": host_guess,
                        "cs-method": method,
                        "c-uri": uri,
                        "cs-uri-stem": stem,
                        "cs-uri-query": uri if not q else q,
                        "sc-status": int(status_s) if status_s.isdigit() else status_s,
                        "cs-referer": referer or "",
                        "cs-user-agent": ua or "",
                        "c-useragent": ua or "",
                        "physical_record_id": pid,
                        "__source_filepath__": rel_fp,
                        "__source_linenumber__": ln,
                    }
                    out.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
                    count += 1
        return count

    def _stage_syslog_bucket_jsonl(self, rel_files: list[str], out_path: Path) -> int:
        """Stage syslog.log lines into ONE Sigma-compatible JSONL bucket for linux_auth rules."""
        out_path.parent.mkdir(parents=True, exist_ok=True)
        rfc5424_re = re.compile(r"<\d+>\d+ \S+ (\S+) (\S+) \S+ \S+ \S+ (.*)")
        rfc3164_re = re.compile(r"^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+(\S+)\s+([^\s:\[]+)(?:\[\d+\])?:\s*(.*)$")
        count = 0
        with out_path.open("w", encoding="utf-8") as out:
            for rel_fp in rel_files:
                abs_path = self.log_store.rel_to_abs[rel_fp]
                lines = self.log_store._cached_lines(abs_path)
                line_map = self.log_store.file_line_to_id[rel_fp]
                parts = Path(rel_fp).parts
                host_guess = parts[1] if len(parts) >= 3 and parts[0] == "data" else (parts[0] if parts else "")
                for ln, pid in sorted(line_map.items()):
                    if ln - 1 >= len(lines):
                        continue
                    raw = lines[ln - 1].rstrip("\r\n")
                    if not raw.strip():
                        continue
                    host, app, msg = host_guess, "", raw
                    m5 = rfc5424_re.fullmatch(raw)
                    if m5:
                        host, app, msg = m5.groups()
                    else:
                        m3 = rfc3164_re.match(raw)
                        if m3:
                            host, app, msg = m3.groups()
                    rec = {
                        "host": host or host_guess,
                        "app": app,
                        "message": msg,
                        "raw": raw[:600],
                        "physical_record_id": pid,
                        "__source_filepath__": rel_fp,
                        "__source_linenumber__": ln,
                    }
                    out.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
                    count += 1
        return count

    def _stage_zeek_bucket_jsonl(self, rel_files: list[str], out_path: Path, *, is_http: bool = False) -> int:
        """Merge Zeek dns.json or http.json into ONE Sigma-compatible JSONL bucket."""
        out_path.parent.mkdir(parents=True, exist_ok=True)
        count = 0
        with out_path.open("w", encoding="utf-8") as out:
            for rel_fp in rel_files:
                abs_path = self.log_store.rel_to_abs[rel_fp]
                lines = self.log_store._cached_lines(abs_path)
                line_map = self.log_store.file_line_to_id[rel_fp]
                for ln, pid in sorted(line_map.items()):
                    if ln - 1 >= len(lines):
                        continue
                    raw = lines[ln - 1].strip()
                    if not raw:
                        continue
                    try:
                        obj = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    if any(key.startswith("certificate.") for key in obj):
                        for original, column in CERTIFICATE_FIELDS.items():
                            if original in obj:
                                obj[column] = obj[original]
                    if is_http:
                        uri = str(obj.get("uri") or "")
                        ua = str(obj.get("user_agent") or "")
                        obj.setdefault("c-uri", uri)
                        obj.setdefault("cs-uri-query", uri)
                        obj.setdefault("c-useragent", ua)
                        obj.setdefault("cs-user-agent", ua)
                        obj.setdefault("cs-host", obj.get("host") or obj.get("id.resp_h") or "")
                        obj.setdefault("cs-method", obj.get("method") or "")
                        sc = obj.get("status_code")
                        if sc is not None:
                            obj.setdefault("sc-status", sc)
                    obj["physical_record_id"] = pid
                    obj["__source_filepath__"] = rel_fp
                    obj["__source_linenumber__"] = ln
                    out.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
                    count += 1
        return count

    def _invoke_zircolite_cli(
        self,
        *,
        events_path: Path,
        format_flag: str | None,
        rulesets: list[Path],
        output_json: Path,
        min_level: str | None = None,
        pipelines: list[str] | None = None,
        timeout_seconds: int = 180,
    ) -> tuple[int, str]:
        cmd = [
            sys.executable,
            "-m",
            "zircolite",
            "--events",
            str(events_path),
            "-o",
            str(output_json),
            "-l",
            str(output_json.with_suffix(".log")),
            "--performance-json", str(output_json.with_name(f"performance-{output_json.stem}.json")),
            "-q",
        ]
        if self.zircolite_home:
            cfg = self.zircolite_home / "config" / "config.yaml"
            if cfg.is_file():
                cmd.extend(["-c", str(cfg)])
        if format_flag:
            cmd.append(format_flag)
        for rs in rulesets:
            cmd.extend(["-r", str(rs)])
        if min_level:
            cmd.extend(["--min-level", min_level])
        has_yaml = any(
            rs.is_dir() or rs.suffix.lower() in (".yml", ".yaml")
            for rs in rulesets
        )
        if has_yaml and pipelines:
            for p in pipelines:
                if p.strip():
                    cmd.extend(["-p", p.strip()])

        env = os.environ.copy()
        if self.zircolite_home:
            env.setdefault("ZIRCOLITE_CACHE_DIR", str(self.zircolite_home / "cache"))
        proc = subprocess.run(
            cmd,
            cwd=str(self.workdir),
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_seconds,
        )
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        return proc.returncode, combined

    def scan(
        self,
        *,
        target_files: list[str] | None = None,
        ruleset_paths: list[str] | None = None,
        min_level: str | None = None,
        pipelines: list[str] | None = None,
        input_format: str | None = None,
        include_unified: bool = True,
        include_sigma: bool = True,
        timeout_seconds: int = 180,
    ) -> ZircoliteRunResult:
        """Run Tier-1 Unified + Tier-2 Curated Sigma Zircolite scans."""
        result = ZircoliteRunResult()
        bucket_status = {}

        # --- Tier 1: Unified cross-source scan (also builds unified.db for SQL pivoting) ---
        if include_unified and not target_files and not ruleset_paths:
            unified_res = self.unified_engine.run(timeout_seconds=timeout_seconds)
            result.unified_detections = unified_res.detections
            result.unified_db_path = unified_res.db_path
            result.warnings.extend(unified_res.warnings)

        # --- Tier 2: Curated high-precision Sigma scan ---
        if include_sigma:
            resolved_rulesets: list[Path] = []
            if ruleset_paths:
                for raw in ruleset_paths:
                    p = Path(raw)
                    if not p.is_absolute() and self.rules_dir:
                        candidate = self.rules_dir / p
                        if candidate.exists():
                            p = candidate
                    if p.exists():
                        resolved_rulesets.append(p)
                    else:
                        result.warnings.append(f"Ruleset not found: {raw}")
            else:
                resolved_rulesets = discover_rulesets(self.rules_dir)

            if not resolved_rulesets:
                result.warnings.append(
                    f"No curated Sigma rulesets found in {self.rules_dir or 'rules/'}."
                )
            else:
                result.rulesets_used = [str(p) for p in resolved_rulesets]
                selected_rel_files: list[str] = []
                if target_files:
                    for raw in target_files:
                        resolved = self.log_store.resolve_filepath(raw)
                        if resolved:
                            selected_rel_files.append(resolved)
                        else:
                            result.warnings.append(f"Target file not in Label_Index.json: {raw}")
                else:
                    # Scan Windows XML, ECAR, and Zeek DNS/HTTP (skip noisy Zeek conn/ssl/x509
                    # for Sigma rules since they are covered by unified.db + SQL)
                    selected_rel_files = [
                        info.filepath
                        for info in self.log_store.files
                        if info.suffix == ".xml"
                        or info.abs_path.name in ("ecar.json", "dns.json", "http.json")
                    ]

                if pipelines is None:
                    env_pipes = os.environ.get("ZIRCOLITE_PIPELINES", "sysmon,windows-logsources")
                    pipelines = [p.strip() for p in env_pipes.split(",") if p.strip()]
                if min_level is None:
                    min_level = os.environ.get("ZIRCOLITE_MIN_LEVEL", "").strip() or None

                run_id = uuid.uuid4().hex[:10]
                run_dir = self.workdir / "zircolite_runs" / run_id
                stage_dir = run_dir / "staging"
                run_dir.mkdir(parents=True, exist_ok=True)

                context_ids = {str(rule["id"]) for path in resolved_rulesets if path.suffix==".json"
                               for rule in json.loads(path.read_bytes()) if rule.get("evidence_class")=="context"}
                merged_by_rule: dict[str, dict[str, Any]] = {}
                seen_rule_pids: dict[str, set[str]] = defaultdict(set)

                use_routed_buckets = (
                    not target_files
                    and not input_format
                    and all(p.is_file() and p.suffix.lower() == ".json" for p in resolved_rulesets)
                )

                if use_routed_buckets:
                    routed_dir = self.workdir / "zircolite_routed_rules"
                    bucket_rules = split_rulesets_by_log_type(resolved_rulesets, routed_dir)

                    xml_files = [i.filepath for i in self.log_store.files if i.suffix.lower() == ".xml"]
                    from submission_agent.unified_engine import json_source
                    json_files = defaultdict(list)
                    for info in self.log_store.files:
                        if info.suffix.lower() not in (".json", ".jsonl", ".ndjson"):
                            continue
                        with info.abs_path.open(encoding="utf8",errors="replace") as stream:
                            for line in stream:
                                if not line.strip():
                                    continue
                                try:
                                    record = json.loads(line)
                                except json.JSONDecodeError:
                                    continue
                                if isinstance(record, dict):
                                    json_files[json_source(record)].append(info.filepath)
                                    break
                    ecar_files = json_files["ecar"]
                    bash_files = [i.filepath for i in self.log_store.files if i.suffix == ".bash_history"]
                    web_files = [i.filepath for i in self.log_store.files if i.abs_path.name == "web_access.log"]
                    syslog_files = [i.filepath for i in self.log_store.files if i.abs_path.name == "syslog.log"]
                    dns_files, http_files = json_files["zeek_dns"], json_files["zeek_http"]
                    ssl_x509_files = json_files["zeek_ssl"] + json_files["zeek_x509"]
                    smtp_files = json_files["zeek_smtp"]
                    files_pe_files = json_files["zeek_files"] + json_files["zeek_pe"]

                    jobs: list[tuple[str, Path, Path, list[str]]] = []
                    for channel, path, inputs in self._stage_windows_channels(xml_files + json_files["windows_json"], stage_dir):
                        if channel in bucket_rules:
                            jobs.append((channel+"_xml", path, bucket_rules[channel], inputs))
                    if (ecar_files or bash_files) and ("sysmon" in bucket_rules or "linux" in bucket_rules):
                        pw = stage_dir / "bucket_ecar_win.jsonl"
                        pl = stage_dir / "bucket_ecar_linux.jsonl"
                        wc, lc = self._stage_ecar_buckets_jsonl(ecar_files, bash_files, pw, pl)
                        if wc > 0 and "sysmon" in bucket_rules:
                            jobs.append(("ecar_win", pw, bucket_rules["sysmon"], ecar_files))
                        if lc > 0 and "linux" in bucket_rules:
                            jobs.append(("ecar_linux", pl, bucket_rules["linux"], ecar_files + bash_files))
                    if syslog_files and "linux_auth" in bucket_rules:
                        p = stage_dir / "bucket_linux_auth.jsonl"
                        if self._stage_syslog_bucket_jsonl(syslog_files, p) > 0:
                            jobs.append(("linux_auth", p, bucket_rules["linux_auth"], syslog_files))
                    if web_files and "web" in bucket_rules:
                        p = stage_dir / "bucket_web.jsonl"
                        if self._stage_web_bucket_jsonl(web_files, p) > 0:
                            jobs.append(("web", p, bucket_rules["web"], web_files))
                    if dns_files and "zeek_dns" in bucket_rules:
                        p = stage_dir / "bucket_zeek_dns.jsonl"
                        if self._stage_zeek_bucket_jsonl(dns_files, p, is_http=False) > 0:
                            jobs.append(("zeek_dns", p, bucket_rules["zeek_dns"], dns_files))
                    if http_files and "zeek_http" in bucket_rules:
                        p = stage_dir / "bucket_zeek_http.jsonl"
                        if self._stage_zeek_bucket_jsonl(http_files, p, is_http=True) > 0:
                            jobs.append(("zeek_http", p, bucket_rules["zeek_http"], http_files))
                    if ssl_x509_files and "zeek_ssl_x509" in bucket_rules:
                        p = stage_dir / "bucket_zeek_ssl_x509.jsonl"
                        if self._stage_zeek_bucket_jsonl(ssl_x509_files, p, is_http=False) > 0:
                            jobs.append(("zeek_ssl_x509", p, bucket_rules["zeek_ssl_x509"], ssl_x509_files))
                    if smtp_files and "zeek_smtp" in bucket_rules:
                        p = stage_dir / "bucket_zeek_smtp.jsonl"
                        if self._stage_zeek_bucket_jsonl(smtp_files, p, is_http=False) > 0:
                            jobs.append(("zeek_smtp", p, bucket_rules["zeek_smtp"], smtp_files))
                    for bucket in ("zeek_kerberos", "zeek_smb_mapping", "zeek_dce_rpc"):
                        files = json_files[bucket]
                        if files and bucket in bucket_rules:
                            staged = stage_dir / ("bucket_" + bucket + ".jsonl")
                            if self._stage_zeek_bucket_jsonl(files, staged):
                                jobs.append((bucket, staged, bucket_rules[bucket], files))
                    if files_pe_files and "zeek_files_pe" in bucket_rules:
                        p = stage_dir / "bucket_zeek_files_pe.jsonl"
                        if self._stage_zeek_bucket_jsonl(files_pe_files, p, is_http=False) > 0:
                            jobs.append(("zeek_files_pe", p, bucket_rules["zeek_files_pe"], files_pe_files))

                    def _run_bucket_job(b_name: str, ev_path: Path, r_path: Path, src_files: list[str]) -> tuple[str, Path, int, str, list[str]]:
                        out_j = run_dir / f"detected_{b_name}.json"
                        rc_b, log_b = self._invoke_zircolite_cli(
                            events_path=ev_path,
                            format_flag="--json-input",
                            rulesets=[r_path],
                            output_json=out_j,
                            min_level=min_level,
                            pipelines=pipelines,
                            timeout_seconds=timeout_seconds,
                        )
                        return b_name, out_j, rc_b, log_b, src_files

                    if jobs:
                        with ThreadPoolExecutor(max_workers=min(4, len(jobs))) as pool:
                            futures = {pool.submit(_run_bucket_job, *job): (job[0], job[2]) for job in jobs}
                            for future in as_completed(futures):
                                name, rules_path = futures[future]
                                try:
                                    b_name, out_json, rc, output_log, src_files = future.result()
                                    if rc:
                                        raise RuntimeError(f"exit {rc}: {output_log[-400:]}")
                                    raw_detections = json.loads(out_json.read_text(encoding="utf-8"))
                                    if not isinstance(raw_detections, list):
                                        raise ValueError("invalid detection list")
                                except Exception as exc:
                                    result.warnings.append(f"Sigma bucket {name}: {type(exc).__name__}: {exc}")
                                    bucket_status[name] = {"status": "timeout" if isinstance(exc, subprocess.TimeoutExpired) else "error", "detail": str(exc)}
                                    continue
                                result.files_scanned.extend(src_files)
                                bucket_status[name] = rule_run_status(out_json, raw_detections, rules_path)
                                for det in raw_detections:
                                    if not isinstance(det, dict):
                                        continue
                                    rule_key = str(det.get("id") or det.get("title") or uuid.uuid4().hex)
                                    tags = det.get("tags") or []
                                    ta_ids = extract_ta_ids_from_tags(tags)
                                    bucket = merged_by_rule.setdefault(
                                        rule_key,
                                        {
                                            "id": det.get("id"),
                                            "title": det.get("title"),
                                            "description": det.get("description"),
                                            "evidence_class": "context" if rule_key in context_ids else "signal",
                                    "rule_level": det.get("rule_level"),
                                            "tags": tags,
                                            "ta_ids": ta_ids,
                                            "tier": "sigma",
                                            "matches": [],
                                        },
                                    )
                                    for match in det.get("matches", []) or []:
                                        if not isinstance(match, dict):
                                            continue
                                        enriched = dict(match)
                                        pid = enriched.get("physical_record_id") or enriched.get("physicalrecordid")
                                        ln = enriched.get("__source_linenumber__") or enriched.get("sourcelinenumber")
                                        fp_val = enriched.get("__source_filepath__") or enriched.get("sourcefilepath") or ""
                                        if not pid or pid in seen_rule_pids[rule_key]:
                                            continue
                                        seen_rule_pids[rule_key].add(str(pid))
                                        enriched["physical_record_id"] = pid
                                        enriched["filepath"] = fp_val
                                        enriched["linenumber"] = ln
                                        bucket["matches"].append(enriched)
                else:
                    for idx, rel_fp in enumerate(selected_rel_files):
                        abs_path = self.log_store.rel_to_abs[rel_fp]
                        suffix = abs_path.suffix.lower()
                        out_json = run_dir / f"detected_{idx}.json"

                        if input_format:
                            fmt_flag = input_format if input_format.startswith("--") else f"--{input_format}"
                            events_path = abs_path
                        elif suffix == ".xml":
                            fmt_flag = "--xml-input"
                            events_path = abs_path
                        elif suffix == ".json":
                            fmt_flag = "--json-input"
                            events_path = self._stage_jsonl_with_ids(rel_fp, stage_dir)
                        else:
                            fmt_flag = None
                            events_path = abs_path

                        try:
                            rc, output_log = self._invoke_zircolite_cli(
                                events_path=events_path,
                                format_flag=fmt_flag,
                                rulesets=resolved_rulesets,
                                output_json=out_json,
                                min_level=min_level,
                                pipelines=pipelines,
                                timeout_seconds=timeout_seconds,
                            )
                        except subprocess.TimeoutExpired:
                            result.warnings.append(f"Zircolite timed out on {rel_fp} after {timeout_seconds}s")
                            continue
                        except Exception as exc:
                            result.warnings.append(f"Zircolite error on {rel_fp}: {exc}")
                            continue

                        result.files_scanned.append(rel_fp)
                        if rc != 0 and not out_json.is_file():
                            result.warnings.append(f"Zircolite exited {rc} on {rel_fp}: {output_log[:300]}")
                            continue
                        if not out_json.is_file():
                            continue

                        try:
                            raw_detections = json.loads(out_json.read_text(encoding="utf-8"))
                        except Exception as exc:
                            result.warnings.append(f"Failed to parse Zircolite output for {rel_fp}: {exc}")
                            continue

                        if not isinstance(raw_detections, list):
                            continue

                        line_map = self.log_store.file_line_to_id[rel_fp]
                        xml_rec_map = self._build_xml_record_id_map(rel_fp) if suffix == ".xml" else {}

                        for det in raw_detections:
                            if not isinstance(det, dict):
                                continue
                            rule_key = str(det.get("id") or det.get("title") or uuid.uuid4().hex)
                            tags = det.get("tags") or []
                            ta_ids = extract_ta_ids_from_tags(tags)

                            bucket = merged_by_rule.setdefault(
                                rule_key,
                                {
                                    "id": det.get("id"),
                                    "title": det.get("title"),
                                    "description": det.get("description"),
                                    "evidence_class": "context" if rule_key in context_ids else "signal",
                                    "rule_level": det.get("rule_level"),
                                    "tags": tags,
                                    "ta_ids": ta_ids,
                                    "tier": "sigma",
                                    "matches": [],
                                },
                            )

                            for match in det.get("matches", []) or []:
                                if not isinstance(match, dict):
                                    continue
                                enriched = dict(match)
                                pid = enriched.get("physical_record_id") or enriched.get("physicalrecordid")
                                ln = enriched.get("__source_linenumber__") or enriched.get("sourcelinenumber")

                                if not pid:
                                    ev_rec_id = enriched.get("EventRecordID")
                                    if ev_rec_id is not None and str(ev_rec_id) in xml_rec_map:
                                        ln = xml_rec_map[str(ev_rec_id)]
                                        pid = line_map.get(ln)
                                    if not pid:
                                        row_id = enriched.get("row_id")
                                        if isinstance(row_id, int) and row_id in line_map:
                                            ln = row_id
                                            pid = line_map[row_id]

                                enriched["physical_record_id"] = pid
                                enriched["filepath"] = rel_fp
                                enriched["linenumber"] = ln
                                bucket["matches"].append(enriched)

                for det in sorted(merged_by_rule.values(), key=lambda item: (
                        -LEVEL_PRIORITY.get(str(item.get("rule_level") or "").lower(),0), len(item["matches"]), str(item.get("id")))):
                    det["matches"].sort(
                        key=lambda m: (
                            str(m.get("physical_record_id") or ""),
                            str(m.get("filepath") or ""),
                            int(m.get("linenumber") or 0),
                        )
                    )
                    det["count"] = len(det["matches"])
                    result.sigma_detections.append(det)

        out_dir = self.workdir / "zircolite_runs"
        out_dir.mkdir(parents=True, exist_ok=True)
        summary_out = out_dir / "latest_enriched_detections.json"
        summary_out.write_text(
            json.dumps(
                {
                    "buckets": bucket_status,
                    "warnings": result.warnings,
                    "unified_detections": result.unified_detections,
                    "sigma_detections": result.sigma_detections,
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        result.output_file = summary_out
        return result
