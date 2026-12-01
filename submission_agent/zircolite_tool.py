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
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.log_store import ScenarioLogStore
from submission_agent.unified_engine import UnifiedZircoliteEngine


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
    #    then fallback to curated/sigma_high_precision.json.
    for preferred in (
        root / "final_rules.json",
        root / "curated" / "sigma_high_precision.json",
    ):
        if preferred.is_file() and is_zircolite_ruleset_json(preferred):
            return [preferred]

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


def enrich_ecar_for_sigma(obj: dict[str, Any]) -> dict[str, Any]:
    """Add Sigma/Sysmon-compatible alias fields to an ECAR JSON event."""
    props = obj.get("properties")
    if not isinstance(props, dict):
        return obj
    key = (str(obj.get("object", "")), str(obj.get("action", "")))
    mapping = ECAR_TO_WINDOWS_EVENT.get(key)
    if mapping is None:
        return obj

    channel, eid = mapping
    out = dict(obj)
    out.setdefault("Channel", channel)
    out.setdefault("EventID", eid)
    if obj.get("hostname"):
        out.setdefault("Computer", obj["hostname"])
    if obj.get("principal"):
        out.setdefault("User", obj["principal"])
        out.setdefault("TargetUserName", obj["principal"])
    if props.get("image_path"):
        out.setdefault("Image", props["image_path"])
        out.setdefault("NewProcessName", props["image_path"])
    if props.get("command_line"):
        out.setdefault("CommandLine", props["command_line"])
    if props.get("parent_image_path"):
        out.setdefault("ParentImage", props["parent_image_path"])
        out.setdefault("ParentProcessName", props["parent_image_path"])
    if props.get("file_path"):
        if eid == 7:
            out.setdefault("ImageLoaded", props["file_path"])
        elif eid in (11, 23):
            out.setdefault("TargetFilename", props["file_path"])
        elif eid == 13:
            out.setdefault("TargetObject", props["file_path"])
    if props.get("dst_ip"):
        out.setdefault("DestinationIp", props["dst_ip"])
    if props.get("dst_port") is not None:
        out.setdefault("DestinationPort", props["dst_port"])
    if props.get("src_ip"):
        out.setdefault("SourceIp", props["src_ip"])
        out.setdefault("IpAddress", props["src_ip"])
    if props.get("logon_type") is not None:
        out.setdefault("LogonType", str(props["logon_type"]))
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
           Precision (which dominates 70% of the score via StepScore & F1_ID).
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

                merged_by_rule: dict[str, dict[str, Any]] = {}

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

                for det in merged_by_rule.values():
                    det["count"] = len(det["matches"])
                    result.sigma_detections.append(det)

        out_dir = self.workdir / "zircolite_runs"
        out_dir.mkdir(parents=True, exist_ok=True)
        summary_out = out_dir / "latest_enriched_detections.json"
        summary_out.write_text(
            json.dumps(
                {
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
