"""Hayabusa + Takajō integration for Windows Event Log (Sysmon / Security XML) Stage-0 hunting.

Converts competition Windows XML events (`<Event>...</Event>`) into flat JSONL
compatible with Hayabusa v4.x `dfir-timeline -J`, preserves a deterministic
1-to-1 `EventRecordID -> physical_record_id` mapping, runs Hayabusa + Takajō,
and returns structured detections ready to union with Zircolite and local suites.
"""

from __future__ import annotations

import csv
import json
import os
import subprocess
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from submission_agent.log_store import ScenarioLogStore
from submission_agent.zircolite_tool import LEVEL_PRIORITY, SIGMA_TACTIC_TO_TA, extract_ta_ids_from_tags


_LEVEL_NORMALIZE: dict[str, str] = {
    "crit": "critical",
    "critical": "critical",
    "high": "high",
    "med": "medium",
    "medium": "medium",
    "low": "low",
    "info": "informational",
    "informational": "informational",
}

_HAYABUSA_TACTIC_TO_TA: dict[str, str] = {
    **SIGMA_TACTIC_TO_TA,
    "recon": "TA0043",
    "res-dev": "TA0042",
    "resdev": "TA0042",
    "init-access": "TA0001",
    "initaccess": "TA0001",
    "exec": "TA0002",
    "persist": "TA0003",
    "priv-esc": "TA0004",
    "privesc": "TA0004",
    "def-evas": "TA0005",
    "defevas": "TA0005",
    "cred-access": "TA0006",
    "credaccess": "TA0006",
    "disc": "TA0007",
    "lat-mov": "TA0008",
    "latmov": "TA0008",
    "collect": "TA0009",
    "c2": "TA0011",
    "exfil": "TA0010",
    "impact": "TA0040",
}

_NOISY_MEDIUM_HIT_CAP = 80


def find_hayabusa_home() -> Path | None:
    """Locate the Hayabusa directory containing the `hayabusa` executable and `rules/`."""
    env_home = os.environ.get("HAYABUSA_HOME", "").strip()
    if env_home:
        base = Path(env_home)
        exe = base / "hayabusa"
        return base if (exe.is_file() and os.access(exe, os.X_OK) and (base / "rules").is_dir()) else None

    repo_root = Path(__file__).resolve().parent.parent
    for base in (repo_root / "third_party" / "hayabusa", Path("/opt/hayabusa")):
        exe = base / "hayabusa"
        if exe.is_file() and os.access(exe, os.X_OK) and (base / "rules").is_dir():
            return base
    return None


def find_takajo_bin() -> Path | None:
    """Locate the Takajō executable (`takajo`)."""
    env_bin = os.environ.get("TAKAJO_BIN", "").strip()
    if env_bin:
        exe = Path(env_bin)
        return exe if (exe.is_file() and os.access(exe, os.X_OK)) else None

    repo_root = Path(__file__).resolve().parent.parent
    for exe in (repo_root / "third_party" / "takajo" / "takajo", Path("/opt/takajo/takajo")):
        if exe.is_file() and os.access(exe, os.X_OK):
            return exe
    return None


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def xml_event_to_hayabusa_json(xml_text: str, record_id: int) -> dict[str, Any] | None:
    """Convert a Windows `<Event>` XML string into flat JSON compatible with Hayabusa `-J`."""
    raw = (xml_text or "").strip()
    if not raw.startswith("<"):
        return None
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return None

    if _local_tag(root.tag) != "Event":
        return None

    flat: dict[str, Any] = {
        "EventRecordID": int(record_id),
        "RecordID": int(record_id),
    }

    sys_el = None
    event_data_el = None
    user_data_el = None
    for child in root:
        ltag = _local_tag(child.tag)
        if ltag == "System":
            sys_el = child
        elif ltag == "EventData":
            event_data_el = child
        elif ltag == "UserData":
            user_data_el = child

    if sys_el is not None:
        for child in sys_el:
            ltag = _local_tag(child.tag)
            if ltag == "Provider":
                pname = child.attrib.get("Name") or child.attrib.get("Guid") or ""
                if pname:
                    flat["Provider"] = pname
            elif ltag == "TimeCreated":
                stime = child.attrib.get("SystemTime") or (child.text or "").strip()
                if stime:
                    flat["SystemTime"] = stime
                    flat["UtcTime"] = stime
                    flat["@timestamp"] = stime
            elif ltag == "EventID":
                txt = (child.text or "").strip()
                if txt.isdigit():
                    flat["EventID"] = int(txt)
                elif txt:
                    flat["EventID"] = txt
            elif ltag in ("EventRecordID", "RecordID"):
                # Always keep our deterministic synthetic record_id for lossless 1-to-1 mapping.
                continue
            else:
                txt = (child.text or "").strip()
                if txt:
                    flat[ltag] = txt

    if event_data_el is not None:
        for item in event_data_el:
            ltag = _local_tag(item.tag)
            if ltag == "Data":
                name = (item.attrib.get("Name") or "").strip()
                val = (item.text or "").strip()
                if name and val:
                    flat[name] = val
            else:
                val = (item.text or "").strip()
                if val:
                    flat[ltag] = val

    if user_data_el is not None:
        for sub in user_data_el:
            for item in sub:
                name = _local_tag(item.tag)
                val = (item.text or "").strip()
                if name and val and name not in flat:
                    flat[name] = val

    if "EventID" not in flat and "Channel" not in flat:
        return None
    return flat


def extract_hayabusa_ta_ids(
    mitre_tactics: list[str] | None,
    mitre_tags: list[str] | None = None,
) -> list[str]:
    """Map Hayabusa `MitreTactics` & `MitreTags` to canonical MITRE ATT&CK `TAxxxx` IDs."""
    found: list[str] = []
    for raw in mitre_tactics or []:
        tok = str(raw or "").strip().lower().replace("_", "-")
        if not tok:
            continue
        ta = _HAYABUSA_TACTIC_TO_TA.get(tok) or _HAYABUSA_TACTIC_TO_TA.get(tok.replace("-", "_"))
        if ta and ta not in found:
            found.append(ta)

    for ta in extract_ta_ids_from_tags([str(t) for t in (mitre_tags or []) if t]):
        if ta not in found:
            found.append(ta)
    return found


def _extract_record_id(row: dict[str, Any]) -> int | None:
    for container in (row.get("ExtraFieldInfo"), row.get("Details"), row):
        if not isinstance(container, dict):
            continue
        for key in ("RecordID", "EventRecordID"):
            val = container.get(key)
            if val is None or val == "" or val == "n/a":
                continue
            try:
                return int(val)
            except (TypeError, ValueError):
                continue
    return None


def _extract_computer(row: dict[str, Any]) -> str:
    for container in (row, row.get("ExtraFieldInfo"), row.get("Details")):
        if isinstance(container, dict):
            comp = str(container.get("Computer") or "").strip()
            if comp and comp.lower() != "n/a":
                return comp
    return ""


def parse_hayabusa_jsonl(
    jsonl_path: Path,
    record_id_to_did: dict[int, str],
    *,
    max_rules: int = 25,
    max_matches_per_rule: int = 15,
) -> tuple[list[dict[str, Any]], dict[tuple[str, str], str]]:
    """Parse Hayabusa `dfir-timeline -t jsonl` output into grouped detection dicts.

    Returns `(detections, lookup_by_ts_computer)` where `lookup_by_ts_computer`
    maps `(timestamp, computer_lower)` -> `physical_record_id` for Takajō join-back.
    """
    if not jsonl_path.is_file():
        return [], {}

    grouped: dict[str, dict[str, Any]] = {}
    lookup_by_ts_comp: dict[tuple[str, str], str] = {}
    raw_counts: defaultdict[str, int] = defaultdict(int)
    seen_rule_dids: defaultdict[str, set[str]] = defaultdict(set)

    with jsonl_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                row = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict):
                continue

            rec_id = _extract_record_id(row)
            if rec_id is None or rec_id not in record_id_to_did:
                continue
            did = record_id_to_did[rec_id]

            ts = str(row.get("Timestamp") or "").strip()
            computer = _extract_computer(row)
            if ts and computer:
                lookup_by_ts_comp.setdefault((ts, computer.lower()), did)
            if ts:
                lookup_by_ts_comp.setdefault((ts, ""), did)

            raw_level = str(row.get("Level") or "informational").strip().lower()
            level = _LEVEL_NORMALIZE.get(raw_level, raw_level)
            if LEVEL_PRIORITY.get(level, 0) < LEVEL_PRIORITY["medium"]:
                continue

            title = str(row.get("RuleTitle") or row.get("RuleID") or "Hayabusa Rule").strip()
            raw_counts[title] += 1

            bucket = grouped.get(title)
            if bucket is None:
                mitre_tactics = row.get("MitreTactics") or []
                mitre_tags = row.get("MitreTags") or []
                other_tags = row.get("OtherTags") or []
                ta_ids = extract_hayabusa_ta_ids(mitre_tactics, mitre_tags)
                bucket = {
                    "title": title,
                    "rule_id": str(row.get("RuleID") or ""),
                    "level": level,
                    "ta_ids": ta_ids,
                    "tags": [str(x) for x in (*mitre_tactics, *mitre_tags, *other_tags) if x],
                    "engine": "hayabusa",
                    "matches": [],
                }
                grouped[title] = bucket
            elif LEVEL_PRIORITY.get(level, 0) > LEVEL_PRIORITY.get(bucket["level"], 0):
                bucket["level"] = level

            if did in seen_rule_dids[title]:
                continue
            seen_rule_dids[title].add(did)

            if len(bucket["matches"]) < max_matches_per_rule:
                details = row.get("Details")
                if isinstance(details, dict):
                    compact_details = {
                        k: v
                        for k, v in details.items()
                        if k not in ("@timestamp", "SystemTime", "UtcTime", "RecordID", "EventRecordID", "Channel", "EventID", "Computer")
                        and str(v or "").strip() not in ("", "n/a")
                    }
                else:
                    compact_details = {"summary": str(details or "")[:200]}
                bucket["matches"].append(
                    {
                        "physical_record_id": did,
                        "computer": computer,
                        "channel": str(row.get("Channel") or ""),
                        "event_id": row.get("EventID"),
                        "timestamp": ts,
                        "details": compact_details,
                    }
                )

    filtered: list[dict[str, Any]] = []
    for title, det in grouped.items():
        if not det["matches"]:
            continue
        if det["level"] == "medium" and raw_counts[title] > _NOISY_MEDIUM_HIT_CAP:
            continue
        det["raw_count"] = raw_counts[title]
        filtered.append(det)

    filtered.sort(
        key=lambda d: (
            -LEVEL_PRIORITY.get(d["level"], 0),
            d.get("raw_count", len(d["matches"])),
            d["title"],
        )
    )
    return filtered[:max_rules], lookup_by_ts_comp


def parse_takajo_suspicious_csv(
    csv_path: Path,
    lookup_by_ts_comp: dict[tuple[str, str], str],
    *,
    max_hits: int = 20,
) -> list[dict[str, Any]]:
    """Parse Takajō `timeline-suspicious-processes` CSV output and resolve `physical_record_id`."""
    if not csv_path.is_file():
        return []
    hits: list[dict[str, Any]] = []
    seen_dids: set[str] = set()
    try:
        with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                if not isinstance(row, dict):
                    continue
                ts = str(row.get("Timestamp") or row.get("Time") or "").strip()
                comp = str(row.get("Computer") or row.get("Hostname") or "").strip()
                did = lookup_by_ts_comp.get((ts, comp.lower())) or lookup_by_ts_comp.get((ts, ""))
                if not did or did in seen_dids:
                    continue
                seen_dids.add(did)
                proc = str(row.get("Process") or row.get("Proc") or row.get("Image") or "").strip()
                cmd = str(row.get("CommandLine") or row.get("Cmdline") or "").strip()
                rule = str(row.get("RuleTitle") or row.get("Rule") or "Suspicious Process").strip()
                raw_lvl = str(row.get("Level") or "high").strip().lower()
                level = _LEVEL_NORMALIZE.get(raw_lvl, raw_lvl)
                hits.append(
                    {
                        "engine": "takajo",
                        "category": "suspicious_process",
                        "title": rule,
                        "level": level,
                        "physical_record_id": did,
                        "computer": comp,
                        "timestamp": ts,
                        "process": proc[:120],
                        "cmdline": cmd[:200],
                        "summary": f"Takajo[{rule}]: {proc} {cmd}".strip()[:180],
                    }
                )
                if len(hits) >= max_hits:
                    break
    except Exception:
        return hits
    return hits


@dataclass
class HayabusaTakajoResult:
    detections: list[dict[str, Any]] = field(default_factory=list)
    takajo_hits: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    available: bool = False
    xml_events_exported: int = 0


class HayabusaTakajoRunner:
    """Runs Hayabusa + Takajō on competition Windows XML logs (`sysmon` / `security`)."""

    def __init__(
        self,
        log_store: ScenarioLogStore,
        workdir: Path,
        *,
        hayabusa_home: Path | None = None,
        takajo_bin: Path | None = None,
    ) -> None:
        self.log_store = log_store
        self.workdir = Path(workdir)
        self.hayabusa_home = hayabusa_home if hayabusa_home is not None else find_hayabusa_home()
        self.takajo_bin = takajo_bin if takajo_bin is not None else find_takajo_bin()

    def _export_xml_events_jsonl(self, out_jsonl: Path) -> dict[int, str]:
        record_id_to_did: dict[int, str] = {}
        next_rid = 1
        out_jsonl.parent.mkdir(parents=True, exist_ok=True)
        with out_jsonl.open("w", encoding="utf-8") as fh:
            for finfo in self.log_store.files:
                if (finfo.suffix or "").lower() != ".xml":
                    continue
                line_map = self.log_store.file_line_to_id.get(finfo.filepath, {})
                for lineno, xml_text in enumerate(self.log_store._cached_xml_events(finfo.abs_path), start=1):
                    did = line_map.get(lineno)
                    if not did:
                        continue
                    obj = xml_event_to_hayabusa_json(xml_text, next_rid)
                    if obj is None:
                        continue
                    record_id_to_did[next_rid] = did
                    fh.write(json.dumps(obj, ensure_ascii=False) + "\n")
                    next_rid += 1
        return record_id_to_did

    def scan(
        self,
        *,
        min_level: str = "medium",
        timeout_seconds: int = 90,
    ) -> HayabusaTakajoResult:
        if self.hayabusa_home is None:
            return HayabusaTakajoResult(available=False, warnings=["Hayabusa binary/rules not found"])

        self.workdir.mkdir(parents=True, exist_ok=True)
        in_jsonl = self.workdir / "hayabusa_input.jsonl"
        out_jsonl = self.workdir / "hayabusa_timeline.jsonl"
        takajo_csv = self.workdir / "takajo_suspicious_processes.csv"
        warnings: list[str] = []

        try:
            record_id_to_did = self._export_xml_events_jsonl(in_jsonl)
            if not record_id_to_did:
                return HayabusaTakajoResult(available=True, xml_events_exported=0)

            hb_exe = self.hayabusa_home / "hayabusa"
            hb_timeout = max(5, int(timeout_seconds * 0.75))
            hb_threads = max(1, min(4, int(os.environ.get("AGENT_HAYABUSA_THREADS", "2"))))
            hb_cmd = [
                str(hb_exe),
                "dfir-timeline",
                "-J",
                "-f",
                str(in_jsonl.resolve()),
                "-o",
                str(out_jsonl.resolve()),
                "-t",
                "jsonl",
                "-p",
                "super-verbose",
                "--threads",
                str(hb_threads),
                "-w",
                "-N",
                "-q",
                "-K",
                "-Q",
                "-C",
                "-U",
                "-m",
                min_level,
            ]
            try:
                proc = subprocess.run(
                    hb_cmd,
                    cwd=str(self.hayabusa_home),
                    capture_output=True,
                    text=True,
                    timeout=hb_timeout,
                )
                if proc.returncode != 0 and proc.stderr.strip():
                    warnings.append(f"hayabusa exit {proc.returncode}: {proc.stderr.strip()[:200]}")
            except subprocess.TimeoutExpired:
                warnings.append(f"hayabusa timed out after {hb_timeout}s")
            except Exception as exc:
                warnings.append(f"hayabusa execution error: {exc}")

            detections, lookup_ts_comp = parse_hayabusa_jsonl(out_jsonl, record_id_to_did)

            takajo_hits: list[dict[str, Any]] = []
            if self.takajo_bin is not None and out_jsonl.is_file() and out_jsonl.stat().st_size > 16:
                tk_dir = self.takajo_bin.parent
                env = dict(os.environ)
                existing_ld = env.get("LD_LIBRARY_PATH", "")
                env["LD_LIBRARY_PATH"] = f"{tk_dir}:{existing_ld}" if existing_ld else str(tk_dir)
                tk_timeout = max(5, int(timeout_seconds * 0.25))
                tk_cmd = [
                    str(self.takajo_bin),
                    "timeline-suspicious-processes",
                    "-t",
                    str(out_jsonl.resolve()),
                    "-o",
                    str(takajo_csv.resolve()),
                    "-l",
                    "high",
                    "-s",
                    "-q",
                ]
                try:
                    tk_proc = subprocess.run(
                        tk_cmd,
                        cwd=str(tk_dir),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=tk_timeout,
                    )
                    if tk_proc.returncode != 0 and tk_proc.stderr.strip():
                        warnings.append(f"takajo exit {tk_proc.returncode}: {tk_proc.stderr.strip()[:160]}")
                    takajo_hits = parse_takajo_suspicious_csv(takajo_csv, lookup_ts_comp)
                except subprocess.TimeoutExpired:
                    warnings.append(f"takajo timed out after {tk_timeout}s")
                except Exception as exc:
                    warnings.append(f"takajo execution error: {exc}")

            return HayabusaTakajoResult(
                detections=detections,
                takajo_hits=takajo_hits,
                warnings=warnings,
                available=True,
                xml_events_exported=len(record_id_to_did),
            )
        finally:
            try:
                if in_jsonl.exists():
                    in_jsonl.unlink()
            except OSError:
                pass
