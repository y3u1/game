"""Unified cross-source log normalizer and Zircolite SQLite correlation engine.

Normalizes heterogeneous competition logs (Windows Sysmon XML, Windows Security XML,
ECAR JSON, Zeek conn/ssl/files/x509/dns/http JSON, RFC 5424 Syslog, Bash history)
into one unified schema with exact `did` (physical_record_id) and process lifecycle
keys (`dkey`), runs Zircolite in `--unified-db` mode, and persists `unified.db` so
the Agent can run cross-source SQL queries and process-lifecycle expansions on
unseen B-board scenarios.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from submission_agent.log_store import ScenarioLogStore


BASH_STAMP_RE = re.compile(r"#[0-9]+")
SYSLOG_RE = re.compile(r"<\d+>\d+ (\S+) (\S+) (\S+) \S+ \S+ \S+ (.*)")
LOGIN_RE = re.compile(r"pam_unix\(login:session\): session opened for user ([^\s(]+)")
NEW_SESSION_RE = re.compile(r"New session (\S+) of user (\S+)\.")
TA_TAG_RE = re.compile(r"attack\.(ta\d{4})", re.IGNORECASE)

UNIFIED_INDEX_COLUMNS: tuple[str, ...] = (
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


def _milliseconds(value: str | None) -> int | None:
    if not value:
        return None
    try:
        return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000)
    except ValueError:
        return None


def _win_pid(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(int(value, 16 if value.lower().startswith("0x") else 10))
    except ValueError:
        return str(value)


def _host_name(value: str | None) -> str:
    return (value or "").partition(".")[0].casefold()


def _parse_windows_xml_event(event: ET.Element, source: str) -> dict[str, Any]:
    system = event.find("./{*}System")
    if system is None:
        return {}
    fields = {item.get("Name"): item.text for item in event.findall("./{*}EventData/{*}Data")}
    number = system.findtext("./{*}EventID")
    channel = system.findtext("./{*}Channel")
    host = _host_name(system.findtext("./{*}Computer"))
    time_el = system.find("./{*}TimeCreated")
    stamp = _milliseconds(time_el.get("SystemTime") if time_el is not None else None)
    row: dict[str, Any] = {"dhost": host, "dms": stamp, "deid": number}
    if source == "sysmon" and channel == "Microsoft-Windows-Sysmon/Operational":
        row.update(
            dkind={"1": "start", "3": "connect", "5": "stop", "7": "load", "8": "inject", "10": "open", "11": "write", "13": "regset", "22": "dns"}.get(number),
            dimg=fields.get("Image"),
            dcmd=fields.get("CommandLine"),
            dparent=fields.get("ParentImage"),
            dfile=fields.get("ImageLoaded") or fields.get("TargetFilename") or fields.get("TargetObject"),
            dproc=fields.get("ProcessGuid"),
            dpid=_win_pid(fields.get("ProcessId")),
            duser=fields.get("User"),
            dsrcip=fields.get("SourceIp"),
            ddstip=fields.get("DestinationIp"),
            dsport=fields.get("SourcePort"),
            ddport=fields.get("DestinationPort"),
            dprotocol=fields.get("Protocol"),
            dquery=fields.get("QueryName"),
        )
    elif source == "security" and channel == "Security":
        row.update(
            dkind={"4624": "login", "4625": "login_fail", "4648": "explicit_login", "4688": "start", "4689": "stop"}.get(number),
            dimg=fields.get("NewProcessName") or fields.get("ProcessName"),
            dcmd=fields.get("CommandLine"),
            dparent=fields.get("ParentProcessName"),
            dpid=_win_pid(fields.get("NewProcessId") or fields.get("ProcessId")),
            dlogon=(
                fields.get("TargetLogonId")
                if fields.get("TargetLogonId") not in {None, "0x0", "-"}
                else fields.get("SubjectLogonId")
            ),
            duser=fields.get("TargetUserName"),
            dlogontype=fields.get("LogonType"),
            dsrcip=fields.get("IpAddress"),
        )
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
    }.get((event.get("object"), event.get("action")))
    proc_field = "objectID" if kind in {"start", "stop"} else "actorID"
    return {
        "dhost": _host_name(event.get("hostname", "")),
        "dms": event.get("timestamp_ms"),
        "dkind": kind,
        "dproc": event.get(proc_field),
        "dpid": event.get("pid"),
        "dimg": props.get("image_path"),
        "dcmd": props.get("command_line"),
        "dparent": props.get("parent_image_path"),
        "dfile": props.get("file_path") or props.get("key") or props.get("target_path"),
        "dlogon": props.get("logon_id"),
        "dsession": props.get("session_id"),
        "duser": event.get("principal"),
        "dlogontype": props.get("logon_type"),
        "dsessiontype": props.get("session_type"),
        "dsrcip": props.get("src_ip"),
        "ddstip": props.get("dst_ip"),
        "dsport": props.get("src_port"),
        "ddport": props.get("dst_port"),
        "dprotocol": props.get("protocol"),
    }


def _parse_zeek_event(event: dict[str, Any], source: str) -> dict[str, Any]:
    if source not in {"zeek_conn", "zeek_ssl", "zeek_files", "zeek_x509", "zeek_dns", "zeek_http"}:
        return {}
    row: dict[str, Any] = {
        "dms": round(event["ts"] * 1000) if isinstance(event.get("ts"), (int, float)) else None,
        "duid": event.get("uid"),
        "dsrcip": event.get("id.orig_h"),
        "ddstip": event.get("id.resp_h"),
        "dsport": event.get("id.orig_p"),
        "ddport": event.get("id.resp_p"),
        "dprotocol": event.get("proto"),
        "dfuid": event.get("fuid") or (event.get("id") if source == "zeek_x509" else None),
        "dfingerprint": event.get("fingerprint"),
        "dmime": event.get("mime_type"),
        "dnetworkservice": event.get("service"),
        "dquery": event.get("query") or event.get("server_name") or event.get("host"),
        "duri": event.get("uri"),
    }
    uids = event.get("conn_uids")
    if isinstance(uids, list) and all(isinstance(uid, str) for uid in uids):
        row["dconnuids"] = "|" + "|".join(uids) + "|"
    return row


def _parse_syslog_line(line: str) -> dict[str, Any]:
    match = SYSLOG_RE.fullmatch(line.rstrip("\r\n"))
    if not match:
        return {}
    stamp, host, app, message = match.groups()
    if app == "login" and (login := LOGIN_RE.match(message)):
        return {
            "dkind": "login",
            "dms": _milliseconds(stamp),
            "dhost": _host_name(host),
            "duser": login[1],
        }
    if app == "systemd-logind" and (session := NEW_SESSION_RE.fullmatch(message)):
        return {
            "dkind": "session",
            "dms": _milliseconds(stamp),
            "dhost": _host_name(host),
            "duser": session[2],
            "dsession": session[1],
        }
    return {}


def _iter_file_normalized(file: Path) -> Iterator[tuple[str, dict[str, Any]]]:
    if file.suffix == ".xml":
        source = {
            "windows_event_sysmon.xml": "sysmon",
            "windows_event_security.xml": "security",
        }.get(file.name, "xml")
        stack: list[ET.Element] = []
        for phase, element in ET.iterparse(file, events=("start", "end")):
            if phase == "start":
                stack.append(element)
                continue
            if element.tag.rsplit("}", 1)[-1] == "Event":
                yield source, _parse_windows_xml_event(element, source) if source != "xml" else {}
                if len(stack) > 1:
                    stack[-2].remove(element)
            stack.pop()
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
                records[0] = (records[0][0], "\n".join(pending) + ("\n" + records[0][1] if records[0][1] else ""))
            host = _host_name(file.parent.parent.name)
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

        for line in handle:
            if file.name == "ecar.json":
                yield "ecar", _parse_ecar_event(json.loads(line)) if line.strip() else {}
            elif file.suffix == ".json":
                source = f"zeek_{file.stem}"
                yield source, _parse_zeek_event(json.loads(line), source) if line.strip() else {}
            elif file.name == "syslog.log":
                yield "syslog", _parse_syslog_line(line)
            else:
                yield "web" if file.name == "web_access.log" else "text", {}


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
        """Return (unified_ruleset_paths, fields_config_path)."""
        if self.rules_dir is None:
            return [], None
        curated_dir = self.rules_dir / "curated"
        rules: list[Path] = []
        fields_cfg: Path | None = None

        if (curated_dir / "unified_rules.json").is_file():
            rules.append(curated_dir / "unified_rules.json")
        elif (self.rules_dir / "zircolite-a-rules" / "rules_a_board.json").is_file():
            rules.append(self.rules_dir / "zircolite-a-rules" / "rules_a_board.json")

        for candidate in (
            curated_dir / "unified_fields.json",
            self.rules_dir / "zircolite-a-rules" / "fields.json",
        ):
            if candidate.is_file():
                fields_cfg = candidate
                break
        return rules, fields_cfg

    def prepare_ndjson(self, output: Path) -> int:
        """Stream all indexed scenario logs into one normalized NDJSON file."""
        output.parent.mkdir(parents=True, exist_ok=True)
        temp = output.with_name(output.name + ".tmp")
        count = 0
        with temp.open("w", encoding="utf-8") as handle:
            for info in self.log_store.files:
                line_map = self.log_store.file_line_to_id[info.filepath]
                rel = Path(info.filepath)
                if rel.parts[:1] == ("data",):
                    rel = Path(*rel.parts[1:])
                for position, (source, row) in enumerate(_iter_file_normalized(info.abs_path), 1):
                    pid = line_map.get(position)
                    if pid is None:
                        continue
                    result: dict[str, Any] = {"did": pid, "dsource": source}
                    for key, value in row.items():
                        if value is None or value == "":
                            continue
                        if key in {"dpid", "dsport", "ddport", "dsession", "dlogontype", "deid"}:
                            value = str(value)
                        if isinstance(value, str) and key not in {"duid", "dfuid", "dconnuids"}:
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
        temp.replace(output)
        self.ndjson_path = output
        return count

    def run(self, timeout_seconds: int = 180) -> UnifiedScanResult:
        """Normalize scenario, build unified SQLite DB via Zircolite, and run unified rules."""
        res = UnifiedScanResult()
        rulesets, fields_cfg = self.discover_unified_rules()
        run_dir = self.workdir / "unified"
        run_dir.mkdir(parents=True, exist_ok=True)

        ndjson_path = run_dir / "events.ndjson"
        db_path = run_dir / "unified.db"
        alerts_path = run_dir / "alerts.json"
        log_path = run_dir / "zircolite.log"
        perf_path = run_dir / "performance.json"

        try:
            res.events_count = self.prepare_ndjson(ndjson_path)
        except Exception as exc:
            res.warnings.append(f"Unified preparation failed: {exc}")
            return res

        if not rulesets:
            res.warnings.append("No unified rulesets found; skipping unified Zircolite scan.")
            return res

        if fields_cfg is None:
            fields_cfg = run_dir / "empty_fields.json"
            fields_cfg.write_text(
                json.dumps({"mappings": {}, "exclusions": [], "useless": [], "alias": {}, "split": {}, "transforms": {}}),
                encoding="utf-8",
            )

        if db_path.exists():
            db_path.unlink()

        cmd = [
            sys.executable,
            "-m",
            "zircolite",
            "--events",
            str(ndjson_path),
            "--json-input",
            "--config",
            str(fields_cfg),
            "--unified-db",
            "--no-event-filter",
            "--rule-prefilter",
            "off",
            "--add-index",
            *UNIFIED_INDEX_COLUMNS,
            "--dbfile",
            str(db_path),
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
        except subprocess.TimeoutExpired:
            res.warnings.append(f"Unified Zircolite scan timed out after {timeout_seconds}s")
            return res
        except Exception as exc:
            res.warnings.append(f"Unified Zircolite error: {exc}")
            return res

        if db_path.is_file():
            self.db_path = db_path
            res.db_path = db_path

        if proc.returncode != 0 and not alerts_path.is_file():
            res.warnings.append(f"Unified Zircolite exited {proc.returncode}: {(proc.stdout + proc.stderr)[:300]}")
            return res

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

    # -- Agent investigation helpers over unified.db --

    def query_sql(self, sql: str, max_rows: int = 60) -> str:
        """Execute a read-only SELECT query on the scenario's unified.db."""
        if self.db_path is None or not self.db_path.is_file():
            return "Error: unified.db has not been built yet. Call `run_zircolite` first."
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
        # Drop null values per row to keep output compact for the LLM
        compact = [{k: v for k, v in r.items() if v is not None and v != ""} for r in shown]
        return json.dumps(
            {"row_count": len(compact), "truncated": truncated, "rows": compact},
            ensure_ascii=False,
            indent=2,
        )

    def expand_lifecycle(self, physical_id: str, window_ms: int = 300_000, max_rows: int = 60) -> str:
        """Pivot from one physical_record_id to correlated cross-source lifecycle records."""
        if self.db_path is None or not self.db_path.is_file():
            return "Error: unified.db has not been built yet. Call `run_zircolite` first."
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

            # 1. Same process identity key (dkey)
            if seed_d.get("dkey"):
                _collect("SELECT * FROM logs WHERE dkey = ? ORDER BY dms", (seed_d["dkey"],))

            # 2. Same host + same image within time window across Sysmon / Security / ECAR
            if seed_d.get("dhost") and seed_d.get("dimg") and seed_d.get("dms") is not None:
                dms = int(seed_d["dms"])
                _collect(
                    "SELECT * FROM logs WHERE dhost = ? AND dimg = ? AND dms BETWEEN ? AND ? ORDER BY dms",
                    (seed_d["dhost"], seed_d["dimg"], dms - window_ms, dms + window_ms),
                )

            # 3. Linked Zeek connection (from ECAR/Sysmon network flow or Zeek uid/fuid)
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
            if seed_d.get("dfuid"):
                _collect("SELECT * FROM logs WHERE dfuid = ? ORDER BY dms", (seed_d["dfuid"],))

            # 4. Same host + session (for Linux ECAR + Syslog login correlation)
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
