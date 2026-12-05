"""Stage 0 + 4-Agent Shared Blackboard Threat-Hunting Architecture.

Pipeline per scenario:
  Stage 0 (0 tokens, pure local Python/Cython):
    - Build unified 16-source SQLite DB (`unified.db`) with composite indexes
    - Run Tier-1 Unified Cross-Source Rules + Tier-2 Curated High-Precision Sigma
    - Run Web / Linux / Zeek local scanners + Rare Entity + Beaconing detectors
    - Populate Shared Evidence Blackboard

  Stage 1A (Host Hunter) & Stage 1B (Net/Pivot Hunter) [Parallel, cheap flash model]:
    - Activated on-demand by observed scenario surfaces (host / network / multi-host)
    - Investigate seeds via deterministic pivoting tools (trace_process_tree,
      correlate_host_zeek, trace_lateral_movement, query_unified_sql, decode_payload)
    - Post concise structured EvidenceCards to the Shared Blackboard

  Stage 2 (Storyline & TA Synthesizer) [deepseek-v4.1-flash, low]:
    - Clusters Blackboard cards via `cluster_attack_storyline`
    - Maps complete chronological storyline and Top-3 evidence IDs per TAxxxx

  Stage 3 (Precision Critic / Judge) [deepseek-v4.1-flash, high]:
    - Audits evidence precision and step coverage, prunes isolated/noisy FPs,
      validates TA causality, and submits hard-verified `predict.json`

Includes 3-tier graceful degradation (`full` / `compact` / `fallback`) based on
remaining per-scenario RMB budget and wall-clock time budget.
"""

from __future__ import annotations

import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from submission_agent.attack_kb import lookup_tactic_guidance, verify_and_format_prediction
from submission_agent.blackboard import EvidenceBlackboard, EvidenceCard
from submission_agent.compactor import ContextCompactor
from submission_agent.detectors import (
    decode_payload,
    detect_beaconing,
    find_rare_entities,
    scan_linux_logs,
    scan_web_logs,
    scan_zeek_logs,
)
from submission_agent.llm_client import BudgetExceededError, CompetitionLLMClient
from submission_agent.log_store import ScenarioLogStore
from submission_agent.pivoting import (
    cluster_attack_storyline,
    correlate_host_zeek,
    trace_lateral_movement,
    trace_process_tree,
)
from submission_agent.zircolite_tool import ZircoliteRunner, ZircoliteRunResult, extract_ta_ids_from_tags


MAX_REACTIVE_RETRIES = 1


@dataclass
class ToolInvocation:
    id: str
    name: str
    arguments: dict[str, Any]


# ---- Tool Schema Catalog ----

TOOL_SCHEMAS_BY_NAME: dict[str, dict[str, Any]] = {
    "trace_process_tree": {
        "type": "function",
        "function": {
            "name": "trace_process_tree",
            "description": "Walk process ancestors, descendants, and file/registry/network side-effects in unified.db.",
            "parameters": {
                "type": "object",
                "properties": {
                    "physical_id": {"type": "string", "description": "Seed physical_record_id (pr-...)."},
                    "window_ms": {"type": "integer", "description": "Cross-source bridge window in ms (default 600000)."},
                },
                "required": ["physical_id"],
            },
        },
    },
    "expand_process_lifecycle": {
        "type": "function",
        "function": {
            "name": "expand_process_lifecycle",
            "description": "Expand all cross-source lifecycle records (Sysmon, Security, ECAR, Zeek, Syslog) around a physical_record_id.",
            "parameters": {
                "type": "object",
                "properties": {
                    "physical_id": {"type": "string"},
                    "window_ms": {"type": "integer"},
                },
                "required": ["physical_id"],
            },
        },
    },
    "correlate_host_zeek": {
        "type": "function",
        "function": {
            "name": "correlate_host_zeek",
            "description": "Bridge a host network connect event (or Zeek event) to Zeek conn -> ssl/http/dns/files/x509/pe/ocsp via 5-tuple & UID/FUID.",
            "parameters": {
                "type": "object",
                "properties": {
                    "physical_id": {"type": "string"},
                    "window_ms": {"type": "integer", "description": "Time window in ms (default 30000)."},
                },
                "required": ["physical_id"],
            },
        },
    },
    "trace_lateral_movement": {
        "type": "function",
        "function": {
            "name": "trace_lateral_movement",
            "description": "Trace cross-host lateral movement (Windows 4624/4648, SSH/SMB/RDP/WinRM) around a hostname, username, or IP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "seed": {"type": "string", "description": "Hostname, username, or IP address to pivot on."},
                },
                "required": ["seed"],
            },
        },
    },
    "cluster_attack_storyline": {
        "type": "function",
        "function": {
            "name": "cluster_attack_storyline",
            "description": "Cluster candidate physical_record_ids into ordered chronological attack-step clusters.",
            "parameters": {
                "type": "object",
                "properties": {
                    "candidate_ids": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["candidate_ids"],
            },
        },
    },
    "find_rare_entities": {
        "type": "function",
        "function": {
            "name": "find_rare_entities",
            "description": "Find rare parent->child processes, anomalous-path executables, and rare external IPs (optionally filtered to one host).",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Optional host shortname filter."},
                },
                "required": [],
            },
        },
    },
    "detect_beaconing": {
        "type": "function",
        "function": {
            "name": "detect_beaconing",
            "description": "Detect periodic C2 beaconing flows by inter-arrival interval coefficient of variation (CV).",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    "decode_payload": {
        "type": "function",
        "function": {
            "name": "decode_payload",
            "description": "Recursively decode PowerShell -enc (UTF-16LE Base64), Base64, URL, Hex, Gzip payloads and compute Shannon entropy.",
            "parameters": {
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
            },
        },
    },
    "lookup_tactic_guidance": {
        "type": "function",
        "function": {
            "name": "lookup_tactic_guidance",
            "description": "Look up offline MITRE ATT&CK TAxxxx definitions, technique->TA mapping, and disambiguation rules.",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string", "description": "TA ID (e.g. TA0005), T-ID (e.g. T1574), or behavior keyword."}},
                "required": ["query"],
            },
        },
    },
    "query_unified_sql": {
        "type": "function",
        "function": {
            "name": "query_unified_sql",
            "description": (
                "Run a read-only SQL SELECT on unified.db table `logs` (columns: did, dsource, dkind, dhost, dms, "
                "dkey, dproc, dparentproc, dimg, dcmd, dparent, dfile, duser, dlogon, dlogontype, dsession, "
                "dsrcip, ddstip, dsport, ddport, dprotocol, duid, dfuid, dconnuids, dquery, duri, dmethod, dstatus, dua)."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "sql": {"type": "string"},
                    "max_rows": {"type": "integer"},
                },
                "required": ["sql"],
            },
        },
    },
    "get_records_by_ids": {
        "type": "function",
        "function": {
            "name": "get_records_by_ids",
            "description": "Fetch full raw parsed records for up to 25 physical_record_ids.",
            "parameters": {
                "type": "object",
                "properties": {
                    "physical_ids": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["physical_ids"],
            },
        },
    },
    "get_records_range": {
        "type": "function",
        "function": {
            "name": "get_records_range",
            "description": "Read a contiguous 1-based line/event range (max 50 records) from an indexed scenario file.",
            "parameters": {
                "type": "object",
                "properties": {
                    "filepath": {"type": "string"},
                    "start_line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                },
                "required": ["filepath", "start_line", "end_line"],
            },
        },
    },
    "search_logs": {
        "type": "function",
        "function": {
            "name": "search_logs",
            "description": "Regex search across scenario logs returning matching physical_record_ids and snippets.",
            "parameters": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string"},
                    "filepath_glob": {"type": "string"},
                    "case_sensitive": {"type": "boolean"},
                    "max_hits": {"type": "integer"},
                },
                "required": ["pattern"],
            },
        },
    },
    "add_evidence_cards": {
        "type": "function",
        "function": {
            "name": "add_evidence_cards",
            "description": "Post verified malicious evidence cards to the Shared Evidence Blackboard.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cards": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "physical_record_id": {"type": "string"},
                                "host": {"type": "string"},
                                "source": {"type": "string"},
                                "summary": {"type": "string"},
                                "linked_entities": {"type": "array", "items": {"type": "string"}},
                                "suggested_ta": {"type": "array", "items": {"type": "string"}},
                                "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
                            },
                            "required": ["physical_record_id", "summary", "confidence"],
                        },
                    }
                },
                "required": ["cards"],
            },
        },
    },
    "post_cross_domain_lead": {
        "type": "function",
        "function": {
            "name": "post_cross_domain_lead",
            "description": "Share a cross-domain IOC/lead (e.g. C2 IP, compromised account, dropped file) on the Blackboard.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_role": {"type": "string"},
                    "description": {"type": "string"},
                    "entities": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["target_role", "description"],
            },
        },
    },
    "submit_storyline_draft": {
        "type": "function",
        "function": {
            "name": "submit_storyline_draft",
            "description": "Submit the synthesized chronological attack storyline draft, candidate ta_physical_ids (top<=3/TA), and physical_id_set to the Blackboard.",
            "parameters": {
                "type": "object",
                "properties": {
                    "storyline_steps": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Concise ordered attack-chain step descriptions.",
                    },
                    "ta_physical_ids": {
                        "type": "object",
                        "additionalProperties": {"type": "array", "items": {"type": "string"}},
                    },
                    "physical_id_set": {"type": "array", "items": {"type": "string"}},
                    "notes": {"type": "string"},
                },
                "required": ["storyline_steps", "ta_physical_ids", "physical_id_set"],
            },
        },
    },
    "submit_prediction": {
        "type": "function",
        "function": {
            "name": "submit_prediction",
            "description": "Hard-validate and finalize predict.json (`ta_physical_ids` and `physical_id_set`).",
            "parameters": {
                "type": "object",
                "properties": {
                    "ta_physical_ids": {
                        "type": "object",
                        "additionalProperties": {"type": "array", "items": {"type": "string"}},
                    },
                    "physical_id_set": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["ta_physical_ids", "physical_id_set"],
            },
        },
    },
    "compact": {
        "type": "function",
        "function": {
            "name": "compact",
            "description": "Summarize earlier conversation to free context space.",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
}


class RoleSubAgent:
    """Bounded ReAct sub-agent with per-role model routing, hooks, and ContextCompactor."""

    def __init__(
        self,
        *,
        role: str,
        system_prompt: str,
        tool_names: list[str],
        tool_handlers: dict[str, Callable[..., str]],
        llm_client: CompetitionLLMClient,
        workdir: Path,
        max_turns: int = 5,
        time_budget_seconds: float = 45.0,
        stop_condition: Callable[[], bool] | None = None,
        stop_nudge: str | None = None,
    ) -> None:
        self.role = role
        self.system_prompt = system_prompt
        self.tools = [TOOL_SCHEMAS_BY_NAME[name] for name in tool_names if name in TOOL_SCHEMAS_BY_NAME]
        self.tool_handlers = tool_handlers
        self.llm_client = llm_client
        self.max_turns = max_turns
        self.time_budget_seconds = time_budget_seconds
        self.stop_condition = stop_condition
        self.stop_nudge = stop_nudge
        self._nudged = False

        role_dir = workdir / f"agent_{role}"
        self.compactor = ContextCompactor(
            llm_client=self.llm_client,
            transcript_dir=role_dir / ".transcripts",
            tool_results_dir=role_dir / ".task_outputs" / "tool-results",
        )

    def _execute_tool(self, call: ToolInvocation) -> str:
        preview = str(list(call.arguments.values())[:2])[:80]
        print(f"[{self.role}:{call.name}] {preview}", file=sys.stderr)
        handler = self.tool_handlers.get(call.name)
        if handler is None:
            return f"Unknown or disallowed tool for role {self.role}: {call.name}"
        try:
            output = str(handler(**call.arguments))
        except Exception as exc:
            output = f"Error executing {call.name}: {exc}"
        if len(output) > 50000:
            print(f"[{self.role}:hook] Large output from {call.name}: {len(output)} chars", file=sys.stderr)
        return output

    def run(self, user_request: str) -> str:
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": user_request},
        ]
        deadline = time.monotonic() + self.time_budget_seconds
        reactive_retries = 0
        last_text = ""

        for turn in range(1, self.max_turns + 1):
            if time.monotonic() >= deadline:
                print(f"[{self.role}] reached time budget at turn {turn}", file=sys.stderr)
                break

            messages[:] = self.compactor.prepare(messages, user_request, self.system_prompt)
            try:
                response = self.llm_client.chat_completion(
                    messages=messages,
                    tools=self.tools,
                    max_tokens=3072,
                    role=self.role,
                )
                reactive_retries = 0
            except BudgetExceededError as exc:
                print(f"[{self.role}] {exc}", file=sys.stderr)
                break
            except Exception as exc:
                err_lower = str(exc).lower()
                too_long = any(
                    m in err_lower
                    for m in ("prompt_too_long", "prompt is too long", "too many tokens", "context_length_exceeded", "maximum context length")
                )
                if too_long and reactive_retries < MAX_REACTIVE_RETRIES:
                    messages[:] = self.compactor.reactive_compact(messages, user_request, self.system_prompt)
                    reactive_retries += 1
                    continue
                print(f"[{self.role}] LLM error on turn {turn}: {exc}", file=sys.stderr)
                break

            choice_msg = response.choices[0].message
            raw_tool_calls = getattr(choice_msg, "tool_calls", None) or []
            last_text = choice_msg.content or ""

            assistant_msg: dict[str, Any] = {"role": "assistant", "content": last_text}
            if raw_tool_calls:
                assistant_msg["tool_calls"] = [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {"name": tc.function.name, "arguments": tc.function.arguments or "{}"},
                    }
                    for tc in raw_tool_calls
                ]
            messages.append(assistant_msg)

            if not raw_tool_calls:
                if self.stop_condition and not self.stop_condition() and self.stop_nudge and not self._nudged:
                    self._nudged = True
                    messages.append({"role": "user", "content": self.stop_nudge})
                    continue
                break

            compact_requested = False
            for tc in raw_tool_calls:
                fn_name = tc.function.name
                try:
                    parsed_args = json.loads(tc.function.arguments or "{}")
                    if not isinstance(parsed_args, dict):
                        parsed_args = {}
                except json.JSONDecodeError:
                    parsed_args = {}

                if fn_name == "compact":
                    output = "Compaction requested after this tool batch."
                    compact_requested = True
                else:
                    output = self._execute_tool(ToolInvocation(id=tc.id, name=fn_name, arguments=parsed_args))
                messages.append({"role": "tool", "tool_call_id": tc.id, "content": output})

            if compact_requested:
                messages[:] = self.compactor.compact_history(messages, user_request, self.system_prompt)

            if self.stop_condition and self.stop_condition():
                break

        return last_text


class ThreatHuntingAgent:
    """Stage 0 + 4-Agent Shared Blackboard Orchestrator for one scenario."""

    def __init__(
        self,
        *,
        log_store: ScenarioLogStore,
        llm_client: CompetitionLLMClient,
        workdir: Path,
        max_turns: int = 24,
        time_budget_seconds: float = 160.0,
        remaining_scenarios: int = 1,
    ) -> None:
        self.log_store = log_store
        self.llm_client = llm_client
        self.workdir = workdir.resolve()
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.max_turns = max_turns
        self.time_budget_seconds = time_budget_seconds
        self.remaining_scenarios = max(1, remaining_scenarios)

        self.zircolite = ZircoliteRunner(log_store=self.log_store, workdir=self.workdir)
        self.blackboard = EvidenceBlackboard(self.log_store.scenario_name)
        self.stage0_zircolite: ZircoliteRunResult | None = None

    # ---- Stage 0: Deterministic Pre-Analysis (0 tokens) ----

    def _build_scenario_profile(self) -> dict[str, Any]:
        hosts: set[str] = set()
        log_types: dict[str, int] = {}
        has_windows = False
        has_linux = False
        has_web = False
        has_zeek = False

        for info in self.log_store.files:
            parts = Path(info.filepath).parts
            folder = parts[1] if len(parts) > 2 and parts[0] == "data" else (parts[0] if parts else "")
            name = info.abs_path.name
            if name in ("windows_event_sysmon.xml", "windows_event_security.xml"):
                has_windows = True
                hosts.add(folder)
            elif name == "ecar.json":
                has_windows = True
                has_linux = True
                hosts.add(folder)
            elif name == "syslog.log" or info.suffix == ".bash_history":
                has_linux = True
                hosts.add(folder)
            elif name == "web_access.log":
                has_web = True
                hosts.add(folder)
            elif info.suffix == ".json":
                has_zeek = True
            log_types[name if info.suffix != ".bash_history" else "*.bash_history"] = (
                log_types.get(name if info.suffix != ".bash_history" else "*.bash_history", 0)
                + info.record_count
            )

        return {
            "scenario": self.log_store.scenario_name,
            "total_records": self.log_store.total_records(),
            "file_count": len(self.log_store.files),
            "hosts": sorted(h for h in hosts if h),
            "log_record_counts": log_types,
            "surfaces": {
                "has_windows": has_windows,
                "has_linux": has_linux,
                "has_web": has_web,
                "has_zeek": has_zeek,
                "has_multi_host": len(hosts) >= 2,
            },
        }

    def run_stage0_preanalysis(self) -> ZircoliteRunResult:
        """Execute deterministic local tools (unified DB, Zircolite, scanners, anomaly stats)."""
        t0 = time.monotonic()
        profile = self._build_scenario_profile()
        self.blackboard.scenario_profile = profile
        surfaces = profile["surfaces"]

        # 1. Dual-engine Zircolite (builds 16-source unified.db + Tier-1 unified + Tier-2 curated Sigma)
        zres = self.zircolite.scan(include_unified=True, include_sigma=True)
        self.stage0_zircolite = zres
        db_path = self.zircolite.unified_engine.db_path

        # 2. Pure-local non-Windows scanners & statistical anomaly tools (on-demand by surface)
        web_hits = scan_web_logs(self.log_store) if surfaces["has_web"] else []
        linux_hits = scan_linux_logs(self.log_store) if surfaces["has_linux"] else []
        zeek_hits = scan_zeek_logs(self.log_store) if surfaces["has_zeek"] else []
        rare_entities = find_rare_entities(db_path) if db_path else {}
        beaconing = detect_beaconing(db_path) if db_path else []

        self.blackboard.stage0_seeds = {
            "unified_detections": zres.unified_detections,
            "sigma_detections": zres.sigma_detections,
            "web_hits": web_hits,
            "linux_hits": linux_hits,
            "zeek_hits": zeek_hits,
            "rare_entities": rare_entities,
            "beaconing": beaconing,
        }

        # 3. Pre-populate Blackboard with Tier-1 high-precision unified detections
        for det in zres.unified_detections:
            ta_ids = det.get("ta_ids") or extract_ta_ids_from_tags(det.get("tags"))
            title = str(det.get("title") or "Tier-1 unified rule")
            for m in det.get("matches", []):
                pid = m.get("physical_record_id")
                if not pid:
                    continue
                self.blackboard.add_card(
                    EvidenceCard(
                        physical_record_id=pid,
                        host=str(m.get("dhost") or ""),
                        timestamp_ms=int(m["dms"]) if m.get("dms") is not None else None,
                        source=str(m.get("dsource") or ""),
                        summary=f"[Tier-1] {title}: {m.get('dimg') or m.get('dcmd') or m.get('dfile') or m.get('ddstip') or ''}",
                        linked_entities=[
                            str(m[k])
                            for k in ("dkey", "dimg", "ddstip", "duid", "dfuid", "duser")
                            if m.get(k)
                        ],
                        suggested_ta=list(ta_ids),
                        confidence="high",
                        author="stage0_tier1",
                    )
                )

        # Persist Stage 0 summary for debugging/inspection inside temp workdir
        (self.workdir / "stage0_summary.json").write_text(
            json.dumps(
                {
                    "elapsed_sec": round(time.monotonic() - t0, 2),
                    "profile": profile,
                    "tier1_rules": len(zres.unified_detections),
                    "tier2_rules": len(zres.sigma_detections),
                    "web_hits": len(web_hits),
                    "linux_hits": len(linux_hits),
                    "zeek_hits": len(zeek_hits),
                    "beaconing": len(beaconing),
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        print(
            f"[stage0] scenario={self.log_store.scenario_name} elapsed={time.monotonic() - t0:.1f}s "
            f"tier1={len(zres.unified_detections)} tier2={len(zres.sigma_detections)} "
            f"web={len(web_hits)} linux={len(linux_hits)} zeek={len(zeek_hits)} beacon={len(beaconing)}",
            file=sys.stderr,
        )
        return zres

    # ---- Shared Tool Handlers ----

    def _make_handlers(self, author: str) -> dict[str, Callable[..., str]]:
        db_path = self.zircolite.unified_engine.db_path

        def _trace_process_tree(physical_id: str, window_ms: int = 600_000) -> str:
            return json.dumps(trace_process_tree(db_path, physical_id, window_ms=window_ms), ensure_ascii=False, indent=2)

        def _expand_process_lifecycle(physical_id: str, window_ms: int = 300_000) -> str:
            return self.zircolite.unified_engine.expand_lifecycle(physical_id, window_ms=window_ms)

        def _correlate_host_zeek(physical_id: str, window_ms: int = 30_000) -> str:
            return json.dumps(correlate_host_zeek(db_path, physical_id, window_ms=window_ms), ensure_ascii=False, indent=2)

        def _trace_lateral_movement(seed: str) -> str:
            return json.dumps(trace_lateral_movement(db_path, seed), ensure_ascii=False, indent=2)

        def _cluster_attack_storyline(candidate_ids: list[str]) -> str:
            return json.dumps(cluster_attack_storyline(db_path, candidate_ids), ensure_ascii=False, indent=2)

        def _find_rare_entities(host: str | None = None) -> str:
            return json.dumps(find_rare_entities(db_path, host=host), ensure_ascii=False, indent=2)

        def _detect_beaconing() -> str:
            return json.dumps(detect_beaconing(db_path), ensure_ascii=False, indent=2)

        def _decode_payload(text: str) -> str:
            return json.dumps(decode_payload(text), ensure_ascii=False, indent=2)

        def _lookup_tactic_guidance(query: str) -> str:
            return json.dumps(lookup_tactic_guidance(query), ensure_ascii=False, indent=2)

        def _query_unified_sql(sql: str, max_rows: int = 60) -> str:
            return self.zircolite.unified_engine.query_sql(sql, max_rows=max_rows)

        def _get_records_by_ids(physical_ids: list[str]) -> str:
            if not isinstance(physical_ids, list):
                return "Error: physical_ids must be a list of strings."
            out = []
            for pid in physical_ids[:25]:
                rec = self.log_store.get_record(str(pid))
                out.append(rec if rec is not None else {"physical_record_id": pid, "error": "not found"})
            return json.dumps(out, ensure_ascii=False, indent=2)

        def _get_records_range(filepath: str, start_line: int, end_line: int) -> str:
            end_line = min(end_line, start_line + 49)
            try:
                return json.dumps(self.log_store.get_records_range(filepath, start_line, end_line), ensure_ascii=False, indent=2)
            except Exception as exc:
                return f"Error: {exc}"

        def _search_logs(
            pattern: str,
            filepath_glob: str | None = None,
            case_sensitive: bool = False,
            max_hits: int = 40,
        ) -> str:
            hits = self.log_store.search_records(
                pattern,
                filepath_glob=filepath_glob,
                case_sensitive=case_sensitive,
                max_hits=max(1, min(int(max_hits), 100)),
            )
            return json.dumps({"hit_count": len(hits), "hits": hits}, ensure_ascii=False, indent=2) if hits else f"No matches for {pattern!r}."

        def _add_evidence_cards(cards: list[dict[str, Any]]) -> str:
            if not isinstance(cards, list):
                return "Error: cards must be a list."
            accepted = 0
            rejected = 0
            for item in cards:
                if not isinstance(item, dict):
                    continue
                pid = str(item.get("physical_record_id") or "").strip()
                if not pid or not self.log_store.is_valid_id(pid):
                    rejected += 1
                    continue
                self.blackboard.add_card(
                    EvidenceCard(
                        physical_record_id=pid,
                        host=str(item.get("host") or ""),
                        source=str(item.get("source") or ""),
                        summary=str(item.get("summary") or ""),
                        linked_entities=[str(x) for x in (item.get("linked_entities") or [])],
                        suggested_ta=[str(x).upper() for x in (item.get("suggested_ta") or []) if re.fullmatch(r"TA\d{4}", str(x).upper())],
                        confidence=str(item.get("confidence") or "medium").lower(),
                        author=author,
                    )
                )
                accepted += 1
            return f"Added {accepted} evidence card(s) to Blackboard ({rejected} invalid ID(s) skipped). Total cards: {len(self.blackboard.evidence_cards)}."

        def _post_cross_domain_lead(target_role: str, description: str, entities: list[str] | None = None) -> str:
            self.blackboard.add_lead(author, target_role, description, entities)
            return "Lead posted to Shared Blackboard."

        def _submit_storyline_draft(
            storyline_steps: list[str],
            ta_physical_ids: dict[str, Any],
            physical_id_set: list[str],
            notes: str = "",
        ) -> str:
            formatted, msg = verify_and_format_prediction(ta_physical_ids, physical_id_set, self.log_store)
            if formatted is None:
                return msg
            self.blackboard.storyline_draft = {
                "storyline_steps": storyline_steps[:25],
                "ta_physical_ids": formatted["ta_physical_ids"],
                "physical_id_set": formatted["physical_id_set"],
                "notes": notes[:500],
            }
            return f"Storyline draft saved to Blackboard. {msg}"

        def _submit_prediction(ta_physical_ids: dict[str, Any], physical_id_set: list[str]) -> str:
            formatted, msg = verify_and_format_prediction(ta_physical_ids, physical_id_set, self.log_store)
            if formatted is None:
                return msg
            self.blackboard.final_prediction = formatted
            return f"FINAL {msg} You may conclude."

        return {
            "trace_process_tree": _trace_process_tree,
            "expand_process_lifecycle": _expand_process_lifecycle,
            "correlate_host_zeek": _correlate_host_zeek,
            "trace_lateral_movement": _trace_lateral_movement,
            "cluster_attack_storyline": _cluster_attack_storyline,
            "find_rare_entities": _find_rare_entities,
            "detect_beaconing": _detect_beaconing,
            "decode_payload": _decode_payload,
            "lookup_tactic_guidance": _lookup_tactic_guidance,
            "query_unified_sql": _query_unified_sql,
            "get_records_by_ids": _get_records_by_ids,
            "get_records_range": _get_records_range,
            "search_logs": _search_logs,
            "add_evidence_cards": _add_evidence_cards,
            "post_cross_domain_lead": _post_cross_domain_lead,
            "submit_storyline_draft": _submit_storyline_draft,
            "submit_prediction": _submit_prediction,
        }

    # ---- Stage 1A / 1B / 2 / 3 Agents ----

    def _run_host_hunter(self, budget_sec: float) -> None:
        system = (
            "You are Stage 1A (Host Hunter) in a 4-Agent cyber threat-hunting pipeline.\n"
            "Scope: Windows Sysmon, Security, ECAR, Linux syslog, and bash_history.\n"
            "Goal: Verify high-signal host seeds from Stage 0, trace malicious process trees "
            "(`trace_process_tree`, `expand_process_lifecycle`), decode obfuscated commands (`decode_payload`), "
            "and post ONLY truly malicious host evidence cards via `add_evidence_cards`.\n"
            "IMPORTANT: Do NOT add routine benign admin/OS noise! If you discover an external IP, domain, "
            "or compromised account for lateral movement, share it via `post_cross_domain_lead`.\n"
            "Be concise and finish within 5 tool turns."
        )
        agent = RoleSubAgent(
            role="host_hunter",
            system_prompt=system,
            tool_names=[
                "trace_process_tree",
                "expand_process_lifecycle",
                "query_unified_sql",
                "find_rare_entities",
                "decode_payload",
                "search_logs",
                "get_records_by_ids",
                "get_records_range",
                "add_evidence_cards",
                "post_cross_domain_lead",
                "compact",
            ],
            tool_handlers=self._make_handlers("host_hunter"),
            llm_client=self.llm_client,
            workdir=self.workdir,
            max_turns=5,
            time_budget_seconds=budget_sec,
        )
        agent.run(
            f"Analyze host-side Stage 0 findings for scenario '{self.log_store.scenario_name}' "
            f"and post verified malicious host evidence cards to the Blackboard:\n\n"
            f"{self.blackboard.render_for_host_hunter()}"
        )

    def _run_net_hunter(self, budget_sec: float) -> None:
        system = (
            "You are Stage 1B (Network & Lateral-Movement Hunter) in a 4-Agent cyber threat-hunting pipeline.\n"
            "Scope: Zeek (conn/dns/http/ssl/files/x509/ocsp/smtp/pe/dhcp), web_access.log, and cross-host lateral movement.\n"
            "Goal: Investigate Web/Zeek anomalies, beaconing, self-signed IP certificates, PE downloads, and cross-host "
            "logons using `correlate_host_zeek`, `trace_lateral_movement`, `query_unified_sql`, and `decode_payload`.\n"
            "Post verified malicious network/lateral evidence cards via `add_evidence_cards` and cross-domain leads via "
            "`post_cross_domain_lead`. Avoid benign background traffic. Finish within 5 tool turns."
        )
        agent = RoleSubAgent(
            role="net_hunter",
            system_prompt=system,
            tool_names=[
                "correlate_host_zeek",
                "trace_lateral_movement",
                "detect_beaconing",
                "query_unified_sql",
                "decode_payload",
                "search_logs",
                "get_records_by_ids",
                "add_evidence_cards",
                "post_cross_domain_lead",
                "compact",
            ],
            tool_handlers=self._make_handlers("net_hunter"),
            llm_client=self.llm_client,
            workdir=self.workdir,
            max_turns=5,
            time_budget_seconds=budget_sec,
        )
        agent.run(
            f"Analyze network/web/lateral Stage 0 findings for scenario '{self.log_store.scenario_name}' "
            f"and post verified malicious evidence cards to the Blackboard:\n\n"
            f"{self.blackboard.render_for_net_hunter()}"
        )

    def _run_synthesizer(self, clusters: dict[str, Any], budget_sec: float) -> None:
        system = (
            "You are Stage 2 (Storyline & ATT&CK Synthesizer).\n"
            "Scoring: Score = 30*F1_TA + 20*F1_ID + 50*HarmonicMean(StepRecall, PhysicalPrecision).\n"
            "Goal: Fuse all Host & Network Evidence Cards on the Shared Blackboard into one coherent chronological "
            "attack storyline (covering every real attack step across all hosts/sources), map each truly observed "
            "MITRE ATT&CK tactic (TAxxxx) to its Top-3 strongest physical_record_ids (use `lookup_tactic_guidance` "
            "if unsure), and call `submit_storyline_draft`. Remember: every ID in `ta_physical_ids` must also be "
            "in `physical_id_set`. Finish within 2 turns."
        )
        agent = RoleSubAgent(
            role="synthesizer",
            system_prompt=system,
            tool_names=[
                "cluster_attack_storyline",
                "lookup_tactic_guidance",
                "get_records_by_ids",
                "query_unified_sql",
                "submit_storyline_draft",
            ],
            tool_handlers=self._make_handlers("synthesizer"),
            llm_client=self.llm_client,
            workdir=self.workdir,
            max_turns=2,
            time_budget_seconds=budget_sec,
            stop_condition=lambda: self.blackboard.storyline_draft is not None,
            stop_nudge="Call `submit_storyline_draft` now with your synthesized storyline_steps, ta_physical_ids, and physical_id_set.",
        )
        agent.run(
            f"Synthesize the full attack storyline and TA mapping from the Blackboard:\n\n"
            f"{self.blackboard.render_for_synthesizer(clusters)}"
        )

    def _run_critic(self, clusters: dict[str, Any], budget_sec: float) -> None:
        system = (
            "You are Stage 3 (Precision Critic / Final Judge).\n"
            "CRITICAL SCORING RULE: The score combines TA F1 (30%), physical F1 (20%) and the harmonic mean of physical precision and step recall (50%), "
            "and wrong TA stages penalize F1_TA (30%).\n"
            "Your job:\n"
            "1. Audit the Synthesizer's draft critically. Remove any isolated, uncorroborated, or routine-ops "
            "false positives that do NOT causally belong to the confirmed attack chain.\n"
            "2. Preserve ALL strong Tier-1 cross-source correlated evidence and multi-source confirmed attack steps "
            "so StepRecall stays high.\n"
            "3. Verify every TAxxxx has strong causal evidence and rank the top <=3 most representative IDs per TA.\n"
            "4. You may perform at most 1 quick verification query if needed, then MUST call `submit_prediction`."
        )
        agent = RoleSubAgent(
            role="critic",
            system_prompt=system,
            tool_names=[
                "lookup_tactic_guidance",
                "get_records_by_ids",
                "trace_process_tree",
                "correlate_host_zeek",
                "query_unified_sql",
                "submit_prediction",
            ],
            tool_handlers=self._make_handlers("critic"),
            llm_client=self.llm_client,
            workdir=self.workdir,
            max_turns=2,
            time_budget_seconds=budget_sec,
            stop_condition=lambda: self.blackboard.final_prediction is not None,
            stop_nudge="Finalize your audit and call `submit_prediction` now.",
        )
        agent.run(
            f"Audit the draft prediction and Blackboard evidence, eliminate false positives, "
            f"and call `submit_prediction`:\n\n"
            f"{self.blackboard.render_for_critic(clusters)}"
        )

    def _run_compact_judge(self, budget_sec: float) -> None:
        """Tier-2 degradation: single economical agent when per-scenario budget < 0.08 RMB."""
        system = (
            "You are a precision-focused threat-hunting judge operating under a tight token budget.\n"
            "Review Stage 0 findings, optionally run 1-2 targeted pivoting calls (`trace_process_tree` / "
            "`correlate_host_zeek` / `query_unified_sql`), prune false positives, and call `submit_prediction` "
            "with high-precision `ta_physical_ids` (top<=3/TA) and `physical_id_set`."
        )
        agent = RoleSubAgent(
            role="compact_judge",
            system_prompt=system,
            tool_names=[
                "trace_process_tree",
                "correlate_host_zeek",
                "query_unified_sql",
                "get_records_by_ids",
                "lookup_tactic_guidance",
                "submit_prediction",
            ],
            tool_handlers=self._make_handlers("compact_judge"),
            llm_client=self.llm_client,
            workdir=self.workdir,
            max_turns=3,
            time_budget_seconds=budget_sec,
            stop_condition=lambda: self.blackboard.final_prediction is not None,
            stop_nudge="Call `submit_prediction` now.",
        )
        agent.run(
            f"Review Stage 0 findings and call `submit_prediction`:\n\n"
            f"HOST SEEDS:\n{self.blackboard.render_for_host_hunter()}\n\n"
            f"NETWORK SEEDS:\n{self.blackboard.render_for_net_hunter()}"
        )

    # ---- Deterministic Fallback ----

    def _deterministic_fallback(self) -> dict[str, Any]:
        """High-precision deterministic fallback when LLM is unavailable or hits limits."""
        if self.blackboard.final_prediction is not None:
            return self.blackboard.final_prediction
        if self.blackboard.storyline_draft is not None:
            return {
                "ta_physical_ids": self.blackboard.storyline_draft["ta_physical_ids"],
                "physical_id_set": self.blackboard.storyline_draft["physical_id_set"],
            }
        if self.stage0_zircolite is not None:
            pred = self.stage0_zircolite.synthesize_fallback_prediction()
            # If Tier-1 was empty (unseen B-board fallback) and Tier-2 found a zero-FP high-confidence
            # seed (e.g. DLL sideloading), expand its cross-source lifecycle in unified.db!
            if not self.stage0_zircolite.unified_detections and pred["physical_id_set"]:
                expanded_ids = set(pred["physical_id_set"])
                for seed_pid in list(pred["physical_id_set"])[:3]:
                    try:
                        exp = json.loads(self.zircolite.unified_engine.expand_lifecycle(seed_pid, max_rows=20))
                        for rec in exp.get("records", []):
                            did = rec.get("did")
                            if did and self.log_store.is_valid_id(did):
                                expanded_ids.add(did)
                    except Exception:
                        pass
                pred["physical_id_set"] = sorted(expanded_ids)

            formatted, _ = verify_and_format_prediction(
                pred["ta_physical_ids"], pred["physical_id_set"], self.log_store
            )
            if formatted is not None:
                return formatted
        return {"ta_physical_ids": {}, "physical_id_set": []}

    # ---- Main Entry ----

    def run(self) -> dict[str, Any]:
        start_t = time.monotonic()
        deadline = start_t + self.time_budget_seconds

        # Stage 0: Deterministic Pre-Analysis (always runs, 0 LLM tokens)
        self.run_stage0_preanalysis()

        # Check LLM availability and 3-tier degradation level
        if not self.llm_client.is_configured:
            print(
                f"[orchestrator] LLM not configured; returning Stage 0 deterministic prediction for {self.log_store.scenario_name}",
                file=sys.stderr,
            )
            return self._deterministic_fallback()

        tier = self.llm_client.budget.degradation_tier(self.remaining_scenarios)
        remaining_sec = deadline - time.monotonic()
        if tier == "fallback" or remaining_sec < 20.0:
            print(
                f"[orchestrator] degradation={tier} rem_sec={remaining_sec:.0f}s; using Stage 0 fallback",
                file=sys.stderr,
            )
            return self._deterministic_fallback()

        if tier == "compact":
            print(f"[orchestrator] degradation=compact for {self.log_store.scenario_name}", file=sys.stderr)
            self._run_compact_judge(max(15.0, remaining_sec - 5.0))
            return self._deterministic_fallback()

        # Full 4-Agent Pipeline:
        # Stage 1A (Host Hunter) & Stage 1B (Net/Pivot Hunter) in parallel, activated on-demand
        surfaces = self.blackboard.scenario_profile.get("surfaces", {})
        run_host = bool(surfaces.get("has_windows") or surfaces.get("has_linux"))
        run_net = bool(surfaces.get("has_zeek") or surfaces.get("has_web") or surfaces.get("has_multi_host"))

        stage1_budget = max(15.0, (deadline - time.monotonic()) * 0.45)
        if run_host and run_net:
            with ThreadPoolExecutor(max_workers=2) as pool:
                f_host = pool.submit(self._run_host_hunter, stage1_budget)
                f_net = pool.submit(self._run_net_hunter, stage1_budget)
                f_host.result()
                f_net.result()
        elif run_host:
            self._run_host_hunter(stage1_budget)
        elif run_net:
            self._run_net_hunter(stage1_budget)

        # Cluster all Blackboard evidence cards deterministically before Stage 2
        db_path = self.zircolite.unified_engine.db_path
        clusters = cluster_attack_storyline(db_path, self.blackboard.all_card_ids())

        # Stage 2: Storyline & TA Synthesizer
        rem = deadline - time.monotonic()
        if rem > 12.0 and not self.llm_client.budget.exhausted():
            self._run_synthesizer(clusters, max(10.0, rem * 0.45))

        # Stage 3: Precision Critic / Judge
        rem = deadline - time.monotonic()
        if rem > 10.0 and not self.llm_client.budget.exhausted():
            self._run_critic(clusters, max(10.0, rem - 3.0))

        return self._deterministic_fallback()


# Alias for clarity
MultiAgentOrchestrator = ThreatHuntingAgent
