"""Prefix-locked, Append-Only, Cache-Preserving context manager.

Empirically engineered from real online gateway telemetry (`agent_fd772755...`):
- Online gateway grants 71.25% (`glm-5.3-flash`) to 98.0% (`deepseek-v4.1-flash`)
  input cost discounts on Prefix Prompt Cache hits.
- Mutating earlier messages in-place (legacy microcompaction) caused 14 cache
  invalidations, plunging hit rate from 97.9% -> 0.0%.
- LLM-based compaction (`hy4-flash`) burned 1500/1500 reasoning tokens -> 0B output.

Therefore this module enforces 3 strict invariants:
1. Immutable Prefix (`messages[0]` system prompt + fixed 12-tool schema +
   `messages[1]` Stage 0 compact profile).
2. Strict Append-Only within an active Epoch: earlier messages are NEVER mutated.
   Tool outputs are Compact-on-Insert (<= 2 KB) and Skill switches append deltas.
3. Deterministic Python Epoch Reset (ZERO LLM calls): only triggered if estimated
   prompt exceeds `epoch_reset_tokens` (default 26,000), rebuilding cleanly from
   `evidence.db.compact_draft_view()` while preserving atomic `assistant+tool` pairs.
"""

from __future__ import annotations

import json
from typing import Any

from submission_agent.evidence_store import EvidenceStore


def estimate_messages_tokens(messages: list[dict[str, Any]], tools_chars: int = 4500) -> int:
    """Fast conservative token estimate for Epoch-Reset gating."""
    chars = tools_chars + len(json.dumps(messages, ensure_ascii=False, default=str))
    return int(chars / 2.8)


def build_static_system_prompt(available_columns: list[str]) -> str:
    """Build the immutable System Prefix (includes exact `logs` columns to stop SQL errors)."""
    cols_str = ", ".join(sorted(available_columns)) if available_columns else (
        "did, dsource, dkind, dhost, dms, dkey, dproc, dparentproc, dimg, dparent, dcmd, "
        "dfile, duser, dlogon, dlogontype, dsrcip, ddstip, dsport, ddport, dprotocol, "
        "duid, dfuid, dquery, duri, dmethod, dstatus, dua, dorigbytes, drespbytes, dduration"
    )
    return (
        "You are an elite autonomous APT Threat-Hunting Agent operating offline on normalized enterprise logs.\n"
        "SCORING FORMULA (0-100): 50% StepScore = HarmonicMean(StepRecall, PhysicalPrecision) + "
        "20% PhysicalID_F1 + 30% TA_F1 (top-3 candidates per TAxxxx).\n"
        "CORE HUNTING & PRECISION DISCIPLINE:\n"
        "1. PHYSICAL PRECISION = 70% WEIGHT: Confirm ONLY verified malicious records directly part of the intrusion chain. "
        "NEVER confirm routine admin telemetry (e.g. benign PowerShell Get-Process/Get-Service/Get-EventLog/Get-ScheduledTask, "
        "routine employee SSH, Windows Defender updates, or normal cloud/CDN traffic).\n"
        "2. PRE-CONFIRMED BASELINE VS BLIND SCENARIO:\n"
        "   - If `pre_confirmed_count > 0`, those high-precision Tier-1/Tier-2 E00x items & TAs are ALREADY confirmed in evidence.db. "
        "KEEP them unless proven benign, and check whether additional compromised hosts/steps exist.\n"
        "   - If `pre_confirmed_count == 0` (novel unseen attack!), hunt systematically from `hijack_lolbas_seeds`, `winsec_high_signal`, "
        "`peer_outliers` (module/parent_child/process), `rita_hits`, and `web_linux_zeek_hits`. Use `extract_attack_subgraph` and "
        "`query_unified_sql` to trace the full kill chain across ALL hosts and log sources.\n"
        "3. MULTI-SOURCE CORROBORATION (BOOSTS ID_F1 & STEP_RECALL): Whenever you verify a core malicious action, call "
        "`expand_exact_corroboration` on its E00x IDs to capture its exact cross-source twins (ECAR <-> Sysmon <-> Security <-> Zeek) "
        "and confirm those genuine twins.\n"
        "4. STRICT TA PRECISION (30% WEIGHT): Every extra WRONG TA heavily penalizes TA_F1! Do NOT speculatively double-assign the same "
        "event to overlapping tactics (e.g. DLL sideloading is TA0005 + TA0002; do NOT invent TA0001/TA0003/TA0004/TA0008 without distinct "
        "separate artifacts). Valid tactics match ^TA\\d{4}$ (Enterprise TA0001-TA0043 + ICS e.g. TA0112 when directly evidenced).\n"
        "5. SHORT-REF & INCREMENTAL PATCHING: Always operate on 4-char E00x refs. Patch verified findings via `update_prediction_patch` "
        "as you go; before finishing, run `audit_graph_isolation` to prune stray FPs, then set `finish=true`.\n"
        f"UNIFIED.DB `logs` COLUMNS (use ONLY these exact names in SQL): {cols_str}\n"
    )


def build_initial_user_message(stage0_profile: dict[str, Any]) -> str:
    """Build compact (<= 5.4 KB) Turn-1 briefing from denoised 7-source Stage 0 radar."""
    rendered = json.dumps(stage0_profile, ensure_ascii=False, indent=1, default=str)
    if len(rendered) > 5400:
        trimmed = dict(stage0_profile)
        for key in ("peer_outliers", "rita_hits", "web_linux_zeek_hits", "winsec_high_signal", "hijack_lolbas_seeds"):
            if isinstance(trimmed.get(key), list) and len(trimmed[key]) > 6:
                trimmed[key] = trimmed[key][:6]
        rendered = json.dumps(trimmed, ensure_ascii=False, indent=1, default=str)[:5400]
    return (
        "Stage 0 denoised 7-source radar & pre-registered E00x seeds (pre-confirmed baseline already saved in evidence.db if pre_confirmed_count > 0):\n"
        f"{rendered}\n\n"
        "Start investigating immediately: inspect the highest-signal E00x seeds via `get_records_by_ids` (all 12 return in 1 call), "
        "expand true intrusion chains via `extract_attack_subgraph` / `query_unified_sql` / `expand_exact_corroboration`, "
        "patch confirmed E00x & justified TAxxxx incrementally via `update_prediction_patch`, and set `finish=true` when complete."
    )


def validate_tool_message_pairing(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Guarantee strict OpenAI `assistant(tool_calls)` <-> `tool(tool_call_id)` pairing.

    Drops any orphaned `tool` message whose preceding `assistant` call was lost,
    and ensures no dangling `assistant(tool_calls)` lacks matching `tool` replies.
    """
    cleaned: list[dict[str, Any]] = []
    i = 0
    n = len(messages)
    while i < n:
        msg = messages[i]
        role = msg.get("role")
        if role == "tool":
            # Orphaned tool message -> skip
            i += 1
            continue
        if role == "assistant" and msg.get("tool_calls"):
            expected_ids = [str(tc.get("id") or "") for tc in msg["tool_calls"] if tc.get("id")]
            j = i + 1
            tool_replies: dict[str, dict[str, Any]] = {}
            while j < n and messages[j].get("role") == "tool":
                tid = str(messages[j].get("tool_call_id") or "")
                if tid in expected_ids:
                    tool_replies[tid] = messages[j]
                j += 1
            if expected_ids and all(tid in tool_replies for tid in expected_ids):
                cleaned.append(msg)
                for tid in expected_ids:
                    cleaned.append(tool_replies[tid])
            else:
                # Incomplete pair -> keep text content only if non-empty, drop dangling tool_calls
                txt = str(msg.get("content") or "").strip()
                if txt:
                    cleaned.append({"role": "assistant", "content": txt})
            i = j
            continue
        cleaned.append(msg)
        i += 1
    return cleaned


def extract_last_atomic_turn_block(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract the most recent complete `(assistant + all its tool results)` block."""
    valid = validate_tool_message_pairing(messages)
    if len(valid) <= 2:
        return []
    # Walk backward from end to find the last assistant turn
    idx = len(valid) - 1
    while idx >= 2 and valid[idx].get("role") == "tool":
        idx -= 1
    if idx >= 2 and valid[idx].get("role") == "assistant":
        return valid[idx:]
    return []


def maybe_reset_epoch(
    messages: list[dict[str, Any]],
    *,
    system_prompt: str,
    evidence_store: EvidenceStore,
    active_skill: str,
    epoch: int,
    epoch_reset_tokens: int = 26_000,
) -> tuple[list[dict[str, Any]], int, bool]:
    """Append-only normally; ONLY reset deterministically via Python if > `epoch_reset_tokens`."""
    est = estimate_messages_tokens(messages)
    if est <= epoch_reset_tokens:
        return validate_tool_message_pairing(messages), epoch, False

    new_epoch = epoch + 1
    draft = evidence_store.compact_draft_view(max_items=35)
    last_block = extract_last_atomic_turn_block(messages)
    rebuilt: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {
            "role": "user",
            "content": (
                f"[Deterministic Context Reset -> Epoch {new_epoch}, active_skill={active_skill}]\n"
                "Current verified state persisted in evidence.db (all prior R00x results remain accessible via read_tool_result):\n"
                f"{json.dumps(draft, ensure_ascii=False, default=str)[:3200]}\n"
                "Continue from this state without repeating already-confirmed queries."
            ),
        },
    ]
    rebuilt.extend(last_block)
    return validate_tool_message_pairing(rebuilt), new_epoch, True


def build_independent_critic_messages(
    *,
    scenario_id: str,
    evidence_store: EvidenceStore,
    isolation_report: dict[str, Any],
    hosts_profile: list[str],
    sources_profile: dict[str, int],
) -> list[dict[str, Any]]:
    """Zero-history-baggage prompt for On-Demand Independent Low-Cost Critic."""
    draft = evidence_store.compact_draft_view(max_items=40)
    payload = {
        "scenario": scenario_id,
        "active_hosts": hosts_profile[:15],
        "active_sources": sources_profile,
        "draft": draft,
        "graph_isolation": {
            "component_count": isolation_report.get("component_count", 0),
            "isolated_ratio": isolation_report.get("isolated_ratio", 0.0),
            "isolated_ev_ids": isolation_report.get("isolated_ev_ids", [])[:15],
            "components": [
                {"comp": c["component_id"], "size": c["size"], "hosts": c["hosts"], "sources": c["sources"], "ev_ids": c.get("ev_ids", [])[:8]}
                for c in isolation_report.get("components", [])[:6]
            ],
        },
    }
    sys_msg = (
        "You are an independent Flagship Precision & Attribution Auditor (zero prior bias).\n"
        "Scoring: 50% HarmonicMean(StepRecall, PhysicalPrecision) + 20% ID_F1 + 30% TA_F1 (top-3/TA).\n"
        "Audit the draft using the provenance graph isolation report and semantic tags:\n"
        "1. RETRACT (`retract_ev`) any benign/routine admin items: read-only PowerShell monitoring (Get-Process/Get-Service/Get-EventLog/Get-ScheduledTask), "
        "routine employee SSH, normal cloud/CDN traffic, or isolated alerts without unmistakable malicious proof.\n"
        "2. PROTECT items tagged `tier1_rule`, `tier2_sigma`, `hijacklibs`, `exact_corroboration`, or inside the main correlated attack subgraph.\n"
        "3. REMOVE (`remove_ta`) speculative/double-counted TAs that lack distinct separate causal evidence (each wrong TA heavily hurts 30% TA_F1!). "
        "Keep valid evidenced ^TA\\d{4}$ tactics (including TA0112 when evidenced) with 1-3 best E00x IDs.\n"
        "4. Output ONLY a single `update_prediction_patch` tool call with concise ops (or empty ops if already optimal) and `finish=true`."
    )
    return [
        {"role": "system", "content": sys_msg},
        {"role": "user", "content": json.dumps(payload, ensure_ascii=False, indent=1, default=str)[:5000]},
    ]
