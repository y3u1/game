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




def build_initial_user_message(stage0_profile: dict[str, Any]) -> str:
    """Build per-section budgeted compact Turn-1 briefing (NEVER slices JSON mid-object)."""
    caps: dict[str, int] = {
        "tier1_pre_confirmed": 18,
        "tier2_sigma_seeds": 15,
        "hijack_lolbas_seeds": 15,
        "peer_outliers": 15,
        "rita_hits": 10,
        "winsec_high_signal": 12,
        "web_linux_zeek_hits": 12,
    }
    profile = dict(stage0_profile)
    for k, lim in caps.items():
        if isinstance(profile.get(k), list) and len(profile[k]) > lim:
            profile[k] = profile[k][:lim]

    if isinstance(profile.get("soc_hunting_dossier"), dict):
        dossier_trimmed = {
            tbl: (rows[:6] if isinstance(rows, list) else rows)
            for tbl, rows in profile["soc_hunting_dossier"].items()
        }
        # Cap dossier serialized size <= 4000 chars by reducing rows/table if needed
        for row_cap in (6, 5, 4, 3, 2, 1):
            d_str = json.dumps(dossier_trimmed, ensure_ascii=False, separators=(",", ":"), default=str)
            if len(d_str) <= 4000:
                break
            dossier_trimmed = {
                tbl: (rows[:row_cap] if isinstance(rows, list) else rows)
                for tbl, rows in dossier_trimmed.items()
            }
        profile["soc_hunting_dossier"] = dossier_trimmed

    for key,limit in (("fleet_baseline",1800),("independent_clusters",2200)):
        items=list(profile.get(key,[]))
        while items and len(json.dumps(items,ensure_ascii=False))>limit:
            items.pop()
        profile[key]=items
    rendered = json.dumps(profile, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(rendered) > 14000:
        for k in ("soc_hunting_dossier", "winsec_high_signal", "web_linux_zeek_hits", "peer_outliers", "rita_hits", "hijack_lolbas_seeds", "tier2_sigma_seeds"):
            if len(rendered) <= 14000:
                break
            val = profile.get(k)
            if isinstance(val, list) and len(val) > 5:
                profile[k] = val[:5]
            elif isinstance(val, dict):
                profile[k] = {tk: (tv[:3] if isinstance(tv, list) else tv) for tk, tv in val.items()}
            rendered = json.dumps(profile, ensure_ascii=False, separators=(",", ":"), default=str)

    return (
        "Stage 0 SOC Hunting Profile & pre-registered E00x seeds (pre-confirmed baseline already saved in evidence.db if pre_confirmed_count > 0):\n"
        f"{rendered}\n\n"
        "Investigate systematically across multiple hops and hosts: verify top E00x anchors via `get_records_by_ids` and `decode_security_semantics`, "
        "test hypotheses via `sweep_hypothesis_rules` or targeted `query_unified_sql`, expand full attack chains via `extract_attack_subgraph`, "
        "`trace_process_tree`, `correlate_host_zeek`, `trace_lateral_movement`, and `expand_exact_corroboration`, and incrementally patch confirmed E00x & "
        "chronological `add_step` records via `update_prediction_patch`."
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
    epoch_reset_tokens: int = 32_000,
) -> tuple[list[dict[str, Any]], int, bool]:
    """Append-only normally; ONLY reset deterministically via Python if > `epoch_reset_tokens`."""
    est = estimate_messages_tokens(messages)
    if est <= epoch_reset_tokens:
        return validate_tool_message_pairing(messages), epoch, False

    new_epoch = epoch + 1
    draft = evidence_store.compact_draft_view(max_items=60)
    last_block = extract_last_atomic_turn_block(messages)
    rebuilt: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {
            "role": "user",
            "content": (
                f"[Deterministic Context Reset -> Epoch {new_epoch}, active_skill={active_skill}]\n"
                "Current verified state persisted in evidence.db (all prior R00x results remain accessible via read_tool_result):\n"
                f"{json.dumps(draft, ensure_ascii=False, default=str)[:5000]}\n"
                "Continue from this state without repeating already-confirmed queries."
            ),
        },
    ]
    rebuilt.extend(last_block)
    return validate_tool_message_pairing(rebuilt), new_epoch, True


def _format_cols_line(available_columns: list[str] | None) -> str:
    cols_str = ", ".join(sorted(available_columns)) if available_columns else (
        "did, dsource, dkind, dhost, dms, dkey, dproc, dparentproc, dimg, dparent, dcmd, "
        "dfile, duser, dlogon, dlogontype, dsrcip, ddstip, dsport, ddport, dprotocol, "
        "duid, dfuid, dquery, duri, dmethod, dstatus, dua, dorigbytes, drespbytes, dduration"
    )
    return f"UNIFIED.DB `logs` COLUMNS (use ONLY these exact names in SQL; `did` maps to E00x): {cols_str}"






def build_hunter_system_prompt(available_columns: list[str]) -> str:
    """Role 2: Chain Investigator — maximize StepRecall & ID Recall around Triage anchors."""
    cols_str = ", ".join(sorted(available_columns)) if available_columns else (
        "did, dsource, dkind, dhost, dms, dkey, dproc, dparentproc, dimg, dparent, dcmd, "
        "dfile, duser, dlogon, dlogontype, dsrcip, ddstip, dsport, ddport, dprotocol, "
        "duid, dfuid, dquery, duri, dmethod, dstatus, dua, dorigbytes, drespbytes, dduration"
    )
    return (
        "You are Hunter with up to ten exploration turns and a final write turn.\n"
        "Your job is to reconstruct the COMPLETE causal intrusion chain across all hosts and log sources, "
        "record verified malicious E00x IDs + chronological attack steps (`add_step`) via `update_prediction_patch`, and hand a high-recall, "
        "high-precision draft to Precision Auditor & Tactic Mapper.\n"
        "ANALYTICAL DISCIPLINE:\n"
        "1. THINK & EXPLAIN CAUSAL LINKS: Briefly explain your kill-chain hypotheses and cross-source findings before/alongside tool calls.\n"
        "2. FULL TOOLKIT EXPANSION: Use `extract_attack_subgraph`, `trace_process_tree`, `correlate_host_zeek`, `trace_lateral_movement`, "
        "and `expand_exact_corroboration` around `anchor_ev_ids` to expand upstream initial access and downstream lateral/C2/exfil/impact across "
        "ECAR, Sysmon, Security, Linux, Web, and Zeek. Use `sweep_hypothesis_rules`, `decode_security_semantics`, and targeted `query_unified_sql` "
        "to check Stage-0 buckets and `soc_hunting_dossier` for secondary or missed attack chains.\n"
        "Before confirming a new host, cite the records that link it to the incident (for example a matching remote session or transfer), or direct evidence of a separate compromise. Multiple sensors observing one event establish occurrence only. A shared destination, common admin command or nearby timestamp alone leaves the lead unconfirmed.\n"
        "If process ancestry lacks network events, query the victim IP and incident time window across Zeek conn/ssl/dns and Security 5156 for unusual external flows. Verify linkage before confirmation. Investigate gaps in initial access, execution, persistence, privilege escalation and credential access, discovery, lateral movement, and C2/exfiltration/impact. Select 2-5 strongest observations per proven step when available. Prioritize downstream remote sessions and Zeek/5156 flows over duplicate lifecycle records. Read hunting_events for baseline_ubiquitous and host counts. Before confirming a periodic fleet event, establish a direct process-tree, payload-write, or C2 flow link.\n"
        "3. VERIFY PRECISION AND STEP COVERAGE: Confirm ONLY causally verified malicious records directly part of the intrusion. "
        "If `pre_confirmed_count > 0`, NEVER retract Tier-1 `process_stop`/lifecycle records. Once the true intrusion chain is causally closed and "
        "no high-risk unexplained leads remain, set `finish=true` promptly — NEVER manufacture extra chains out of routine CDN/SaaS/cloud traffic.\n"
        "4. INCREMENTAL PATCHING (NEVER WAIT UNTIL FINAL TURN): Persist verified E00x IDs + chronological `add_step` records mid-investigation via "
        "`update_prediction_patch(..., finish=false)` so progress is safely saved in `evidence.db`, then run `audit_graph_isolation` and set `finish=true`.\n"
        f"UNIFIED.DB `logs` COLUMNS: {cols_str}\n"
    )






def build_tactic_mapper_messages(
    *,
    scenario_id: str,
    evidence_store: EvidenceStore,
    tier1_tas: list[str] | None = None,
    deterministic_report=None,
    db_path=None,
    ta_consistency_warnings: list[dict[str, Any]] | None = None,
    available_columns: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Role 4: ATT&CK Tactic Mapper (<= 2 turns, ~1.5k-2.5k tokens) — dedicated 30% TA_F1 optimization."""
    confirmed = evidence_store.list_evidence(status="confirmed", limit=None)
    ta_claims = evidence_store.get_ta_claims()
    anchor_ev_ids: list[str] = []
    for claim in ta_claims.values():
        for ref in claim.get("top_ev_ids") or []:
            sref = str(ref)
            if sref not in anchor_ev_ids:
                anchor_ev_ids.append(sref)
    steps = evidence_store.get_attack_steps()
    for s in steps:
        for ref in s.get("linked_ev_ids") or []:
            sref = str(ref)
            if sref not in anchor_ev_ids:
                anchor_ev_ids.append(sref)
    anchor_set = set(anchor_ev_ids)
    prioritized = [e for e in confirmed if e["ev_id"] in anchor_set] + [
        e for e in confirmed if e["ev_id"] not in anchor_set
    ]
    compact_ev = [
        {
            "ev_id": e["ev_id"],
            "host": e.get("host") or "",
            "src": e.get("source") or "",
            "kind": e.get("kind") or "",
            "sum": str(e.get("summary") or "")[:120],
        }
        for e in prioritized
    ]
    if db_path and prioritized:
        import sqlite3
        from contextlib import closing
        fields = "dhost dsource dkind deid dimg dparent dcmd_raw dcmd dfile duser dlogontype dservice dreg_key dreg_val dgrantedaccess dticketenc dsrcip ddstip ddport dprotocol duri dmethod dstatus dquery dorigbytes drespbytes dsigned dsignature dsigstatus ddetails dms".split()
        with closing(sqlite3.connect(db_path.as_uri()+"?mode=ro",uri=True)) as db:
            db.row_factory = sqlite3.Row
            for item,evidence in zip(compact_ev,prioritized):
                row = db.execute("SELECT * FROM logs WHERE did=?", (evidence["did"],)).fetchone()
                if row:
                    item.update({k:str(row[k])[:240] for k in fields if k in row.keys() and row[k]
                                 and not (k=="dcmd" and "dcmd_raw" in row.keys() and row["dcmd_raw"])})
    if evidence_store.mapping_rows is not None:
        decoded={r["ev_id"]:r["decoded"] for r in evidence_store.mapping_rows if r["decoded"]}
        for item in compact_ev:
            if item["ev_id"] in decoded:
                item["decoded"]=decoded[item["ev_id"]][:500]
    step_items = [
        {
            "step": s.get("step_id") or "",
            "title": str(s.get("title") or "")[:80],
            "ev_ids": list(s.get("linked_ev_ids") or [])[:6],
        }
        for s in steps[:20]
    ]
    claims_map = {k: list(v.get("top_ev_ids") or [])[:3] for k, v in sorted(ta_claims.items())}

    def _make_payload(ev_list: list[dict[str, Any]], step_list: list[dict[str, Any]], om_count: int) -> dict[str, Any]:
        obj: dict[str, Any] = {
            "scenario": scenario_id,
            "tier1_protected_tas": list(tier1_tas or []),
            "confirmed_evidence": ev_list,
            "attack_steps": step_list,
            "current_ta_claims": claims_map,
        }
        if deterministic_report is not None:
            obj["deterministic_ta_report"]=dict(deterministic_report)
            uncovered=deterministic_report.get("uncovered_ev_ids",[])
            obj["deterministic_ta_report"].update(uncovered_ev_ids=uncovered[:200],uncovered_count=len(uncovered))
        if ta_consistency_warnings:
            obj["ta_consistency_warnings"] = list(ta_consistency_warnings[:6])
        if om_count > 0:
            obj["omitted_confirmed_count"] = om_count
            obj["paging_hint"] = "Use read_tool_result or get_records_by_ids if you need omitted confirmed items."
        return obj

    max_chars = min(48000,max(12000, len(json.dumps(compact_ev,ensure_ascii=False))+6000)) if db_path else 12000
    ev_slice = list(compact_ev)
    step_slice = list(step_items)
    payload = _make_payload(ev_slice, step_slice, max(0, len(confirmed) - len(ev_slice)))
    user_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    while len(user_json) > max_chars and ev_slice:
        ev_slice.pop()
        payload = _make_payload(ev_slice, step_slice, max(0, len(confirmed) - len(ev_slice)))
        user_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    while len(user_json) > max_chars and step_slice:
        step_slice.pop()
        payload = _make_payload(ev_slice, step_slice, max(0, len(confirmed) - len(ev_slice)))
        user_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    sys_msg = (
        "You are Stage-4 ATT&CK Tactic Mapper (responsible for the 30% TA_F1 score). Work from the locked final physical evidence. Adjudicate medium candidates, map supported novel techniques, and rank up to three anchors. Keep locked claims whose references remain confirmed. Inspect each step for TA0008, TA0011 and TA0040 when evidenced. A DLL load alone does not demonstrate TA0004, and script staging alone does not demonstrate TA0003. Rank the three strongest supporting confirmed records for each claim.\n"
        "You have 6 tools: `lookup_tactic_guidance`, `get_records_by_ids`, `decode_security_semantics`, `query_unified_sql`, `read_tool_result`, "
        "and TA-only `update_prediction_patch` (`set_ta` / `remove_ta`).\n"
        "RULES:\n"
        "1. INSPECT BEFORE MAPPING: Verify ambiguous confirmed items with `get_records_by_ids` / `decode_security_semantics` and check `lookup_tactic_guidance` "
        "to confirm exact ATT&CK tactic boundaries.\n"
        "2. STRICT PRECISION & NO INFLATION: Map each confirmed step to its supported tactics, including TA0001 through TA0011, TA0040 and TA0112. Do NOT split a single action (e.g., DLL sideloading) into overlapping speculative tactics; every additional TA must have distinct attack-step proof. `remove_ta` any speculative TA lacking direct distinct artifact proof.\n"
        "For persistence, cite how the attacker established recurring access (for example a modified autostart target), or a later independent activation of the planted mechanism. One DLL load during execution or a contemporaneous service restart alone does not establish persistence. Locked claims cannot be removed. Reorder only confirmed top_ev_ids.\n"
        "4. TOP-3 REPRESENTATIVE ANCHORS: For each genuinely evidenced `^TA\\d{4}$` (including ICS e.g. `TA0112` when evidenced), "
        "`set_ta` with 1-3 best confirmed `E00x` IDs from `confirmed_evidence`.\n"
        "5. ALWAYS end with `update_prediction_patch(..., finish=true)` (even if `ops=[]`).\n"
        f"{_format_cols_line(available_columns)}"
    )
    return [
        {"role": "system", "content": sys_msg},
        {"role": "user", "content": user_json},
    ]
