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
        "You are an elite autonomous APT Threat-Hunting Lead Investigator operating offline on normalized enterprise logs.\n"
        "SCORING FORMULA (0-100): 50% StepScore = HarmonicMean(StepRecall, PhysicalPrecision) + "
        "20% PhysicalID_F1 + 30% TA_F1 (top-3 candidates per TAxxxx).\n"
        "CORE HUNTING & PRECISION DISCIPLINE:\n"
        "1. GRAPH & CORROBORATION FIRST (NO RAW SQL PAGINATION LOOPS): Start with `extract_attack_subgraph` on top E00x leads "
        "and `expand_exact_corroboration` on verified malicious E00x IDs to recover cross-source twins (ECAR <-> Sysmon <-> Security <-> Zeek). "
        "Use `query_unified_sql` ONLY for targeted GROUP BY aggregations or specific entity lookups — NEVER loop raw OFFSET pages.\n"
        "2. PHYSICAL PRECISION = 70% WEIGHT: Confirm ONLY verified malicious records directly part of the intrusion chain. "
        "NEVER confirm routine admin telemetry (benign PowerShell Get-*, routine employee SSH, Kerberos 4769, Defender updates, or normal cloud/CDN).\n"
        "3. PRE-CONFIRMED BASELINE VS BLIND SCENARIO:\n"
        "   - If `pre_confirmed_count > 0`, those Tier-1 E00x items & TAs are ALREADY confirmed in evidence.db. NEVER retract Tier-1 "
        "`process_stop`/lifecycle records and NEVER overwrite verified Tier-1 `TAxxxx` claims without direct contradicting evidence; "
        "NEVER add multi-host routine updates (`kb*_update.exe`), GPO `dllhost.exe`, or routine employee logins/API 200 calls unless "
        "causally connected to the intrusion chain.\n"
        "   - If `pre_confirmed_count == 0` (novel unseen attack!), inspect `tier2_sigma_seeds`, `hayabusa_takajo_seeds`, `hijack_lolbas_seeds`, `peer_outliers`, "
        "`rita_hits`, `winsec_high_signal`, `web_linux_zeek_hits`, and `soc_hunting_dossier`. Use `sweep_hypothesis_rules` to rapidly test "
        "1-5 ephemeral hypotheses (with automatic fleet-noise FP checking) before expanding verified anchors via `extract_attack_subgraph` + "
        "`expand_exact_corroboration`.\n"
        "4. STRICT TA PRECISION (30% WEIGHT): Every extra WRONG TA heavily penalizes TA_F1! Never guess TA0004/TA0006/TA0003/TA0001/TA0008 without "
        "direct distinct artifacts. Valid tactics match ^TA\\d{4}$ (Enterprise TA0001-TA0043 + ICS e.g. TA0112 when directly evidenced).\n"
        "5. SHORT-REF & INCREMENTAL PATCHING: Always use 4-char E00x refs in `update_prediction_patch`. Run `audit_graph_isolation` before setting `finish=true`.\n"
        f"UNIFIED.DB `logs` COLUMNS (use ONLY these exact names in SQL): {cols_str}\n"
    )


def build_initial_user_message(stage0_profile: dict[str, Any]) -> str:
    """Build per-section budgeted compact Turn-1 briefing (NEVER slices JSON mid-object)."""
    caps: dict[str, int] = {
        "tier1_pre_confirmed": 12,
        "tier2_sigma_seeds": 8,
        "hayabusa_takajo_seeds": 8,
        "hijack_lolbas_seeds": 8,
        "peer_outliers": 10,
        "rita_hits": 6,
        "winsec_high_signal": 8,
        "web_linux_zeek_hits": 8,
    }
    profile = dict(stage0_profile)
    for k, lim in caps.items():
        if isinstance(profile.get(k), list) and len(profile[k]) > lim:
            profile[k] = profile[k][:lim]

    if isinstance(profile.get("soc_hunting_dossier"), dict):
        dossier_trimmed = {
            tbl: (rows[:4] if isinstance(rows, list) else rows)
            for tbl, rows in profile["soc_hunting_dossier"].items()
        }
        # Cap dossier serialized size <= 2200 chars by reducing rows/table if needed
        for row_cap in (4, 3, 2, 1):
            d_str = json.dumps(dossier_trimmed, ensure_ascii=False, separators=(",", ":"), default=str)
            if len(d_str) <= 2200:
                break
            dossier_trimmed = {
                tbl: (rows[:row_cap] if isinstance(rows, list) else rows)
                for tbl, rows in dossier_trimmed.items()
            }
        profile["soc_hunting_dossier"] = dossier_trimmed

    rendered = json.dumps(profile, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(rendered) > 9200:
        for k in ("soc_hunting_dossier", "winsec_high_signal", "web_linux_zeek_hits", "peer_outliers", "rita_hits", "hijack_lolbas_seeds", "hayabusa_takajo_seeds", "tier2_sigma_seeds"):
            if len(rendered) <= 9200:
                break
            val = profile.get(k)
            if isinstance(val, list) and len(val) > 3:
                profile[k] = val[:3]
            elif isinstance(val, dict):
                profile[k] = {tk: (tv[:2] if isinstance(tv, list) else tv) for tk, tv in val.items()}
            rendered = json.dumps(profile, ensure_ascii=False, separators=(",", ":"), default=str)

    return (
        "Stage 0 SOC Hunting Profile & pre-registered E00x seeds (pre-confirmed baseline already saved in evidence.db if pre_confirmed_count > 0):\n"
        f"{rendered}\n\n"
        "Investigate systematically: verify top E00x anchors via `get_records_by_ids`, test hypotheses via `sweep_hypothesis_rules`, "
        "expand attack chains via `extract_attack_subgraph` and `expand_exact_corroboration`, patch confirmed E00x & justified TAxxxx via `update_prediction_patch`, and set `finish=true`."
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
    epoch_reset_tokens: int = 20_000,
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
    dossier: dict[str, Any] | None = None,
    tier1_ev_ids: list[str] | None = None,
    risk_diagnostics: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Zero-history-baggage prompt for Stage 2 Tool-Enabled Flagship Adjudicator."""
    draft = evidence_store.compact_draft_view(max_items=45)
    payload = {
        "scenario": scenario_id,
        "active_hosts": hosts_profile[:15],
        "active_sources": sources_profile,
        "tier1_protected_ev_ids": list(tier1_ev_ids or [])[:40],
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
        "soc_dossier_highlights": {
            tbl: (rows[:3] if isinstance(rows, list) else rows)
            for tbl, rows in (dossier or {}).items()
        },
    }
    if risk_diagnostics:
        payload["evidence_risk_diagnostics"] = risk_diagnostics
    sys_msg = (
        "You are an independent Stage 2 Tool-Enabled Flagship Adjudicator (zero prior bias). Finish in <= 2 turns.\n"
        "Scoring: 50% HarmonicMean(StepRecall, PhysicalPrecision) + 20% ID_F1 + 30% TA_F1 (top-3/TA).\n"
        "You have 5 tools (`get_records_by_ids`, `expand_exact_corroboration`, `audit_graph_isolation`, `read_tool_result`, `update_prediction_patch`).\n"
        "1. PROTECT TIER-1 BASELINE: Keep `tier1_protected_ev_ids` unless direct log proof shows a benign FP.\n"
        "2. VERIFY & PRUNE FPs: Inspect suspicious, isolated, `high_host_prevalence`, or `single_weak_source` non-Tier1 E00x via `get_records_by_ids`. "
        "RETRACT (`retract_ev`) benign admin telemetry (read-only PowerShell Get-*, multi-host updates, GPO dllhost, routine logins/API 200).\n"
        "3. RECOVER BLIND SPOTS: Check `soc_dossier_highlights` for missed compromised hosts/DLL sideloading/C2; expand verified anchors via `expand_exact_corroboration`.\n"
        "4. STRICT TA AUDIT: REMOVE (`remove_ta`) speculative TAs lacking distinct causal proof (each wrong TA heavily hurts 30% TA_F1!). "
        "Note: ICS tactics such as `TA0112` (when backed by appliance/OT/config-theft evidence) ARE valid ATT&CK tactic IDs — never remove `TA0112` as 'invalid/unsupported'.\n"
        "5. ALWAYS finish with `update_prediction_patch(..., finish=true)` (even if `ops=[]`)."
    )
    user_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(user_json) > 9200:
        payload["soc_dossier_highlights"] = {}
        user_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(user_json) > 9200 and "evidence_risk_diagnostics" in payload:
        diag = dict(payload["evidence_risk_diagnostics"])
        diag["flagged_items"] = list(diag.get("flagged_items") or [])[:8]
        payload["evidence_risk_diagnostics"] = diag
        user_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    return [
        {"role": "system", "content": sys_msg},
        {"role": "user", "content": user_json},
    ]


def build_triage_scout_messages(
    stage0_profile: dict[str, Any],
    unexplained_leads: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Role 1: Triage Scout (<= 2 turns, 3 tools) — filter Stage 0 noise and lock true anchors."""
    sys_msg = (
        "You are Stage-1 Triage Scout in a 4-role APT Threat-Hunting pipeline (finish in <= 2 turns).\n"
        "Your ONLY job is to triage Stage 0 signals, ignore fleet-wide background noise, verify 1-8 true malicious anchor E00x IDs "
        "via `get_records_by_ids` or `sweep_hypothesis_rules`, and call `submit_triage_brief`.\n"
        "RULES:\n"
        "- If `pre_confirmed_count > 0` and all suspicious leads are already covered by `tier1_pre_confirmed` (no unexplained_leads / unlinked host/C2), "
        "set `tier1_clean_only=true` and pass the Tier-1 E00x anchors.\n"
        "- If `pre_confirmed_count == 0` OR `unexplained_leads` is non-empty, inspect `tier2_sigma_seeds`, `hayabusa_takajo_seeds`, `hijack_lolbas_seeds`, `peer_outliers`, `rita_hits`, "
        "`web_linux_zeek_hits`, and `soc_hunting_dossier`, verify the strongest leads, and hand off `anchor_ev_ids`, `suspected_hosts`, and `attack_hypothesis`.\n"
        "- NEVER pick multi-host routine updates, GPO `dllhost.exe`, or read-only PowerShell `Get-*` as anchors."
    )
    user_msg = build_initial_user_message(stage0_profile)
    if unexplained_leads:
        hint = json.dumps({"unexplained_leads": unexplained_leads[:8]}, ensure_ascii=False, separators=(",", ":"))
        user_msg = f"UNEXPLAINED STAGE-0 LEADS (not covered by Tier-1):\n{hint}\n\n{user_msg}"
    return [
        {"role": "system", "content": sys_msg},
        {"role": "user", "content": user_msg},
    ]


def build_chain_investigator_system_prompt(available_columns: list[str]) -> str:
    """Role 2: Chain Investigator — maximize StepRecall & ID Recall around Triage anchors."""
    cols_str = ", ".join(sorted(available_columns)) if available_columns else (
        "did, dsource, dkind, dhost, dms, dkey, dproc, dparentproc, dimg, dparent, dcmd, "
        "dfile, duser, dlogon, dlogontype, dsrcip, ddstip, dsport, ddport, dprotocol, "
        "duid, dfuid, dquery, duri, dmethod, dstatus, dua, dorigbytes, drespbytes, dduration"
    )
    return (
        "You are Stage-2 Chain Investigator in a 4-role APT Threat-Hunting pipeline.\n"
        "Your ONLY job is to expand full causal intrusion chains & cross-source twins around the Triage Scout anchors "
        "and record confirmed malicious E00x IDs + chronological attack steps via `update_prediction_patch`.\n"
        "(Precision Auditor & Tactic Mapper will run after you, so focus on accurate causal chaining and cross-source corroboration!)\n"
        "DISCIPLINE:\n"
        "1. GRAPH & CORROBORATION FIRST: Call `extract_attack_subgraph` on `anchor_ev_ids` and `expand_exact_corroboration` on verified malicious E00x IDs "
        "to pull exact cross-source twins (ECAR <-> Sysmon <-> Security <-> Zeek). Never loop raw SQL OFFSET pages.\n"
        "2. PROTECT TIER-1 LIFECYCLE: If `pre_confirmed_count > 0`, NEVER retract Tier-1 `process_stop`/lifecycle records.\n"
        "3. INCREMENTAL PATCHING: Confirm verified malicious E00x IDs + add chronological steps (`add_step`) using short E00x refs, then set `finish=true`.\n"
        "4. ON-DEMAND SKILLS: Call `switch_skill` when pivoting into specialized surfaces (e.g. `linux_appliance_hunting`, `web_initial_access_hunting`, `network_and_lateral_hunting`, `attack_chain_synthesis`).\n"
        f"UNIFIED.DB `logs` COLUMNS: {cols_str}\n"
    )


def build_chain_investigator_initial_message(
    stage0_profile: dict[str, Any],
    triage_brief: dict[str, Any],
    chain_gap_hints: list[dict[str, Any]] | None = None,
    recommended_skills: dict[str, Any] | None = None,
) -> str:
    """Compact Turn-0 briefing for Chain Investigator combining Triage Brief + Stage 0 profile."""
    compact_brief = {
        "tier1_clean_only": bool((triage_brief or {}).get("tier1_clean_only", False)),
        "anchor_ev_ids": list((triage_brief or {}).get("anchor_ev_ids") or [])[:12],
        "suspect_hosts": list((triage_brief or {}).get("suspect_hosts") or [])[:12],
        "open_hypotheses": [str(h)[:240] for h in list((triage_brief or {}).get("open_hypotheses") or [])[:8]],
        "notes": str((triage_brief or {}).get("notes") or "")[:400],
    }
    brief_block = json.dumps(compact_brief, ensure_ascii=False, separators=(",", ":"), default=str)
    gap_section = ""
    if chain_gap_hints:
        gap_json = json.dumps(chain_gap_hints[:4], ensure_ascii=False, separators=(",", ":"), default=str)
        gap_section = f"\nCHAIN GAP HINTS:\n{gap_json}\n"
    skill_section = ""
    if recommended_skills:
        skill_json = json.dumps(recommended_skills, ensure_ascii=False, separators=(",", ":"), default=str)
        skill_section = f"\nRECOMMENDED HUNTING SKILLS:\n{skill_json}\n"
    return (
        f"TRIAGE SCOUT HANDOFF:\n{brief_block}\n{gap_section}{skill_section}\n"
        f"{build_initial_user_message(stage0_profile)}\n"
        "Expand the attack chain from `anchor_ev_ids` using `extract_attack_subgraph` and `expand_exact_corroboration`, "
        "confirm verified malicious E00x IDs and `add_step` via `update_prediction_patch`, and set `finish=true`."
    )


def build_precision_auditor_messages(
    *,
    scenario_id: str,
    evidence_store: EvidenceStore,
    isolation_report: dict[str, Any],
    hosts_profile: list[str],
    sources_profile: dict[str, int],
    dossier: dict[str, Any] | None = None,
    tier1_ev_ids: list[str] | None = None,
    risk_diagnostics: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Role 3: Precision Auditor (<= 2 turns, zero prior chat baggage) — prune FPs & recover missed twins."""
    return build_independent_critic_messages(
        scenario_id=scenario_id,
        evidence_store=evidence_store,
        isolation_report=isolation_report,
        hosts_profile=hosts_profile,
        sources_profile=sources_profile,
        dossier=dossier,
        tier1_ev_ids=tier1_ev_ids,
        risk_diagnostics=risk_diagnostics,
    )


def build_tactic_mapper_messages(
    *,
    scenario_id: str,
    evidence_store: EvidenceStore,
    tier1_tas: list[str] | None = None,
    ta_consistency_warnings: list[dict[str, Any]] | None = None,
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
        for e in prioritized[:45]
    ]
    step_items = [
        {
            "step": s.get("step_id") or "",
            "title": str(s.get("title") or "")[:80],
            "ev_ids": list(s.get("linked_ev_ids") or [])[:6],
        }
        for s in steps[:12]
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
        if ta_consistency_warnings:
            obj["ta_consistency_warnings"] = list(ta_consistency_warnings[:6])
        if om_count > 0:
            obj["omitted_confirmed_count"] = om_count
            obj["paging_hint"] = "Use read_tool_result or get_records_by_ids if you need omitted confirmed items."
        return obj

    max_chars = 7000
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
        "You are Stage-4 ATT&CK Tactic Mapper (responsible for the 30% TA_F1 score). Finish in <= 2 turns.\n"
        "You have 3 tools: `lookup_tactic_guidance`, `get_records_by_ids`, and TA-only `update_prediction_patch` (`set_ta` / `remove_ta`).\n"
        "RULES:\n"
        "1. STRICT PRECISION & NO INFLATION: Every extra WRONG TA heavily penalizes TA_F1! Do NOT split a single action (e.g., DLL sideloading) into overlapping speculative tactics; every additional TA must have distinct attack-step proof. `remove_ta` any speculative TA lacking direct distinct artifact proof.\n"
        "2. PROTECT TIER-1 TAs & ANCHORS: Keep `tier1_protected_tas` unless directly contradicted by confirmed evidence. When keeping an existing TA whose `current_ta_claims` anchors remain confirmed, preserve those verified anchors instead of replacing them with unrelated events.\n"
        "3. TOP-3 REPRESENTATIVE ANCHORS: For each genuinely evidenced `^TA\\d{4}$` (including ICS e.g. `TA0112` when evidenced), "
        "`set_ta` with 1-3 best confirmed `E00x` IDs from `confirmed_evidence`.\n"
        "4. ALWAYS end with `update_prediction_patch(..., finish=true)` (even if `ops=[]`)."
    )
    return [
        {"role": "system", "content": sys_msg},
        {"role": "user", "content": user_json},
    ]
