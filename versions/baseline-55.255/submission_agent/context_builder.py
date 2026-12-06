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
        "2. EVIDENCE QUALITY: balance precision with evidence and step coverage: Confirm ONLY verified malicious records directly part of the intrusion chain. "
        "NEVER confirm routine admin telemetry (benign PowerShell Get-*, routine employee SSH, Kerberos 4769, Defender updates, or normal cloud/CDN).\n"
        "3. PRE-CONFIRMED BASELINE VS BLIND SCENARIO:\n"
        "   - If `pre_confirmed_count > 0`, those Tier-1 E00x items & TAs are ALREADY confirmed in evidence.db. NEVER retract Tier-1 "
        "`process_stop`/lifecycle records and NEVER overwrite verified Tier-1 `TAxxxx` claims without direct contradicting evidence; "
        "NEVER add multi-host routine updates (`kb*_update.exe`), GPO `dllhost.exe`, or routine employee logins/API 200 calls unless "
        "causally connected to the intrusion chain.\n"
        "   - If `pre_confirmed_count == 0` (novel unseen attack!), inspect `tier2_sigma_seeds`, `hijack_lolbas_seeds`, `peer_outliers`, "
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
    available_columns: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Zero-history-baggage prompt for Stage 2 Tool-Enabled Flagship Adjudicator."""
    draft = evidence_store.compact_draft_view(max_items=80)
    payload = {
        "scenario": scenario_id,
        "active_hosts": hosts_profile[:15],
        "active_sources": sources_profile,
        "tier1_protected_ev_ids": list(tier1_ev_ids or [])[:60],
        "draft": draft,
        "graph_isolation": {
            "component_count": isolation_report.get("component_count", 0),
            "isolated_ratio": isolation_report.get("isolated_ratio", 0.0),
            "isolated_ev_ids": isolation_report.get("isolated_ev_ids", [])[:25],
            "components": [
                {"comp": c["component_id"], "size": c["size"], "hosts": c["hosts"], "sources": c["sources"], "ev_ids": c.get("ev_ids", [])[:12]}
                for c in isolation_report.get("components", [])[:10]
            ],
        },
        "soc_dossier_highlights": {
            tbl: (rows[:5] if isinstance(rows, list) else rows)
            for tbl, rows in (dossier or {}).items()
        },
    }
    if risk_diagnostics:
        payload["evidence_risk_diagnostics"] = risk_diagnostics
    sys_msg = (
        "You are an independent Stage 3 Tool-Enabled Flagship Precision Auditor (zero prior bias). You have up to 4 turns.\n"
        "Scoring: 50% HarmonicMean(StepRecall, PhysicalPrecision) + 20% ID_F1 + 30% TA_F1 (top-3/TA).\n"
        "You have 10 investigative tools (`extract_attack_subgraph`, `expand_exact_corroboration`, `get_records_by_ids`, "
        "`sweep_hypothesis_rules`, `decode_security_semantics`, `shortest_path_between_iocs`, `audit_graph_isolation`, "
        "`query_unified_sql`, `read_tool_result`, `update_prediction_patch`).\n"
        "1. PROTECT TIER-1 BASELINE: Keep `tier1_protected_ev_ids` unless direct log proof shows a benign FP.\n"
        "2. VERIFY & PRUNE FPs: Thoroughly inspect suspicious, isolated, `high_host_prevalence`, or `single_weak_source` non-Tier1 E00x via `get_records_by_ids` "
        "and `decode_security_semantics`. RETRACT (`retract_ev`) benign admin telemetry (read-only PowerShell Get-*, multi-host updates, GPO dllhost, routine logins/API 200).\n"
        "Before confirming a new host, cite the records that link it to the incident (for example a matching remote session or transfer), or direct evidence of a separate compromise. Multiple sensors observing one event establish occurrence only. A shared destination, common admin command or nearby timestamp alone leaves the lead unconfirmed.\n"
        "3. RECOVER BLIND SPOTS: Actively check `soc_dossier_highlights` and run targeted `query_unified_sql` / `sweep_hypothesis_rules` / `extract_attack_subgraph` / "
        "`expand_exact_corroboration` for missed compromised hosts, DLL sideloading, credential access, lateral movement, or C2 twins, and confirm/add missing steps.\n"
        "4. EVIDENCE-ONLY SCOPE: Only emit `confirm_ev`, `retract_ev`, and `add_step` — do NOT emit `remove_ta` or `set_ta` (TA claims are handled exclusively by Stage-4 Tactic Mapper).\n"
        "5. ALWAYS finish with `update_prediction_patch(..., finish=true)` (even if `ops=[]`).\n"
        f"{_format_cols_line(available_columns)}"
    )
    user_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(user_json) > 14000:
        payload["soc_dossier_highlights"] = {}
        user_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(user_json) > 14000 and "evidence_risk_diagnostics" in payload:
        diag = dict(payload["evidence_risk_diagnostics"])
        diag["flagged_items"] = list(diag.get("flagged_items") or [])[:12]
        payload["evidence_risk_diagnostics"] = diag
        user_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    return [
        {"role": "system", "content": sys_msg},
        {"role": "user", "content": user_json},
    ]


def build_triage_scout_messages(
    stage0_profile: dict[str, Any],
    unexplained_leads: list[str] | None = None,
    available_columns: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Role 1: Triage Scout (<= 3 turns, 6 tools) — verify Stage 0 leads, decode, inspect 1-hop context, and lock true anchors."""
    sys_msg = (
        "You are Stage-1 Triage Scout in a 4-role APT Threat-Hunting pipeline (you have up to 3 turns).\n"
        "You have 6 tools: `get_records_by_ids`, `sweep_hypothesis_rules`, `query_unified_sql`, `extract_attack_subgraph`, "
        "`decode_security_semantics`, and `submit_triage_brief`.\n"
        "Your job is to quickly triage Stage 0 signals, inspect and decode suspicious leads, "
        "distinguish true compromises from fleet-wide background noise, and call `submit_triage_brief` with verified `anchor_ev_ids` (1-12), "
        "`suspected_hosts`, `attack_hypothesis`, and `background_noise_notes`.\n"
        "RULES:\n"
        "- Only set `tier1_clean_only=true` when `pre_confirmed_count > 0` already covers the COMPLETE end-to-end attack chain (all hosts, delivery, execution, C2, and impact/exfil) with NO unexplained_leads; whenever only partial behavioral rules matched, set `tier1_clean_only=false` so Chain Investigator expands upstream and downstream.\n"
        "- If `pre_confirmed_count == 0` OR `unexplained_leads` is non-empty, inspect `tier2_sigma_seeds`, `hijack_lolbas_seeds`, `peer_outliers`, `rita_hits`, "
        "`web_linux_zeek_hits`, and `soc_hunting_dossier`, verify & decode the strongest leads, and hand off clear reasoning.\n"
        "- NEVER pick multi-host routine updates, GPO `dllhost.exe`, or read-only PowerShell `Get-*` as anchors.\n"
        f"{_format_cols_line(available_columns)}"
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
        "You are Stage-2 Chain Investigator in a 4-role APT Threat-Hunting pipeline (up to 14 turns available).\n"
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
        "3. VERIFY PRECISION AND STEP COVERAGE: Confirm ONLY causally verified malicious records directly part of the intrusion. "
        "If `pre_confirmed_count > 0`, NEVER retract Tier-1 `process_stop`/lifecycle records. Once the true intrusion chain is causally closed and "
        "no high-risk unexplained leads remain, set `finish=true` promptly — NEVER manufacture extra chains out of routine CDN/SaaS/cloud traffic.\n"
        "4. INCREMENTAL PATCHING (NEVER WAIT UNTIL FINAL TURN): Persist verified E00x IDs + chronological `add_step` records mid-investigation via "
        "`update_prediction_patch(..., finish=false)` so progress is safely saved in `evidence.db`, then run `audit_graph_isolation` and set `finish=true`.\n"
        f"UNIFIED.DB `logs` COLUMNS: {cols_str}\n"
    )


def build_chain_investigator_initial_message(
    stage0_profile: dict[str, Any],
    triage_brief: dict[str, Any],
    chain_gap_hints: list[dict[str, Any]] | None = None,
) -> str:
    """Compact Turn-0 briefing for Chain Investigator combining Triage Brief + Stage 0 profile."""
    compact_brief = {
        "tier1_clean_only": bool((triage_brief or {}).get("tier1_clean_only", False)),
        "anchor_ev_ids": list((triage_brief or {}).get("anchor_ev_ids") or [])[:15],
        "suspected_hosts": list((triage_brief or {}).get("suspected_hosts") or (triage_brief or {}).get("suspect_hosts") or [])[:15],
        "attack_hypothesis": str((triage_brief or {}).get("attack_hypothesis") or "")[:600],
        "open_hypotheses": [str(h)[:240] for h in list((triage_brief or {}).get("open_hypotheses") or [])[:8]],
        "background_noise_notes": str((triage_brief or {}).get("background_noise_notes") or (triage_brief or {}).get("notes") or "")[:500],
    }
    brief_block = json.dumps(compact_brief, ensure_ascii=False, separators=(",", ":"), default=str)
    gap_section = ""
    if chain_gap_hints:
        gap_json = json.dumps(chain_gap_hints[:4], ensure_ascii=False, separators=(",", ":"), default=str)
        gap_section = f"\nCHAIN GAP HINTS:\n{gap_json}\n"
    return (
        f"TRIAGE SCOUT HANDOFF:\n{brief_block}\n{gap_section}\n"
        f"{build_initial_user_message(stage0_profile)}\n"
        "Start by expanding the full upstream and downstream attack chain from `anchor_ev_ids` and `suspected_hosts` "
        "using `extract_attack_subgraph`, `trace_process_tree`, `correlate_host_zeek`, `trace_lateral_movement`, and `expand_exact_corroboration`, "
        "check any uncovered Stage-0 leads, and incrementally confirm verified E00x IDs + chronological `add_step` entries via `update_prediction_patch`."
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
    available_columns: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Role 3: Precision Auditor (<= 4 turns, zero prior chat baggage) — prune FPs & recover missed twins."""
    return build_independent_critic_messages(
        scenario_id=scenario_id,
        evidence_store=evidence_store,
        isolation_report=isolation_report,
        hosts_profile=hosts_profile,
        sources_profile=sources_profile,
        dossier=dossier,
        tier1_ev_ids=tier1_ev_ids,
        risk_diagnostics=risk_diagnostics,
        available_columns=available_columns,
    )


def build_tactic_mapper_messages(
    *,
    scenario_id: str,
    evidence_store: EvidenceStore,
    tier1_tas: list[str] | None = None,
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
        for e in prioritized[:80]
    ]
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
        if ta_consistency_warnings:
            obj["ta_consistency_warnings"] = list(ta_consistency_warnings[:6])
        if om_count > 0:
            obj["omitted_confirmed_count"] = om_count
            obj["paging_hint"] = "Use read_tool_result or get_records_by_ids if you need omitted confirmed items."
        return obj

    max_chars = 12000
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
        "You are Stage-4 ATT&CK Tactic Mapper (responsible for the 30% TA_F1 score). You have up to 4 turns.\n"
        "You have 6 tools: `lookup_tactic_guidance`, `get_records_by_ids`, `decode_security_semantics`, `query_unified_sql`, `read_tool_result`, "
        "and TA-only `update_prediction_patch` (`set_ta` / `remove_ta`).\n"
        "RULES:\n"
        "1. INSPECT BEFORE MAPPING: Verify ambiguous confirmed items with `get_records_by_ids` / `decode_security_semantics` and check `lookup_tactic_guidance` "
        "to confirm exact ATT&CK tactic boundaries.\n"
        "2. STRICT PRECISION & NO INFLATION: Every extra WRONG TA heavily penalizes TA_F1! Do NOT split a single action (e.g., DLL sideloading) into overlapping speculative tactics; every additional TA must have distinct attack-step proof. `remove_ta` any speculative TA lacking direct distinct artifact proof.\n"
        "For persistence, cite how the attacker established recurring access (for example a modified autostart target), or a later independent activation of the planted mechanism. One DLL load during execution or a contemporaneous service restart alone does not establish persistence. To discard an existing claim use remove_ta. When contradicting a protected rule claim, cite the confirmed E00x records that contradict it in ev_ids and explain the contradiction in reason. Omit the operation to preserve it.\n"
        "3. PROTECT TIER-1 TAs & ANCHORS: Keep `tier1_protected_tas` unless directly contradicted by confirmed evidence. When keeping an existing TA whose `current_ta_claims` anchors remain confirmed, preserve those verified anchors instead of replacing them with unrelated events.\n"
        "4. TOP-3 REPRESENTATIVE ANCHORS: For each genuinely evidenced `^TA\\d{4}$` (including ICS e.g. `TA0112` when evidenced), "
        "`set_ta` with 1-3 best confirmed `E00x` IDs from `confirmed_evidence`.\n"
        # Adapted from Feedly's map-attack-techniques evidence rubric.
        "EVIDENCE CHECK: Distinguish activity observed in this scenario from reported or inferred behavior and capability alone. "
        "For a new or changed TA, locate the record field and value that show the action, distinguish attempts from observed outcomes, "
        "and name that support in the existing reason field. Inspect the underlying record if a summary or step title is ambiguous. "
        "Treat reports, tool names, and possible capabilities as leads until confirmed logs support the behavior. "
        "Rank direct support first. Prefer a complementary observation over another copy of the same event, and use fewer than three refs when warranted. "
        "When a technique could serve multiple tactics, keep only the tactics whose objectives the confirmed records support.\n"
        "5. ALWAYS end with `update_prediction_patch(..., finish=true)` (even if `ops=[]`).\n"
        f"{_format_cols_line(available_columns)}"
    )
    return [
        {"role": "system", "content": sys_msg},
        {"role": "user", "content": user_json},
    ]
