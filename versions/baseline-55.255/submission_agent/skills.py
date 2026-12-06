"""On-demand Skills registry for the single-core threat-hunting Agent.

Skills are delivered as compact delta instructions appended via `switch_skill`
tool results rather than mutating `messages[0]` (system prompt), preserving
100% of the gateway Prefix Prompt Cache while focusing each hunting phase.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class HuntingSkill:
    skill_id: str
    title: str
    required_surfaces: tuple[str, ...]
    guidance: str
    recommended_tools: tuple[str, ...]
    exit_criteria: str
    trigger: str = ""
    max_queries: int = 0
    counterevidence: str = ""


SKILLS_REGISTRY: dict[str, HuntingSkill] = {
    "host_hunting": HuntingSkill(
        skill_id="host_hunting",
        title="Host-Side Process, DLL Sideloading & Credential Hunting",
        required_surfaces=(),
        guidance=(
            "Focus on endpoint compromise: inspect Stage 0 Tier-1/Tier-2/HijackLibs/LOLBAS/Peer-Group seeds. "
            "Use `extract_attack_subgraph` on top suspicious E00x seeds to chain parent->child processes, "
            "file drops, DLL loads, registry persistence, and credential access. Decode hex masks/Base64 with "
            "`decode_security_semantics`. Patch verified host evidence immediately via `update_prediction_patch`."
        ),
        recommended_tools=("extract_attack_subgraph", "scan_hijack_and_lolbas", "run_peer_group_outliers", "decode_security_semantics", "query_unified_sql", "update_prediction_patch"),
        exit_criteria="High-risk host seeds expanded, false-positive baseline processes excluded, confirmed host E00x patched.",
    ),
    "network_and_lateral_hunting": HuntingSkill(
        skill_id="network_and_lateral_hunting",
        title="Zeek Network, RITA C2/Exfil & Cross-Host Lateral Movement Hunting",
        required_surfaces=("network_or_multihost",),
        guidance=(
            "Focus on network & cross-host pivot: inspect `run_rita_zeek_hunting` (beacon/long_conn/exfil/dns_sub/tls), "
            "web_access exploitation, and cross-host 4624/4648/SSH/SMB/RDP logons via `query_unified_sql`. "
            "Bridge host connect events to Zeek conn/ssl/x509/files using `extract_attack_subgraph` or `shortest_path_between_iocs`. "
            "Patch verified C2 (TA0011), Lateral Movement (TA0008), Initial Access (TA0001), or Exfil (TA0010) E00x."
        ),
        recommended_tools=("run_rita_zeek_hunting", "extract_attack_subgraph", "shortest_path_between_iocs", "query_unified_sql", "get_records_by_ids", "update_prediction_patch"),
        exit_criteria="External C2/exfil/TLS anomalies and secondary compromised hosts checked and patched.",
    ),
    "attack_chain_synthesis": HuntingSkill(
        skill_id="attack_chain_synthesis",
        title="End-to-End Attack Chain Synthesis & ATT&CK TA Top-3 Alignment",
        required_surfaces=(),
        guidance=(
            "Check for missing kill-chain steps across all active hosts & log sources (StepRecall = 50% weight!). "
            "Use `shortest_path_between_iocs` to bridge disconnected findings. For each observed TAxxxx (format TA\\d{4}; "
            "including non-Enterprise tactics like TA0112 when evidenced), call `update_prediction_patch(op='set_ta')` with "
            "up to 3 diverse, highest-confidence E00x IDs (Rank-1 strongest cross-source anchor; Rank-2/3 from distinct steps/sources)."
        ),
        recommended_tools=("shortest_path_between_iocs", "extract_attack_subgraph", "get_records_by_ids", "update_prediction_patch"),
        exit_criteria="Every observed attack step has >=1 confirmed E00x and every justified TAxxxx has 1-3 ranked E00x.",
    ),
    "precision_adjudication": HuntingSkill(
        skill_id="precision_adjudication",
        title="Precision Adjudication & False-Positive Pruning",
        required_surfaces=(),
        guidance=(
            "Physical precision affects the physical F1 and attack-step harmonic mean. Run `audit_graph_isolation` on current confirmed E00x. "
            "Retract (`op='retract_ev'`) routine admin/baseline/isolated noisy alerts unless they have strong standalone "
            "malicious semantics (HijackLibs, confirmed webshell/reverse-shell, LSASS dump). Remove weakly supported speculative TAs. "
            "Then call `update_prediction_patch(..., finish=true)`."
        ),
        recommended_tools=("audit_graph_isolation", "run_peer_group_outliers", "get_records_by_ids", "update_prediction_patch"),
        exit_criteria="Confirmed E00x set is tight, high-precision, and `finish=true` is signaled.",
    ),
}

INVESTIGATION_SKILLS: dict[str, HuntingSkill] = {
    "process_causality": HuntingSkill(
        "process_causality",
        "Process causal chain",
        (),
        "Find a directly supported parent, child, file write or load relationship. Name the exact fields.",
        ("query_unified_sql",),
        "Return direct relationships or specify the missing field.",
        trigger="An indexed process or file anchor has an unexplained predecessor or successor.",
        max_queries=1,
        counterevidence="Describe how an unrelated process, reused PID, or ordinary background task could explain the rows.",
    ),
    "host_network_link": HuntingSkill(
        "host_network_link",
        "Host and network correlation",
        ("network_or_multihost",),
        "Verify the mapping between asset, connection direction, time and process. Cite addresses or a shared connection ID.",
        ("query_unified_sql",),
        "Return a reproducible cross-source relation or name the missing telemetry.",
        trigger="A host or network anchor has an unexplained relationship to a second source.",
        max_queries=1,
        counterevidence="A shared host, common address, or nearby timestamp alone is insufficient.",
    ),
    "background_counterevidence": HuntingSkill(
        "background_counterevidence",
        "Routine operations counterevidence",
        (),
        "Compare a suspected transaction against routine installation, inventory and updating across hosts.",
        ("query_unified_sql",),
        "Return supported background observations or report insufficient data.",
        trigger="A proposed anchor resembles duplicated, recurring or fleet-wide activity.",
        max_queries=1,
        counterevidence="Check for independent incident evidence and note observations from the same transaction.",
    ),
}
SKILLS_REGISTRY.update(INVESTIGATION_SKILLS)


def load_skill_delta(
    target_skill: str,
    reason: str,
    *,
    available_surfaces: dict[str, bool],
) -> dict[str, Any]:
    """Validate and return a compact Skill delta payload for append-only injection."""
    key = (target_skill or "").strip().lower()
    skill = SKILLS_REGISTRY.get(key)
    if skill is None:
        return {
            "error": f"Unknown skill {target_skill!r}. Valid: {sorted(SKILLS_REGISTRY.keys())}",
            "active_skill": "host_hunting",
        }
    if "network_or_multihost" in skill.required_surfaces:
        has_net = bool(available_surfaces.get("zeek") or available_surfaces.get("web") or available_surfaces.get("multi_host"))
        if not has_net:
            fallback = SKILLS_REGISTRY["attack_chain_synthesis"]
            return {
                "active_skill": fallback.skill_id,
                "redirected_from": key,
                "note": "Scenario has no Zeek/Web/multi-host logs; redirected to attack_chain_synthesis.",
                "guidance": fallback.guidance,
                "recommended_tools": list(fallback.recommended_tools),
                "exit_criteria": fallback.exit_criteria,
            }
    result = {
        "active_skill": skill.skill_id,
        "title": skill.title,
        "reason": reason[:160],
        "guidance": skill.guidance,
        "recommended_tools": list(skill.recommended_tools),
        "exit_criteria": skill.exit_criteria,
    }
    if skill.max_queries:
        result.update(
            trigger=skill.trigger,
            max_queries=skill.max_queries,
            counterevidence=skill.counterevidence,
            output_fields=["candidate_ids", "support_ids", "relation", "counterevidence", "missing"],
        )
    return result
