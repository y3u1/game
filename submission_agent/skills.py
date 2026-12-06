"""On-demand DFIR / PEAK Threat-Hunting Skills registry for the LangGraph Agent.

Skills are delivered as compact delta instructions appended via `switch_skill`
tool results rather than mutating `messages[0]` (system prompt), preserving
100% of the gateway Prefix Prompt Cache while specializing each hunting phase.

Design patterns follow structured DFIR / MITRE ATT&CK / PEAK threat-hunting
playbooks: hypothesis-driven pivoting (process tree, host-to-network,
account/lateral, artifact-to-fleet), Pyramid-of-Pain TTP alignment, zero-rows
discipline, explicit anti-FP baseline tuning, and strict tactic boundaries.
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
    pivot_axes: tuple[str, ...] = ()
    anti_fp_rules: tuple[str, ...] = ()
    ta_boundaries: tuple[str, ...] = ()


SKILL_ALIASES: dict[str, str] = {
    "windows_hayabusa_host_hunting": "host_hunting",
    "windows_host_hunting": "host_hunting",
    "linux_hunting": "linux_appliance_hunting",
    "appliance_hunting": "linux_appliance_hunting",
    "web_hunting": "web_initial_access_hunting",
}


SKILLS_REGISTRY: dict[str, HuntingSkill] = {
    "host_hunting": HuntingSkill(
        skill_id="host_hunting",
        title="Windows & Endpoint Compromise Hunting (Hayabusa/Takajō/Sysmon/ECAR)",
        required_surfaces=(),
        guidance=(
            "Triage Stage-0 union (`tier1_pre_confirmed`, `tier2_sigma_seeds`, `hayabusa_takajo_seeds`, "
            "`hijack_lolbas_seeds`, `winsec_high_signal`, `peer_outliers`). Anchor on verified suspicious "
            "processes/DLLs, then call `extract_attack_subgraph` + `expand_exact_corroboration` to pull "
            "parent->child trees, DLL loads, file drops, registry Run/service persistence, and LSASS/credential reads. "
            "Decode Base64/hex masks with `decode_security_semantics`."
        ),
        recommended_tools=(
            "extract_attack_subgraph",
            "expand_exact_corroboration",
            "sweep_hypothesis_rules",
            "decode_security_semantics",
            "query_unified_sql",
            "update_prediction_patch",
        ),
        exit_criteria="Endpoint anchors expanded across Sysmon/Security/ECAR twins, baseline noise excluded, confirmed host E00x patched.",
        pivot_axes=(
            "Process tree: parent->child spawn chain (`dparent`->`dimg`, unusual Office/Web/Svc->shell)",
            "Persistence & Hijack: unsigned/user-writable DLL sideloading (`version.dll`/`tzres.dll`), services (7045/4697), Run keys",
            "Credential access: LSASS open/dump (Sysmon 10, `comsvcs.dll`), Kerberos/ADFS config/shadow access",
            "Fleet prevalence: verify whether suspect binary/DLL appears across >=50% hosts before confirming",
        ),
        anti_fp_rules=(
            "NEVER confirm read-only PowerShell (`Get-*`), `kb*_update.exe`, GPO `dllhost.exe`, or Defender updates",
            "Zero-rows rule: if a hypothesis query returns 0 hits, pivot immediately without inventing links",
        ),
        ta_boundaries=(
            "TA0002=malicious execution; TA0003=persistence mechanism; TA0005=masquerading/sideloading/evasion; TA0006=credential theft",
        ),
    ),
    "linux_appliance_hunting": HuntingSkill(
        skill_id="linux_appliance_hunting",
        title="Linux & Network Appliance Hunting (Syslog/Bash/ECAR/ICS TA0112)",
        required_surfaces=("linux",),
        guidance=(
            "Inspect `web_linux_zeek_hits` and `soc_hunting_dossier` for `syslog`, `bash_history`, SSH/sudo anomalies, "
            "`lina` / appliance CLI (`show configuration`, `copy running-config`, `enable`), cron/systemd persistence, "
            "and reverse shells (`/dev/tcp`, `nc -e`, `curl|sh`). Bridge shell commands to ECAR/Zeek outbound sessions "
            "using `extract_attack_subgraph` and `expand_exact_corroboration`."
        ),
        recommended_tools=(
            "get_records_by_ids",
            "sweep_hypothesis_rules",
            "extract_attack_subgraph",
            "expand_exact_corroboration",
            "query_unified_sql",
            "update_prediction_patch",
        ),
        exit_criteria="Malicious shell/appliance commands correlated with session/network origin and patched.",
        pivot_axes=(
            "User/TTY session: `sshd` Accepted -> `sudo` -> `bash_history` commands in same window",
            "Persistence & Staging: `/etc/cron*`, `.ssh/authorized_keys`, `systemd` unit drops, `/tmp` payloads",
            "Appliance/OT config: `lina`/IOS/firewall config dump or tampering -> check ICS `TA0112` validity",
        ),
        anti_fp_rules=(
            "Exclude routine admin `apt`/`yum`/`systemctl status`/monitoring healthchecks",
            "Never confirm single-line `syslog`/`sshd` noise without session or post-auth follow-on proof",
        ),
        ta_boundaries=(
            "TA0112 valid when appliance/OT config theft/manipulation is directly evidenced; TA0004 only with explicit privilege escalation",
        ),
    ),
    "web_initial_access_hunting": HuntingSkill(
        skill_id="web_initial_access_hunting",
        title="Web Exploitation, Webshell & Initial-Access Bridge Hunting",
        required_surfaces=("web",),
        guidance=(
            "Inspect `web_linux_zeek_hits` and `query_unified_sql` on `dsource='web'` for anomalous POST/PUT uploads, "
            "RCE/JNDI/SQLi/path-traversal payloads, and unusual 200/500 responses to uncommon URIs. Immediately pivot "
            "from timestamp + host/srcip into `sysmon`/`ecar` (`w3wp.exe`, `httpd`, `nginx`, `java`, `php-fpm` -> shell) "
            "to prove post-exploit execution."
        ),
        recommended_tools=(
            "get_records_by_ids",
            "sweep_hypothesis_rules",
            "extract_attack_subgraph",
            "expand_exact_corroboration",
            "query_unified_sql",
            "update_prediction_patch",
        ),
        exit_criteria="Exploit HTTP request bridged to host process/webshell artifact and patched.",
        pivot_axes=(
            "HTTP->Host pivot: web server worker (`w3wp`/`java`/`nginx`) spawning `cmd`/`powershell`/`sh` within +-60s",
            "Attacker IP pivot: trace `dsrcip` across `web` and `zeek_*` for scanning vs actual exploitation",
            "File drop pivot: uploaded `.jsp`/`.aspx`/`.php` webshell path matched against Sysmon 11/ECAR FILE_CREATE",
        ),
        anti_fp_rules=(
            "NEVER confirm routine HTTP 200 API calls, static assets, or unexploited 404 scanner noise",
            "Only confirm web requests tied to exploit payloads, webshell hits, or confirmed host child processes",
        ),
        ta_boundaries=(
            "TA0001=initial web exploit/upload; TA0002=webshell/worker child command execution; TA0003=webshell persistence",
        ),
    ),
    "network_and_lateral_hunting": HuntingSkill(
        skill_id="network_and_lateral_hunting",
        title="Zeek Network, RITA C2/Exfil & Cross-Host Lateral Movement Hunting",
        required_surfaces=("network_or_multihost",),
        guidance=(
            "Inspect `rita_hits` (beacon/long_conn/exfil/dns_sub/tls) and `soc_hunting_dossier` lateral signals. "
            "Bridge host `connect` events to Zeek `conn`/`ssl`/`x509`/`dns`/`files` twins via `expand_exact_corroboration`. "
            "For multi-host scenarios, query 4624 Type 3/10, 4648 explicit creds, 7045 service install, WinRM/RDP/SMB/SSH "
            "and use `shortest_path_between_iocs` to connect host-to-host hops."
        ),
        recommended_tools=(
            "expand_exact_corroboration",
            "extract_attack_subgraph",
            "shortest_path_between_iocs",
            "query_unified_sql",
            "get_records_by_ids",
            "update_prediction_patch",
        ),
        exit_criteria="External C2/exfil/TLS anomalies and all secondary compromised hosts bridged and patched.",
        pivot_axes=(
            "Host-to-Net: `sysmon`/`ecar` outbound `connect` -> Zeek `conn` (`duid`) -> `ssl`/`x509`/`dns`",
            "Lateral bridge: source host IP/user -> target host Security 4624/4648/7045 or `sshd` Accepted",
            "Exfil/Tunnel: high `dorigbytes` outbound ratios, long-duration sessions, high-entropy DNS subdomains",
        ),
        anti_fp_rules=(
            "Exclude normal Microsoft/CDN/OSCP/CRL/cloud telemetry and routine employee SSH/RDP logins",
            "Require host-process origin or RITA/IOC corroboration before confirming Zeek DNS/conn records",
        ),
        ta_boundaries=(
            "TA0011=C2 beaconing/channel; TA0010=staged outbound exfiltration; TA0008=cross-host lateral pivot",
        ),
    ),
    "attack_chain_synthesis": HuntingSkill(
        skill_id="attack_chain_synthesis",
        title="End-to-End Kill-Chain Synthesis & ATT&CK TA Top-3 Alignment",
        required_surfaces=(),
        guidance=(
            "Close kill-chain gaps (50% StepScore weight!): verify every compromised host has origin, execution, "
            "and lateral/C2 links bridged via `shortest_path_between_iocs` and `expand_exact_corroboration`. "
            "Record chronological attack steps (`op='add_step'`) with linked E00x IDs. For each justified `^TA\\d{4}$`, "
            "assign 1-3 diverse, highest-confidence confirmed E00x anchors (`op='set_ta'`)."
        ),
        recommended_tools=(
            "shortest_path_between_iocs",
            "expand_exact_corroboration",
            "extract_attack_subgraph",
            "get_records_by_ids",
            "update_prediction_patch",
        ),
        exit_criteria="Chronological `add_step` entries complete, cross-host bridges linked, and each verified TA has 1-3 top E00x anchors.",
        pivot_axes=(
            "Temporal ordering: verify step timestamps follow causal order (Initial Access -> Exec -> Persist/Creds -> Lateral -> C2/Exfil)",
            "Cross-source diversity: pick Rank-1 strongest anchor + Rank-2/3 from corroborating sources/steps per TA",
        ),
        anti_fp_rules=(
            "Do NOT invent bridge events if zero rows exist; only confirm records directly returned by tools",
        ),
        ta_boundaries=(
            "Never split one single action into 3 speculative TAs; every TA needs distinct artifact proof",
        ),
    ),
    "precision_adjudication": HuntingSkill(
        skill_id="precision_adjudication",
        title="Precision Adjudication & False-Positive Pruning",
        required_surfaces=(),
        guidance=(
            "Protect 70% `PhysicalPrecision` and 30% `TA_F1`: inspect `audit_graph_isolation` and verify any isolated, "
            "high-prevalence, or single-weak-source non-Tier-1 E00x via `get_records_by_ids`. Retract (`op='retract_ev'`) "
            "benign admin/baseline noise, remove (`op='remove_ta'`) speculative TAs lacking distinct proof, and signal `finish=true`."
        ),
        recommended_tools=(
            "audit_graph_isolation",
            "get_records_by_ids",
            "expand_exact_corroboration",
            "read_tool_result",
            "update_prediction_patch",
        ),
        exit_criteria="Confirmed E00x set is tight, causal, and `finish=true` is signaled.",
        pivot_axes=(
            "Graph isolation: confirm whether isolated E00x has standalone high-confidence semantics or is ambient noise",
        ),
        anti_fp_rules=(
            "Protect Tier-1 `process_stop`/lifecycle records unless direct log evidence proves FP",
            "Retract routine updates, GPO `dllhost.exe`, read-only `Get-*`, and benign Kerberos 4769",
        ),
        ta_boundaries=(
            "Keep `TA0112` when backed by appliance/OT config theft; prune unverified TA0001/TA0004/TA0006 guesses",
        ),
    ),
}


def recommend_skills_for_scenario(
    available_surfaces: dict[str, bool],
    stage0_profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Recommend initial primary + secondary skills based on scenario surfaces and Stage-0 hits."""
    surfaces = available_surfaces or {}
    profile = stage0_profile or {}
    secondary: list[str] = []

    if surfaces.get("windows"):
        primary = "host_hunting"
    elif surfaces.get("web"):
        primary = "web_initial_access_hunting"
    elif surfaces.get("linux"):
        primary = "linux_appliance_hunting"
    elif surfaces.get("zeek") or surfaces.get("multi_host"):
        primary = "network_and_lateral_hunting"
    else:
        primary = "host_hunting"

    if surfaces.get("web") and primary != "web_initial_access_hunting":
        secondary.append("web_initial_access_hunting")
    if surfaces.get("linux") and primary != "linux_appliance_hunting":
        secondary.append("linux_appliance_hunting")
    if (surfaces.get("zeek") or surfaces.get("multi_host")) and primary != "network_and_lateral_hunting":
        secondary.append("network_and_lateral_hunting")
    if profile.get("hayabusa_takajo_seeds") and "host_hunting" not in (primary, *secondary):
        secondary.append("host_hunting")
    secondary.append("attack_chain_synthesis")

    return {
        "primary": primary,
        "secondary": secondary[:3],
        "available_skills": sorted(SKILLS_REGISTRY.keys()),
    }


def load_skill_delta(
    target_skill: str,
    reason: str,
    *,
    available_surfaces: dict[str, bool],
) -> dict[str, Any]:
    """Validate and return a compact Skill delta payload for append-only injection."""
    raw_key = (target_skill or "").strip().lower()
    key = SKILL_ALIASES.get(raw_key, raw_key)
    skill = SKILLS_REGISTRY.get(key)
    if skill is None:
        return {
            "error": f"Unknown skill {target_skill!r}. Valid: {sorted(SKILLS_REGISTRY.keys())}",
            "active_skill": "host_hunting",
        }

    def _redirect(fallback_id: str, note: str) -> dict[str, Any]:
        fb = SKILLS_REGISTRY[fallback_id]
        return {
            "active_skill": fb.skill_id,
            "title": fb.title,
            "redirected_from": key,
            "note": note,
            "guidance": fb.guidance,
            "pivot_axes": list(fb.pivot_axes),
            "anti_fp_rules": list(fb.anti_fp_rules),
            "ta_boundaries": list(fb.ta_boundaries),
            "recommended_tools": list(fb.recommended_tools),
            "exit_criteria": fb.exit_criteria,
        }

    if "network_or_multihost" in skill.required_surfaces:
        has_net = bool(available_surfaces.get("zeek") or available_surfaces.get("web") or available_surfaces.get("multi_host"))
        if not has_net:
            return _redirect(
                "attack_chain_synthesis",
                "Scenario has no Zeek/Web/multi-host logs; redirected to attack_chain_synthesis.",
            )
    if "web" in skill.required_surfaces and not available_surfaces.get("web"):
        return _redirect(
            "host_hunting",
            "Scenario has no web logs; redirected to host_hunting.",
        )
    if "linux" in skill.required_surfaces and not available_surfaces.get("linux"):
        return _redirect(
            "host_hunting",
            "Scenario has no Linux/syslog/bash_history logs; redirected to host_hunting.",
        )

    return {
        "active_skill": skill.skill_id,
        "title": skill.title,
        "reason": (reason or "")[:160],
        "guidance": skill.guidance,
        "pivot_axes": list(skill.pivot_axes),
        "anti_fp_rules": list(skill.anti_fp_rules),
        "ta_boundaries": list(skill.ta_boundaries),
        "recommended_tools": list(skill.recommended_tools),
        "exit_criteria": skill.exit_criteria,
    }
