"""Deterministic prediction assembly, contract validation, and atomic submission.

Completely decouples final `predict.json` submission from LLM tool calling so
`submit_prediction` can NEVER be missed due to turn limits, reasoning exhaustion,
or output truncation.

Contract guarantees (verified against `scoring/score_predictions_v2.py` & online A1..A3):
- Top-level keys MUST be exactly `{"ta_physical_ids", "physical_id_set"}`.
- Every `physical_record_id` MUST exist in the current scenario's `Label_Index.json`.
- Tactic IDs MUST match `^TA\\d{4}$` (preserves legitimate non-Enterprise tactics
  such as `TA0112` verified in online A1 ground truth).
- Every tactic carries 1..3 deduplicated physical IDs.
- Supports configurable `ta_subset_sync` (`False` by default so speculative 2nd/3rd
  TA fallback candidates do not dilute `PhysicalPrecision`, which enters both physical F1 and the step score).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from submission_agent.evidence_store import EvidenceStore
from submission_agent.log_store import ScenarioLogStore


TACTIC_RE = re.compile(r"^TA\d{4}$")


def build_and_validate_prediction(
    *,
    evidence_store: EvidenceStore,
    log_store: ScenarioLogStore,
    fallback_stage0_tas: dict[str, list[str]] | None = None,
    fallback_stage0_ids: list[str] | None = None,
    ta_subset_sync: bool | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Assemble and strictly validate `predict.json` from `evidence.db`.

    Returns `(prediction_dict, validation_report)`.
    """
    if ta_subset_sync is None:
        ta_subset_sync = os.environ.get("AGENT_TA_SUBSET_SYNC", "0").strip() == "1"

    valid_index = log_store.id_to_loc
    warnings: list[str] = []

    confirmed_items = evidence_store.list_evidence(status="confirmed", limit=None)
    retracted_dids = evidence_store.retracted_dids()
    explicit_ev_adj = evidence_store.has_explicit_evidence_adjudication()
    explicit_ta_adj = evidence_store.has_explicit_ta_adjudication()
    ta_claims = evidence_store.get_ta_claims()

    used_fallback = False
    physical_ids_ordered: list[str] = []
    seen_ids: set[str] = set()

    for item in confirmed_items:
        did = str(item.get("did") or "").strip()
        if did and did in valid_index and did not in seen_ids:
            seen_ids.add(did)
            physical_ids_ordered.append(did)
        elif did and did not in valid_index:
            warnings.append(f"Dropped out-of-scenario confirmed ID: {did}")

    ta_physical_ids: dict[str, list[str]] = {}
    for ta_id, claim in sorted(ta_claims.items()):
        ta_norm = str(ta_id).strip().upper()
        if not TACTIC_RE.fullmatch(ta_norm):
            warnings.append(f"Dropped invalid tactic key: {ta_id!r}")
            continue
        top_refs = claim.get("top_ev_ids") or []
        resolved: list[str] = []
        for ref in top_refs:
            did = evidence_store.resolve_ref_to_did(str(ref))
            if not did or did not in valid_index or did in resolved or did in retracted_dids:
                continue
            # Forbid unconfirmed/retracted IDs in TA claims whenever confirmed set is non-empty or evidence was explicitly adjudicated
            if (seen_ids or explicit_ev_adj) and did not in seen_ids:
                continue
            resolved.append(did)
            if len(resolved) >= 3:
                break
        if resolved:
            ta_physical_ids[ta_norm] = resolved
        else:
            warnings.append(f"Dropped TA {ta_norm}: no confirmed top_ev_ids remained")

    # Graceful deterministic Stage 0 fallback ONLY when LLM has not explicitly adjudicated evidence/TAs
    if not physical_ids_ordered and fallback_stage0_ids and not explicit_ev_adj:
        used_fallback = True
        for did in fallback_stage0_ids:
            if did in valid_index and did not in seen_ids and did not in retracted_dids:
                seen_ids.add(did)
                physical_ids_ordered.append(did)
    if not ta_physical_ids and fallback_stage0_tas and not explicit_ta_adj:
        used_fallback = True
        for ta_id, dids in sorted(fallback_stage0_tas.items()):
            ta_norm = str(ta_id).strip().upper()
            if not TACTIC_RE.fullmatch(ta_norm):
                continue
            valid_dids: list[str] = []
            for d in dids:
                if d in valid_index and d not in valid_dids and d not in retracted_dids:
                    valid_dids.append(d)
                if len(valid_dids) >= 3:
                    break
            if valid_dids:
                ta_physical_ids[ta_norm] = valid_dids

    # Optional subset sync: ensure TA IDs (or top-1) are in physical_id_set
    if ta_subset_sync:
        for dids in ta_physical_ids.values():
            for d in dids:
                if d in valid_index and d not in seen_ids and d not in retracted_dids:
                    seen_ids.add(d)
                    physical_ids_ordered.append(d)
    else:
        # Always include each TA's Rank-1 primary anchor in physical_id_set if physical_id_set is empty and not explicitly cleared
        if not physical_ids_ordered and not explicit_ev_adj:
            for dids in ta_physical_ids.values():
                if dids and dids[0] in valid_index and dids[0] not in seen_ids and dids[0] not in retracted_dids:
                    seen_ids.add(dids[0])
                    physical_ids_ordered.append(dids[0])

    prediction = {
        "ta_physical_ids": {k: ta_physical_ids[k] for k in sorted(ta_physical_ids)},
        "physical_id_set": sorted(physical_ids_ordered),
    }

    # Final hard contract assertion (never let invalid schema escape)
    validate_prediction_contract(prediction, valid_index)

    report = {
        "valid": True,
        "used_stage0_fallback": used_fallback,
        "ta_subset_sync": ta_subset_sync,
        "ta_count": len(prediction["ta_physical_ids"]),
        "id_count": len(prediction["physical_id_set"]),
        "rev_id": evidence_store.latest_rev_id(),
        "warnings": warnings,
    }
    return prediction, report


def validate_prediction_contract(prediction: dict[str, Any], valid_index: dict[str, Any] | None = None) -> None:
    """Strict schema & membership validation matching competition contract."""
    if set(prediction.keys()) != {"ta_physical_ids", "physical_id_set"}:
        raise ValueError("predict.json top-level keys must be exactly ta_physical_ids and physical_id_set")
    tactics = prediction["ta_physical_ids"]
    pids = prediction["physical_id_set"]
    if not isinstance(tactics, dict) or not isinstance(pids, list):
        raise ValueError("predict.json field types invalid")
    if len(pids) != len(set(pids)):
        raise ValueError("physical_id_set contains duplicates")
    for p in pids:
        if not isinstance(p, str) or not p:
            raise ValueError("physical_id_set contains empty/non-string item")
        if valid_index is not None and p not in valid_index:
            raise ValueError(f"physical_id_set contains out-of-scenario ID: {p}")
    for ta, vals in tactics.items():
        if not isinstance(ta, str) or not TACTIC_RE.fullmatch(ta):
            raise ValueError(f"Invalid ATT&CK tactic ID: {ta!r}")
        if not isinstance(vals, list) or not (1 <= len(vals) <= 3):
            raise ValueError(f"Tactic {ta} must map to 1..3 physical IDs")
        for v in vals:
            if not isinstance(v, str) or not v:
                raise ValueError(f"Tactic {ta} contains invalid physical ID")
            if valid_index is not None and v not in valid_index:
                raise ValueError(f"Tactic {ta} contains out-of-scenario ID: {v}")


def atomic_submit_prediction(
    *,
    prediction: dict[str, Any],
    validation_report: dict[str, Any],
    evidence_store: EvidenceStore,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Atomically write `predict.json` (if output_path given) and persist receipt."""
    rendered = json.dumps(prediction, ensure_ascii=False, indent=2) + "\n"
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    rev_id = evidence_store.latest_rev_id()
    submission_id = f"{evidence_store.run_id}:{evidence_store.scenario_id}:rev{rev_id}"
    filepath_str = str(output_path) if output_path is not None else "<in-memory>"

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = output_path.with_suffix(".json.tmp")
        tmp.write_text(rendered, encoding="utf-8")
        tmp.replace(output_path)

    evidence_store.record_submission_receipt(
        submission_id=submission_id,
        rev_id=rev_id,
        filepath=filepath_str,
        sha256=digest,
        ta_count=len(prediction["ta_physical_ids"]),
        id_count=len(prediction["physical_id_set"]),
        validation_report=validation_report,
    )
    return {
        "status": "submitted",
        "submission_id": submission_id,
        "filepath": filepath_str,
        "sha256": digest,
        "ta_count": len(prediction["ta_physical_ids"]),
        "id_count": len(prediction["physical_id_set"]),
        "rev_id": rev_id,
    }
