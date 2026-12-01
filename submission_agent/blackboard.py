"""Thread-safe Shared Evidence Blackboard for Stage 0 + 4-Agent collaboration."""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from typing import Any


@dataclass
class EvidenceCard:
    physical_record_id: str
    host: str = ""
    timestamp_ms: int | None = None
    source: str = ""
    summary: str = ""
    linked_entities: list[str] = field(default_factory=list)
    suggested_ta: list[str] = field(default_factory=list)
    confidence: str = "medium"  # high | medium | low
    author: str = "stage0"

    def to_dict(self) -> dict[str, Any]:
        return {
            "pr_id": self.physical_record_id,
            "host": self.host,
            "ts": self.timestamp_ms,
            "source": self.source,
            "summary": self.summary[:240],
            "linked_entities": self.linked_entities[:8],
            "suggested_ta": self.suggested_ta[:4],
            "confidence": self.confidence,
            "author": self.author,
        }


CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}


class EvidenceBlackboard:
    """In-memory thread-safe blackboard shared across Stage 0, Hunters, Synthesizer, and Critic."""

    def __init__(self, scenario_name: str) -> None:
        self.scenario_name = scenario_name
        self._lock = threading.Lock()
        self.scenario_profile: dict[str, Any] = {}
        self.stage0_seeds: dict[str, Any] = {
            "unified_detections": [],
            "sigma_detections": [],
            "web_hits": [],
            "linux_hits": [],
            "zeek_hits": [],
            "rare_entities": {},
            "beaconing": [],
        }
        self.evidence_cards: dict[str, EvidenceCard] = {}
        self.cross_domain_leads: list[dict[str, Any]] = []
        self.storyline_draft: dict[str, Any] | None = None
        self.final_prediction: dict[str, Any] | None = None

    def add_card(self, card: EvidenceCard) -> None:
        with self._lock:
            existing = self.evidence_cards.get(card.physical_record_id)
            if existing is None:
                self.evidence_cards[card.physical_record_id] = card
                return
            # Merge without downgrading confidence or losing TA tags / linked entities
            if CONFIDENCE_RANK.get(card.confidence, 0) > CONFIDENCE_RANK.get(existing.confidence, 0):
                existing.confidence = card.confidence
            for ta in card.suggested_ta:
                if ta not in existing.suggested_ta:
                    existing.suggested_ta.append(ta)
            for ent in card.linked_entities:
                if ent not in existing.linked_entities and len(existing.linked_entities) < 10:
                    existing.linked_entities.append(ent)
            if card.summary and card.summary not in existing.summary:
                existing.summary = (existing.summary + " | " + card.summary)[:300]
            if not existing.host and card.host:
                existing.host = card.host
            if existing.timestamp_ms is None and card.timestamp_ms is not None:
                existing.timestamp_ms = card.timestamp_ms
            if not existing.source and card.source:
                existing.source = card.source

    def add_lead(self, author: str, target_role: str, description: str, entities: list[str] | None = None) -> None:
        with self._lock:
            self.cross_domain_leads.append(
                {
                    "from": author,
                    "to": target_role,
                    "description": description[:300],
                    "entities": (entities or [])[:8],
                }
            )

    def all_card_ids(self) -> list[str]:
        with self._lock:
            return list(self.evidence_cards.keys())

    def snapshot_cards(self) -> list[dict[str, Any]]:
        with self._lock:
            cards = sorted(
                self.evidence_cards.values(),
                key=lambda c: (
                    -CONFIDENCE_RANK.get(c.confidence, 0),
                    c.timestamp_ms if c.timestamp_ms is not None else 10**18,
                    c.physical_record_id,
                ),
            )
            return [c.to_dict() for c in cards]

    def render_profile_text(self) -> str:
        return json.dumps(self.scenario_profile, ensure_ascii=False, indent=2)

    @staticmethod
    def _compact_detections(dets: list[dict[str, Any]], max_rules: int = 20, max_matches: int = 6) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for d in dets[:max_rules]:
            matches = d.get("matches", []) or []
            samples = []
            for m in matches[:max_matches]:
                samples.append(
                    {
                        k: str(m[k])[:140]
                        for k in (
                            "physical_record_id",
                            "filepath",
                            "dsource",
                            "dkind",
                            "dhost",
                            "dms",
                            "dimg",
                            "dcmd",
                            "dfile",
                            "ddstip",
                            "ddport",
                            "Image",
                            "CommandLine",
                            "ImageLoaded",
                            "TargetFilename",
                            "query",
                        )
                        if k in m and m[k] not in (None, "")
                    }
                )
            out.append(
                {
                    "title": d.get("title"),
                    "level": d.get("rule_level"),
                    "ta_ids": d.get("ta_ids", []),
                    "count": len(matches),
                    "samples": samples,
                }
            )
        return out

    def render_for_host_hunter(self) -> str:
        payload = {
            "scenario_profile": self.scenario_profile,
            "tier1_unified_correlations": self._compact_detections(self.stage0_seeds["unified_detections"], max_rules=25, max_matches=6),
            "tier2_curated_sigma_leads": self._compact_detections(self.stage0_seeds["sigma_detections"], max_rules=20, max_matches=6),
            "linux_scanner_hits": self.stage0_seeds["linux_hits"][:25],
            "rare_host_entities": {
                "anomalous_path_processes": self.stage0_seeds["rare_entities"].get("anomalous_path_processes", [])[:15],
                "rare_parent_child_pairs": self.stage0_seeds["rare_entities"].get("rare_parent_child_pairs", [])[:15],
            },
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    def render_for_net_hunter(self) -> str:
        payload = {
            "scenario_profile": self.scenario_profile,
            "tier1_unified_correlations": self._compact_detections(self.stage0_seeds["unified_detections"], max_rules=25, max_matches=6),
            "web_scanner_hits": self.stage0_seeds["web_hits"][:25],
            "zeek_scanner_hits": self.stage0_seeds["zeek_hits"][:25],
            "beaconing_candidates": self.stage0_seeds["beaconing"][:15],
            "rare_external_destinations": self.stage0_seeds["rare_entities"].get("rare_external_destinations", [])[:15],
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    def render_for_synthesizer(self, clusters: dict[str, Any]) -> str:
        with self._lock:
            leads = list(self.cross_domain_leads)
        payload = {
            "scenario_profile": self.scenario_profile,
            "evidence_card_count": len(self.evidence_cards),
            "evidence_cards": self.snapshot_cards()[:120],
            "cross_domain_leads": leads[:20],
            "storyline_clusters": clusters,
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    def render_for_critic(self, clusters: dict[str, Any]) -> str:
        payload = {
            "scenario_profile": self.scenario_profile,
            "synthesizer_draft": self.storyline_draft,
            "evidence_cards": self.snapshot_cards()[:120],
            "storyline_clusters": clusters,
            "tier1_unified_id_count": sum(
                len(d.get("matches", [])) for d in self.stage0_seeds["unified_detections"]
            ),
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)
