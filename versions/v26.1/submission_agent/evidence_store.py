"""Scenario-isolated SQLite external evidence store (`evidence.db`).

Stores all large tool outputs, normalized query-deduplication cache, stable short
evidence references (`E001..En`), attack steps, ATT&CK tactic claims, idempotent
prediction patch revisions (`op_id UNIQUE`), and atomic submission receipts.

Design guarantees:
- Strict scenario isolation: one `evidence.db` per `(run_id, scenario_id)`.
- Zero raw-log bloat in LLM context: full results persist in `tool_runs` under
  `result_ref="R001"`, while models receive bounded <= 2 KB summaries + `ev_id`s
  and can paginate via `read_tool_result(result_ref, page, filter_regex)`.
- Write-ahead idempotency: every state-mutating patch carries a deterministic
  `op_id`; replaying a crashed LangGraph node is strictly at-most-once.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any


SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_runs (
    run_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    result_ref TEXT UNIQUE NOT NULL,
    op_id TEXT UNIQUE,
    tool_name TEXT NOT NULL,
    query_fingerprint TEXT NOT NULL,
    args_json TEXT NOT NULL,
    db_version TEXT NOT NULL,
    total_rows INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL,
    full_payload_json TEXT NOT NULL,
    shown_in_epoch INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tool_runs_fp ON tool_runs(query_fingerprint);

CREATE TABLE IF NOT EXISTS evidence_items (
    ev_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ev_id TEXT UNIQUE NOT NULL,
    did TEXT UNIQUE NOT NULL,
    host TEXT DEFAULT '',
    ts_ms INTEGER,
    source TEXT DEFAULT '',
    kind TEXT DEFAULT '',
    summary TEXT DEFAULT '',
    semantic_tags TEXT DEFAULT '[]',
    graph_component_id INTEGER,
    status TEXT NOT NULL DEFAULT 'candidate',
    step_id TEXT DEFAULT '',
    provenance_ref TEXT DEFAULT '',
    rationale TEXT DEFAULT '',
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ev_status ON evidence_items(status);
CREATE INDEX IF NOT EXISTS idx_ev_did ON evidence_items(did);

CREATE TABLE IF NOT EXISTS attack_steps (
    step_id TEXT PRIMARY KEY,
    order_idx INTEGER NOT NULL DEFAULT 0,
    title TEXT NOT NULL,
    host_set TEXT NOT NULL DEFAULT '[]',
    time_start_ms INTEGER,
    time_end_ms INTEGER,
    linked_ev_ids TEXT NOT NULL DEFAULT '[]',
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS ta_claims (
    ta_id TEXT PRIMARY KEY,
    top_ev_ids TEXT NOT NULL DEFAULT '[]',
    origin TEXT NOT NULL DEFAULT 'llm',
    locked INTEGER NOT NULL DEFAULT 0,
    techniques TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'confirmed',
    justification TEXT DEFAULT '',
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS prediction_revisions (
    rev_id INTEGER PRIMARY KEY AUTOINCREMENT,
    op_id TEXT UNIQUE NOT NULL,
    actor TEXT NOT NULL,
    patch_ops_json TEXT NOT NULL,
    confirmed_count INTEGER NOT NULL DEFAULT 0,
    ta_count INTEGER NOT NULL DEFAULT 0,
    warnings_json TEXT NOT NULL DEFAULT '[]',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS submission_receipts (
    submission_id TEXT PRIMARY KEY,
    scenario_id TEXT NOT NULL,
    rev_id INTEGER NOT NULL,
    filepath TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    ta_count INTEGER NOT NULL,
    id_count INTEGER NOT NULL,
    validation_json TEXT NOT NULL,
    submitted_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""


def canonical_json(obj: Any) -> str:
    """Stable deterministic JSON serialization for query fingerprints."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def normalize_sql_for_fingerprint(sql: str) -> str:
    """Trim outer whitespace and trailing semicolons while preserving case-sensitive SQL literals."""
    return (sql or "").strip().rstrip(";").strip()


def make_query_fingerprint(tool_name: str, args: dict[str, Any], db_version: str) -> str:
    """Compute canonical deduplication hash for read-only tool calls."""
    norm_args = dict(args)
    if tool_name == "query_unified_sql" and isinstance(norm_args.get("sql"), str):
        norm_args["sql"] = normalize_sql_for_fingerprint(norm_args["sql"])
    # Exclude pagination/display flags that don't alter underlying query if needed?
    # Keep page/page_size in fingerprint so different pages cache distinctly.
    payload = f"{tool_name}|{db_version}|{canonical_json(norm_args)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def make_op_id(thread_id: str, turn_idx: int, tag: str) -> str:
    """Deterministic idempotency key for write-ahead LangGraph node persistence."""
    raw = f"{thread_id}|{turn_idx}|{tag}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


ROLE_OPERATIONS = {
    "hunter_flagship": ("confirm_ev", "retract_ev", "add_step"),
    "hunter": ("confirm_ev", "retract_ev", "add_step"),
    "retract_auditor": ("retract_ev",),
    "mid_layer": ("retract_ev",),
    "mid_layer_corroborator": ("confirm_ev",),
    "tactic_mapper": ("set_ta", "remove_ta"),
    "deterministic_ta_mapper": ("set_ta","remove_ta"),
    "stage0_baseline": ("confirm_ev", "set_ta", "remove_ta"),
}


class EvidenceStore:
    """Thread-safe SQLite store for one scenario's evidence, cache, and revisions."""

    def __init__(self, db_path: Path, *, scenario_id: str, run_id: str, db_version: str = "v1") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.scenario_id = scenario_id
        self.run_id = run_id
        self.db_version = db_version
        self.mapping_rows = None
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            columns = {r[1] for r in self._conn.execute("pragma table_info(ta_claims)")}
            for name,definition in (("origin","TEXT NOT NULL DEFAULT 'llm'"),("locked","INTEGER NOT NULL DEFAULT 0"),("techniques","TEXT NOT NULL DEFAULT '[]'")):
                if name not in columns:
                    self._conn.execute(f"ALTER TABLE ta_claims ADD COLUMN {name} {definition}")
            existing_meta = {
                str(r["key"]): str(r["value"])
                for r in self._conn.execute("SELECT key, value FROM meta WHERE key IN ('scenario_id', 'run_id')").fetchall()
            }
            if "scenario_id" in existing_meta and existing_meta["scenario_id"] != scenario_id:
                raise ValueError(
                    f"EvidenceStore scenario_id mismatch at {db_path}: existing={existing_meta['scenario_id']!r} != {scenario_id!r}"
                )
            if "run_id" in existing_meta and existing_meta["run_id"] != run_id:
                raise ValueError(
                    f"EvidenceStore run_id mismatch at {db_path}: existing={existing_meta['run_id']!r} != {run_id!r}"
                )
            self._conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES ('scenario_id', ?), ('run_id', ?), ('db_version', ?)",
                (scenario_id, run_id, db_version),
            )
            self._conn.commit()

    def bind_mapping_source(self, path, rows):
        with self._lock, self._conn:
            if not self._physical_locked():
                raise ValueError("Physical evidence must be locked before mapping")
            if path is not None:
                self._conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES ('canonical_log_db',?)",(str(path),))
            self.mapping_rows=rows

    def lock_physical_set(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("INSERT OR IGNORE INTO meta(key,value) VALUES ('physical_locked','1')")

    def _physical_locked(self) -> bool:
        return self._conn.execute("SELECT 1 FROM meta WHERE key='physical_locked'").fetchone() is not None

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---- Tool Run Cache & Externalization ----

    def lookup_cached_tool_run(self, query_fingerprint: str) -> dict[str, Any] | None:
        """Return previous cached run for identical `(tool_name, args, db_version)`."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT run_seq, result_ref, tool_name, total_rows, summary_json, shown_in_epoch, created_at
                FROM tool_runs
                WHERE query_fingerprint = ?
                ORDER BY run_seq DESC LIMIT 1
                """,
                (query_fingerprint,),
            ).fetchone()
            if row is None:
                return None
            return {
                "run_seq": row["run_seq"],
                "result_ref": row["result_ref"],
                "tool_name": row["tool_name"],
                "total_rows": row["total_rows"],
                "summary": json.loads(row["summary_json"]),
                "shown_in_epoch": row["shown_in_epoch"],
                "created_at": row["created_at"],
            }

    def lookup_tool_run_by_op_id(self, op_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT result_ref, total_rows, summary_json FROM tool_runs WHERE op_id = ? LIMIT 1",
                (op_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "result_ref": row["result_ref"],
                "total_rows": row["total_rows"],
                "summary": json.loads(row["summary_json"]),
            }

    def mark_result_shown(self, result_ref: str, epoch: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE tool_runs SET shown_in_epoch = ? WHERE result_ref = ?",
                (int(epoch), result_ref),
            )
            self._conn.commit()

    def save_tool_run(
        self,
        *,
        tool_name: str,
        args: dict[str, Any],
        query_fingerprint: str,
        total_rows: int,
        summary: dict[str, Any],
        full_payload: Any,
        op_id: str | None = None,
        epoch: int = 1,
    ) -> str:
        """Persist full tool payload and return stable `result_ref` (e.g., `R001`)."""
        now = time.time()
        with self._lock:
            if op_id:
                existing = self._conn.execute(
                    "SELECT result_ref FROM tool_runs WHERE op_id = ?", (op_id,)
                ).fetchone()
                if existing is not None:
                    return str(existing["result_ref"])
            cur = self._conn.execute("SELECT COALESCE(MAX(run_seq), 0) + 1 FROM tool_runs")
            next_seq = int(cur.fetchone()[0])
            result_ref = f"R{next_seq:03d}"
            self._conn.execute(
                """
                INSERT INTO tool_runs(
                    result_ref, op_id, tool_name, query_fingerprint, args_json,
                    db_version, total_rows, summary_json, full_payload_json, shown_in_epoch, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result_ref,
                    op_id,
                    tool_name,
                    query_fingerprint,
                    canonical_json(args),
                    self.db_version,
                    int(total_rows),
                    json.dumps(summary, ensure_ascii=False, default=str),
                    json.dumps(full_payload, ensure_ascii=False, default=str),
                    int(epoch),
                    now,
                ),
            )
            self._conn.commit()
            return result_ref

    def read_tool_result(
        self,
        result_ref: str,
        *,
        page: int = 1,
        page_size: int = 15,
        filter_regex: str | None = None,
    ) -> dict[str, Any]:
        """Paginated, optionally regex-filtered reader over persisted `tool_runs`."""
        page = max(1, int(page))
        page_size = max(1, min(40, int(page_size)))
        with self._lock:
            row = self._conn.execute(
                "SELECT tool_name, total_rows, full_payload_json FROM tool_runs WHERE result_ref = ?",
                (result_ref.strip().upper(),),
            ).fetchone()
        if row is None:
            return {"error": f"Unknown result_ref: {result_ref!r}. Check available R00x refs from prior summaries."}

        payload = json.loads(row["full_payload_json"])
        items: list[Any]
        if isinstance(payload, list):
            items = payload
        elif isinstance(payload, dict):
            # Extract primary list field if present
            list_key = next(
                (k for k in ("rows", "items", "records", "twins", "nodes", "timeline", "hits", "outliers", "edges") if isinstance(payload.get(k), list)),
                None,
            )
            if list_key is not None:
                items = payload[list_key]
            else:
                text = json.dumps(payload, ensure_ascii=False, default=str)
                chunk = 1800
                start = (page - 1) * chunk
                return {
                    "result_ref": result_ref.upper(),
                    "tool_name": row["tool_name"],
                    "page": page,
                    "total_chars": len(text),
                    "has_more": start + chunk < len(text),
                    "snippet": text[start : start + chunk],
                }
        else:
            items = [payload]

        if filter_regex:
            try:
                rx = re.compile(filter_regex, re.IGNORECASE)
            except re.error as exc:
                return {"error": f"Invalid filter_regex: {exc}"}
            items = [it for it in items if rx.search(json.dumps(it, ensure_ascii=False, default=str))]

        total = len(items)
        start = (page - 1) * page_size
        sliced = items[start : start + page_size]
        return {
            "result_ref": result_ref.upper(),
            "tool_name": row["tool_name"],
            "filtered_total": total,
            "page": page,
            "page_size": page_size,
            "has_more": start + page_size < total,
            "items": sliced,
        }

    # ---- Evidence Short-Ref Registration (`E001..En`) ----

    def register_evidence(
        self,
        did: str,
        *,
        host: str = "",
        ts_ms: int | None = None,
        source: str = "",
        kind: str = "",
        summary: str = "",
        semantic_tags: list[str] | None = None,
        graph_component_id: int | None = None,
        status: str = "candidate",
        provenance_ref: str = "",
        rationale: str = "",
    ) -> str:
        """Register or enrich a physical record ID and return its stable `ev_id` (`E001`)."""
        did = str(did).strip()
        if not did:
            raise ValueError("did must be non-empty")
        if status == "confirmed":
            # Registering an initially confirmed observation is a Stage 0 write.
            # The same actor/lock checks and revision ledger govern both entry points.
            self.apply_patch_ops(actor="stage0_baseline", op_id="initial_confirm:" + did,
                                 ops=[{"op":"confirm_ev", "ev_ids":[did], "reason":"Initial evidence registration"}])
        elif status != "candidate":
            raise ValueError("Use an authorized patch operation to change physical evidence status")
        now = time.time()
        tags_list = sorted(set(str(t) for t in (semantic_tags or []) if t))

        with self._lock:
            row = self._conn.execute(
                "SELECT ev_id, semantic_tags, status, summary, provenance_ref, rationale, graph_component_id FROM evidence_items WHERE did = ?",
                (did,),
            ).fetchone()
            if row is not None:
                ev_id = str(row["ev_id"])
                merged_tags = sorted(set(json.loads(row["semantic_tags"] or "[]")) | set(tags_list))
                new_summary = summary or row["summary"]
                new_comp = graph_component_id if graph_component_id is not None else row["graph_component_id"]
                new_prov = row["provenance_ref"] or provenance_ref
                new_rat = rationale or row["rationale"]
                # Do not downgrade a confirmed/retracted status back to candidate
                new_status = row["status"]
                self._conn.execute(
                    """
                    UPDATE evidence_items
                    SET host = COALESCE(NULLIF(?, ''), host),
                        ts_ms = COALESCE(?, ts_ms),
                        source = COALESCE(NULLIF(?, ''), source),
                        kind = COALESCE(NULLIF(?, ''), kind),
                        summary = ?,
                        semantic_tags = ?,
                        graph_component_id = ?,
                        status = ?,
                        provenance_ref = ?,
                        rationale = ?,
                        updated_at = ?
                    WHERE ev_id = ?
                    """,
                    (
                        host,
                        ts_ms,
                        source,
                        kind,
                        new_summary[:280],
                        json.dumps(merged_tags, ensure_ascii=False),
                        new_comp,
                        new_status,
                        new_prov,
                        new_rat[:300],
                        now,
                        ev_id,
                    ),
                )
                self._conn.commit()
                return ev_id

            cur = self._conn.execute("SELECT COALESCE(MAX(ev_seq), 0) + 1 FROM evidence_items")
            next_seq = int(cur.fetchone()[0])
            ev_id = f"E{next_seq:03d}"
            self._conn.execute(
                """
                INSERT INTO evidence_items(
                    ev_id, did, host, ts_ms, source, kind, summary,
                    semantic_tags, graph_component_id, status, provenance_ref, rationale, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev_id,
                    did,
                    host or "",
                    ts_ms,
                    source or "",
                    kind or "",
                    (summary or "")[:280],
                    json.dumps(tags_list, ensure_ascii=False),
                    graph_component_id,
                    "candidate",
                    provenance_ref or "",
                    (rationale or "")[:300],
                    now,
                ),
            )
            self._conn.commit()
            return ev_id

    def resolve_ref_to_did(self, ref_or_did: str) -> str | None:
        """Accept either `E001` short ref or raw `pr-...` ID and return the physical `did`."""
        token = str(ref_or_did).strip()
        if not token:
            return None
        with self._lock:
            if re.fullmatch(r"E\d{3,}", token, re.IGNORECASE):
                row = self._conn.execute(
                    "SELECT did FROM evidence_items WHERE ev_id = ?", (token.upper(),)
                ).fetchone()
                return str(row["did"]) if row else None
            row = self._conn.execute(
                "SELECT did FROM evidence_items WHERE did = ?", (token,)
            ).fetchone()
            return str(row["did"]) if row else token

    def resolve_did_to_ev_id(self, did: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT ev_id FROM evidence_items WHERE did = ?", (did.strip(),)
            ).fetchone()
            return str(row["ev_id"]) if row else None

    def get_evidence_item(self, ref_or_did: str) -> dict[str, Any] | None:
        token = str(ref_or_did).strip()
        with self._lock:
            if re.fullmatch(r"E\d{3,}", token, re.IGNORECASE):
                row = self._conn.execute("SELECT * FROM evidence_items WHERE ev_id = ?", (token.upper(),)).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM evidence_items WHERE did = ?", (token,)).fetchone()
            return self._row_to_ev(row) if row else None

    def list_evidence(self, *, status: str | None = None, limit: int | None = 200) -> list[dict[str, Any]]:
        with self._lock:
            if status:
                if limit is None:
                    rows = self._conn.execute(
                        "SELECT * FROM evidence_items WHERE status = ? ORDER BY COALESCE(ts_ms, 0), ev_seq",
                        (status,),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        "SELECT * FROM evidence_items WHERE status = ? ORDER BY COALESCE(ts_ms, 0), ev_seq LIMIT ?",
                        (status, int(limit)),
                    ).fetchall()
            else:
                if limit is None:
                    rows = self._conn.execute(
                        "SELECT * FROM evidence_items ORDER BY COALESCE(ts_ms, 0), ev_seq"
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        "SELECT * FROM evidence_items ORDER BY COALESCE(ts_ms, 0), ev_seq LIMIT ?",
                        (int(limit),),
                    ).fetchall()
            return [self._row_to_ev(r) for r in rows]

    def retracted_dids(self) -> set[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT did FROM evidence_items WHERE status = 'retracted'"
            ).fetchall()
            return {str(r["did"]) for r in rows if r["did"]}



    @staticmethod
    def _row_to_ev(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "ev_id": row["ev_id"],
            "did": row["did"],
            "host": row["host"],
            "ts_ms": row["ts_ms"],
            "source": row["source"],
            "kind": row["kind"],
            "summary": row["summary"],
            "semantic_tags": json.loads(row["semantic_tags"] or "[]"),
            "graph_component_id": row["graph_component_id"],
            "status": row["status"],
            "step_id": row["step_id"],
            "provenance_ref": row["provenance_ref"],
            "rationale": row["rationale"],
        }

    # ---- Incremental Patch Persistence (Write-Ahead Idempotent) ----

    def apply_patch_ops(
        self,
        *,
        op_id: str,
        actor: str,
        ops: list[dict[str, Any]],
        valid_did_checker: Any = None,
    ) -> dict[str, Any]:
        """Atomically apply incremental prediction patch ops with `op_id` idempotency."""
        if actor not in ROLE_OPERATIONS:
            raise ValueError(f"Unknown patch actor {actor!r}")
        for op in ops:
            if not isinstance(op, dict) or op.get("op") not in ROLE_OPERATIONS[actor]:
                raise ValueError(f"{actor} cannot apply {op!r}")
        now = time.time()
        with self._lock:
            existing = self._conn.execute(
                "SELECT rev_id, actor, patch_ops_json, confirmed_count, ta_count, warnings_json FROM prediction_revisions WHERE op_id = ?",
                (op_id,),
            ).fetchone()
            if existing is not None:
                if existing["actor"] != actor or json.loads(existing["patch_ops_json"]) != ops:
                    raise ValueError("op_id reused for a different patch")
                return {
                    "rev_id": int(existing["rev_id"]),
                    "idempotent_replay": True,
                    "confirmed_count": int(existing["confirmed_count"]),
                    "ta_count": int(existing["ta_count"]),
                    "warnings": json.loads(existing["warnings_json"] or "[]"),
                }

            if actor=="deterministic_ta_mapper" and not self._physical_locked():
                raise ValueError("Deterministic mapping requires locked physical evidence")
            if self._physical_locked() and actor not in ("deterministic_ta_mapper","tactic_mapper"):
                raise ValueError("Physical evidence is locked")
            if actor == "stage0_baseline" and self._conn.execute(
                "SELECT 1 FROM prediction_revisions WHERE actor != 'stage0_baseline' LIMIT 1"
            ).fetchone():
                raise ValueError("Stage 0 initialization has ended")
            warnings: list[str] = []
            try:
                for raw_op in ops:
                    if not isinstance(raw_op, dict):
                        warnings.append("Ignored non-dict patch op")
                        continue
                    kind = str(raw_op.get("op") or "").strip().lower()
                    if kind in ("confirm_ev", "retract_ev"):
                        target_status = "confirmed" if kind == "confirm_ev" else "retracted"
                        step_id = str(raw_op.get("step") or raw_op.get("step_id") or "").strip()
                        reason = str(raw_op.get("reason") or "").strip()[:300]
                        refs = raw_op.get("ev_ids") or raw_op.get("ids") or []
                        if isinstance(refs, str):
                            refs = [refs]
                        for ref in refs:
                            ev_id = self._ensure_ev_locked(str(ref), valid_did_checker, warnings)
                            if not ev_id:
                                continue
                            if actor=="retract_auditor" and self._conn.execute(
                                    "SELECT count(*) FROM evidence_items WHERE status='confirmed' AND ev_id!=?",(ev_id,)
                            ).fetchone()[0]==0:
                                warnings.append("Auditor must preserve the final confirmed record")
                                continue
                            self._conn.execute(
                                """
                                UPDATE evidence_items
                                SET status = ?,
                                    step_id = CASE WHEN ? != '' THEN ? ELSE step_id END,
                                    rationale = CASE WHEN ? != '' THEN ? ELSE rationale END,
                                    updated_at = ?
                                WHERE ev_id = ?
                                """,
                                (target_status, step_id, step_id, reason, reason, now, ev_id),
                            )
                    elif kind == "set_ta":
                        ta_id = str(raw_op.get("ta") or raw_op.get("ta_id") or "").strip().upper()
                        if not re.fullmatch(r"TA\d{4}", ta_id):
                            warnings.append(f"Rejected invalid TA format: {ta_id!r}")
                            continue
                        refs = raw_op.get("top_ev_ids") or raw_op.get("ev_ids") or []
                        if isinstance(refs, str):
                            refs = [refs]
                        resolved_evs: list[str] = []
                        for ref in refs:
                            row = self._conn.execute(
                                "SELECT ev_id FROM evidence_items WHERE (ev_id=? COLLATE NOCASE OR did=?) AND status='confirmed'",
                                (str(ref), str(ref)),
                            ).fetchone()
                            if row is None:
                                warnings.append(f"Rejected {ta_id}: unconfirmed reference {ref}")
                                continue
                            ev_id = row[0]
                            if ev_id and ev_id not in resolved_evs:
                                resolved_evs.append(ev_id)
                            if len(resolved_evs) >= 3:
                                break
                        if not resolved_evs:
                            warnings.append(f"set_ta {ta_id} had no valid ev_ids; skipped")
                            continue
                        prior=self._conn.execute("SELECT locked FROM ta_claims WHERE ta_id=?",(ta_id,)).fetchone()
                        if actor=="tactic_mapper" and self.mapping_rows is None:
                            source=self._conn.execute("SELECT value FROM meta WHERE key='canonical_log_db'").fetchone()
                            if source:
                                from submission_agent.ta_mapper import confirmed_rows
                                evidence=self._conn.execute("SELECT ev_id,did FROM evidence_items WHERE status='confirmed'").fetchall()
                                self.mapping_rows=confirmed_rows(source[0],evidence)
                        if actor=="tactic_mapper" and not (prior and prior[0]) and self.mapping_rows is not None:
                            from submission_agent.ta_mapper import guard
                            rows=[r for r in self.mapping_rows if r["ev_id"] in resolved_evs]
                            issue=guard(ta_id,rows,self.mapping_rows) if len(rows)==len(resolved_evs) else "missing canonical evidence"
                            if issue:
                                warnings.append(f"Rejected {ta_id}: {issue}")
                                continue
                        reason = str(raw_op.get("reason") or "").strip()[:300]
                        self._conn.execute(
                            """
                            INSERT INTO ta_claims(ta_id, top_ev_ids, status, justification, updated_at)
                            VALUES (?, ?, 'confirmed', ?, ?)
                            ON CONFLICT(ta_id) DO UPDATE SET
                                top_ev_ids = excluded.top_ev_ids,
                                status = 'confirmed',
                                justification = excluded.justification,
                                updated_at = excluded.updated_at
                            """,
                            (ta_id, json.dumps(resolved_evs), reason, now),
                        )
                        if actor!="tactic_mapper":
                            origin="tier1_rule" if actor=="stage0_baseline" else "deterministic_high"
                            self._conn.execute("UPDATE ta_claims SET origin=?,locked=1,techniques=? WHERE ta_id=?",
                                               (origin,json.dumps(raw_op.get("techniques",[])),ta_id))
                    elif kind == "remove_ta":
                        ta_id = str(raw_op.get("ta") or raw_op.get("ta_id") or "").strip().upper()
                        if actor=="tactic_mapper" and self._conn.execute("""SELECT 1 FROM ta_claims t,json_each(t.top_ev_ids) j
                                JOIN evidence_items e ON e.ev_id=j.value WHERE t.ta_id=? AND t.locked=1 AND e.status='confirmed'""",(ta_id,)).fetchone():
                            warnings.append(f"Rejected removal of locked {ta_id}")
                            continue
                        self._conn.execute("DELETE FROM ta_claims WHERE ta_id = ?", (ta_id,))
                    elif kind == "add_step":
                        step_id = str(raw_op.get("step_id") or raw_op.get("step") or "").strip() or f"S{int(now) % 1000}"
                        title = str(raw_op.get("title") or step_id)[:180]
                        order_idx = int(raw_op.get("order_idx") or 0)
                        refs = raw_op.get("ev_ids") or []
                        resolved_evs = []
                        for ref in refs:
                            ev_id = self._ensure_ev_locked(str(ref), valid_did_checker, warnings)
                            if ev_id and ev_id not in resolved_evs:
                                resolved_evs.append(ev_id)
                        hosts = sorted({str(h) for h in (raw_op.get("hosts") or []) if h})
                        self._conn.execute(
                            """
                            INSERT INTO attack_steps(step_id, order_idx, title, host_set, linked_ev_ids, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?)
                            ON CONFLICT(step_id) DO UPDATE SET
                                order_idx = excluded.order_idx,
                                title = excluded.title,
                                host_set = excluded.host_set,
                                linked_ev_ids = excluded.linked_ev_ids,
                                updated_at = excluded.updated_at
                            """,
                            (step_id, order_idx, title, json.dumps(hosts), json.dumps(resolved_evs), now),
                        )
                    else:
                        warnings.append(f"Unknown patch op: {kind!r}")

                confirmed_count = int(
                    self._conn.execute("SELECT COUNT(*) FROM evidence_items WHERE status = 'confirmed'").fetchone()[0]
                )
                ta_count = int(
                    self._conn.execute("SELECT COUNT(*) FROM ta_claims WHERE status = 'confirmed'").fetchone()[0]
                )
                cur = self._conn.execute(
                    """
                    INSERT INTO prediction_revisions(op_id, actor, patch_ops_json, confirmed_count, ta_count, warnings_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        op_id,
                        actor,
                        json.dumps(ops, ensure_ascii=False, default=str),
                        confirmed_count,
                        ta_count,
                        json.dumps(warnings, ensure_ascii=False),
                        now,
                    ),
                )
                rev_id = int(cur.lastrowid)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
            return {
                "rev_id": rev_id,
                "idempotent_replay": False,
                "confirmed_count": confirmed_count,
                "ta_count": ta_count,
                "warnings": warnings,
            }

    def _ensure_ev_locked(self, token: str, valid_did_checker: Any, warnings: list[str]) -> str | None:
        token = token.strip()
        if not token:
            return None
        if re.fullmatch(r"E\d{3,}", token, re.IGNORECASE):
            row = self._conn.execute("SELECT ev_id FROM evidence_items WHERE ev_id = ?", (token.upper(),)).fetchone()
            if row is None:
                warnings.append(f"Unknown ev_id: {token}")
                return None
            return str(row["ev_id"])
        # Raw physical ID provided directly
        row = self._conn.execute("SELECT ev_id FROM evidence_items WHERE did = ?", (token,)).fetchone()
        if row is not None:
            return str(row["ev_id"])
        if valid_did_checker is not None and not valid_did_checker(token):
            warnings.append(f"Rejected out-of-scenario physical_id: {token}")
            return None
        # Auto-register valid raw physical ID
        cur = self._conn.execute("SELECT COALESCE(MAX(ev_seq), 0) + 1 FROM evidence_items")
        ev_id = f"E{int(cur.fetchone()[0]):03d}"
        self._conn.execute(
            "INSERT INTO evidence_items(ev_id, did, status, updated_at) VALUES (?, ?, 'candidate', ?)",
            (ev_id, token, time.time()),
        )
        return ev_id

    def get_ta_claims(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ta_id, top_ev_ids, status, justification, origin, locked, techniques FROM ta_claims WHERE status = 'confirmed' ORDER BY ta_id"
            ).fetchall()
            return {
                str(r["ta_id"]): {
                    "top_ev_ids": json.loads(r["top_ev_ids"] or "[]"),
                    "justification": r["justification"] or "",
                    "origin":r["origin"], "locked":bool(r["locked"]), "techniques":json.loads(r["techniques"]),
                }
                for r in rows
            }

    def get_attack_steps(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM attack_steps ORDER BY order_idx, step_id").fetchall()
            return [
                {
                    "step_id": r["step_id"],
                    "order_idx": r["order_idx"],
                    "title": r["title"],
                    "host_set": json.loads(r["host_set"] or "[]"),
                    "linked_ev_ids": json.loads(r["linked_ev_ids"] or "[]"),
                }
                for r in rows
            ]

    def latest_rev_id(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(MAX(rev_id), 0) FROM prediction_revisions").fetchone()
            return int(row[0])

    def record_submission_receipt(
        self,
        *,
        submission_id: str,
        rev_id: int,
        filepath: str,
        sha256: str,
        ta_count: int,
        id_count: int,
        validation_report: dict[str, Any],
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO submission_receipts(
                    submission_id, scenario_id, rev_id, filepath, sha256,
                    ta_count, id_count, validation_json, submitted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    submission_id,
                    self.scenario_id,
                    int(rev_id),
                    filepath,
                    sha256,
                    int(ta_count),
                    int(id_count),
                    json.dumps(validation_report, ensure_ascii=False),
                    time.time(),
                ),
            )
            self._conn.commit()

    def get_submission_receipt(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM submission_receipts ORDER BY submitted_at DESC LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            return dict(row)

    def log_audit(self, event_type: str, payload: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit_events(event_type, payload_json, created_at) VALUES (?, ?, ?)",
                (event_type, json.dumps(payload, ensure_ascii=False, default=str), time.time()),
            )
            self._conn.commit()

    def compact_draft_view(self, max_items: int = 30) -> dict[str, Any]:
        """Build a compact structured snapshot for Critic or Epoch-2 reset (zero raw logs)."""
        confirmed = self.list_evidence(status="confirmed", limit=max_items)
        retracted = self.list_evidence(status="retracted", limit=15)
        tas = self.get_ta_claims()
        steps = self.get_attack_steps()
        return {
            "rev_id": self.latest_rev_id(),
            "confirmed_count": len(confirmed),
            "confirmed": [
                {
                    "ev_id": e["ev_id"],
                    "host": e["host"],
                    "source": e["source"],
                    "kind": e["kind"],
                    "tags": e["semantic_tags"][:4],
                    "comp": e["graph_component_id"],
                    "step": e["step_id"],
                    "summary": e["summary"][:120],
                    "rationale": e["rationale"][:100],
                }
                for e in confirmed
            ],
            "retracted": [
                {"ev_id": e["ev_id"], "reason": e["rationale"][:100]} for e in retracted
            ],
            "ta_claims": tas,
            "steps": steps,
        }
