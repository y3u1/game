"""Scenario-scoped indexed log store over Label_Index.json and read-only data/."""

from __future__ import annotations

import fnmatch
import json
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator


BASH_TIMESTAMP_RE = re.compile(r"^#\d+$")
XML_EVENT_RE = re.compile(
    r"<(?:[A-Za-z0-9_-]+:)?Event\b.*?</(?:[A-Za-z0-9_-]+:)?Event>",
    flags=re.DOTALL,
)


@dataclass(frozen=True)
class FileInfo:
    filepath: str  # Relative path as stored in Label_Index.json, e.g. "data/HOST/ecar.json"
    abs_path: Path
    suffix: str
    record_count: int
    size_bytes: int


class ScenarioLogStore:
    """Provides indexed access, search, and reverse lookup for one scenario."""

    def __init__(self, scenario_name: str, index_path: Path, data_dir: Path) -> None:
        self.scenario_name = scenario_name
        self.index_path = index_path
        self.data_dir = data_dir.resolve()

        raw_index = json.loads(index_path.read_text(encoding="utf-8"))
        if not isinstance(raw_index, dict):
            raise ValueError(f"{index_path} must be a JSON object keyed by physical_record_id")

        self.id_to_loc: dict[str, tuple[str, int]] = {}
        self.file_line_to_id: dict[str, dict[int, str]] = {}
        self.rel_to_abs: dict[str, Path] = {}

        for physical_id, entry in raw_index.items():
            if not isinstance(entry, dict):
                raise ValueError(f"{index_path} contains non-object entry for {physical_id!r}")
            raw_fp = entry.get("filepath")
            linenumber = entry.get("linenumber")
            if not isinstance(raw_fp, str) or not raw_fp.strip():
                raise ValueError(f"Missing filepath for {physical_id!r}")
            if isinstance(linenumber, bool) or not isinstance(linenumber, int) or linenumber < 1:
                raise ValueError(f"Invalid linenumber {linenumber!r} for {physical_id!r}")

            abs_path = self.rel_to_abs.get(raw_fp)
            if abs_path is None:
                abs_path = self._resolve_data_path(raw_fp)
                self.rel_to_abs[raw_fp] = abs_path
            self.id_to_loc[physical_id] = (raw_fp, linenumber)
            self.file_line_to_id.setdefault(raw_fp, {})[linenumber] = physical_id

        self._caches: dict[Path, Any] = {}
        self._cache_lock = threading.Lock()
        self.files: list[FileInfo] = sorted(
            (
                FileInfo(
                    filepath=rel_fp,
                    abs_path=abs_path,
                    suffix=abs_path.suffix.lower(),
                    record_count=len(self.file_line_to_id[rel_fp]),
                    size_bytes=abs_path.stat().st_size if abs_path.is_file() else 0,
                )
                for rel_fp, abs_path in self.rel_to_abs.items()
            ),
            key=lambda item: item.filepath,
        )

    def _resolve_data_path(self, raw_path: str) -> Path:
        relative = Path(raw_path)
        if relative.parts and relative.parts[0] == "data":
            relative = Path(*relative.parts[1:])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"Unsafe filepath in index: {raw_path!r}")
        candidate = (self.data_dir / relative).resolve()
        if self.data_dir not in candidate.parents:
            raise ValueError(f"Filepath escapes data_dir: {raw_path!r}")
        return candidate

    def is_valid_id(self, physical_id: str) -> bool:
        return physical_id in self.id_to_loc

    def total_records(self) -> int:
        return len(self.id_to_loc)

    def resolve_filepath(self, query_path: str) -> str | None:
        """Resolve a user/agent-provided relative or partial path to an indexed filepath."""
        cleaned = query_path.strip().lstrip("./")
        if cleaned in self.rel_to_abs:
            return cleaned
        with_data = f"data/{cleaned}" if not cleaned.startswith("data/") else cleaned
        if with_data in self.rel_to_abs:
            return with_data
        matches = [fp for fp in self.rel_to_abs if fp.endswith(cleaned)]
        if len(matches) == 1:
            return matches[0]
        return None

    def _cached_lines(self, path: Path) -> list[str]:
        cached = self._caches.get(path)
        if cached is not None:
            return cached
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            data = handle.readlines()
        with self._cache_lock:
            return self._caches.setdefault(path, data)

    def _cached_xml_events(self, path: Path) -> list[str]:
        cached = self._caches.get(path)
        if cached is not None:
            return cached
        text = path.read_text(encoding="utf-8", errors="replace")
        data = XML_EVENT_RE.findall(text)
        with self._cache_lock:
            return self._caches.setdefault(path, data)

    def _cached_bash_records(self, path: Path) -> list[dict[str, Any]]:
        cached = self._caches.get(path)
        if cached is not None:
            return cached
        records: list[dict[str, Any]] = []
        timestamp: int | None = None
        command_lines: list[str] = []
        pending: list[str] = []
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                text = raw_line.rstrip("\r\n")
                if BASH_TIMESTAMP_RE.fullmatch(text):
                    if timestamp is not None:
                        records.append({"timestamp": timestamp, "command_lines": command_lines})
                    timestamp = int(text[1:])
                    command_lines = []
                elif timestamp is None:
                    pending.append(text)
                else:
                    command_lines.append(text)
        if timestamp is not None:
            records.append({"timestamp": timestamp, "command_lines": command_lines})
        if not records:
            records = [
                {"timestamp": None, "command_lines": [line]}
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
                if line.strip()
            ]
        elif pending:
            records[0]["command_lines"] = pending + records[0]["command_lines"]
        with self._cache_lock:
            return self._caches.setdefault(path, records)

    def read_at(self, abs_path: Path, linenumber: int) -> dict[str, Any]:
        suffix = abs_path.suffix.lower()
        if suffix == ".json":
            lines = self._cached_lines(abs_path)
            raw = lines[linenumber - 1]
            return json.loads(raw) if raw.strip() else {"raw_text": raw}
        if suffix == ".xml":
            blocks = self._cached_xml_events(abs_path)
            return {"raw_text": blocks[linenumber - 1]}
        if suffix == ".bash_history":
            records = self._cached_bash_records(abs_path)
            rec = records[linenumber - 1]
            return {
                "raw_text": "\n".join(rec["command_lines"]),
                "timestamp": rec["timestamp"],
            }
        lines = self._cached_lines(abs_path)
        return {"raw_text": lines[linenumber - 1].rstrip("\r\n")}

    def get_record(self, physical_id: str) -> dict[str, Any] | None:
        loc = self.id_to_loc.get(physical_id)
        if loc is None:
            return None
        rel_fp, linenumber = loc
        abs_path = self.rel_to_abs[rel_fp]
        return {
            "physical_record_id": physical_id,
            "filepath": rel_fp,
            "linenumber": linenumber,
            "record": self.read_at(abs_path, linenumber),
        }

    def get_records_range(
        self,
        filepath: str,
        start_line: int = 1,
        end_line: int = 50,
    ) -> list[dict[str, Any]]:
        rel_fp = self.resolve_filepath(filepath)
        if rel_fp is None:
            raise FileNotFoundError(f"Indexed filepath not found: {filepath}")
        abs_path = self.rel_to_abs[rel_fp]
        line_map = self.file_line_to_id[rel_fp]
        results: list[dict[str, Any]] = []
        for ln in range(max(1, start_line), end_line + 1):
            pid = line_map.get(ln)
            if pid is None:
                continue
            results.append(
                {
                    "physical_record_id": pid,
                    "filepath": rel_fp,
                    "linenumber": ln,
                    "record": self.read_at(abs_path, ln),
                }
            )
        return results

    def iter_file_records(self, rel_fp: str) -> Iterator[tuple[int, str, dict[str, Any]]]:
        abs_path = self.rel_to_abs[rel_fp]
        line_map = self.file_line_to_id[rel_fp]
        for ln in sorted(line_map):
            yield ln, line_map[ln], self.read_at(abs_path, ln)

    def search_records(
        self,
        pattern: str,
        *,
        filepath_glob: str | None = None,
        case_sensitive: bool = False,
        max_hits: int = 40,
    ) -> list[dict[str, Any]]:
        """Regex search across scenario records returning physical_record_id + snippet."""
        flags = 0 if case_sensitive else re.IGNORECASE
        regex = re.compile(pattern, flags)
        hits: list[dict[str, Any]] = []
        for info in self.files:
            if filepath_glob and not fnmatch.fnmatch(info.filepath, filepath_glob):
                continue
            abs_path = info.abs_path
            line_map = self.file_line_to_id[info.filepath]
            suffix = info.suffix
            if suffix == ".xml":
                blocks = self._cached_xml_events(abs_path)
                for ln, pid in line_map.items():
                    if ln - 1 >= len(blocks):
                        continue
                    text = blocks[ln - 1]
                    if regex.search(text):
                        hits.append(self._make_hit(pid, info.filepath, ln, text, regex))
                        if len(hits) >= max_hits:
                            return hits
            elif suffix == ".bash_history":
                records = self._cached_bash_records(abs_path)
                for ln, pid in line_map.items():
                    if ln - 1 >= len(records):
                        continue
                    rec = records[ln - 1]
                    text = "\n".join(rec["command_lines"])
                    if regex.search(text):
                        hits.append(self._make_hit(pid, info.filepath, ln, text, regex))
                        if len(hits) >= max_hits:
                            return hits
            else:
                lines = self._cached_lines(abs_path)
                for ln, pid in line_map.items():
                    if ln - 1 >= len(lines):
                        continue
                    text = lines[ln - 1].rstrip("\r\n")
                    if regex.search(text):
                        hits.append(self._make_hit(pid, info.filepath, ln, text, regex))
                        if len(hits) >= max_hits:
                            return hits
        return hits

    @staticmethod
    def _make_hit(
        physical_id: str,
        filepath: str,
        linenumber: int,
        text: str,
        regex: re.Pattern[str],
    ) -> dict[str, Any]:
        match = regex.search(text)
        if len(text) <= 400 or match is None:
            snippet = text[:400]
        else:
            start = max(0, match.start() - 120)
            end = min(len(text), match.end() + 220)
            snippet = ("..." if start > 0 else "") + text[start:end] + ("..." if end < len(text) else "")
        return {
            "physical_record_id": physical_id,
            "filepath": filepath,
            "linenumber": linenumber,
            "snippet": snippet,
        }

    def inventory_summary(self) -> str:
        lines = [
            f"Scenario: {self.scenario_name} | Total indexed records: {self.total_records()} | Files: {len(self.files)}"
        ]
        for info in self.files:
            size_kb = info.size_bytes / 1024.0
            lines.append(
                f"  - {info.filepath} ({info.suffix or 'text'}, {info.record_count} records, {size_kb:.1f} KB)"
            )
        return "\n".join(lines)
