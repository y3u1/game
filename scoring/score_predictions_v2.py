# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: MIT

"""Score one submission and return participant-facing diagnostics.

Use --result-format platform for a JSON object containing only score (0..100)
and logs (string). The default detailed format also includes the existing metrics.
Exit codes are 0 for completed scoring, 2 for invalid submissions, and 1 for
evaluation infrastructure errors. A system-error score of 0 is a placeholder
pending a retry. JSON is emitted on stdout, including on failure; --output also
writes it to a file when possible.

For in-process batch jobs, call evaluate_files once per scenario. Invalid input
returns a report instead of terminating the caller. The size/depth limits apply
to file loading. Collection/packaging failures and OS-terminated workers must be
handled by the platform outside this script.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import stat
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_REFERENCE_KEYS = {"ta_physical_ids", "physical_id_set", "storyline_attack_steps"}
_PREDICTION_KEYS = {"ta_physical_ids", "physical_id_set"}
_TACTIC_ID_RE = re.compile(r"^TA\d{4}$")
DEFAULT_TA_EVIDENCE_LIMIT = 3
DEFAULT_MAX_INPUT_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_JSON_DEPTH = 32


class ScoringInputError(ValueError):
    """Raised when a GOLD label or participant submission is malformed."""

    def __init__(
        self, message: str, *, code: str = "INVALID_SCHEMA",
        public_message: str | None = None, system_error: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.public_message = public_message or message
        self.system_error = system_error


def _key_preview(value: str) -> str:
    """Bound user-controlled keys and escape control characters in diagnostics."""
    preview = ascii(value[:80])
    return preview + ("..." if len(value) > 80 else "")


class ScoringArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ScoringInputError(
            message, code="INVALID_ARGUMENTS",
            public_message="评分命令参数错误，请主办方检查参数名称、类型和必填项。",
            system_error=True,
        )


@dataclass(frozen=True)
class GoldLabels:
    """Validated private labels used by the v2 scorer."""

    ta_physical_ids: dict[str, frozenset[str]]
    physical_ids: frozenset[str]
    storyline_attack_steps: tuple[tuple[str, frozenset[str]], ...]


@dataclass(frozen=True)
class Prediction:
    """Validated and normalized participant submission."""

    ta_physical_ids: dict[str, tuple[str, ...]]
    physical_ids: frozenset[str]
    duplicate_physical_ids_ignored: int
    ta_extra_evidence_ignored: int


def _require_object(value: Any, *, location: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ScoringInputError(
            f"{location} must be a JSON object",
            public_message=f"{location} 应为 JSON 对象，实际类型为 {type(value).__name__}。",
        )
    if not all(isinstance(key, str) for key in value):
        raise ScoringInputError(f"{location} keys must be strings")
    return value


def _require_exact_keys(document: Mapping[str, Any], *, expected: set[str], location: str) -> None:
    actual = set(document)
    missing = sorted(expected.difference(actual))
    extra = sorted(actual.difference(expected))
    messages: list[str] = []
    if missing:
        messages.append(f"missing keys: {', '.join(missing)}")
    if extra:
        messages.append(f"unexpected keys: {', '.join(extra)}")
    if messages:
        raise ScoringInputError(
            f"{location} has invalid top-level sections ({'; '.join(messages)})",
            code="INVALID_FIELDS",
            public_message=(
                f"{location} 顶层字段不符。"
                f"缺少字段 [{', '.join(_key_preview(k) for k in missing[:10])}]，"
                f"多余字段 [{', '.join(_key_preview(k) for k in extra[:10])}]"
                "（每类最多显示 10 项）。请按提交格式填写。"
            ),
        )


def _require_string(value: Any, *, location: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ScoringInputError(
            f"{location} must be a non-empty string",
            public_message=f"{location} 应为非空、非纯空白字符串，实际类型为 {type(value).__name__}。",
        )
    return value


def _require_string_list(value: Any, *, location: str, allow_empty: bool) -> list[str]:
    if not isinstance(value, list):
        raise ScoringInputError(
            f"{location} must be a JSON array",
            public_message=f"{location} 应为 JSON 数组，实际类型为 {type(value).__name__}。",
        )
    if not value and not allow_empty:
        raise ScoringInputError(
            f"{location} must contain at least one physical ID",
            public_message=f"{location} 至少需要一个证据 ID。无预测时可将 ta_physical_ids 填为 {{}}。",
        )
    values = [
        _require_string(item, location=f"{location}[{index}]") for index, item in enumerate(value)
    ]
    return values


def parse_gold_labels(document: Any) -> GoldLabels:
    """Validate and normalize one generated ``Label.json`` document."""
    root = _require_object(document, location="Label.json")
    _require_exact_keys(root, expected=_REFERENCE_KEYS, location="Label.json")

    physical_values = _require_string_list(
        root["physical_id_set"],
        location="Label.json.physical_id_set",
        allow_empty=True,
    )
    physical_ids = frozenset(physical_values)
    if len(physical_values) != len(physical_ids):
        raise ScoringInputError("Label.json.physical_id_set contains duplicate IDs")

    ta_document = _require_object(
        root["ta_physical_ids"], location="Label.json.ta_physical_ids"
    )
    ta_physical_ids: dict[str, frozenset[str]] = {}
    for tactic_id, raw_ids in ta_document.items():
        if not _TACTIC_ID_RE.fullmatch(tactic_id):
            raise ScoringInputError(
                f"Label.json.ta_physical_ids has invalid ATT&CK tactic ID {tactic_id!r}"
            )
        values = _require_string_list(
            raw_ids,
            location=f"Label.json.ta_physical_ids.{tactic_id}",
            allow_empty=False,
        )
        ids = frozenset(values)
        if len(values) != len(ids):
            raise ScoringInputError(
                f"Label.json.ta_physical_ids.{tactic_id} contains duplicate IDs"
            )
        outside_ids = ids.difference(physical_ids)
        if outside_ids:
            raise ScoringInputError(
                f"Label.json.ta_physical_ids.{tactic_id} references IDs outside "
                f"physical_id_set: {', '.join(sorted(outside_ids))}"
            )
        ta_physical_ids[tactic_id] = ids

    steps_document = _require_object(
        root["storyline_attack_steps"],
        location="Label.json.storyline_attack_steps",
    )
    expected_step_names = [f"S{index}" for index in range(1, len(steps_document) + 1)]
    actual_step_names = list(steps_document)
    if actual_step_names != expected_step_names:
        raise ScoringInputError(
            "Label.json.storyline_attack_steps must be ordered and contiguous from S1; "
            f"expected {expected_step_names}, got {actual_step_names}"
        )

    storyline_attack_steps: list[tuple[str, frozenset[str]]] = []
    for step_name, raw_ids in steps_document.items():
        values = _require_string_list(
            raw_ids,
            location=f"Label.json.storyline_attack_steps.{step_name}",
            allow_empty=False,
        )
        ids = frozenset(values)
        if len(values) != len(ids):
            raise ScoringInputError(
                f"Label.json.storyline_attack_steps.{step_name} contains duplicate IDs"
            )
        outside_ids = ids.difference(physical_ids)
        if outside_ids:
            raise ScoringInputError(
                f"Label.json.storyline_attack_steps.{step_name} references IDs outside "
                f"physical_id_set: {', '.join(sorted(outside_ids))}"
            )
        storyline_attack_steps.append((step_name, ids))

    return GoldLabels(
        ta_physical_ids=ta_physical_ids,
        physical_ids=physical_ids,
        storyline_attack_steps=tuple(storyline_attack_steps),
    )


def _require_positive_int(value: Any, *, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ScoringInputError(f"{name} must be a positive integer")
    return value


def parse_prediction(
    document: Any,
    *,
    ta_evidence_limit: int = DEFAULT_TA_EVIDENCE_LIMIT,
) -> Prediction:
    """Validate and normalize a participant ``predict.json`` document."""
    normalized_ta_evidence_limit = _require_positive_int(
        ta_evidence_limit, name="ta_evidence_limit"
    )
    root = _require_object(document, location="predict.json")
    _require_exact_keys(root, expected=_PREDICTION_KEYS, location="predict.json")

    ta_document = _require_object(root["ta_physical_ids"], location="predict.json.ta_physical_ids")
    ta_physical_ids: dict[str, tuple[str, ...]] = {}
    ta_extra_evidence_ignored = 0
    for tactic_id, raw_value in ta_document.items():
        if not _TACTIC_ID_RE.fullmatch(tactic_id):
            raise ScoringInputError(
                f"predict.json.ta_physical_ids has invalid ATT&CK tactic ID {_key_preview(tactic_id)}",
                code="INVALID_TACTIC",
                public_message=(
                    f"predict.json.ta_physical_ids 的键 {_key_preview(tactic_id)} 格式错误。"
                    "请使用大写 TA 加四位数字，例如 TA0002。"
                ),
            )
        if isinstance(raw_value, list):
            values = _require_string_list(
                raw_value,
                location=f"predict.json.ta_physical_ids.{tactic_id}",
                allow_empty=False,
            )
            physical_ids = tuple(values[:normalized_ta_evidence_limit])
            ta_extra_evidence_ignored += max(0, len(values) - normalized_ta_evidence_limit)
        else:
            physical_ids = (
                _require_string(raw_value, location=f"predict.json.ta_physical_ids.{tactic_id}"),
            )
        ta_physical_ids[tactic_id] = physical_ids

    physical_values = _require_string_list(
        root["physical_id_set"],
        location="predict.json.physical_id_set",
        allow_empty=True,
    )
    physical_ids = frozenset(physical_values)
    return Prediction(
        ta_physical_ids=ta_physical_ids,
        physical_ids=physical_ids,
        duplicate_physical_ids_ignored=len(physical_values) - len(physical_ids),
        ta_extra_evidence_ignored=ta_extra_evidence_ignored,
    )


def parse_ratio(value: str, *, expected_parts: int, name: str) -> tuple[float, ...]:
    """Parse and normalize a colon-separated, non-negative scoring ratio."""
    raw_parts = value.split(":")
    if len(raw_parts) != expected_parts:
        raise ScoringInputError(
            f"{name} must contain {expected_parts} colon-separated numbers, got {value!r}"
        )
    try:
        parts = tuple(float(part) for part in raw_parts)
    except ValueError as error:
        raise ScoringInputError(f"{name} contains a non-numeric value: {value!r}") from error
    if any(not math.isfinite(part) or part < 0 for part in parts):
        raise ScoringInputError(f"{name} must contain finite, non-negative values: {value!r}")
    total = sum(parts)
    if not math.isfinite(total) or total <= 0:
        raise ScoringInputError(f"{name} must have a positive total: {value!r}")
    return tuple(part / total for part in parts)


def _precision_recall_f1(
    *, true_positives: int, false_positives: int, false_negatives: int
) -> tuple[float, float, float]:
    predicted_count = true_positives + false_positives
    gold_count = true_positives + false_negatives
    if predicted_count:
        precision = true_positives / predicted_count
    else:
        precision = 1.0 if gold_count == 0 else 0.0
    recall = true_positives / gold_count if gold_count else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


def _harmonic_mean(left: float, right: float) -> float:
    """Return the unweighted harmonic mean, or zero when both inputs are zero."""
    total = left + right
    return 2 * left * right / total if total else 0.0


def score_submission(
    gold_document: Any,
    prediction_document: Any,
    *,
    weights: Sequence[float] = (0.3, 0.2, 0.5),
    ta_evidence_limit: int = DEFAULT_TA_EVIDENCE_LIMIT,
) -> dict[str, Any]:
    """Score a participant prediction and return a JSON-serializable report.

    ``weights`` applies to TA F1, physical-record F1, and attack-step harmonic score.
    ``ta_evidence_limit`` is the maximum number of candidate IDs evaluated per TA.
    A TA is correct when any evaluated candidate belongs to that TA's GOLD ID set.
    The weight sequence is normalized so callers may pass either ratios or fractions.
    """
    try:
        gold = parse_gold_labels(gold_document)
    except ScoringInputError as error:
        raise ScoringInputError(
            "Invalid reference labels", code="INVALID_GOLD",
            public_message="标准答案结构校验失败，请主办方检查标签后重新评分。",
            system_error=True,
        ) from error
    normalized_ta_evidence_limit = _require_positive_int(
        ta_evidence_limit, name="ta_evidence_limit"
    )
    prediction = parse_prediction(
        prediction_document,
        ta_evidence_limit=normalized_ta_evidence_limit,
    )
    normalized_weights = _normalize_numeric_weights(weights, expected_parts=3, name="weights")

    correct_tactics = {
        tactic_id
        for tactic_id, physical_ids in prediction.ta_physical_ids.items()
        if gold.ta_physical_ids.get(tactic_id, frozenset()).intersection(physical_ids)
    }
    ta_true_positives = len(correct_tactics)
    ta_false_positives = len(prediction.ta_physical_ids) - ta_true_positives
    ta_false_negatives = len(gold.ta_physical_ids) - ta_true_positives
    ta_precision, ta_recall, ta_f1 = _precision_recall_f1(
        true_positives=ta_true_positives,
        false_positives=ta_false_positives,
        false_negatives=ta_false_negatives,
    )

    correct_physical_ids = prediction.physical_ids.intersection(gold.physical_ids)
    physical_true_positives = len(correct_physical_ids)
    physical_false_positives = len(prediction.physical_ids.difference(gold.physical_ids))
    physical_false_negatives = len(gold.physical_ids.difference(prediction.physical_ids))
    physical_precision, physical_recall, physical_f1 = _precision_recall_f1(
        true_positives=physical_true_positives,
        false_positives=physical_false_positives,
        false_negatives=physical_false_negatives,
    )

    hit_steps = sum(
        bool(step_physical_ids.intersection(correct_physical_ids))
        for _, step_physical_ids in gold.storyline_attack_steps
    )
    total_steps = len(gold.storyline_attack_steps)
    step_recall = hit_steps / total_steps if total_steps else 1.0
    step_score = _harmonic_mean(step_recall, physical_precision)

    weighted_contributions = {
        "ta_stage": normalized_weights[0] * ta_f1,
        "physical_id_f1": normalized_weights[1] * physical_f1,
        "attack_step": normalized_weights[2] * step_score,
    }
    overall_score = sum(weighted_contributions.values())

    logs = [
        "[OK] 评分完成。",
        f"TA 阶段 F1={ta_f1:.6f}，物理记录 F1={physical_f1:.6f}，"
        f"攻击步骤得分={step_score:.6f}。",
    ]
    if not prediction.ta_physical_ids and not prediction.physical_ids:
        logs.append("[EMPTY_PREDICTION] 提交为空预测，已按空集规则计分。")
    if prediction.duplicate_physical_ids_ignored:
        logs.append(
            f"[DUPLICATE_IDS] physical_id_set 中 "
            f"{prediction.duplicate_physical_ids_ignored} 个重复条目已去重。"
        )
    if prediction.ta_extra_evidence_ignored:
        logs.append(
            f"[TA_EVIDENCE_TRUNCATED] 每个 TA 仅检查前 {normalized_ta_evidence_limit} 项，"
            f"共忽略 {prediction.ta_extra_evidence_ignored} 个超出上限的候选。"
        )
    if overall_score == 0:
        logs.append("[ZERO_SCORE] 提交格式校验通过，按当前标签和计分规则计算得分为 0。")

    return {
        "schema_version": 2,
        "score": overall_score * 100,
        "logs": "\n".join(logs),
        "status": "ok",
        "weights": {
            "ta_stage": normalized_weights[0],
            "physical_id_f1": normalized_weights[1],
            "attack_step": normalized_weights[2],
        },
        "ta_stage": {
            "gold_stages": len(gold.ta_physical_ids),
            "submitted_stages": len(prediction.ta_physical_ids),
            "correct_stages": ta_true_positives,
            "wrong_stages": ta_false_positives,
            "missed_stages": ta_false_negatives,
            "precision": ta_precision,
            "recall": ta_recall,
            "f1": ta_f1,
            "score": ta_f1,
        },
        "physical_id_set": {
            "gold_ids": len(gold.physical_ids),
            "submitted_ids": len(prediction.physical_ids),
            "true_positives": physical_true_positives,
            "false_positives": physical_false_positives,
            "false_negatives": physical_false_negatives,
            "precision": physical_precision,
            "recall": physical_recall,
            "f1": physical_f1,
            "score": physical_f1,
        },
        "storyline_attack_steps": {
            "total_steps": total_steps,
            "hit_steps": hit_steps,
            "missed_steps": total_steps - hit_steps,
            "recall": step_recall,
            "physical_id_precision": physical_precision,
            "score": step_score,
        },
        "weighted_contributions": weighted_contributions,
        "overall_score": overall_score,
        "overall_score_100": overall_score * 100,
        "submission_normalization": {
            "ta_evidence_limit": normalized_ta_evidence_limit,
            "duplicate_physical_ids_ignored": prediction.duplicate_physical_ids_ignored,
            "ta_extra_evidence_ignored": prediction.ta_extra_evidence_ignored,
        },
    }


def _normalize_numeric_weights(
    values: Sequence[float], *, expected_parts: int, name: str
) -> tuple[float, ...]:
    if len(values) != expected_parts:
        raise ScoringInputError(f"{name} must contain exactly {expected_parts} values")
    try:
        normalized_values = tuple(float(value) for value in values)
    except (TypeError, ValueError, OverflowError) as error:
        raise ScoringInputError(f"{name} must contain numeric values") from error
    if any(not math.isfinite(value) or value < 0 for value in normalized_values):
        raise ScoringInputError(f"{name} must contain finite, non-negative values")
    total = sum(normalized_values)
    if not math.isfinite(total) or total <= 0:
        raise ScoringInputError(f"{name} must have a positive total")
    return tuple(value / total for value in normalized_values)


def _check_json_depth(text: str, max_depth: int) -> None:
    """Check nesting before decoding, ignoring brackets inside JSON strings."""
    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > max_depth:
                raise ScoringInputError(
                    "JSON nesting limit exceeded", code="JSON_TOO_DEEP",
                    public_message=f"JSON 嵌套超过 {max_depth} 层。请按两字段提交格式整理答案，ID 应为字符串。",
                )
        elif character in "]}":
            depth -= 1


def _load_json(
    path: Path, *, max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES,
    max_json_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> Any:
    # Nonblocking open prevents a FIFO submitted as an answer from hanging scoring.
    # Check the opened file, then bound the actual read in case it grows after fstat.
    _require_positive_int(max_input_bytes, name="max_input_bytes")
    _require_positive_int(max_json_depth, name="max_json_depth")
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(descriptor, "rb") as handle:
            metadata = os.fstat(handle.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise ScoringInputError(
                    "Input is not a regular file", code="NOT_REGULAR_FILE",
                    public_message="答案路径应指向普通文件，请检查是否误传目录或特殊文件。",
                )
            if metadata.st_size > max_input_bytes:
                raise ScoringInputError(
                    "Input file too large", code="FILE_TOO_LARGE",
                    public_message=f"答案文件超过 {max_input_bytes} 字节的读取上限，请减少重复或无关内容。",
                )
            data = handle.read(max_input_bytes + 1)
        if len(data) > max_input_bytes:
            raise ScoringInputError(
                "Input grew beyond size limit", code="FILE_TOO_LARGE",
                public_message=f"答案文件超过 {max_input_bytes} 字节的读取上限，请减少重复或无关内容。",
            )
        if not data:
            raise ScoringInputError(
                "Empty input file", code="EMPTY_FILE",
                public_message="答案文件为空。无预测时也须写入包含两个规定字段的 JSON 对象。",
            )
        text = data.decode("utf-8")
        if text.startswith("\ufeff"):
            raise ScoringInputError(
                "UTF-8 BOM is not supported", code="UTF8_BOM",
                public_message="答案文件含 UTF-8 BOM，请保存为 UTF-8 无 BOM 编码。",
            )
        _check_json_depth(text, max_json_depth)
        return json.loads(text)
    except FileNotFoundError as error:
        raise ScoringInputError(
            "Input file not found", code="FILE_NOT_FOUND",
            public_message="未找到答案文件。请检查输出路径、文件名及答案是否完成收集。",
        ) from error
    except IsADirectoryError as error:
        raise ScoringInputError(
            "Input path is a directory", code="NOT_REGULAR_FILE",
            public_message="答案路径指向目录，请提供具体的 JSON 文件。",
        ) from error
    except PermissionError as error:
        raise ScoringInputError(
            "Cannot read input file", code="READ_PERMISSION",
            public_message="无法读取答案文件，请检查文件和父目录的读取权限。",
        ) from error
    except OSError as error:
        raise ScoringInputError(
            "Input file I/O failure", code="READ_ERROR",
            public_message=f"读取答案文件失败（系统错误码 {error.errno}），请检查文件及存储状态。",
        ) from error
    except UnicodeDecodeError as error:
        raise ScoringInputError(
            "Invalid UTF-8", code="INVALID_ENCODING",
            public_message=f"答案文件须使用 UTF-8 编码，第 {error.start + 1} 个字节附近解码失败。",
        ) from error
    except json.JSONDecodeError as error:
        raise ScoringInputError(
            "Invalid JSON syntax", code="INVALID_JSON",
            public_message=f"JSON 语法错误，位于第 {error.lineno} 行、第 {error.colno} 列（{error.msg}）。",
        ) from error
    except RecursionError as error:
        raise ScoringInputError(
            "JSON decoder recursion limit exceeded", code="JSON_TOO_DEEP",
            public_message="JSON 嵌套超过解析器限制，请按提交格式整理答案。",
        ) from error
    except ScoringInputError:
        raise
    except ValueError as error:
        raise ScoringInputError(
            "Unsupported JSON value", code="INVALID_JSON_VALUE",
            public_message="JSON 包含解析器无法处理的数值。记录 ID 应使用字符串。",
        ) from error


def _write_report(path: Path, report: Mapping[str, Any]) -> None:
    temporary_path = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as handle:
            temporary_path = Path(handle.name)
            handle.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        temporary_path.replace(path)
    except OSError as error:
        raise ScoringInputError(
            "Cannot write score report", code="REPORT_WRITE_ERROR",
            public_message=f"评分结果文件写入失败（系统错误码 {error.errno}），请主办方检查结果目录权限及磁盘空间后重试。",
            system_error=True,
        ) from error
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass  # Preserve the original write failure for the caller.


def _error_report(error: ScoringInputError) -> dict[str, Any]:
    """Keep private labels and host paths out of participant-facing reports."""
    logs = f"[{error.code}] {error.public_message}"
    if error.system_error:
        logs += " 本次评分异常，score 为占位值，需主办方重试后确认成绩。"
    return {
        "schema_version": 2,
        "score": 0.0,
        "overall_score": 0.0,
        "overall_score_100": 0.0,
        "status": "system_error" if error.system_error else "submission_error",
        "logs": logs,
    }


def evaluate_files(
    gold_path: Path, prediction_path: Path, *,
    weights: Sequence[float] = (0.3, 0.2, 0.5),
    ta_evidence_limit: int = DEFAULT_TA_EVIDENCE_LIMIT,
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES,
    max_json_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> dict[str, Any]:
    """Return a report for one task, including controlled failures for batch callers."""
    stage = "configuration"
    try:
        weights = _normalize_numeric_weights(weights, expected_parts=3, name="weights")
        _require_positive_int(ta_evidence_limit, name="ta_evidence_limit")
        _require_positive_int(max_input_bytes, name="max_input_bytes")
        _require_positive_int(max_json_depth, name="max_json_depth")
        stage = "gold"
        gold_document = _load_json(
            gold_path, max_input_bytes=max_input_bytes, max_json_depth=max_json_depth,
        )
        stage = "prediction"
        prediction_document = _load_json(
            prediction_path, max_input_bytes=max_input_bytes, max_json_depth=max_json_depth,
        )
        stage = "scoring"
        return score_submission(
            gold_document, prediction_document,
            weights=weights, ta_evidence_limit=ta_evidence_limit,
        )
    except ScoringInputError as cause:
        error = cause
        if stage == "gold":
            error = ScoringInputError(
                "Reference input failure", code=f"GOLD_{error.code}",
                public_message="标准答案读取或解析失败，请主办方检查标签文件后重新评分。",
                system_error=True,
            )
        elif stage == "configuration":
            error = ScoringInputError(
                "Invalid scoring configuration", code="INVALID_CONFIGURATION",
                public_message="评分配置错误，请主办方检查权重、候选上限、文件大小及嵌套深度限制。",
                system_error=True,
            )
    except MemoryError:
        error = ScoringInputError(
            "Scorer memory exhausted", code="MEMORY_LIMIT",
            public_message="评分进程内存不足，请主办方检查资源限制后重新评分。",
            system_error=True,
        )
    except Exception as cause:
        error = ScoringInputError(
            "Unexpected scoring failure", code="INTERNAL_ERROR",
            public_message=f"评分程序内部异常（{type(cause).__name__}，阶段 {stage}），请主办方检查后重新评分。",
            system_error=True,
        )
    return _error_report(error)


def build_argument_parser() -> argparse.ArgumentParser:
    """Build the standalone v2 scorer command-line parser."""
    parser = ScoringArgumentParser(
        description="Score predict.json against a private Label.json using scoring v2.",
        epilog=(
            "Exit codes: 0=completed, 2=invalid submission, 1=system error (retry). "
            "Read the result JSON even on nonzero exits. If writing --output fails, "
            "use stdout. Input limits apply before JSON decoding."
        ),
    )
    parser.add_argument("--gold", type=Path, required=True, help="Path to Label.json")
    parser.add_argument(
        "--prediction",
        type=Path,
        default=Path("predict.json"),
        help="Path to participant predict.json (default: ./predict.json)",
    )
    parser.add_argument("--output", type=Path, help="Optional score report path")
    parser.add_argument(
        "--result-format", choices=("detailed", "platform"), default="detailed",
        help="detailed keeps metric fields; platform returns only score and logs",
    )
    parser.add_argument(
        "--max-input-bytes", type=int, default=DEFAULT_MAX_INPUT_BYTES,
        help="Maximum bytes per input file (default: 67108864, 64 MiB)",
    )
    parser.add_argument(
        "--max-json-depth", type=int, default=DEFAULT_MAX_JSON_DEPTH,
        help="Maximum JSON nesting depth before decoding (default: 32)",
    )
    parser.add_argument(
        "--weights",
        default="0.3:0.2:0.5",
        help="TA:physical-F1:attack-step ratio (default: 0.3:0.2:0.5)",
    )
    parser.add_argument(
        "--ta-evidence-limit",
        "--nid",
        dest="ta_evidence_limit",
        type=int,
        default=DEFAULT_TA_EVIDENCE_LIMIT,
        help=(
            "Maximum candidate physical IDs evaluated per TA; any match passes "
            f"the TA (default: {DEFAULT_TA_EVIDENCE_LIMIT})"
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the v2 scorer CLI."""
    parser = build_argument_parser()
    args = None
    output = None
    try:
        args = parser.parse_args(argv)
        if args.output and args.output.resolve() in {
            args.gold.resolve(), args.prediction.resolve(),
        }:
            raise ScoringInputError(
                "Report path overlaps an input file", code="OUTPUT_PATH_CONFLICT",
                public_message="结果文件路径与输入文件相同，请主办方使用独立的结果路径。",
                system_error=True,
            )
        output = args.output
        weights = parse_ratio(args.weights, expected_parts=3, name="--weights")
        report = evaluate_files(
            args.gold, args.prediction,
            weights=weights,
            ta_evidence_limit=args.ta_evidence_limit,
            max_input_bytes=args.max_input_bytes,
            max_json_depth=args.max_json_depth,
        )
    except ScoringInputError as error:
        error.system_error = True
        if error.code == "INVALID_SCHEMA":
            error.code = "INVALID_CONFIGURATION"
            error.public_message = "评分权重配置错误，请主办方检查 --weights，须为三个非负有限数且总和大于 0。"
        report = _error_report(error)
    except Exception as cause:
        report = _error_report(ScoringInputError(
            "Scorer setup failed", code="INTERNAL_ERROR",
            public_message=f"评分程序初始化异常（{type(cause).__name__}），请主办方检查运行环境后重试。",
            system_error=True,
        ))

    platform_format = args is not None and args.result_format == "platform"
    result = {"score": report["score"], "logs": report["logs"]} if platform_format else report
    if output:
        try:
            _write_report(output, result)
        except Exception as cause:
            if isinstance(cause, ScoringInputError):
                error = cause
            else:
                error = ScoringInputError(
                    "Cannot write score report", code="REPORT_WRITE_ERROR",
                    public_message=f"评分结果文件写入异常（{type(cause).__name__}），请主办方检查结果目录后重试。",
                    system_error=True,
                )
            previous_logs = report["logs"]
            report = _error_report(error)
            report["logs"] += "\n此前处理结果\n" + previous_logs
            result = {"score": report["score"], "logs": report["logs"]} if platform_format else report
    sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    if report["status"] != "ok":
        sys.stderr.write(report["logs"] + "\n")
    return {"ok": 0, "submission_error": 2, "system_error": 1}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
