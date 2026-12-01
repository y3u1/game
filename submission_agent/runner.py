"""参赛智能体入口：读取盲测索引和日志，调用单 Agent + Zircolite，写出 predict.json。

保留赛题约定的环境变量、多场景遍历、结果校验、原子写入与 done.txt 信号。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any, Iterator

from submission_agent.agent import ThreatHuntingAgent
from submission_agent.llm_client import BudgetTracker, CompetitionLLMClient, parse_openai_models
from submission_agent.log_store import ScenarioLogStore


TACTIC_RE = re.compile(r"^TA\d{4}$")
BASH_TIMESTAMP_RE = re.compile(r"^#\d+$")

# 平台注入的模型相关变量
OPENAI_BASE_URL = os.environ.get("OPENAI_BASE_URL", "")
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
OPENAI_MODEL = parse_openai_models(os.environ.get("OPENAI_MODEL", "[]"))

# 平台注入的路径
ANSWER_PATH = os.environ.get("ANSWER_PATH", "").strip()
DATA_PATH = os.environ.get("DATA_PATH", "").strip()

# 整题运行总时限安全预算（平台 60 分钟，默认留出 3 分钟缓冲）
TOTAL_TIME_BUDGET_SECONDS = float(os.environ.get("AGENT_TOTAL_TIME_BUDGET", str(57 * 60)))
MAX_TURNS_PER_SCENARIO = int(os.environ.get("AGENT_MAX_TURNS", "24"))


def analyze_scenario(
    scenario_name: str,
    index_path: Path,
    data_dir: Path,
    *,
    llm_client: CompetitionLLMClient,
    time_budget_seconds: float,
) -> dict[str, Any]:
    """Run the single-agent + Zircolite workflow on one scenario."""
    log_store = ScenarioLogStore(scenario_name, index_path, data_dir)
    workdir = Path(tempfile.mkdtemp(prefix=f"agent_{re.sub(r'[^A-Za-z0-9._-]', '_', scenario_name)}_"))
    try:
        agent = ThreatHuntingAgent(
            log_store=log_store,
            llm_client=llm_client,
            workdir=workdir,
            max_turns=MAX_TURNS_PER_SCENARIO,
            time_budget_seconds=time_budget_seconds,
        )
        return agent.run()
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def validate_prediction(prediction: dict[str, Any]) -> None:
    if set(prediction) != {"ta_physical_ids", "physical_id_set"}:
        raise ValueError("predict.json 顶层必须且只能有 ta_physical_ids、physical_id_set")
    tactics = prediction["ta_physical_ids"]
    physical_ids = prediction["physical_id_set"]
    if not isinstance(tactics, dict) or not isinstance(physical_ids, list):
        raise ValueError("predict.json 字段类型错误")
    for tactic, raw_ids in tactics.items():
        if not isinstance(tactic, str) or not TACTIC_RE.fullmatch(tactic):
            raise ValueError(f"非法 ATT&CK tactic ID: {tactic!r}")
        values = raw_ids if isinstance(raw_ids, list) else [raw_ids]
        if not values or any(not isinstance(value, str) or not value for value in values):
            raise ValueError(f"{tactic} 的证据 ID 无效")
    if any(not isinstance(value, str) or not value for value in physical_ids):
        raise ValueError("physical_id_set 必须只包含非空字符串")


def _discover_scenarios(
    data_root: Path,
) -> list[tuple[str, Path, Path]]:
    scenarios: list[tuple[str, Path, Path]] = []
    for index_path in sorted(data_root.glob("*/Label_Index.json")):
        if not index_path.is_file():
            continue
        data_dir = index_path.parent / "data"
        if data_dir.is_dir():
            scenarios.append((index_path.parent.name, index_path, data_dir))
    return scenarios


def _write_prediction(path: Path, prediction: dict[str, Any]) -> None:
    rendered = json.dumps(prediction, ensure_ascii=False, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(rendered, encoding="utf-8")
    temporary.replace(path)


def _run_multi_scenario(
    answer_root: Path,
    scenarios: list[tuple[str, Path, Path]],
) -> int:
    answer_root.mkdir(parents=True, exist_ok=True)
    budget = BudgetTracker(max_cost_rmb=float(os.environ.get("AGENT_MAX_COST_RMB", "4.8")))
    llm_client = CompetitionLLMClient(
        base_url=os.environ.get("OPENAI_BASE_URL", OPENAI_BASE_URL),
        api_key=os.environ.get("OPENAI_API_KEY", OPENAI_API_KEY),
        available_models=parse_openai_models(os.environ.get("OPENAI_MODEL", json.dumps(OPENAI_MODEL))),
        budget=budget,
    )
    print(
        f"[runner] llm_configured={llm_client.is_configured} model={llm_client.model!r} "
        f"reasoning_effort={llm_client.reasoning_effort!r} scenarios={len(scenarios)}",
        file=sys.stderr,
    )

    run_start = time.monotonic()
    failures = 0

    for idx, (name, index_path, data_dir) in enumerate(scenarios):
        target_dir = answer_root / name
        remaining_scenarios = max(1, len(scenarios) - idx)
        elapsed = time.monotonic() - run_start
        remaining_total = max(30.0, TOTAL_TIME_BUDGET_SECONDS - elapsed)
        per_scenario_budget = max(30.0, remaining_total / remaining_scenarios)

        try:
            print(
                f"[runner] ({idx + 1}/{len(scenarios)}) scenario={name} "
                f"time_budget={per_scenario_budget:.0f}s cost_so_far={budget.total_cost_rmb:.4f}RMB",
                file=sys.stderr,
            )
            prediction = analyze_scenario(
                name,
                index_path,
                data_dir,
                llm_client=llm_client,
                time_budget_seconds=per_scenario_budget,
            )
            validate_prediction(prediction)
            _write_prediction(target_dir / "predict.json", prediction)
        except Exception:
            failures += 1
            print(f"场景 {name}\n{traceback.format_exc()}", file=sys.stderr)
            try:
                target_dir.mkdir(parents=True, exist_ok=True)
                _write_prediction(
                    target_dir / "predict.json",
                    {"ta_physical_ids": {}, "physical_id_set": []},
                )
            except Exception:
                pass

    print(
        f"[runner] finished all scenarios: calls={budget.call_count} "
        f"in_tokens={budget.total_input_tokens} out_tokens={budget.total_output_tokens} "
        f"est_cost={budget.total_cost_rmb:.4f}RMB",
        file=sys.stderr,
    )
    (answer_root / "done.txt").write_text("", encoding="utf-8")
    return 1 if failures else 0


def _mark_done(answer_root: Path) -> None:
    answer_root.mkdir(parents=True, exist_ok=True)
    (answer_root / "done.txt").write_text("", encoding="utf-8")


def main() -> int:
    answer_path = os.environ.get("ANSWER_PATH", ANSWER_PATH).strip()
    data_path = os.environ.get("DATA_PATH", DATA_PATH).strip()

    if not answer_path:
        print("[runner] ANSWER_PATH 未设置", file=sys.stderr)
        return 1
    answer_root = Path(answer_path)
    if not data_path:
        print("[runner] DATA_PATH 未设置", file=sys.stderr)
        _mark_done(answer_root)
        return 1
    data_root = Path(data_path)
    try:
        if not data_root.is_dir():
            print(f"[runner] DATA_PATH 不是目录: {data_root}", file=sys.stderr)
            _mark_done(answer_root)
            return 1
        scenarios = _discover_scenarios(data_root)
        if not scenarios:
            print(f"[runner] 未在 DATA_PATH 下发现场景: {data_root}", file=sys.stderr)
            _mark_done(answer_root)
            return 1
        print(f"[runner] data_root={data_root} scenarios={len(scenarios)}", file=sys.stderr)
        return _run_multi_scenario(answer_root, scenarios)
    except Exception:
        print(
            f"ANSWER_PATH={answer_path!r}",
            f"DATA_PATH={data_path!r}",
            traceback.format_exc(),
            sep=chr(10),
            file=sys.stderr,
        )
        try:
            _mark_done(answer_root)
        except Exception:
            pass
        return 1


# 保留参考日志解析函数以便外部脚本或单元测试兼容调用


def _iter_index(path: Path) -> Iterator[tuple[str, dict[str, Any]]]:
    """加载 Label_Index.json，逐条产出 (physical_record_id, {linenumber, filepath})。"""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} 不是以 physical_record_id 为键的 JSON 对象")
    for key, value in data.items():
        if not isinstance(value, dict):
            raise ValueError(f"{path} 存在非对象的索引值")
        yield key, value


def load_indexed_records(
    index_path: Path,
    data_dir: Path,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """按 Label_Index.json 的 {linenumber, filepath} 定位并逐条读取记录。"""
    store = ScenarioLogStore(index_path.parent.name, index_path, data_dir)
    for physical_id, (rel_fp, linenumber) in store.id_to_loc.items():
        yield physical_id, store.read_at(store.rel_to_abs[rel_fp], linenumber)


if __name__ == "__main__":
    raise SystemExit(main())
