"""参赛智能体入口：读取盲测索引和日志，调度 Stage 0 + 4-Agent 共享黑板协作框架，写出 predict.json。

保留赛题约定的环境变量、多场景遍历（支持有限场景级并发）、结果校验、原子写入与 done.txt 信号。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Iterator

from submission_agent.agent import MultiAgentOrchestrator
from submission_agent.budget_ledger import BudgetLedger
from submission_agent.langgraph_agent import LangGraphThreatHunter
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
MAX_TURNS_PER_SCENARIO = int(os.environ.get("AGENT_MAX_TURNS", "14"))
MAX_SCENARIO_WORKERS = 10
AGENT_ENGINE = os.environ.get("AGENT_ENGINE", "langgraph").strip().lower()
AGENT_BUDGET_MODE = os.environ.get("AGENT_BUDGET_MODE", "global").strip().lower()
AGENT_A_BOARD_MAX_COST_RMB = float(os.environ.get("AGENT_A_BOARD_MAX_COST_RMB", "4.5"))
AGENT_MAX_COST_RMB = 19.0


def analyze_scenario(
    scenario_name: str,
    index_path: Path,
    data_dir: Path,
    *,
    llm_client: CompetitionLLMClient,
    time_budget_seconds: float,
    remaining_scenarios: int = 1,
    budget_ledger: BudgetLedger | None = None,
    run_id: str = "default",
    work_root: Path | None = None,
    output_path: Path | None = None,
    checkpoint: dict[str, str] | None = None,
    deadline_monotonic: float | None = None,
    stage0_slots: threading.BoundedSemaphore | None = None,
) -> dict[str, Any]:
    """Run Single-Core LangGraph (default) or legacy v4 orchestration on one scenario."""
    log_store = ScenarioLogStore(scenario_name, index_path, data_dir)
    safe_base = re.sub(r"[^A-Za-z0-9._-]", "_", scenario_name).strip("._") or "scenario"
    scen_hash = hashlib.sha256(scenario_name.encode("utf-8")).hexdigest()[:8]
    safe_name = f"{safe_base[:48]}_{scen_hash}"
    keep_work = work_root is not None
    workdir = (work_root / safe_name) if work_root is not None else Path(tempfile.mkdtemp(prefix=f"agent_{safe_name}_"))
    workdir.mkdir(parents=True, exist_ok=True)
    engine = os.environ.get("AGENT_ENGINE", AGENT_ENGINE).strip().lower()
    try:
        if engine == "legacy_v4":
            orchestrator = MultiAgentOrchestrator(
                log_store=log_store,
                llm_client=llm_client,
                workdir=workdir,
                max_turns=int(os.environ.get("AGENT_LEGACY_MAX_TURNS", "24")),
                time_budget_seconds=time_budget_seconds,
                remaining_scenarios=remaining_scenarios,
            )
            return orchestrator.run()
        hunter = LangGraphThreatHunter(
            log_store=log_store,
            llm_client=llm_client,
            workdir=workdir,
            run_id=run_id,
            budget_ledger=budget_ledger,
            output_path=output_path,
            checkpoint=checkpoint,
            max_turns=int(os.environ.get("AGENT_MAX_TURNS", str(MAX_TURNS_PER_SCENARIO))),
            time_budget_seconds=time_budget_seconds,
            deadline_monotonic=deadline_monotonic,
            stage0_slots=stage0_slots,
        )
        return hunter.run()
    finally:
        if not keep_work:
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
    raw_max_cost = os.environ.get("AGENT_MAX_COST_RMB", "").strip()
    if raw_max_cost:
        max_cost = float(raw_max_cost)
    else:
        max_cost = AGENT_A_BOARD_MAX_COST_RMB if len(scenarios) <= 3 else AGENT_MAX_COST_RMB
    elastic_cap = 3.5 if max_cost >= 10.0 else 0.55
    budget_mode = os.environ.get("AGENT_BUDGET_MODE", AGENT_BUDGET_MODE).strip().lower()
    run_id = os.environ.get("AGENT_RUN_ID", "").strip() or f"run_{int(time.time())}"
    custom_work = os.environ.get("AGENT_WORK_ROOT", "").strip()
    resume = os.environ.get("AGENT_RESUME", "0") == "1"
    if resume and not (custom_work and os.environ.get("AGENT_RUN_ID", "").strip()):
        raise ValueError("AGENT_RESUME requires AGENT_RUN_ID and AGENT_WORK_ROOT")
    temp_work_root: Path | None = None
    if custom_work:
        work_root = Path(custom_work) / run_id
    else:
        temp_work_root = Path(tempfile.mkdtemp(prefix=f"hunt_{run_id}_"))
        work_root = temp_work_root
    work_root.mkdir(parents=True, exist_ok=True)
    requested_workers = int(os.environ.get("AGENT_SCENARIO_WORKERS", str(MAX_SCENARIO_WORKERS)))
    workers = max(1, min(requested_workers, MAX_SCENARIO_WORKERS, len(scenarios)))
    requested_stage0_workers = int(os.environ.get("AGENT_STAGE0_WORKERS", "0"))
    stage0_limit = max(1, min(workers, requested_stage0_workers)) if requested_stage0_workers else None
    stage0_slots = threading.BoundedSemaphore(stage0_limit) if stage0_limit is not None else None
    models = parse_openai_models(os.environ.get("OPENAI_MODEL", json.dumps(OPENAI_MODEL)))

    from importlib.metadata import PackageNotFoundError, version
    versions = {}
    for package in ("langgraph", "langgraph-checkpoint-sqlite", "zircolite", "duckdb", "openai"):
        try:
            versions[package] = version(package)
        except PackageNotFoundError:
            versions[package] = None
    rules_root = Path(os.environ.get("RULES_DIR") or Path(__file__).resolve().parents[1] / "rules")
    rule_files = ["final_rules.json", "curated/unified_rules.json", "curated/behavioral_unified_rules.json",
                  "curated/sigma_high_precision.json", "curated/unified_fields.json"]
    versions["rule_sha256"] = {name: hashlib.sha256((rules_root/name).read_bytes()).hexdigest()
                               for name in rule_files if (rules_root/name).is_file()}
    repository = Path(__file__).resolve().parents[1]
    versions["kb_sha256"] = {
        file.name: hashlib.sha256(file.read_bytes()).hexdigest()
        for file in sorted((repository / "data_kb").glob("*.json"))
    }
    versions["source_sha256"] = {
        file.name: hashlib.sha256(file.read_bytes()).hexdigest()
        for file in sorted(Path(__file__).parent.glob("*.py"))
    }
    versions["source_commit"] = os.environ.get("AGENT_SOURCE_COMMIT")
    versions["image_id"] = os.environ.get("AGENT_IMAGE_ID")
    versions["scorer_version"] = os.environ.get("AGENT_SCORER_VERSION")
    versions["input_index_sha256"] = {
        name: hashlib.sha256(index.read_bytes()).hexdigest() for name, index, _ in scenarios
    }
    versions["execution"] = {
        "models": models, "budget_mode": budget_mode, "budget_rmb": max_cost,
        "scenario_workers": workers, "stage0_workers": stage0_limit or workers,
        "agent_options": {
            key: value for key, value in sorted(os.environ.items()) if key in {
                "AGENT_ENGINE", "AGENT_MODEL", "AGENT_MAX_TURNS", "AGENT_REASONING_EFFORT",
                "AGENT_SCOUT_TASKS", "AGENT_INVESTIGATION_WORKERS", "AGENT_MODEL_INFLIGHT",
                "AGENT_SCENE_MODEL_INFLIGHT", "AGENT_TOTAL_TIME_BUDGET", "AGENT_ZERO_A_RULES",
                "AGENT_ENABLE_CRITIC", "TECHNIQUE_MODE", "AGENT_ALLOW_HIGH_REASONING",
            }
        },
    }
    manifest = work_root / "runtime.json"
    if resume:
        if not manifest.is_file():
            raise ValueError("Cannot resume a run without its runtime.json")
        if json.loads(manifest.read_text(encoding="utf-8")) != versions:
            raise ValueError("Resume requires the same inputs, source and execution options")
    if not resume and manifest.exists() and (work_root / "budget_ledger.db").exists():
        raise ValueError("Use a new AGENT_RUN_ID or explicitly enable AGENT_RESUME")
    _write_prediction(manifest, versions)
    scene_work_root = Path(tempfile.mkdtemp(prefix="resume_", dir=work_root)) if resume else work_root

    # Never leave a collector-visible completion marker for a run in progress.
    (answer_root / "done.txt").unlink(missing_ok=True)
    finished_dir = work_root / "finished"
    finished = set()
    for name, _, _ in scenarios:
        answer = answer_root / name / "predict.json"
        if resume and answer.is_file():
            try:
                receipt = json.loads((finished_dir / (name + ".json")).read_text(encoding="utf-8"))
                raw = answer.read_bytes()
                validate_prediction(json.loads(raw))
                if receipt["sha256"] == hashlib.sha256(raw).hexdigest():
                    finished.add(name)
                    continue
            except (OSError, KeyError, ValueError, TypeError):
                pass
        if answer.exists():
            _write_prediction(answer, {"ta_physical_ids": {}, "physical_id_set": []})

    budget_ledger = BudgetLedger(
        work_root / "budget_ledger.db",
        run_id=run_id,
        hard_limit_rmb=max_cost,
        mode=budget_mode,
        total_scenarios=len(scenarios),
        elastic_cap_per_scenario_rmb=elastic_cap,
    )
    for name in finished:
        budget_ledger.mark_scenario_finished(name)
    budget = BudgetTracker(max_cost_rmb=max_cost if budget_mode == "global" else max_cost * len(scenarios))
    llm_client = CompetitionLLMClient(
        base_url=os.environ.get("OPENAI_BASE_URL", OPENAI_BASE_URL),
        api_key=os.environ.get("OPENAI_API_KEY", OPENAI_API_KEY),
        available_models=models,
        budget=budget,
        budget_ledger=budget_ledger,
        trace_path=work_root / "requests.jsonl",
        run_id=run_id,
    )
    print(
        f"[runner] engine={os.environ.get('AGENT_ENGINE', AGENT_ENGINE)} llm_configured={llm_client.is_configured} "
        f"models={llm_client.available_models} scenarios={len(scenarios)} workers={workers} "
        f"budget_mode={budget_mode} hard_limit={max_cost:.2f}RMB",
        file=sys.stderr,
    )

    run_start = time.monotonic()
    total_deadline = run_start + TOTAL_TIME_BUDGET_SECONDS
    total_scenarios = len(scenarios)
    completed_lock = threading.Lock()
    completed_count = len(finished)
    failures = 0
    def _process_one(idx: int, name: str, index_path: Path, data_dir: Path) -> bool:
        nonlocal completed_count
        target_dir = answer_root / name
        pred_file = target_dir / "predict.json"
        with completed_lock:
            remaining_scenarios = max(1, total_scenarios - completed_count)
        now_m = time.monotonic()
        remaining_total = max(0.0, total_deadline - now_m)
        per_scenario_budget = (
            min(remaining_total, max(15.0, (remaining_total * workers) / remaining_scenarios))
            if remaining_total > 0.0
            else 0.0
        )
        scen_deadline = min(total_deadline, now_m + per_scenario_budget)

        checkpoint = {}
        scen_start = time.monotonic()
        try:
            snap = budget_ledger.summary()
            print(
                f"[runner] ({idx + 1}/{total_scenarios}) start scenario={name} "
                f"time_budget={per_scenario_budget:.0f}s cost_so_far={snap['total_cost_rmb']:.4f}RMB",
                file=sys.stderr,
            )
            prediction = analyze_scenario(
                name,
                index_path,
                data_dir,
                llm_client=llm_client,
                time_budget_seconds=per_scenario_budget,
                remaining_scenarios=remaining_scenarios,
                budget_ledger=budget_ledger,
                run_id=run_id,
                work_root=scene_work_root,
                output_path=pred_file,
                checkpoint=checkpoint,
                deadline_monotonic=scen_deadline,
                stage0_slots=stage0_slots,
            )
            validate_prediction(prediction)
            _write_prediction(pred_file, prediction)
            _write_prediction(
                finished_dir / (name + ".json"),
                {"sha256": hashlib.sha256(pred_file.read_bytes()).hexdigest()},
            )
            s_snap = budget_ledger.summary(scenario_id=name)
            print(
                f"[runner-scen-done] scenario={name} elapsed={time.monotonic() - scen_start:.1f}s "
                f"ids={len(prediction['physical_id_set'])} tas={sorted(prediction['ta_physical_ids'])} "
                f"calls={s_snap['calls']} in={s_snap['prompt_tokens']}(cached={s_snap['cached_tokens']},"
                f"{s_snap['cache_hit_ratio']*100:.1f}%) out={s_snap['completion_tokens']}(reason={s_snap['reasoning_tokens']},"
                f"{s_snap['reasoning_ratio']*100:.1f}%) cost={s_snap['total_cost_rmb']:.4f}RMB "
                f"per_role={s_snap['per_role']} per_model={s_snap['per_model']}",
                file=sys.stderr,
            )
            return True
        except Exception:
            print(f"场景 {name}\n{traceback.format_exc()}", file=sys.stderr)
            try:
                if checkpoint and pred_file.is_file():
                    current = {
                        "run": run_id, "scenario": name,
                        "index": hashlib.sha256(index_path.read_bytes()).hexdigest(),
                        "answer": hashlib.sha256(pred_file.read_bytes()).hexdigest(),
                    }
                    if current == checkpoint:
                        return False
            except Exception:
                pass
            try:
                target_dir.mkdir(parents=True, exist_ok=True)
                _write_prediction(
                    pred_file,
                    {"ta_physical_ids": {}, "physical_id_set": []},
                )
            except Exception:
                pass
            return False
        finally:
            budget_ledger.mark_scenario_finished(name)
            with completed_lock:
                completed_count += 1

    pending = [
        (idx, name, index_path, data_dir)
        for idx, (name, index_path, data_dir) in enumerate(scenarios) if name not in finished
    ]
    try:
        if workers == 1:
            for idx, name, index_path, data_dir in pending:
                if not _process_one(idx, name, index_path, data_dir):
                    failures += 1
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [
                    pool.submit(_process_one, idx, name, index_path, data_dir)
                    for idx, name, index_path, data_dir in pending
                ]
                for fut in as_completed(futures):
                    try:
                        if not fut.result():
                            failures += 1
                    except Exception:
                        failures += 1

        ledger_summary = budget_ledger.summary()
        print(
            f"[runner] finished all scenarios in {time.monotonic() - run_start:.1f}s: "
            f"calls={ledger_summary['calls']} per_model={ledger_summary['per_model']} "
            f"in_tokens={ledger_summary['prompt_tokens']}(cached={ledger_summary['cached_tokens']}, "
            f"hit={ledger_summary['cache_hit_ratio']*100:.1f}%) "
            f"out_tokens={ledger_summary['completion_tokens']}(reason={ledger_summary['reasoning_tokens']}) "
            f"exact_cost={ledger_summary['total_cost_rmb']:.4f}RMB per_role={ledger_summary['per_role']}",
            file=sys.stderr,
        )
    finally:
        budget_ledger.close()
        if temp_work_root is not None:
            shutil.rmtree(temp_work_root, ignore_errors=True)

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


def _iter_index(path: Path) -> Iterator[tuple[str, dict[str, Any]]]:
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
    store = ScenarioLogStore(index_path.parent.name, index_path, data_dir)
    for physical_id, (rel_fp, linenumber) in store.id_to_loc.items():
        yield physical_id, store.read_at(store.rel_to_abs[rel_fp], linenumber)


if __name__ == "__main__":
    raise SystemExit(main())
