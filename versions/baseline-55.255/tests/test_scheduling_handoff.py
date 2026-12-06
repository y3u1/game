import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from submission_agent import runner
from submission_agent.budget_ledger import BudgetLedger
from submission_agent.investigation import merge_proposals, parse_proposals, read_task_rows, validate_tasks
from submission_agent.langgraph_agent import LangGraphThreatHunter
from submission_agent.llm_client import CompetitionLLMClient
from submission_agent.request_scheduler import RequestScheduler


class _RateLimited(Exception):
    status_code = 429
    response = SimpleNamespace(headers={"Retry-After": "0"})


class _TransportTimeout(TimeoutError):
    pass


def _response():
    return SimpleNamespace(id="request-ok", usage=SimpleNamespace(
        prompt_tokens=50, completion_tokens=5,
    ))


def _client(create, **options):
    client = CompetitionLLMClient(
        base_url="https://example.invalid", api_key="unused",
        available_models=["deepseek-v4.1-flash"], **options,
    )
    client._client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    return client


def _chat(client, scenario):
    return client.chat_completion(
        messages=[{"role": "user", "content": scenario}], max_tokens=256,
        scenario_id=scenario, deadline_monotonic=time.monotonic() + 7.0,
    )


class SchedulingHandoffTests(unittest.TestCase):
    def test_runner_defaults_to_seven_active_scenes_for_twenty_one_inputs(self):
        batch = threading.Barrier(7, timeout=5)
        prediction = {"ta_physical_ids": {}, "physical_id_set": []}

        def stage0(state):
            batch.wait()
            return {}

        def analyze(*args, **kwargs):
            ledger = kwargs["budget_ledger"]
            self.assertEqual(ledger.hard_limit_rmb, 19.0)
            self.assertAlmostEqual(ledger.usable_budget_rmb, 17.48)
            hunter = SimpleNamespace(
                stage0_slots=kwargs["stage0_slots"],
                _time_remaining=lambda: 5,
                _run_stage0=stage0,
                _diagnostic=lambda **event: None,
            )
            LangGraphThreatHunter.node_stage0(hunter, {})
            return prediction

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            index = root / "Label_Index.json"
            index.write_text("{}", encoding="utf-8")
            scenarios = [(f"scene-{i:02}", index, root) for i in range(21)]
            output = root / "answers"
            options = {"AGENT_WORK_ROOT": str(root / "work"), "AGENT_RUN_ID": "test-21"}
            env = dict(os.environ, **options)
            env.pop("AGENT_SCENARIO_WORKERS", None)
            env.pop("AGENT_STAGE0_WORKERS", None)
            env.pop("AGENT_MAX_COST_RMB", None)
            with patch.dict(os.environ, env, clear=True), patch.object(runner, "analyze_scenario", side_effect=analyze):
                self.assertEqual(runner._run_multi_scenario(output, scenarios), 0)
            self.assertEqual(len(list(output.glob("*/predict.json"))), 21)
            manifest = json.loads((root / "work" / "test-21" / "runtime.json").read_bytes())
            self.assertEqual(manifest["execution"]["scenario_workers"], 7)
            self.assertEqual(manifest["execution"]["stage0_workers"], 7)

    def test_default_client_allows_six_inflight_requests_in_one_scenario(self):
        simultaneous = threading.Barrier(6, timeout=5)

        def create(**request):
            simultaneous.wait()
            return _response()

        env = dict(os.environ)
        env.pop("AGENT_SCENE_MODEL_INFLIGHT", None)
        env.pop("AGENT_MODEL_INFLIGHT", None)
        with patch.dict(os.environ, env, clear=True):
            client = _client(create, max_retries=0)

        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(_chat, client, "same-scenario") for _ in range(6)]
            self.assertEqual([future.result().id for future in futures], ["request-ok"] * 6)

    def test_shared_client_overlaps_scenes_and_caps_inflight(self):
        release = threading.Event()
        first_scene_ready = threading.Event()
        full = threading.Event()
        lock = threading.Lock()
        active = Counter()
        observations = []

        def create(**request):
            scenario = request["messages"][0]["content"]
            with lock:
                active[scenario] += 1
                observations.append(dict(active))
                if active["a"] == 2:
                    first_scene_ready.set()
                if active.total() == 4:
                    full.set()
            try:
                if not release.wait(5):
                    raise AssertionError("Test did not release pending calls")
                return _response()
            finally:
                with lock:
                    active[scenario] -= 1
                    if not active[scenario]:
                        del active[scenario]

        client = _client(create)
        client.scheduler = RequestScheduler(max_inflight=4, per_scenario=2)
        with ThreadPoolExecutor(max_workers=6) as pool:
            initial = [pool.submit(_chat, client, "a") for _ in range(2)]
            try:
                self.assertTrue(first_scene_ready.wait(2))
                remaining = [pool.submit(_chat, client, scene) for scene in ("b", "c")]
                self.assertTrue(full.wait(2))
                remaining.extend(pool.submit(_chat, client, scene) for scene in ("a", "c"))
            finally:
                release.set()
            for future in initial + remaining:
                self.assertEqual(future.result().id, "request-ok")
        self.assertEqual(max(sum(row.values()) for row in observations), 4)
        self.assertEqual(max(max(row.values()) for row in observations), 2)
        self.assertTrue(any(len(row) == 3 for row in observations))

    def test_retry_trace_keeps_unknown_cost_and_request_identity(self):
        outcomes = iter([_RateLimited(), _TransportTimeout(), _response()])

        def create(**request):
            result = next(outcomes)
            if isinstance(result, Exception):
                raise result
            return result

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger = BudgetLedger(root / "ledger.db", run_id="test", hard_limit_rmb=2.0, total_scenarios=1)
            try:
                trace = root / "requests.jsonl"
                client = _client(create, budget_ledger=ledger, trace_path=trace)
                with patch("submission_agent.llm_client.random.uniform", return_value=0.0), \
                        patch("submission_agent.llm_client.time.sleep"):
                    self.assertEqual(_chat(client, "case").id, "request-ok")
                rows = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]
                self.assertEqual([row["attempt"] for row in rows], [1, 2, 3])
                self.assertEqual(len({row["logical_request_id"] for row in rows}), 1)
                self.assertEqual([row["status"] for row in rows], [
                    "provider_rejected", "sent_result_unknown", "completed",
                ])
                self.assertEqual(rows[0]["cost_rmb"], 0)
                self.assertGreater(rows[1]["cost_rmb"], 0)
                self.assertGreater(ledger.summary()["total_cost_rmb"], rows[2]["cost_rmb"])
                self.assertTrue(all(
                    row["queued_monotonic"] <= row["admitted_monotonic"] <= row["sent_monotonic"]
                    for row in rows
                ))
            finally:
                ledger.close()

    def test_cooling_model_does_not_occupy_slot(self):
        scheduler = RequestScheduler(max_inflight=1, per_scenario=1)
        scheduler.cool_down("cooling", 30)
        with self.assertRaises(TimeoutError):
            with scheduler.slot("scene", "cooling", time.monotonic() + 0.01):
                self.fail("Cooling request was admitted")
        with scheduler.slot("scene", "other", time.monotonic() + 1):
            pass

    def test_handoff_only_reads_related_rows_and_merges_deterministically(self):
        columns = ["did", "dhost", "dms", "dproc", "dparentproc"]
        known = {"parent", "child", "unrelated"}
        raw = {
            "skill": "process_causality", "anchor_ids": ["parent", "unknown"],
            "question": "Who launched the child?", "support": "Parent PID matches",
            "weaken": "Different host",
        }
        tasks = validate_tasks(
            [raw, raw], known_ids=known, resolve=lambda value: value, columns=columns, surfaces={},
        )
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0]["anchor_ids"], ["parent"])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "logs.db"
            with closing(sqlite3.connect(path)) as conn:
                conn.execute("CREATE TABLE logs(did TEXT, dhost TEXT, dms INTEGER, dproc TEXT, dparentproc TEXT)")
                conn.executemany("INSERT INTO logs VALUES (?, ?, ?, ?, ?)", [
                    ("parent", "host-a", 1000, "100", "1"),
                    ("child", "host-a", 1002, "101", "100"),
                    ("unrelated", "host-b", 1002, "101", "100"),
                ])
                conn.commit()
            rows = read_task_rows(path, tasks[0], columns, time.monotonic() + 2)
        self.assertEqual([row["did"] for row in rows], ["parent", "child"])
        reply = json.dumps({"proposals": [{
            "candidate_ids": ["child", "unrelated"], "support_ids": ["parent"],
            "relation": "dparentproc=100", "counterevidence": "", "missing": "",
        }]})
        proposals = parse_proposals(reply, rows, tasks[0])
        self.assertEqual(proposals[0]["candidate_ids"], ["child"])
        double = [proposals[0], dict(proposals[0], task_id=2)]
        self.assertEqual(merge_proposals(double, known, set()), merge_proposals(double[::-1], known, set()))
        self.assertEqual(merge_proposals(double, known, {"parent"}), [])

    def test_explicit_resume_reuses_valid_final_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            data.mkdir()
            index = root / "Label_Index.json"
            index.write_text("{}", encoding="utf-8")
            scenarios = [("case", index, data)]
            output = root / "out"
            prediction = {"ta_physical_ids": {}, "physical_id_set": ["record"]}
            env = {"AGENT_WORK_ROOT": str(root / "work"), "AGENT_RUN_ID": "case"}
            with patch.dict(os.environ, {**env, "AGENT_RESUME": "0"}), \
                    patch.object(runner, "analyze_scenario", return_value=prediction):
                self.assertEqual(runner._run_multi_scenario(output, scenarios), 0)
            with patch.dict(os.environ, {**env, "AGENT_RESUME": "1"}), \
                    patch.object(runner, "analyze_scenario") as analyze:
                self.assertEqual(runner._run_multi_scenario(output, scenarios), 0)
                analyze.assert_not_called()
            self.assertEqual(json.loads((output / "case" / "predict.json").read_bytes()), prediction)

    def test_hunter_consumes_healthy_branch_when_other_branch_fails(self):
        both_sent = threading.Barrier(2, timeout=3)
        columns = ["did", "dhost", "dms", "dproc", "dparentproc", "dimg", "dfile"]
        ids = {"parent": None, "child": None, "peer": None}
        question = {"anchor_ids": ["parent"], "support": "Matches fields", "weaken": "Unrelated"}
        tasks = validate_tasks([
            dict(question, skill="process_causality", question="Is there a parent-child link?"),
            dict(question, skill="background_counterevidence", question="Is there another host?"),
        ], known_ids=ids, resolve=lambda value: value, columns=columns, surfaces={})

        def create(**request):
            context = json.loads(request["messages"][1]["content"])
            both_sent.wait()
            if context["task"]["skill"] == "background_counterevidence":
                raise _TransportTimeout()
            response = _response()
            response.choices = [SimpleNamespace(
                finish_reason="stop",
                message=SimpleNamespace(content=json.dumps({"proposals": [{
                    "candidate_ids": ["child"], "support_ids": ["parent"],
                    "relation": "dparentproc=100", "counterevidence": "", "missing": "",
                }]}), tool_calls=[]),
            )]
            return response

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            client = _client(create, max_retries=0)
            client.scheduler = RequestScheduler(max_inflight=4, per_scenario=2)
            hunter = LangGraphThreatHunter(
                log_store=SimpleNamespace(scenario_name="test", id_to_loc=ids),
                llm_client=client, workdir=root, run_id="test",
            )
            hunter.db_path = root / "logs.db"
            hunter.available_columns = columns
            hunter.investigation_workers = 2
            try:
                with closing(sqlite3.connect(hunter.db_path)) as conn:
                    conn.execute(
                        "CREATE TABLE logs(did TEXT, dhost TEXT, dms INTEGER, dproc TEXT, "
                        "dparentproc TEXT, dimg TEXT, dfile TEXT)"
                    )
                    conn.executemany("INSERT INTO logs VALUES (?, ?, ?, ?, ?, ?, ?)", [
                        ("parent", "host-a", 1000, "100", "1", "common", ""),
                        ("child", "host-a", 1002, "101", "100", "child", ""),
                        ("peer", "host-b", 1002, "200", "1", "common", ""),
                    ])
                    conn.commit()
                with patch("submission_agent.langgraph_agent.compute_chain_gap_hints", return_value=[]):
                    context = hunter.node_context({"investigation_tasks": tasks})
                self.assertIn('"physical_id": "child"', context["messages"][-1]["content"])
                self.assertEqual(hunter.evidence_store.latest_rev_id(), 0)
                trace = (root / "stages.jsonl").read_text(encoding="utf-8")
                self.assertIn("_TransportTimeout", trace)
            finally:
                hunter.evidence_store.close()


if __name__ == "__main__":
    unittest.main()
