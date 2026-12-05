"""Verify both offline evaluation modes and seal source, test and data provenance."""
import ast
import hashlib
import subprocess
import sys

from bench import S, V, cases, image, read, source_digest, write
from metrics import G, metric


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def functions(source):
    return {n.name: ast.get_source_segment(source, n) for n in ast.walk(ast.parse(source))
            if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")}


def compare_tests(phase):
    def original(path):
        return subprocess.check_output(["git", "-C", str(S), "show", "7f8dbf9:" + path]).decode()
    path = "tests/test_audit_fixes.py"
    assert original(path).splitlines() == (S / path).read_text("utf8").splitlines()
    path = "tests/test_langgraph_framework.py"
    before = functions(original(path))
    after = functions((S / path).read_text("utf8"))
    assert before.keys() == after.keys()
    for name in before:
        stem = name.split("_")[1]
        if stem in {"1","2","4","5","8","11","13"} or (phase == "phase1" and stem == "wide24"):
            assert before[name].splitlines() == after[name].splitlines(), name


def main(phase):
    compare_tests(phase)
    unit = V / (phase + "-unit.log") if phase != "phase45" else V/"phase45/contracts-unit.log"
    v26 = phase in ("v26s1", "v26s2")
    if v26:
        unit = V / "v26" / phase / "contracts-unit.log"
    assert unit.read_text("utf8").strip().endswith("OK")
    stamp = source_digest()
    sealed = {}
    scores = {}
    for mode in ("standard","zero_a"):
        scores[mode] = {}
        for name in cases:
            root = V / "runs" / phase / mode / name
            result = read(root / "complete.json")
            assert result["source_digest"] == stamp and result["ok"], (mode, name, result)
            assert read(root / "projection.json")["identical"]
            perf = read(root / "zircolite-performance.json")
            assert perf["status"] == "complete" and all(f["status"] == "complete" for f in perf["files"])
            if v26:
                assert not any(f["rule_errors"] for f in perf["files"]), (mode, name)
                runtime = read(root / "runtime.json")
                for rule_file, digest in runtime["rule_sha256"].items():
                    assert sha(S / "rules" / rule_file) == digest, (mode, name, rule_file)
                for bucket, routed in read(root / "routed-performance.json").items():
                    assert routed["status"] == "complete", (mode, name, bucket)
                    assert all(f["status"]=="complete" and not f["rule_errors"] for f in routed["files"]), (mode,name,bucket)
            scores[mode][name] = metric(phase, mode, name)
            sealed[mode + "/" + name] = {
                "answer_sha256": sha(root / "answers" / name / "predict.json"),
                "scan_sha256": sha(root / "scan.json"), "performance_sha256": sha(root / "zircolite-performance.json"),
                "projection": read(root / "projection.json"),
            }
    target = S / "validation" / phase
    if v26:
        target = V / "v26" / phase
    target.mkdir(parents=True, exist_ok=True)
    write(V / (phase + "_offline_scores.json"), scores)
    write(target / "scores.json", scores)
    if phase in ("phase2","phase3","phase45"):
        from check_generalization import check
        print(check(phase, scores))
    extra = {}
    if v26:
        import re
        pytest_log = target / "contracts-pytest.log"
        assert re.search(r"(?m)^\d+ passed[^\n]* in [\d.]+s\s*$",pytest_log.read_text("utf8"))
        baseline = read(V / "phase45_offline_scores.json")
        for mode, results in scores.items():
            for case in G:
                added = set(results[case]["fp"]) - set(baseline[mode][case]["fp"])
                assert not added, (mode, case, sorted(added))
        for case in ("uat4356", "2024-05-30-apt28", "apt29-adfs"):
            assert scores["standard"][case]["score"] == 100, (case, scores["standard"][case]["score"])
        extra.update(pytest_log_sha256=sha(pytest_log))
    if phase == "phase45":
        import re
        from phase45_replay import main as replay
        replay()
        pytest_log = V/"phase45/contracts-pytest.log"
        assert re.search(r"(?m)^\d+ passed[^\n]* in [\d.]+s\s*$",pytest_log.read_text("utf8"))
        extra.update(pytest_log_sha256=sha(pytest_log), replay_sha256=sha(target/"replay.json"))
    if phase == "phase3":
        import re
        from phase3_replay import main as replay
        replay()
        pytest_log = V / "phase3-pytest.log"
        assert re.search(r"(?m)^\d+ passed[^\n]* in [\d.]+s\s*$", pytest_log.read_text("utf8"))
        extra.update(pytest_log_sha256=sha(pytest_log), replay_sha256=sha(target / "precision-replay.json"),
                     precision_tests_sha256=sha(S / "tests/test_phase3_precision_guard.py"),
                     replay_input_sha256=sha(target / "replay-inputs.json"))
    write(target / "acceptance.json", dict(**extra, source_sha256=stamp, unit_log_sha256=sha(unit),
          runtime_image=image, engine="Zircolite 4.10.1", llm_calls=0, cases_per_mode=len(cases), cases=sealed))


if __name__ == "__main__":
    main(sys.argv[1])
