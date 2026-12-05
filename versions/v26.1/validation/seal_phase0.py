"""Verify native baseline receipts and archive the diagnostic artifacts in Git."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import shutil

from metrics import G, S, V, cases, image, inputs, metric, read, write


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def group_records(records):
    by = defaultdict(lambda: defaultdict(list))
    for record in records:
        fields = record["fields"]
        for dimension in ("steps", "ta"):
            for value in record[dimension]:
                by[dimension][value].append(record["id"])
        for dimension in ("dsource", "dkind", "deid", "dproc", "dlogon", "duid"):
            if fields.get(dimension):
                by[dimension][str(fields[dimension])].append(record["id"])
        flow = [fields.get(k) for k in ("dsrcip", "dsport", "ddstip", "ddport", "dprotocol")]
        if all(v is not None for v in flow):
            by["five_tuple"]["|".join(map(str, flow))].append(record["id"])
    return by


def main():
    unit = (V / "phase0-unit.log").read_text(encoding="utf8")
    assert "Ran 27 tests" in unit and unit.strip().endswith("OK")
    muddy = read(V / "muddywater_gap_audit.json")
    assert len(muddy["gold"]) == 40 and len(muddy["unalerted"]) == 33
    assert (len(muddy["online_tp"]), len(muddy["online_fp"])) == (19, 10)
    missed = set(muddy["unalerted"])
    muddy["grouped_all_gold"] = group_records(muddy["gold"])
    muddy["grouped_unalerted"] = group_records(r for r in muddy["gold"] if r["id"] in missed)
    write(V / "muddywater_gap_audit.json", muddy)
    audit = read(V / "blind_and_lsass_schema_audit.json")
    assert set(audit["cases"]) == set(cases) - set(G)
    assert sum(audit["missing_by_format"].values()) == 252
    assert all(len(samples) == 3 for samples in audit["examples"].values())
    details, scores = {}, {}
    assert len(cases) == len(set(cases)) == 41
    for mode in ("standard", "zero_a"):
        scores[mode] = {}
        for name in cases:
            directory = V / "runs" / "phase0" / mode / name
            scan = read(directory / "scan.json")
            perf = read(directory / "zircolite-performance.json")
            assert scan["engine"] == "4.10.1"
            if mode == "zero_a":
                blocked = {"B27","B28"} | {f"A{i:02d}" for i in range(1,21)}
                assert not any(t.split("|",1)[-1].split()[0] in blocked for t in scan["hits"])
            assert perf["status"] == "complete" and perf["files"]
            assert all(f["status"] == "complete" and not f["rule_errors"] for f in perf["files"])
            record = metric("phase0", mode, name)
            scores[mode][name] = record
            details[mode + "/" + name] = {
                "index_sha256": digest(Path(inputs[name][1])),
                "scan_sha256": digest(directory / "scan.json"),
                "performance_sha256": digest(directory / "zircolite-performance.json"),
                "prediction_sha256": digest(directory / "answers" / name / "predict.json"),
                "degraded_tools": record["health"]["degraded_tools"],
            }
    write(V / "baseline_offline_scores.json", scores)
    standard = scores["standard"]
    assert all(standard[n]["score"] == 100 and not standard[n]["fp"] for n in set(G) - {"muddywater"})
    assert (len(standard["muddywater"]["tp"]), len(standard["muddywater"]["fp"])) == (7, 59)
    destination = S / "validation" / "phase0"
    destination.mkdir(exist_ok=True)
    reports = ["blind_and_lsass_schema_audit.json", "muddywater_gap_audit.json", "baseline_offline_scores.json"]
    for name in reports:
        shutil.copyfile(V / name, destination / name)
    write(destination / "acceptance.json", {
        "baseline_commit": "7f8dbf9", "image": image, "zircolite": "4.10.1",
        "modes": list(scores), "cases_per_mode": len(cases), "calls": 0, "unit_tests": 27,
        "sealed_scope": "All nine previously sealed EVTX including Defender; five scored scenarios use physical ID gold.",
        "zero_a_method": "Native behavioral bank excluding B27/B28, no A01-A20 or Dragonfly mapping/retrieval chain; routed Sigma stays enabled.",
        "audit_hashes": {name: digest(destination / name) for name in reports},
        "receipts": details,
    })


if __name__ == "__main__":
    main()
