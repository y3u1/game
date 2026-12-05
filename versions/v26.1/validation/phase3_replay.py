"""Materialize the historical fixed-candidate comparison after the native scan."""
from pathlib import Path
import hashlib
import sys
from bench import S, V, read, write

sys.path.insert(0,str(S))
from submission_agent.expansion_review import review_evidence, STRONG_NATIVE_IDS


def main():
    target = S / "validation/phase3"
    receipts = {}
    for case, fixture in read(target / "replay-inputs.json").items():
        root = V / "runs/phase3/standard" / case
        scan = root / "scan.json"
        native = {did for key, ids in read(scan)["hits"].items()
                  if key.split("|",1)[0] in STRONG_NATIVE_IDS for did in ids}
        review = review_evidence(root / "unified.db", fixture["candidates"], fixture["tier1_ids"], native)
        kept = sorted(set(fixture["candidates"]) - review["excluded_ids"].keys())
        assert kept == fixture["expected_kept"]
        assert sorted(review["excluded_ids"]) == fixture["expected_retracted"]
        receipts[case] = dict(candidates=len(fixture["candidates"]), kept=kept, review=review,
                              native_scan_sha256=hashlib.sha256(scan.read_bytes()).hexdigest(),
                              historical_database_sha256=fixture["evidence_sha256"])
    write(target / "precision-replay.json", receipts)


if __name__ == "__main__":
    main()
