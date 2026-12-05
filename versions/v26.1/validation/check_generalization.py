"""Verify normalization, structural graph, native detections and offline score gates."""
import gzip
import json
from collections import Counter
from pathlib import Path
from bench import S, V, cases, inputs, read, write
from metrics import G, tr, parse_gold_labels


def check(phase, scores):
    baseline = read(V/"baseline_offline_scores.json")
    results = {}
    for mode, records in scores.items():
        fixed = 0
        flows = full = 0
        kinds = Counter()
        native_errors = Counter()
        for name, record in records.items():
            root=V/"runs"/phase/mode/name
            schema=read(root/"schema-check.json")
            for bucket, perf in read(root/"routed-performance.json").items():
                assert perf["status"]=="complete",(name,bucket,perf)
                for f in perf["files"]:
                    for rule in (f.get("rule_errors") or {}):
                        native_errors[rule]+=1
            for f in read(root/"zircolite-performance.json")["files"]:
                assert not f["rule_errors"],(name,f["rule_errors"])
            assert not schema["missing_kind"], (name,schema)
            assert "graph" not in record["health"]["degraded_tools"], name
            assert schema["wfp"]==schema["full_wfp"], (name,schema)
            flows+=schema["wfp"];full+=schema["full_wfp"]
            if name.startswith("LSASS_"):
                old=V/"runs/phase0/standard"/name/"rows.jsonl.gz"
                with gzip.open(old) as stream:
                    prior={json.loads(line)[0] for line in stream}
                missing=set(read(Path(inputs[name][1])))-prior
                with gzip.open(root/"rows.jsonl.gz") as stream:
                    restored={did:kind for did,kind in map(json.loads,stream) if did in missing}
                assert restored.keys()==missing and all(restored.values()),name
                index=read(Path(inputs[name][1]))
                for did,kind in restored.items():
                    expected=Path(index[did]["filepath"]).stem
                    assert kind==expected, (name,did,kind,expected)
                fixed+=len(restored);kinds.update(restored.values())
        assert fixed==252 and flows>0
        defender=read(V/"runs"/phase/mode/"sealed-d7bebbe4a9bd"/"scan.json")["hits"]
        hits=set().union(*(set(ids) for k,ids in defender.items() if k.endswith("|Defender threat detection")))
        assert hits
        blind=[v["selected"] for n,v in records.items() if n.startswith("blind-")]
        before=[v["selected"] for n,v in baseline[mode].items() if n.startswith("blind-")]
        results[mode]=dict(lsass_restored=fixed,restored_kinds=kinds,wfp_full=full,
             defender_routed_alerts=len(hits),blind_nonempty=sum(bool(v) for v in blind),
             blind_over_one=sum(v>1 for v in blind),baseline_blind_nonempty=sum(bool(v) for v in before),
             baseline_blind_over_one=sum(v>1 for v in before),blind_maximum=max(blind),routed_rule_errors=dict(native_errors))
        assert max(blind)<3561
        assert sum(bool(v) for v in blind)>sum(bool(v) for v in before), (mode, "nonempty",blind,before)
        assert sum(v>1 for v in blind)>sum(v>1 for v in before), (mode, "multiple records",blind,before)
        assert len(records["muddywater"]["fp"])<=10 and records["muddywater"]["score"]>baseline[mode]["muddywater"]["score"]
    assert all(not scores["standard"][n]["fp"] for n in G if n not in ("muddywater","dragonfly"))
    out=S/"validation"/phase
    write(out/"generalization-gates.json",results)
    if phase == "phase2":
        review_rules(target=out, scores=scores)
    return results


def review_rules(target, scores):
    original=read(target/"rule-cleaning.json")
    inventory={}
    for row in original:
        key=(str(row["id"]),row["title"])
        inventory[key]=dict(row, scenarios=[], raw_positive=0, raw_negative=0, baseline_scenarios=[])
    for pack in ("curated/unified_rules.json","curated/behavioral_unified_rules.json"):
        for r in read(S/"rules"/pack):
            inventory[(str(r["id"]),r["title"])]=dict(source=pack,id=r["id"],title=r["title"],
                decision="native unified",reason="behavioral hypothesis evaluated on the canonical schema",
                scenarios=[],raw_positive=0,raw_negative=0,baseline_scenarios=[])
    for base in ("phase0","phase2"):
        for n in cases:
            gold=parse_gold_labels(read(G[n])).physical_ids if n in G else None
            scan=read(V/"runs"/base/"standard"/n/"scan.json")
            for key,ids in scan["hits"].items():
                ident,title=key.split("|",1)
                row=inventory.setdefault((ident,title),dict(id=ident,title=title,source="routed",
                    decision="native routed signal",reason="channel-specific observation",scenarios=[],
                    raw_positive=0,raw_negative=0,baseline_scenarios=[]))
                if ids:
                    row["baseline_scenarios" if base=="phase0" else "scenarios"].append(n)
                    if base=="phase2" and gold is not None:
                        projected={tr[i] if n=="dragonfly" else i for i in ids}
                        row["raw_positive"]+=len(projected & gold)
                        row["raw_negative"]+=len(projected - gold)
    write(target/"rule-validation.json",list(inventory.values()))
