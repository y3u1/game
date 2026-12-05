"""Verify final-digest replay receipts and score predictions outside the runner."""
from collections import Counter
import hashlib
import re
from bench import S,V,cases,image,read,source_digest,write
from metrics import G,metric,parse_gold_labels,tr

def seal():
    target=V/"v261"; base=read(V/"v26/v26s2/scores.json")
    unit=(target/"contracts-unit.log").read_text("utf8")
    assert unit.strip().endswith("OK") and "test_no_raw_artifacts_or_playbook_routes" in unit
    assert re.search(r"(?m)^\d+ passed.* in [\d.]+s",(target/"contracts-pytest.log").read_text("utf8"))
    budget=read(target/"budget-21.json")
    assert 15<=budget[0]["simulated_rmb"]<=19.1
    assert all(x["simulated_rmb"]<=19.6 and not x["denied"].get("tactic_mapper") and not x["reduced"].get("tactic_mapper") for x in budget)
    stamp=source_digest();receipts={};scores={};delta={}
    for mode in ("standard","zero_a"):
        scores[mode]={}
        for case in cases:
            key=mode+"/"+case
            root=V/"runs/v261"/mode/case
            completion=read(root/"complete.json")
            assert completion["ok"] and completion["source_digest"]==stamp,key
            assert read(root/"projection.json")["identical"],key
            runtime=read(root/"runtime.json")
            assert runtime["zircolite"]=="4.10.1"
            for f,h in runtime["rule_sha256"].items():
                assert hashlib.sha256((S/"rules"/f).read_bytes()).hexdigest()==h,(key,f)
            perf=read(root/"zircolite-performance.json")
            for item in [perf,*read(root/"routed-performance.json").values()]:
                assert item["status"]=="complete" and all(f["status"]=="complete" and not f["rule_errors"] for f in item["files"]),key
            cur=metric("v261",mode,case);scores[mode][case]=cur
            found=read(root/"scan.json")["hits"]
            hits={code:sorted({v for k,ids in found.items() if "|"+code+" " in k for v in ids}) for code in ("B32","B33","B35","B37","B38")}
            raw_fp=None
            if case in G:
                gold=parse_gold_labels(read(G[case]))
                raw_fp=[i for i in hits["B37"] if (tr[i] if case=="dragonfly" else i) not in gold.physical_ids]
                assert not raw_fp,(key,raw_fp)
                assert not set(cur["fp"])-set(base[mode][case]["fp"]),key
                if mode=="standard" and case not in ("dragonfly","muddywater"):
                    assert cur["score"]==100 and not cur["fp"],key
                delta[key]=dict(before=base[mode][case]["score"],after=cur["score"],tp=len(cur["tp"]),fp=len(cur["fp"]),
                                steps=sum(bool(v) for v in cur["steps"].values()),total_steps=len(cur["steps"]),
                                extra_tactics=sorted(set(cur["ta"])-set(gold.ta_physical_ids)),missing_tactics=sorted(set(gold.ta_physical_ids)-set(cur["ta"])))
            receipts[key]=dict(hits=hits,b37_raw_fp=raw_fp,answer_sha256=hashlib.sha256((root/"answers"/case/"predict.json").read_bytes()).hexdigest(),source_sha256=stamp)
    assert len(receipts)==82
    write(target/"scores.json",scores)
    write(target/"acceptance.json",dict(base="335f824",engine="4.10.1",image=image,source_sha256=stamp,cases=receipts,gold_delta=delta))
    print("Sealed",len(receipts),"offline receipts",stamp)
if __name__=="__main__":
    seal()
