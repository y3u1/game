"""Replay committed online selections and the pre-review candidate sets offline."""
import json
import sqlite3
from contextlib import closing
from bench import S,V,read,write
from metrics import G,tr,parse_gold_labels
import sys
sys.path.insert(0,str(S))
from submission_agent.expansion_review import review_evidence, STRONG_NATIVE_IDS
from submission_agent.mid_layer import exact_twins

def main():
    out={}
    for name,scenario in [("03-dragonfly","dragonfly"),("01-muddywater","muddywater"),("04-adfs-standard","apt29-adfs")]:
        root=V/"phase4"/name
        path=next(root.rglob("unified.db"))
        old=read(next(root.rglob("expansion-review.json")))
        scan=read(V/"runs/phase3/standard"/scenario/"scan.json")["hits"]
        native={i for k,v in scan.items() if k.split("|")[0] in STRONG_NATIVE_IDS for i in v}
        gold=parse_gold_labels(read(G[scenario])).physical_ids
        def truth(i):return (tr[i] if scenario=="dragonfly" else i) in gold
        with closing(sqlite3.connect(next(root.rglob("evidence.db")).as_uri()+"?immutable=1",uri=True)) as db:
            refs=dict(db.execute("select ev_id,did from evidence_items"))
            candidates=set()
            for actor,ops in db.execute("select actor,patch_ops_json from prediction_revisions order by rev_id"):
                if actor not in ("stage0_baseline","hunter"): break
                for op in json.loads(ops):
                    ids={refs.get(i,i) for i in op.get("ev_ids",[])}
                    if op["op"]=="confirm_ev": candidates.update(ids)
                    elif op["op"]=="retract_ev": candidates.difference_update(ids)
        twins=exact_twins(path,sorted(candidates))
        final=read(root/"answers"/scenario/"predict.json")["physical_id_set"]
        case={}
        for mode,ids in [("fixed_final",set(final)),("before_review_with_twins",candidates|twins.keys())]:
            result=review_evidence(path,sorted(ids),old["effective_anchors"],native)
            kept=ids-result["excluded_ids"].keys()
            case[mode]=dict(input=len(ids),tp=sum(map(truth,kept)),fp=sum(not truth(i) for i in kept),
                            removed_tp=sorted(i for i in result["excluded_ids"] if truth(i)),excluded=result["excluded_ids"])
        stops=[i for i,(_,reason) in twins.items() if reason=="process_stop"]
        case["lifecycle"]=dict(ids=stops,tp=sum(map(truth,stops)),fp=sum(not truth(i) for i in stops))
        assert case["fixed_final"]["tp"]==sum(map(truth,final))
        assert not case["fixed_final"]["removed_tp"] and case["fixed_final"]["fp"]==0
        out[name]=case
    target=S/"validation/phase45"
    target.mkdir(exist_ok=True)
    write(target/"replay.json",out)
    for n,r in out.items():print(n,[(k,v["tp"],v["fp"],len(v.get("removed_tp",[]))) for k,v in r.items()])
if __name__=="__main__":main()
