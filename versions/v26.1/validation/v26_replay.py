"""Score fixed historical physical selections; gold is loaded only after mapping."""
from contextlib import closing
from pathlib import Path
import hashlib, json, sqlite3, sys, tempfile, zipfile
from metrics import S,V,G,read,write,score_submission,parse_gold_labels
sys.path.insert(0,str(S))
from submission_agent.evidence_store import EvidenceStore
from submission_agent.ta_mapper import run_deterministic_ta_mapper
from submission_agent.mid_layer import exact_twins
from submission_agent.expansion_review import review_evidence

def run():
    archive=Path(sys.argv[1]).resolve(strict=True)
    reports={}
    phase4=V/"phase4"
    base=read(V/"phase45_offline_scores.json")["standard"]
    for label,name in [("A1","uat4356"),("A2","2024-05-30-apt28"),("A3","apt29-adfs"),("M12","muddywater"),("M24","muddywater")]:
        if label.startswith("A"):
            with zipfile.ZipFile(archive) as z:old=json.loads(z.read(label+"/predict.json"))
            ids=old["physical_id_set"]
            db=next((phase4/{"A1":"06-uat-zero","A3":"04-adfs-standard"}.get(label,"unused")).rglob("unified.db"),V/"runs/v26s1/standard"/name/"unified.db")
        else:
            root=phase4/"01-muddywater"
            old=read(root/"answers"/name/"predict.json")
            ids=old["physical_id_set"]
            db=next(root.rglob("unified.db"))
            if label=="M24":
                candidates=set()
                with closing(sqlite3.connect(next(root.rglob("evidence.db")).as_uri()+"?immutable=1",uri=True)) as con:
                    refs=dict(con.execute("select ev_id,did from evidence_items"))
                    for actor,ops in con.execute("select actor,patch_ops_json from prediction_revisions order by rev_id"):
                        if actor not in ("stage0_baseline","hunter"):break
                        for op in json.loads(ops):
                            batch={refs.get(r,r) for r in op.get("ev_ids",[])}
                            if op["op"]=="confirm_ev":candidates.update(batch)
                            if op["op"]=="retract_ev":candidates.difference_update(batch)
                candidates.update(exact_twins(db,sorted(candidates)))
                review=review_evidence(db,sorted(candidates),read(next(root.rglob("expansion-review.json")))["effective_anchors"])
                ids=sorted(candidates-review["excluded_ids"].keys())
        with tempfile.TemporaryDirectory(dir=V/"v26") as tmp:
            store=EvidenceStore(Path(tmp)/"evidence.db",scenario_id=name,run_id="replay")
            try:
                initial={t:[i for i in vals if i in ids] for t,vals in base[name]["ta"].items()} if label.startswith("A") else {}
                initial={k:v for k,v in initial.items() if v}
                store.apply_patch_ops(actor="stage0_baseline",op_id="init",ops=[dict(op="confirm_ev",ev_ids=ids)]+[dict(op="set_ta",ta=k,ev_ids=v) for k,v in initial.items()])
                store.lock_physical_set()
                initial={k:v["top_ev_ids"] for k,v in store.get_ta_claims().items()}
                det=run_deterministic_ta_mapper(db,store,None,initial)
                for ta,values in old["ta_physical_ids"].items():
                    if label.startswith("A") and ta not in store.get_ta_claims():
                        store.apply_patch_ops(actor="tactic_mapper",op_id="hist-"+ta,ops=[dict(op="set_ta",ta=ta,ev_ids=values)])
                mapped={k:[store.resolve_ref_to_did(ref) for ref in claim["top_ev_ids"]] for k,claim in store.get_ta_claims().items()}
            finally:store.close()
        gold=read(G[name])
        expected=parse_gold_labels(gold).physical_ids
        if label.startswith("M"):
            assert set(mapped) >= {"TA0002","TA0006"}
            assert "TA0004" not in mapped and "TA0008" not in mapped and "TA0008" in det["candidate_tas"]
        elif label in {"A2","A3"}:
            assert "TA0003" not in mapped
        reports[label]=dict(physical_tp=len(set(ids)&expected),physical_fp=len(set(ids)-expected),physical_sha256=hashlib.sha256(json.dumps(ids).encode()).hexdigest(),count=len(ids),prior=score_submission(gold,old)["score"],score=score_submission(gold,dict(physical_id_set=ids,ta_physical_ids=mapped))["score"],tactics=sorted(mapped),candidates=sorted(det["candidate_tas"]))
    assert reports["A1"]["score"]==100 and reports["A3"]["score"]==100
    assert reports["M12"]["count"]==12 and reports["M24"]["count"]==24
    assert reports["M12"]["physical_fp"]==reports["M24"]["physical_fp"]==0
    write(V/"v26"/"historical-replay.json",reports)
    print(reports)
if __name__=="__main__":run()
