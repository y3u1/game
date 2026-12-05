"""Sensitivity analysis using the production client and ledger with a local usage stub."""
from collections import Counter, defaultdict
from contextlib import closing, redirect_stderr
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch
import json
import sqlite3
import sys
from bench import S,V,write
sys.path.insert(0,str(S))
from submission_agent.budget_ledger import BudgetLedger
from submission_agent.llm_client import CompetitionLLMClient, BudgetExceededError

def simulate(multiplier,workers):
    usage=defaultdict(list)
    for f in sorted((V/"phase4").rglob("budget_ledger.db")):
        with closing(sqlite3.connect(f.as_uri()+"?mode=ro",uri=True)) as db:
            for role,p,c,o in db.execute("SELECT role,prompt_tokens,cached_tokens,completion_tokens FROM settlements WHERE status='ok'"):
                usage[role].append((p,c,o))
    shapes={k:tuple(int(median(v)) for v in zip(*rows)) for k,rows in usage.items()}
    shapes["hunter_flagship"]=shapes["hunter"]
    out=V/"v261"
    with TemporaryDirectory(dir=out) as tmp, closing(BudgetLedger(Path(tmp)/"ledger.db",run_id="simulation",hard_limit_rmb=19.6,total_scenarios=21)) as ledger:
        client=CompetitionLLMClient(available_models=["deepseek-v4.1-flash","glm-5.3","glm-5.3-flash","hy4-flash","hy4"],api_key="offline",base_url="mock://local",budget_ledger=ledger)
        counts=Counter();denied=Counter();reduced=Counter()
        with patch.object(client,"_get_client") as sdk, (out/f"simulation-{multiplier}-{workers}.log").open("w",encoding="utf8") as log, redirect_stderr(log):
            def scenario(i):
                scene=str(i)
                for role,turns,cap in [("hunter",19,16384),("hunter_flagship",7,12288),("retract_auditor",4,8192),("tactic_mapper",5,8192)]:
                    if role=="hunter_flagship" and ledger.scenario_remaining_rmb(scene,protect_tail=True)<0.25:continue
                    if role=="tactic_mapper":ledger.begin_mapper(scene)
                    p,c,o=shapes[role]
                    for t in range(turns):
                        def respond(**kwargs):
                            if kwargs["max_tokens"]!=cap or kwargs["model"]!=client.resolve_for_role(role)[0]:reduced[role]+=1
                            return SimpleNamespace(usage=SimpleNamespace(prompt_tokens=p,prompt_tokens_details={"cached_tokens":min(p,c)},completion_tokens=min(cap,int(o*multiplier),kwargs["max_tokens"])),choices=[])
                        sdk.return_value.chat.completions.create.side_effect=respond
                        messages=[{"role":"user","content":"x"*int(2.6*p-50)}]
                        force_final=role=="tactic_mapper" and client.mapper_needs_finalize(scene,messages,[])
                        try:
                            client.chat_completion(messages=messages,role=role,max_tokens=cap,scenario_id=scene,finalize=force_final or (role!="retract_auditor" and t==turns-1))
                        except BudgetExceededError:
                            denied[role]+=1
                            if role in ("retract_auditor","tactic_mapper"):break
                        else:counts[role]+=1
                        yield
                        if force_final:break
                ledger.finish_scenario(scene)
            active=[scenario(i) for i in range(workers)]
            pending=iter(range(workers,21))
            while active:
                for job in active.copy():
                    if next(job,False) is False:
                        active.remove(job)
                        new=next(pending,None)
                        if new is not None:active.append(scenario(new))
        return dict(workers=workers,output_multiplier=multiplier,token_medians=shapes,successful=dict(counts),denied=dict(denied),reduced=dict(reduced),simulated_rmb=ledger.summary()["total_cost_rmb"])
if __name__=="__main__":
    results=[simulate(scale,workers) for workers in (1,3) for scale in (1,2,4,8,16,32)]
    write(V/"v261/budget-21.json",results)
    for row in results: print(row["workers"],row["output_multiplier"],row["simulated_rmb"],row["denied"],row["reduced"])
