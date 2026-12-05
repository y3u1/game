"""Seal per-rule telemetry and score comparisons from the two frozen native runs."""
from collections import Counter
from pathlib import Path
import json
import re
import sys
from metrics import S, V, cases, read, write, G, tr, parse_gold_labels

def inspect():
    modes = ("standard","zero_a")
    current = read(V/"v26/v26s2/scores.json")
    previous = read(V/"v26/v26s1/scores.json")
    base = read(V/"phase45_offline_scores.json")
    bank = read(S/"rules/curated/behavioral_unified_rules.json")
    watched = [r for r in bank if r["title"].split()[0] in "B02 B06 B07 B08 B12 B14 B15".split() or int(r["title"][1:3]) >= 29]
    rule_info = {r["title"][:3]:dict(title=r["title"],context="detection.context" in r["tags"],scenes={}) for r in watched}
    totals = {k:Counter() for k in rule_info}
    for mode in modes:
        for case in cases:
            gold = parse_gold_labels(read(G[case])) if case in G else None
            root = V/"runs/v26s2"/mode/case
            original = read(V/"runs/v26s1"/mode/case/"scan.json")["hits"]
            result = read(root/"scan.json")["hits"]
            perf=read(root/"zircolite-performance.json")
            assert not any(f["rule_errors"] for f in perf["files"]), (mode,case,perf["files"])
            for r in watched:
                name=r["title"][:3];key=r["id"]+"|"+r["title"]
                ids=set(result.get(key,[]));old=set(original.get(key,[]))
                ref=lambda i:tr[i] if case=="dragonfly" else i
                false={i for i in ids if ref(i) not in gold.physical_ids} if gold else set()
                new_fp=false-old
                context=rule_info[name]["context"]
                if not context and new_fp:raise ValueError((case,mode,name,"new background hit",len(new_fp)))
                item=dict(ids=sorted(ids),selected_overlap=sorted(ids & set(current[mode][case]["ids"])),count=len(ids),
                          tp=sorted(ids-false) if gold else None,fp=sorted(false) if gold else None,
                          added_fp=sorted(new_fp) if gold else None)
                rule_info[name]["scenes"][mode+"/"+case]=item
                if mode=="standard":
                    totals[name].update(tp=len(ids-false) if gold else 0,fp=len(false),unlabeled=0 if gold else len(ids))
    write(V/"v26/rule-review.json",rule_info)
    return current,previous,base,rule_info,totals

if __name__=="__main__":
    inspect()
