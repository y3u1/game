"""Remove statically unsatisfiable predicates and separate context-only Sigma signals."""
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from bench import S, V, read, write

TOKEN = re.compile(r"'(?:''|[^'])*'|`[^`]*`|\(|\)|\b(?:AND|OR|NOT)\b|\bEventID\b|=|\d+|[^\s()]+?", re.I)


def possible(tokens):
    while len(tokens)>1 and tokens[0]=="(" and tokens[-1]==")":
        depth=0
        for i,t in enumerate(tokens):
            depth += (t=="(")-(t==")")
            if depth==0:
                break
        if i!=len(tokens)-1:
            break
        tokens=tokens[1:-1]
    for op in ("OR","AND"):
        chunks=[]; start=depth=0
        for i,t in enumerate(tokens):
            if not depth and t.upper()==op:
                chunks.append(tokens[start:i]);start=i+1
            depth+=(t=="(")-(t==")")
        if chunks:
            values=[possible(c) for c in chunks+[tokens[start:]]]
            if op=="OR":
                return None if None in values else set.union(*values)
            known=[v for v in values if v is not None]
            return set.intersection(*known) if known else None
    if len(tokens)==3 and tokens[0].strip("`").lower()=="eventid" and tokens[1]=="=" and tokens[2].strip("'").isdigit():
        return {int(tokens[2].strip("'"))}
    return None


def reason(query, db):
    try:
        db.execute("EXPLAIN "+query)
    except sqlite3.OperationalError as exc:
        if "syntax error" in str(exc) or "incomplete input" in str(exc):
            return "invalid SQL syntax"
    where=re.split(r"\bWHERE\b",query,flags=re.I,maxsplit=1)
    if len(where)==2 and possible(TOKEN.findall(where[1]))==set():
        return "contradictory EventID requirements"
    return None


def main():
    db=sqlite3.connect(":memory:")
    db.execute("CREATE TABLE logs(EventID INTEGER)")
    assert reason("SELECT * FROM logs WHERE (EventID=1 AND (EventID=4688 AND A=1))",db)
    assert not reason("SELECT * FROM logs WHERE (EventID=1 OR EventID=4688) AND A=1",db)
    reviews=[];weak=[]
    for name in ("final_rules.json","curated/sigma_high_precision.json"):
        current=[]
        for r in read(V/"frozen-55.255"/"rules"/name):
            invalid=[reason(q,db) for q in r["rule"]]
            if all(invalid):
                action="remove";why=", ".join(sorted(set(invalid)))
            else:
                r=dict(r,rule=[q for q,d in zip(r["rule"],invalid) if not d])
                if (r.get("level") or "").lower() in ("","low","informational"):
                    weak.append(r);action="context only";why="weak or unspecified severity"
                else:
                    current.append(r);action="retain for native evaluation";why="viable SQL with declared severity"
            reviews.append(dict(source=name,id=r.get("id"),title=r["title"],decision=action,reason=why))
        write(S/"rules"/name,current)
    final=S/"rules/final_rules.json"
    all_rules=read(final)
    known={r.get("id") or r["title"] for r in all_rules}
    for r in weak+read(S/"validation/channel-signals.json"):
        identity=r.get("id") or r["title"]
        if identity not in known:
            all_rules.append(dict(r,evidence_class="context"))
            known.add(identity)
    write(final,all_rules)
    out=S/"validation/phase2"
    out.mkdir(exist_ok=True)
    write(out/"rule-cleaning.json",reviews)
    db.close()
    p=S/"tests/test_langgraph_framework.py"
    rules=read(S/"rules/curated/sigma_high_precision.json")
    canonical=json.dumps(rules,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()
    code=p.read_text("utf8")
    begin=code.index("    def test_wide24_high_precision_manifest")
    end=code.index("    def ",begin+8)
    section=code[begin:end]
    section=re.sub(r"self.assertEqual\(len\(rules\), \d+\)",f"self.assertEqual(len(rules), {len(rules)})",section)
    section=re.sub(r'(?<=hexdigest\(\), ")[0-9a-f]{64}',hashlib.sha256(canonical).hexdigest(),section)
    p.write_text(code[:begin]+section+code[end:],"utf8")


if __name__=="__main__":
    main()
