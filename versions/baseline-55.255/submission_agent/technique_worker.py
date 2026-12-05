"""Classify evidence and retrieve bounded context from immutable offline telemetry."""
import sqlite3
from pathlib import Path
from collections import defaultdict
from contextlib import closing
from urllib.parse import urlsplit
import re

def interpret(pred, links, db_path, mode="full"):
    ids=list(pred["physical_id_set"])
    refs={t:list(v) for t,v in pred["ta_physical_ids"].items()}
    assertions=defaultdict(list)
    reverse=defaultdict(set)
    def link(rule,tech,did,parent,role):
        entry=dict(rule=rule,technique=tech,anchor=parent,role=role)
        if entry not in assertions[did]:assertions[did].append(entry)
        reverse[tech].add(did)
    for x in links:link(x["rule"],x["technique"],x["did"],x["did"],"mapped")
    anchors=[x["did"] for x in links if x["rule"]=="browser-child-with-startup"]
    added=set()
    def record(rule,tech,row,anchor):
        link(rule,tech,row["did"],anchor,"corroborating context")
        added.add(row["did"])
    if ids and db_path:
        with closing(sqlite3.connect(Path(db_path).resolve().as_uri()+"?mode=ro",uri=True)) as conn:
            conn.row_factory=sqlite3.Row
            for offset in range(0,len(ids),250):
                batch=ids[offset:offset+250]
                for row in conn.execute("select * from logs where did in ("+",".join("?" for _ in batch)+")",batch):
                    v=dict(row);did=v["did"];kind=v.get("dkind");img=v.get("dimg") or "";file=v.get("dfile") or ""
                    from ntpath import dirname, basename
                    executable = basename(img)
                    if kind=="load" and file.endswith(".dll") and (any(folder in file for folder in ("\\downloads\\","\\appdata\\","\\users\\public\\")) or dirname(img) and dirname(file)==dirname(img) and "\\system32\\" not in file):
                        link("nonstandard-library-load","T1574.002",did,did,"candidate; module provenance and search order not established")
                    if kind in ("start","exec") and (img.endswith(("/sh","/bash","/dash")) or (v.get("dcmd") or "").startswith(("/bin/sh ","/bin/bash "))):
                        link("unix-shell-execution","T1059.004",did,did,"observed interpreter")
                    if kind=="start" and executable in ("cmd.exe","powershell.exe","pwsh.exe"):
                        link("windows-interpreter","T1059.003" if executable=="cmd.exe" else "T1059.001",did,did,"observed interpreter")
    if anchors and db_path and mode in ("full","retrieval"):
        with closing(sqlite3.connect(Path(db_path).resolve().as_uri()+"?mode=ro",uri=True)) as db:
            db.row_factory=sqlite3.Row
            cols={r[1] for r in db.execute("pragma table_info(logs)")}
            # Data sources expose different schemas. SQL NULL makes a missing
            # optional join key produce no corroboration in that branch.
            optional = {"did","dsource","dhost","dms","dimg","dpid","dkind","dquery",
                        "duri","dsensor","dmethod","dsrcip","ddstip","dsport","ddport",
                        "dlogon","dlogontype","duser"}
            missing = sorted(optional - cols)
            if missing:
                projected = ", ".join('NULL AS "' + field + '"' for field in missing)
                db.execute("CREATE TEMP VIEW logs AS SELECT *, " + projected + " FROM main.logs")
            def search(where,args):
                return [dict(r) for r in db.execute("select * from logs where "+where,args)]
            for aid in anchors:
                found=search("did=?",(aid,))
                if not found:continue
                child=found[0];h=child.get("dhost");ts=child.get("dms");pi=child.get("dpid");pp=child.get("dppid")
                if not all((h,ts,pi,pp)):continue
                def proc(img,pid,lo,hi):
                    if not img or not pid:return []
                    return search("dhost=? and dimg=? and dpid=? and dms between ? and ? order by dms,did",(h,img,pid,lo,hi))
                parents=proc(child.get("dparent"),pp,ts-120000,ts+1000)
                starts=[p for p in parents if p.get("dkind")=="start"]
                urls={u for p in starts for u in re.findall(r'https?://[^\s"<>]+',p.get("dcmd") or "")}
                if len(urls)!=1:continue
                try:url=urlsplit(next(iter(urls)));domain=url.hostname
                except ValueError:continue
                if not domain:continue
                hostrows=proc(child["dparent"],pp,min(r["dms"] for r in starts)-1000,ts+120000)
                if not any(r.get("dkind")=="write" and r.get("dfile")==child["dimg"] for r in hostrows):continue
                flows=[]
                for r in hostrows:
                    kind=r.get("dkind")
                    if kind in ("start","load","stop") or kind=="write" and r.get("dfile")==child["dimg"]:
                        record("browser-process-lineage","T1189",r,aid)
                    if kind=="connect":
                        matches=search("dsource='zeek_http' and dquery=? and duri=? and dsrcip=? and ddstip=? and dsport=? and ddport=? and abs(dms-?)<=5000",(domain,url.path+("?"+url.query if url.query else ""),r.get("dsrcip"),r.get("ddstip"),r.get("dsport"),r.get("ddport"),r["dms"]))
                        if matches:
                            flows.extend(matches);record("browser-http-transfer","T1189",r,aid)
                for r in proc(child["dimg"],pi,ts-1000,ts+4*3600000):
                    if r.get("dkind")=="start" and r["dms"]>ts+2000:break
                    if r.get("dkind")=="stop" or r.get("dkind")=="load" and abs(r["dms"]-ts)<=5000:
                        record("delivered-process-lifetime","T1189",r,aid)
                for p in starts:
                    if not p.get("dlogon") or p["dlogon"] in ("0","0x0","-") or not p.get("duser"):continue
                    for r in search("dhost=? and dlogon=? and duser=? and dkind='login' and dlogontype='2' and dms between ? and ?",(h,p["dlogon"],p["duser"],ts-8*3600000,ts)):
                        record("interactive-session-context","T1189",r,aid)
                for http in list(flows):
                    record("browser-http-transfer","T1189",http,aid)
                    for dns in search("dquery=? and dkind='dns' and dms between ? and ? and (dhost=? or dsrcip=?)",(domain,http["dms"]-30000,http["dms"]+1000,h,http.get("dsrcip"))):
                        record("delivery-domain-resolution","T1189",dns,aid)
                        if dns.get("dsensor")==http.get("dsensor"):flows.append(dns)
                for x in links:
                    if x["rule"] not in ("repeated-http-post-from-tracked-process","staged-data-transfer-on-existing-channel"):continue
                    for r in search("did=?",(x["did"],)):
                        if r.get("dkind") in ("http","conn"):flows.append(r)
                for verified in list(flows):
                    if verified.get("dmethod") not in ("post","put"):continue
                    earlier=search("dsource='zeek_http' and dsensor=? and dsrcip=? and ddstip=? and ddport=? and dmethod=? and dquery=? and duri=? and dms between ? and ?",(verified.get("dsensor"),verified.get("dsrcip"),verified.get("ddstip"),verified.get("ddport"),verified["dmethod"],verified.get("dquery"),verified.get("duri"),max(ts,verified["dms"]-3600000),verified["dms"]))
                    for event in earlier:
                        if search("dhost=? and dimg=? and dpid=? and dkind='connect' and dsrcip=? and dsport=? and ddstip=? and ddport=? and abs(dms-?)<=3000",(h,child["dimg"],pi,event.get("dsrcip"),event.get("dsport"),event.get("ddstip"),event.get("ddport"),event["dms"])):
                            flows.append(event)
                for r in flows:
                    vals=[r.get(k) for k in ("dsrcip","dsport","ddstip","ddport")]
                    if not all(vals):continue
                    tech="T1071.001" if r.get("dmethod") in ("post","put") or r.get("dkind")=="conn" else "T1189"
                    clauses=["(dsrcip=? and dsport=? and ddstip=? and ddport=?)"];args=list(vals)
                    if "dwfpflow" in cols:
                        clauses.append("dwfpflow=?");args.append("|".join(vals))
                    for v in search("abs(dms-?)<=3000 and ("+" or ".join(clauses)+")",[r["dms"]]+args):
                        if v.get("dsensor") and v["dsensor"]!=r.get("dsensor"):continue
                        record("flow-endpoint-corroboration",tech,v,r["did"])
    if mode in ("full","retrieval"):ids.extend(sorted(added-set(ids)))
    if anchors and mode in ("full","mapping"):
        startup=sorted({x["did"] for x in links if x["rule"]=="startup-write"})
        if startup:
            for ta in ("TA0003","TA0004"):
                refs[ta]=list(dict.fromkeys(startup[:1]+refs.get(ta,[])))[:3]
    return dict(physical_id_set=ids,ta_physical_ids=refs),dict(mode=mode,unclassified=sorted(set(ids)-set(assertions)),records=dict(assertions),techniques={k:sorted(v) for k,v in reverse.items()},new_ids=sorted(added-set(pred["physical_id_set"])),tactic_basis="T1547.001 taxonomy includes persistence and privilege escalation; a Startup write alone does not demonstrate elevated privilege.")
