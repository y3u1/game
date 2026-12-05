"""Map only locked, confirmed telemetry to evidence-backed tactic claims."""
from collections import defaultdict
from contextlib import closing
import ipaddress
import json
import ntpath
from pathlib import Path
import re
import sqlite3
from typing import TypedDict
from submission_agent.local_tools import _is_benign_cdn_ip


class DeterministicTAReport(TypedDict):
    locked_tas: dict
    candidate_tas: dict
    uncovered_ev_ids: list[str]


from submission_agent.fleet_baseline import host_aliases, short_host

KB = Path(__file__).resolve().parents[1] / "data_kb"
RULES = [(r,re.compile(r["pattern"], 0 if r["technique"]=="T1041" else re.I)) for r in json.loads((KB/"attack_technique_rules.json").read_bytes())]
HIJACK = set(json.loads((KB/"hijacklibs.json").read_bytes())["hijackable_dlls"])
LSASS_MASKS = {k for k,v in json.loads((KB/"security_semantics.json").read_bytes())["lsass_access_masks"].items() if v["risk"] in {"high","critical"}}
OFFICE = {"winword.exe","excel.exe","powerpnt.exe","outlook.exe","msaccess.exe","mspub.exe","visio.exe"}
SHELL = {"cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe","regsvr32.exe","cmstp.exe","certutil.exe","bitsadmin.exe","msiexec.exe","schtasks.exe"}
REMOTE = re.compile(r"schtasks.*?/create.*?/s\s+\S+|wmic.*?/node:\S+.*?process.*?call.*?create|(?:psexec|sc)(?:\.exe)?\s+\\\\\S+|invoke-command.*?-computername\s+\S+|winrs\s+-r:\S+",re.I)

def public_ip(value):
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False

def confirmed_rows(path, evidence):
    if not path or not evidence:
        return []
    from submission_agent.local_tools import _deobfuscate_command
    refs={e["did"]:dict(e) for e in evidence}
    ids=list(refs)
    rows=[]
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True)) as db:
        db.row_factory=sqlite3.Row
        for start in range(0,len(ids),400):
            group=ids[start:start+400]
            for item in db.execute("SELECT * FROM logs WHERE did IN ("+",".join("?" for _ in group)+")",group):
                r=dict(item)
                cmd=r.get("dcmd_raw") or r.get("dcmd") or ""
                decoded=" ".join(str(x["decoded"]) for x in _deobfuscate_command(cmd).get("steps",[]) if x.get("stage")=="base64_decode")
                e = refs[r["did"]]
                r.update(ev_id=e["ev_id"],semantic_tags=e.get("semantic_tags",[]),decoded=decoded,command=(cmd+" "+decoded).strip())
                rows.append(r)
    return rows

def behaviors(r):
    img=ntpath.basename(r.get("dimg") or "").lower()
    parent=ntpath.basename(r.get("dparent") or "").lower()
    kind=r.get("dkind"); eid=str(r.get("deid") or "")
    file=(r.get("dfile") or "").lower()
    cmd=r["command"].lower()
    reg=(r.get("dreg_key") or file).lower()
    if img in OFFICE and kind=="connect" and public_ip(r.get("ddstip")) and str(r.get("ddport")) in ("80","443"):yield "office_web"
    if img in OFFICE and kind=="write" and re.search(r"\.(ps1|js|vbs|exe|dll|hta|bat|lnk)$",file):yield "office_drop"
    if kind in ("start","exec") and (parent.endswith(".lnk") and img in SHELL):
        yield "shortcut_interpreter"
    if r.get("dsource") in ("web","zeek_http") and re.search(r"(?:/etc/passwd|cmd(?:=|%3d)|jndi:(?:ldap|rmi))",str(r.get("duri") or ""),re.I):
        yield "web_exploit"
    if img=="cmstp.exe" and kind=="load" and ntpath.basename(file)=="scrobj.dll":
        yield "proxy_scriptlet"
    if kind=="driver_load" and (file or img) and (str(r.get("dsigstatus")).lower() in ("invalid","expired","unavailable") or not re.search(r"windows[\\/]system32[\\/]drivers",file or str(r.get("dimg")),re.I)):
        yield "driver_alert"
    if kind in ("start","exec","write") and img in {"svchost.exe","lsass.exe","services.exe","winlogon.exe"} and re.search(r"[\\/](?:users|programdata|temp)[\\/]",str(r.get("dimg") or ""),re.I):yield "system_masquerade"
    if re.search(r"(?:encrypt|cipher).*?(?:recursive|all.files|--all|/s:)",cmd):yield "mass_encryption"
    if parent in OFFICE and img in SHELL:yield "office_child"
    if parent in {"outlook.exe","thunderbird.exe"} and img in SHELL:yield "mail_shell"
    if re.search(r"\.(docx?|pdf|xlsx?|jpg)\.exe$",file or r.get("dimg") or "",re.I):yield "double_ext"
    if kind=="regset" and re.search(r"\\(?:runonce|run|winlogon)(?:\\|$)",reg) or kind=="write" and "\\startup\\" in file or re.search(r"\breg(?:\.exe)?\s+add\b.*\\(?:runonce|run|winlogon)\b",cmd):
        yield "autostart_write"
    if eid=="4720" or re.search(r"\bnet(?:\.exe)?\s+user\b.*\s/add\b|\buseradd\s+\S+",cmd):
        yield "account_creation"
    if kind=="write":
        for pattern,signal in ((r"(?:wwwroot|htdocs|/var/www/).*\.(?:php|jsp|aspx)$","webroot_script"),
                               (r"/(?:crontab|cron\.d/[^/]+)$","cron_change"),(r"/(?:\.bashrc|rc\.local)$","startup_script"),
                               (r"/authorized_keys$","ssh_key_change"),(r"/systemd/system/","unit_change")):
            if re.search(pattern,file):
                yield signal
    if eid=="5861":
        yield "wmi_binding"
    if kind=="regset" and "image file execution options" in reg and "debugger" in reg:
        yield "ifeo_debugger"
    if eid in ("4698","4702") or (r.get("dsource")=="taskscheduler" and eid in ("106","140")) or re.search(r"schtasks.*?/create|register-scheduledtask",cmd):yield "scheduled_change"
    if eid in ("4697","7045") or re.search(r"\bsc(?:\.exe)?\s+(?:\\\\\S+\s+)?create\b|systemctl\s+enable",cmd):yield "service_install"
    if eid in ("4728","4732") and re.search(r"administrators|domain admins|s-1-5-32-544|-512\b",str(r.get("ddetails"))+" "+str(r.get("dtarget_sid")),re.I):yield "admin_group"
    if kind=="load" and ntpath.basename(file) in HIJACK and re.search(r"\\(users|programdata|temp)\\",file):yield "hijacked_module"
    if kind=="driver_load" and (file or img) and str(r.get("dsigned")).lower()=="false":yield "driver_alert"
    if eid=="1102":yield "audit_clear"
    if eid=="5001" or eid=="5007" and "exclusion" in str(r.get("ddetails")).lower():yield "defender_tamper"
    if eid=="10" and any(ntpath.basename(str(r.get(k) or "")).lower()=="lsass.exe" for k in ("dtarget_proc","dfile")) and str(r.get("dgrantedaccess")).lower() in LSASS_MASKS:
        yield "lsass_access"
    if eid=="4662" and re.search(r"1131f6a[ad]-",str(r.get("ddetails")),re.I):yield "replication_access"
    if eid=="4769" and str(r.get("dticketenc")).lower() in ("0x17","23") and r.get("dservice") and not re.search(r"\$$|krbtgt",r["dservice"],re.I):yield "service_ticket_rc4"
    if REMOTE.search(cmd):yield "remote_exec"
    if re.search(r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer|certutil.*-urlcache|bitsadmin.*/transfer",cmd) and re.search(r"https?://",cmd):yield "remote_download"
    if r.get("dsource")=="zeek_x509" and r.get("dquery")==r.get("dfile") and public_ip(str(r.get("dquery") or "").upper().removeprefix("CN=")):yield "ip_certificate"

def guard(ta,refs,all_rows):
    flags={flag for r in refs for flag in behaviors(r)}
    kinds={r.get("dkind") for r in refs}
    if ta=="TA0003" and kinds <= {"load","write","start","stop"} and not flags.intersection({"autostart_write","scheduled_change","service_install","account_creation","webroot_script","cron_change","startup_script","ssh_key_change","unit_change","wmi_binding","ifeo_debugger"}):return "no persistence change"
    if ta=="TA0004" and "admin_group" not in flags and all(r.get("dkind")=="load" or r.get("dkind")=="write" and str(r.get("dfile")).lower().endswith(".lnk") for r in refs):return "no privilege transition"
    if ta=="TA0008" and len({short_host(r["dhost"]) for r in all_rows if r.get("dhost")})<2 and not any(REMOTE.search(r["command"]) or re.search(r"(?:/node:|/s\s+|-computername\s+|\\\\\w+\\|\b(?:ssh|scp)\s+)",r["command"],re.I) for r in refs):return "no second host or explicit remote target"
    if ta=="TA0010" and not any(float(r.get("dorigbytes") or 0)>=10000 and float(r["dorigbytes"])>float(r.get("drespbytes") or 0) for r in refs) and not any(re.search(r"curl.*(?:--upload|-F |-T )|\b(?:scp|rclone|ftp)\b",r["command"]) for r in refs):return "low outbound volume without upload"
    if ta=="TA0040" and all(re.search(r"(?:del|remove-item|rm)\s+.*(?:temp|tmp).*?\.(?:ps1|bat|sh)\b",r["command"],re.I) for r in refs):return "temporary script cleanup"

def run_deterministic_ta_mapper(db_path,evidence_store,log_store,tier1_ta_map) -> DeterministicTAReport:
    rows=confirmed_rows(db_path,evidence_store.list_evidence(status="confirmed",limit=None))
    evidence_store.bind_mapping_source(db_path,rows)
    buckets={"high":defaultdict(list),"medium":defaultdict(list)}
    def add(level,ta,tech,r):
        buckets[level][ta].append((tech,r["ev_id"]))
    hosts={short_host(r["dhost"]) for r in rows if r.get("dhost")}
    owners={}
    if len(hosts)>=2:
        with closing(sqlite3.connect(Path(db_path).resolve().as_uri()+"?mode=ro",uri=True)) as db:
            owners=host_aliases(db)
    for r in rows:
        behavior=" ".join(behaviors(r))
        for rule,pattern in RULES:
            if pattern.search(behavior if rule["field"]=="behavior" else r["command"]):
                add(rule["confidence"],rule["tactic"],rule["technique"],r)
        if public_ip(r.get("ddstip")) and not _is_benign_cdn_ip(r.get("ddstip")) and {"rita_beacon", "rita_dns_sub"}.intersection(r["semantic_tags"]):
            add("high","TA0011","T1071",r)
        if len(hosts)>=2 and r.get("dhost"):
            remote=(r.get("dsource")=="syslog" and r.get("dkind")=="login" and r["command"].lower().startswith("accepted ") or str(r.get("deid")) in ("4648","5140","5145") or str(r.get("deid"))=="4624" and str(r.get("dlogontype")) in ("3","10") or r.get("dkind")=="connect" and str(r.get("ddport")) in ("22","135","445","3389","5985","5986") and r.get("ddstip") and not public_ip(r["ddstip"]))
            if remote:
                peer=any(owners.get(address) in hosts-{short_host(r["dhost"])} for address in (r.get("dsrcip"),r.get("ddstip")))
                add("high" if peer else "medium","TA0008","T1021",r)
        if r.get("dsource")=="zeek_conn" and public_ip(r.get("ddstip")) and not _is_benign_cdn_ip(r.get("ddstip")) and float(r.get("dorigbytes") or 0)>=500000 and float(r["dorigbytes"])>=3*max(1,float(r.get("drespbytes") or 0)):
            add("high","TA0010","T1041",r)
        if r.get("dsource")=="zeek_smtp":
            files={str(o.get("dfile") or "").lower() for o in rows if o.get("dsource")=="zeek_files" and
                   (r.get("duid") in str(o.get("dconnuids") or "").split("|") or o.get("dfuid") in str(r.get("dfuid") or "").split("|"))}
            linked=any(ntpath.basename(str(o.get("dimg") or o.get("dfile") or "").lower()) in files-{""}
                       and o.get("dkind") in ("start","exec") for o in rows)
            add("high" if linked else "medium","TA0001","T1566",r)
        if r.get("dkind")=="write" and ntpath.basename(r.get("dimg") or "").lower() in {"outlook.exe","thunderbird.exe","chrome.exe","msedge.exe","firefox.exe"}:
            artifact=str(r.get("dfile") or "").lower()
            if re.search(r"\.(?:js|lnk|zip|iso|exe|docm|xlsm|vbs)$",artifact) and any(
                    o.get("dhost")==r.get("dhost") and o.get("dkind") in ("start","exec")
                    and (artifact==str(o.get("dimg") or "").lower() or artifact in o["command"].lower())
                    and r.get("dms") is not None and o.get("dms") is not None and 0<=o["dms"]-r["dms"]<=120000 for o in rows):
                add("high","TA0001","T1566",r)
        if str(r.get("dmethod")).upper()=="POST" and public_ip(r.get("ddstip")):
            agent=str(r.get("dua") or "").lower()
            add("high" if agent and not re.search(r"mozilla|chrome|safari|firefox|edge",agent) else "medium","TA0011","T1071",r)
    starts=[r for r in rows if r.get("dkind") in ("start","exec")]
    system_users={"nt authority"+chr(92)+"system","system","root"}
    for child in starts:
        if str(child.get("duser") or "").lower() not in system_users:
            continue
        for parent in starts:
            if child.get("dparentproc") and child["dparentproc"]==parent.get("dproc") and child.get("dhost")==parent.get("dhost") and parent.get("duser") and parent["duser"].lower() not in system_users and ntpath.basename(parent.get("dimg") or "").lower() not in {"services.exe","wininit.exe","systemd","sudo","svchost.exe"}:
                add("high","TA0004","T1068",child)
                break
    discoveries=[]
    for r in rows:
        command=r["command"].lower()
        for family,pat in (("process",r"\b(tasklist|ps)\b"),("network",r"\b(ipconfig|ifconfig|netstat)\b"),("identity",r"\b(whoami|hostname)\b")):
            if re.search(pat,command):discoveries.append((family,r))
    for family,r in discoveries:
        add("high" if len({f for f,_ in discoveries})>=2 else "medium","TA0007",
            {"process":"T1057","network":"T1016","identity":"T1033"}[family],r)
    def claims(level):
        return {ta:dict(techniques=sorted({t for t,_ in hits}),top_ev_ids=list(dict.fromkeys(i for _,i in hits))[:3],proof_reason="Confirmed telemetry matched " + ", ".join(sorted({t for t,_ in hits})))
                for ta,hits in buckets[level].items()}
    high=claims("high");medium={k:v for k,v in claims("medium").items() if k not in high}
    confirmed={r["ev_id"] for r in rows}
    existing=evidence_store.get_ta_claims()
    ops=[dict(op="remove_ta",ta=ta,reason="All initial anchors were withdrawn") for ta,claim in existing.items()
         if claim["origin"]=="tier1_rule" and not confirmed.intersection(claim["top_ev_ids"])]
    ops += [dict(op="set_ta",ta=ta,reason=c["proof_reason"],top_ev_ids=c["top_ev_ids"],techniques=c["techniques"]) for ta,c in high.items() if ta not in tier1_ta_map or not confirmed.intersection(tier1_ta_map[ta])]
    if ops:evidence_store.apply_patch_ops(actor="deterministic_ta_mapper",op_id="stage4a",ops=ops)
    covered={ref for hits in buckets["high"].values() for _,ref in hits}
    high={}
    for ta,claim in evidence_store.get_ta_claims().items():
        anchors=[ref for ref in claim["top_ev_ids"] if ref in confirmed]
        if claim["locked"] and anchors:
            high[ta]=dict(top_ev_ids=anchors,techniques=claim["techniques"],proof_reason=claim["origin"])
            covered.update(anchors)
    medium={ta:c for ta,c in medium.items() if ta not in high}
    return dict(locked_tas=high,candidate_tas=medium,uncovered_ev_ids=[r["ev_id"] for r in rows if r["ev_id"] not in covered])
