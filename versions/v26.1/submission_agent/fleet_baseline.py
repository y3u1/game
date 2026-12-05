"""Scene-local periodic activity and unambiguous host/IP ownership."""
from collections import Counter, defaultdict
import ipaddress
import ntpath
import re
import sqlite3
from statistics import median


def template(command):
    value = (command or "").casefold().strip()
    value = re.sub(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", "{guid}", value)
    value = re.sub(r"(?i)([\\/]users[\\/])[^\\/ ]+", r"\1{user}", value)
    value = re.sub(r"\b\d+(?:\.\d+)+\b|\b\d{3,}\b", "{n}", value)
    return " ".join(value.split())


def periodic(times):
    points=[]
    for t in sorted(set(times)):
        if not points or t-points[-1]>=30000:
            points.append(t)
    if len(points)<3:
        return False
    gaps=[b-a for a,b in zip(points,points[1:])]
    typical=median(gaps)
    return sum(abs(gap-typical)<=max(5000, typical*0.2) for gap in gaps)>=max(2,len(gaps)*0.75)


def profile_fleet(db):
    db.row_factory=sqlite3.Row
    db.execute("CREATE TABLE fleet_background(did TEXT PRIMARY KEY, hosts INTEGER, total_hosts INTEGER, first_ms INTEGER, last_ms INTEGER, pattern TEXT)")
    db.execute("""CREATE VIEW hunting_events AS SELECT l.*, (b.did IS NOT NULL) AS baseline_ubiquitous,
                  b.hosts AS baseline_hosts,b.total_hosts AS fleet_hosts FROM logs l LEFT JOIN fleet_background b ON b.did=l.did""")
    hosts=db.execute("SELECT count(DISTINCT nullif(dhost,'')) FROM logs").fetchone()[0]
    if hosts<3:
        return
    observations=defaultdict(lambda:defaultdict(list))
    ids_by_host = defaultdict(list)
    sql="""SELECT did,dhost,dms,dkind,dimg,dcmd,duser,dlogontype,dservice,dfile FROM logs WHERE dhost IS NOT NULL
           AND dms IS NOT NULL AND dkind IN ('start','exec','service_install','service_change','sched_task','script_block','login')"""
    for rec in db.execute(sql):
        keys=[]
        base=ntpath.basename(rec["dimg"] or "").casefold()
        cmd=template(rec["dcmd"])
        if base and cmd and rec["dkind"] in ("start","exec"):
            keys.append(("process",base,cmd))
        action=rec["dservice"] or rec["dfile"] or cmd
        if rec["duser"] and action and rec["dkind"] in ("service_install","service_change","sched_task","script_block","login"):
            keys.append(("principal",rec["duser"],rec["dlogontype"] or "",template(action)))
        for key in keys:
            observations[key][rec["dhost"]].append(rec["dms"])
            ids_by_host[key,rec["dhost"]].append(rec["did"])
    for key,by_host in observations.items():
        if len(by_host) < 3 or 2 * len(by_host) < hosts:
            continue
        periodic_hosts = [host for host,times in by_host.items() if periodic(times)]
        if len(periodic_hosts) < 3 or 2 * len(periodic_hosts) < hosts:
            continue
        lo = min(min(by_host[host]) for host in periodic_hosts)
        hi = max(max(by_host[host]) for host in periodic_hosts)
        pattern = " | ".join(key)
        db.executemany("INSERT OR IGNORE INTO fleet_background VALUES(?,?,?,?,?,?)",
                       ((did,len(periodic_hosts),hosts,lo,hi,pattern) for host in periodic_hosts
                        for did in ids_by_host[key,host]))


def ip_address(value):
    try:
        ip=ipaddress.ip_address(str(value or "").strip("[]"))
    except ValueError:
        return None
    if not (ip.is_unspecified or ip.is_loopback or ip.is_multicast):
        return str(ip)


def short_host(value):
    name=str(value or "").casefold().strip().rstrip(".")
    return ip_address(name) or name.split(".",1)[0]


def host_aliases(db):
    votes=defaultdict(Counter)
    # Only a source with host context and local endpoint direction can establish ownership.
    for host,addr,count in db.execute("""SELECT dhost,dlocalip,count(*) FROM logs
              WHERE dhost IS NOT NULL AND dlocalip IS NOT NULL GROUP BY dhost,dlocalip"""):
        ip=ip_address(addr)
        if ip:
            votes[ip][short_host(host)]+=count
    return {ip:next(iter(owners)) for ip,owners in votes.items() if len(owners)==1}


def lookup_profile(db, ids):
    stats={}
    for start in range(0,len(ids),400):
        batch=ids[start:start+400]
        marks=",".join("?" for _ in batch)
        for r in db.execute(f"SELECT * FROM fleet_background WHERE did IN ({marks})",batch):
            stats[r["did"]]=dict(r)
    return stats
