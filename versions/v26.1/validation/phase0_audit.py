from metrics import *
from collections import Counter,defaultdict
from contextlib import closing
import gzip,sqlite3,xml.etree.ElementTree as ET
def audit_schema():
 output={};omitted=Counter();samples=defaultdict(list)
 for n in cases:
  if n in G:continue
  d=V/'runs/phase0/standard'/n
  idx=read(Path(inputs[n][1]));byfile=defaultdict(dict)
  for i,v in idx.items():byfile[v['filepath']][v['linenumber']]=i
  normalized=dict(json.loads(l) for l in gzip.open(d/'rows.jsonl.gz'))
  cov=read(d/'ingestion-coverage.json');cols=read(d/'scan.json')['columns'];out=[]
  for f in cov['files']:
   fn=f['file'];path=Path(inputs[n][0]).parent/fn;channels=Counter();signatures=Counter();ref=byfile[fn]
   if path.suffix.lower()=='.xml':
    for _,e in ET.iterparse(path):
     if e.tag.rsplit('}',1)[-1]=='Event':
      channels[e.findtext('./{*}System/{*}Channel') or '<missing>']+=1;e.clear()
   elif path.suffix.lower() in ('.json','.jsonl','.ndjson'):
    with path.open('rb') as fd:
     for j,line in enumerate(fd,1):
      if j not in ref:continue
      obj=json.loads(line);signatures['|'.join(sorted(obj))]+=1
      if ref[j] not in normalized and n.startswith('LSASS_'):
       omitted[path.name]+=1
       if len(samples[path.name])<3:samples[path.name].append(dict(scenario=n,id=ref[j],path=fn,line=j,raw=obj))
   out.append(dict(**f,channels=dict(channels),json_signatures=dict(signatures),dkind_column_absent='dkind' not in cols,normalized_null_kind=sum(i in normalized and not normalized[i] for i in ref.values())))
  output[n]=out
 assert sum(omitted.values())==252
 write(V/'blind_and_lsass_schema_audit.json',dict(cases=output,missing_by_format=omitted,examples=samples))
def muddy():
 n='muddywater';p=V/'runs/phase0/standard'/n;label=read(G[n]);g=parse_gold_labels(label)
 index=read(Path(inputs[n][1]));hits=read(p/'scan.json')['hits'];which=defaultdict(list)
 for r,vals in hits.items():
  for i in vals:which[i].append(r)
 recent=next(r['outcome'] for r in read(D/'online/usage.json')['runs'] if r['scenario']==n and r['phase']=='first' and r['arm']=='base')
 with closing(sqlite3.connect((p/'unified.db').as_uri()+'?mode=ro&immutable=1',uri=True)) as c:
  c.row_factory=sqlite3.Row
  def detail(i):
   row=dict(c.execute('select * from logs where did=?',(i,)).fetchone())
   hosts=lambda *fields:c.execute('select count(distinct nullif(dhost, \'\')) from logs where '+' and '.join(f+'=?' for f in fields),[row.get(f) for f in fields]).fetchone()[0] if all(row.get(f) for f in fields) else None
   return dict(id=i,address=index[i],steps=[s for s,ls in g.storyline_attack_steps if i in ls],ta=[t for t,ls in g.ta_physical_ids.items() if i in ls],alerts=which[i],online_selected=i in recent['hits']+recent['fp'],fields={k:row.get(k) for k in ['dhost','dsource','dkind','deid','dimg','dcmd','dproc','dkey','dlogon','dpid','dsrcip','dsport','ddstip','ddport','dprotocol','duid']},hosts_same_image=hosts('dimg'),hosts_same_command=hosts('dcmd'),hosts_same_image_and_command=hosts('dimg','dcmd'))
  rows=[detail(i) for i in sorted(g.physical_ids)];fp=[detail(i) for i in recent['fp']]
 assert len(rows)==40 and len(fp)==10 and len(recent['hits'])==19
 write(V/'muddywater_gap_audit.json',dict(gold=rows,unalerted=[v['id'] for v in rows if not v['alerts']],online_tp=recent['hits'],online_fp=fp))
if __name__=='__main__':audit_schema();muddy()
