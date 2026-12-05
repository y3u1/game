from pathlib import Path
from importlib.metadata import version
import gzip,json,os,shutil,sqlite3,sys
from submission_agent import runner
from contextlib import closing
assert version('zircolite')=='4.10.1'
if os.environ['V25_PHASE']=='phase0' and os.environ['AGENT_ZERO_A_RULES']=='1':
 # The frozen AGENT_ZERO_A_RULES switch also suppresses the B bank. Select
 # the behavioral bank explicitly in the evaluation harness, retaining its real CLI.
 from submission_agent.unified_engine import UnifiedZircoliteEngine
 discover=UnifiedZircoliteEngine.discover_unified_rules
 def behavioral_bank(engine):
  banks,fields=discover(engine)
  source=next(p for p in banks if p.name=='behavioral_unified_rules.json')
  rules=json.loads(source.read_bytes())
  blind=Path('/tmp/behavioral_blind_rules.json')
  blind.write_text(json.dumps([r for r in rules if r['title'].split()[0] not in {'B27','B28'}]))
  return [blind],fields
 UnifiedZircoliteEngine.discover_unified_rules=behavioral_bank
 os.environ['AGENT_ZERO_A_RULES']='0'
 from submission_agent import selected_log_mapper as mapper
 mapper.RULES=tuple(r for r in mapper.RULES if r[0] in ('startup-write','run-key-user-path'))
rc=runner.main()
db=next(Path('/tmp/hunt').rglob('unified.db'));out=Path('/out')
if os.environ['AGENT_ZERO_A_RULES']=='0' and ((os.environ['V25_PHASE']=='phase3' and os.environ['SCEN_NAME'] in ('muddywater','apt29-adfs')) or (os.environ['V25_PHASE']=='v26s1' and os.environ['SCEN_NAME'] in ('2024-05-30-apt28','uat4356','apt29-adfs','muddywater'))):
 pending = out / 'unified.db.partial'
 shutil.copyfile(db,pending)
 pending.replace(out / 'unified.db')
if os.environ['SCEN_NAME']=='muddywater' and os.environ['V25_PHASE']=='phase0' and os.environ['AGENT_ZERO_A_RULES']=='0':shutil.copyfile(db,out/'unified.db')
with closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True)) as c:
 cols=[r[1] for r in c.execute('pragma table_info(logs)')]
 if os.environ['V25_PHASE'] in ('phase2','phase3','phase45','v26s1','v26s2','v261'):
  from submission_agent.unified_engine import CANONICAL_COLUMNS
  assert set(CANONICAL_COLUMNS)<=set(cols)
  stat=dict(total=c.execute("select count(*) from logs").fetchone()[0],
            missing_kind=c.execute("select count(*) from logs where dkind is null").fetchone()[0],
            wfp=c.execute("select count(*) from logs where dsource='security' and deid='5156'").fetchone()[0],
            full_wfp=c.execute("select count(*) from logs where dsource='security' and deid='5156' and dkind='connect' and dsrcip is not null and dsport is not null and ddstip is not null and ddport is not null").fetchone()[0])
  (out/'schema-check.json').write_text(json.dumps(stat))
 with gzip.open(out/'rows.jsonl.gz','wt',encoding='utf8') as f:
  for rec in c.execute('select did,'+('dkind' if 'dkind' in cols else 'NULL')+' from logs'):f.write(json.dumps(rec)+'\n')
root=Path('/tmp/hunt')
for name in ['stage0-health.json','ingestion-coverage.json','runtime.json']:
 p=next(root.rglob(name));shutil.copyfile(p,out/name)
if os.environ['V25_PHASE'] in ('phase2','phase3','phase45','v26s1','v26s2','v261'):
 details={}
 for receipt in root.rglob('performance-detected_*.json'):
  perf_data=json.loads(receipt.read_bytes())
  details[receipt.name]={"status":perf_data.get("status"),"files":[
      {k:f.get(k) for k in ("status","events","pruned_rules","rule_errors")} for f in perf_data.get("files",[])]}
 (out/'routed-performance.json').write_text(json.dumps(details))
h={}
for p in [*root.rglob('unified/alerts.json'),*root.rglob('detected_*.json')]:
 if 'performance' in p.name:continue
 for r in json.loads(p.read_bytes()):
  if isinstance(r,dict):h.setdefault(str(r.get('id'))+'|'+r['title'],set()).update(str(i) for m in r['matches'] if (i:=m.get('did') or m.get('physical_record_id') or m.get('physicalrecordid')))
perf=next(root.rglob('unified/performance.json'));shutil.copyfile(perf,out/'zircolite-performance.json')
(out/'scan.json').write_text(json.dumps(dict(engine=version('zircolite'),columns=cols,hits={k:sorted(v) for k,v in h.items()})))
if os.environ['V25_PHASE'] != 'phase0':
 from submission_agent.incremental_predictor import build_and_validate_prediction
 from submission_agent.log_store import ScenarioLogStore
 from submission_agent.evidence_store import EvidenceStore
 evidence_db=next(root.rglob('evidence.db'))
 with closing(sqlite3.connect(evidence_db.as_uri()+'?mode=ro',uri=True)) as c:
  meta=dict(c.execute('select key,value from meta'))
  assert meta['physical_locked']=='1'
  rows=c.execute('select actor,patch_ops_json from prediction_revisions order by rev_id').fetchall()
 name=os.environ['SCEN_NAME']; data=Path('/data')/name
 store=EvidenceStore(evidence_db,scenario_id=name,run_id=meta['run_id'])
 try:
  projected=build_and_validate_prediction(evidence_store=store,log_store=ScenarioLogStore(name,data/'Label_Index.json',data/'data'))[0]
  assert projected==json.loads((out/'answers'/name/'predict.json').read_bytes())
  (out/'projection.json').write_text(json.dumps(dict(physical_locked=True, identical=True, revisions=len(rows))))
 finally:
  store.close()
sys.exit(rc)
