"""Read-only comparison of the isolated checkout on the same real inputs."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import hashlib,json,subprocess,sys,os
S=Path(__file__).resolve().parents[1]
V=S.parent; B=V.parent/'wide24-generalization-r1'
P=B/'public-generalization-clean-r1';D=B/'dragonfly-generalization-clean-r2'
read=lambda p:json.loads(p.read_bytes())
def write(p,v):p.write_text(json.dumps(v,ensure_ascii=False,indent=2),'utf8')
image=read(P/'protocol.json')['image']
inputs=read(P/'inputs.json')
gold_cases=['muddywater','dragonfly','uat4356','apt29-adfs','2024-05-30-apt28']
cases=gold_cases+[k for k in inputs if k.startswith(('blind-','LSASS_','sealed-'))]
def frozen_checkout():
 import io, zipfile
 checkout=V/'frozen-55.255'
 if not checkout.is_dir():
  archive=subprocess.check_output(['git','-C',str(S),'archive','--format=zip','7f8dbf9'])
  with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
   for name in bundle.namelist():
    assert (checkout/name).resolve().is_relative_to(checkout.resolve())
   bundle.extractall(checkout)
 return checkout

def source_digest(checkout=S):
 digest = hashlib.sha256()
 for folder in ['submission_agent', 'rules', 'data_kb']:
  for f in sorted((checkout/folder).rglob('*')):
   if f.is_file() and '__pycache__' not in f.parts:
    digest.update(f.relative_to(checkout).as_posix().encode()); digest.update(f.read_bytes())
 return digest.hexdigest()

def run(job):
 phase,mode,n=job;out=V/'runs'/phase/mode/n;out.mkdir(parents=True,exist_ok=True)
 checkout=frozen_checkout() if phase=='phase0' else S
 stamp=source_digest(checkout)
 if (out/'complete.json').exists():
  previous=read(out/'complete.json')
  if previous['ok'] and previous.get('source_digest')==stamp:return
 data,index=map(Path,inputs[n]);cmd=['docker','run','--pull','never','--rm','--network','none','--tmpfs','/tmp:rw,size=2600m','--entrypoint','python']
 def mount(p,d,ro=True):cmd.extend(['--mount','type=bind,source='+str(p)+',target='+d+(',readonly' if ro else '')])
 for f in ['submission_agent','rules','data_kb']:mount(checkout/f,'/opt/contest/'+f)
 mount(data,'/data/'+n+'/data');mount(index,'/data/'+n+'/Label_Index.json');mount(out,'/out',False);mount(S/'validation/capture.py','/capture.py')
 for value in ['PYTHONDONTWRITEBYTECODE=1','DATA_PATH=/data','ANSWER_PATH=/out/answers','AGENT_WORK_ROOT=/tmp/hunt','OPENAI_MODEL=[]','OPENAI_API_KEY=','AGENT_MAX_COST_RMB=0','AGENT_ZERO_A_RULES='+str(int(mode=='zero_a')),'V25_PHASE='+phase,'SCEN_NAME='+n]:
  cmd+=['-e',value]
 with (out/'console.log').open('wb') as log:rc=subprocess.run(cmd+[image,'-B','/capture.py'],stdout=log,stderr=subprocess.STDOUT).returncode
 ok=rc==0 and (out/'scan.json').exists() and (out/'answers'/n/'predict.json').exists() and b'calls=0' in (out/'console.log').read_bytes()
 write(out/'complete.json',dict(ok=ok,rc=rc,source_digest=stamp));print(phase,mode,n,ok,flush=True)
 if not ok:raise RuntimeError(str(out))
if __name__=='__main__':
 phase=sys.argv[1];names=sys.argv[2:] or cases
 if phase=='phase0':frozen_checkout()
 if phase in ('phase2','phase3','phase45','v26s1','v26s2','v261') and not sys.argv[2:]:
  heavy=[n for n in names if n in gold_cases or n.startswith('LSASS_')]
  small=[n for n in names if n not in heavy]
  names=[v for i,n in enumerate(heavy) for v in [n,*small[i*2:i*2+2]]] + small[len(heavy)*2:]
 with ThreadPoolExecutor(4 if phase in ('phase2','phase3','phase45','v26s1','v26s2','v261') else 2) as pool:list(pool.map(run,[(phase,mode,n) for mode in ['standard','zero_a'] for n in names]))
