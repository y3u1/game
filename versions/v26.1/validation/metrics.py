from bench import *
sys.path.insert(0,str(S/'scoring'))
from score_predictions_v2 import parse_gold_labels,score_submission
gold_dir=V.parent/'rule-selection-design/datasets/2023-04-07-muddywater/score-only/Label.json'
G={n:Path('E:/APT_agent/A/apt-agent-a-starter/data/train')/n/'Label.json' for n in gold_cases[2:]}
G.update(dragonfly=Path('E:/APT_agent/2014-06-30-dragonfly-energetic-bear/GOLD_Label.json'),muddywater=gold_dir)
def addr(v):return (v['filepath'].replace(chr(92),'/'),v['linenumber'])
canon={addr(v):k for k,v in read(V.parent/'external/input/independent/Label_Index.json').items()}
tr={k:canon[addr(v)] for k,v in read(Path(inputs['dragonfly'][1])).items()}
def metric(phase,mode,n):
 d=V/'runs'/phase/mode/n
 assert read(d/'complete.json')['ok']
 assert read(d/'runtime.json')['zircolite']=='4.10.1'
 assert b'calls=0' in (d/'console.log').read_bytes()
 pred=read(d/'answers'/n/'predict.json');ids=pred['physical_id_set']
 cov=read(d/'ingestion-coverage.json')
 info=dict(selected=len(ids),ids=ids,ta=pred['ta_physical_ids'],indexed=cov['indexed'],normalized=cov['normalized'],health=read(d/'stage0-health.json'),score=None,fp=None,tp=None,steps=None)
 if n in G:
  label=read(G[n]);g=parse_gold_labels(label);t=tr.__getitem__ if n=='dragonfly' else lambda k:k
  translated=dict(physical_id_set=list(map(t,ids)),ta_physical_ids={ta:list(map(t,ls)) for ta,ls in pred['ta_physical_ids'].items()});res=score_submission(label,translated)
  info.update(score=res['score'],tp=[i for i in ids if t(i) in g.physical_ids],fp=[i for i in ids if t(i) not in g.physical_ids],steps={s:[i for i in ids if t(i) in v] for s,v in g.storyline_attack_steps},gold=len(g.physical_ids))
 return info
if __name__=='__main__':
 phase=sys.argv[1];write(V/('baseline_offline_scores.json' if phase=='phase0' else phase+'_offline_scores.json'),{mode:{n:metric(phase,mode,n) for n in cases} for mode in ['standard','zero_a']})
