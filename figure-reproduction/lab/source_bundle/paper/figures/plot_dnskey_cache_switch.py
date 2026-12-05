import tarfile, json, pathlib, re
from collections import Counter
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
import argparse
parser=argparse.ArgumentParser(description="Plot cross-host DNSKEY switch trials from archived JSON evidence.")
parser.add_argument("--results-dir", type=pathlib.Path, required=True, help="Directory containing the three recorded evidence archives")
parser.add_argument("--output-dir", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parent, help="Directory for PNG, PDF and SVG outputs")
args=parser.parse_args()
base=args.results_dir.resolve()
out=args.output_dir.resolve()
out.mkdir(parents=True, exist_ok=True)
def read(archive, stem):
 with tarfile.open(base/archive) as t:
  members=sorted((m for m in t.getmembers() if pathlib.PurePosixPath(m.name).name.startswith(stem) and m.name.endswith('.json')), key=lambda m:m.name)
  result=[]
  for m in members:
   d=json.load(t.extractfile(m)); text=d['switch']['switch_b']['output']; status=re.search(r'status:\s*(\w+)',text)
   flags=re.search(r'Flags:\s*([^;]+)',text)
   if not d['controls_passed']: code='inconclusive'
   elif status and status.group(1)=='SERVFAIL': code='servfail'
   elif status and status.group(1)=='NOERROR' and flags and 'ad' in flags.group(1).split(): code='validated'
   else: raise ValueError((m.name,status.group(1) if status else None))
   result.append((m.name,code))
  return result
rows=[read('nonroot_evidence_20261105.tar.gz','live_b_switch_v2_'),read('nonroot_reverse_cache_evidence_20261105.tar.gz','live_b_to_a_'),read('shared_dnskey_dualhost_20261105.tar.gz','shared_dnskey_live_forward_'),read('shared_dnskey_dualhost_20261105.tar.gz','shared_dnskey_live_reverse_')]
for r in rows: print(len(r),Counter(x[1] for x in r))
assert [Counter(c for _,c in r) for r in rows]==[Counter(servfail=17,inconclusive=3),Counter(servfail=5),Counter(validated=5),Counter(validated=5)]
plt.rcParams.update({'font.family':'DejaVu Sans','pdf.fonttype':42,'svg.fonttype':'none','font.size':9})
fig,ax=plt.subplots(figsize=(8.1,3.45)); fig.patch.set_facecolor('white'); ax.set_xlim(-8,34); ax.set_ylim(-.65,3.7); ax.axis('off')
navy='#17395d'; colors={'servfail':'#b95636','validated':'#16867f','inconclusive':'#a0aab5'}
for y,title in [(3.42,'Different DNSKEY sets'),(1.35,'Shared DNSKEY set')]: ax.text(-7.8,y,title,weight='bold',color=navy,fontsize=10,va='center')
ys=[2.85,2.13,.8,.08]; labels=['A → B','B → A','A → B','B → A']; summaries=['17 SERVFAIL; 3 inconclusive','5 SERVFAIL','5 NOERROR + AD','5 NOERROR + AD']
for y,label,items,summary in zip(ys,labels,rows,summaries):
 ax.text(-7.5,y,label,color=navy,fontsize=9.5,weight='bold',va='center')
 for i,(_,code) in enumerate(items):
  ax.scatter(i,y,s=53,color=colors[code],edgecolors='white',linewidths=.5,zorder=3)
  if code=='inconclusive': ax.text(i,y,'×',color='white',ha='center',va='center',fontsize=7.5,weight='bold')
 ax.text(20.2,y,summary+f'  (n={len(items)})',fontsize=8.1,color=navy,va='center')
ax.plot([-7.8,33],[1.73,1.73],color='#d9e4eb',lw=.8)
handles=[Line2D([],[],marker='o',linestyle='',color=colors['servfail'],markersize=7,label='SERVFAIL'),Line2D([],[],marker='o',linestyle='',color=colors['validated'],markersize=7,label='NOERROR + AD'),Line2D([],[],marker='o',linestyle='',color=colors['inconclusive'],markersize=7,label='Inconclusive')]
ax.legend(handles=handles,loc='lower center',bbox_to_anchor=(.5,-.16),ncol=3,frameon=False,fontsize=8,columnspacing=2,handletextpad=.5)
ax.text(-7.8,-.54,'Each dot represents one trial; arrows indicate authority-switch direction.',fontsize=7.6,color='#526779')
fig.subplots_adjust(left=.015,right=.99,top=.98,bottom=.14)
for ext in ['png','pdf','svg']: fig.savefig(out/('dnskey-cache-switch.'+ext),dpi=400,facecolor='white')
print('Saved',out/'dnskey-cache-switch.png')


