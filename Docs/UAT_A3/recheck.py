import hashlib,json,sys,copy
from pathlib import Path
root=Path(__file__).resolve().parent
def require(value):
    if not value: raise ValueError("evidence mismatch")
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
for line in (root/'SHA256SUMS').read_text().splitlines():
    h,f=line.split()
    require(sha(root/f)==h)
s=json.loads((root/'session.json').read_text())
def check(data):
    require(data['gui']=='9fbbf189b2a3fdf71eed376fa24bbd3f778e29d961fdbef5fd74da668964a473' and data['test']=='e5818b6587f8de8cd22cbab2cd79e2a05b516c689b02018eae28eedd74a5d71c')
    require(data['kind']=='simulated-gui' and len(data['rows'])==10)
    seen=set()
    for j,r in enumerate(data['rows']):
        require(sha(Path(sys.argv[1])/r['screen'])==r['sha256'])
        events=[e.split('.') for e in r['audit']]
        phase=['failed','partial','unconfirmed','timeout','succeeded'][j%5]
        label=['Stop failed','Partially stopped','Stop unconfirmed','Timed out','Capture and proxy idle','停止失敗','一部停止','停止未確認','時間切れ','取得・プロキシ停止中'][j]
        require(label in r['text'] and [e[2] for e in events]==['requested','stopping',phase])
        ids={e[1] for e in events}
        require(len(ids)==1 and not ids&seen)
        seen.update(ids)
        if phase!='succeeded':
            require(('proxy='+('failed' if phase=='partial' else phase)) in events[-1])
            require(('proxy ·' if j<5 else 'プロキシ ·') in r['text'] and ('retry' if j<5 else '再試行') in r['text'])
    require(len(data['recovery'])==3)
    for line,phase in zip(data['recovery'],['restored','recoveryFailed','conflict']):
        prefix,events=line.split('[',1)
        events=json.loads('['+events)
        tx=events[0].split('.')[-1]
        steps=['recoveryRequested']+([] if phase=='conflict' else ['recoveryStarted'])+[phase]
        require(events==['usb-ipv4.'+step+'.'+tx for step in steps])
        require(prefix.split()[1:]==[phase,'pending','false' if phase=='restored' else 'true','writes','1' if phase=='conflict' else '2','value','External' if phase=='conflict' else 'Manual'])
check(s)
for case in range(6):
    bad=copy.deepcopy(s)
    r=bad['rows'][0]
    if case==0: bad['gui']='other'
    if case==1: r['audit'][1]=s['rows'][1]['audit'][1]
    if case==2: r['audit']=r['audit'][:1]
    if case==3: bad['kind']='live'
    if case==4: r['sha256']='invalid'
    if case==5: r['screen']='absent'
    try: check(bad)
    except (ValueError,FileNotFoundError): continue
    raise ValueError(case)
results=[]
for i,c in json.loads((root/'plan.json').read_text()).items():
    complete=i=='A05-13'
    results.append(dict(id=i,check=c[0],build=s['source'],status='PASS' if complete else ('BLOCKED' if i in ['A04-13','A04-14'] else 'UNTESTED'),expected=['restored','recoveryFailed','conflict'] if complete else 'full product session',actual=[x.split()[1] for x in s['recovery']] if complete else ('simulated GUI only, duplicate not exercised' if i=='A04-14' else None),file='session.json',sha256=sha(root/'session.json')))
print(json.dumps(results,indent=2))
