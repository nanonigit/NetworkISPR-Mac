"""Verify a pinned session against fixed UAT-A identifiers and negative controls."""
from pathlib import Path
import json, hashlib, copy, re, sys
root=Path(__file__).resolve().parent
def require(ok):
    if not ok: raise ValueError('QualityGuard mismatch')
def unique(items):
    require(len(items)==len(dict(items)))
    return dict(items)
def read(p):
    return json.loads(p.read_text(),object_pairs_hook=unique)
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
base=read(root.parent/'UAT_A3/ledger.json')
ids=re.findall(r'^\|(A\d+-\d+) ',(root.parent/'UAT_A.md').read_text(),re.M)
require(len(ids)==len(set(ids))==70 and set(ids)==set(base))
plan=read(root/'plan.json')
def validate(rows,manifest,folder=root):
    require(plan['source']=='91d2c74f8b59b1a84041c1a40805290e0cd48726')
    require(plan['binary']==digest(root.parents[1]/'build/Apps.noindex/Verification/NetworkISPR Verification.app/Contents/MacOS/NetworkISPR'))
    require(len(rows)==70 and {r['id'] for r in rows}==set(ids))
    for row in rows:
        i=row['id']
        require(row['origin']==base[i])
        if i not in plan['cases']:
            require(row['status']==base[i][0]=='PASS')
            continue
        name=i+'.json'
        file=folder/name
        require(file.is_file() and digest(file)==manifest[name])
        e=read(file)
        require(e['id']==i and e['session']==plan['session'] and e['binary']==plan['binary'] and e['source']==plan['source'])
        require(not re.search(r'/Users/|BEGIN .*PRIVATE KEY|Bearer |password=',file.read_text(),re.I))
        require(e['requests']==plan['cases'][i] and e['requests']==row['requests'])
        require(row['status']==result(e))
    require({k:sum(r['status']==k for r in rows) for k in plan['counts']}==plan['counts'])
def result(e):
    if e['id']=='A02-13':
        ok=e['api']==['cancelled'] and e['dialog'] and len(e['before'])==5 and e['before']==e['after'] and e['enabled']==False and e['grants']==0 and e['keychain']==[-25300,-25300] and e['usable']
        return 'PASS' if ok else 'NOT TESTED'
    if e['id']=='A04-15':
        return 'NOT TESTED'
    require(e['kind']=='live-gui' and len(e['cycles'])==2)
    require(set(e['grants'])==set(e['used']) and len(set(e['grants']))==4 and set(e['revoked'])==set(e['grants'][:2]))
    require(len(e['cancel'])==2 and e['cancel']==e['generated'] and len(set(e['cancel']))==2)
    require(len(set(e['requests']))==2 and e['double']==[0,0])
    for i,c in enumerate(e['cycles']):
        phases=[s.split('.') for s in c['stages']]
        require([x[2] for x in phases]==['requested','stopping','succeeded'])
        require(all(x[1]==e['requests'][i] for x in phases))
        require({'proxy=succeeded','ai=succeeded'}<=set(phases[-1]))
        require(c['listeners']==[[c['pid']],[]] and c['alive']==[True,False])
        require(c['aiOwner']==e['owner'] and c['text']==['Stop AI analysis','AI analysis stopped.'])
        require(len(c['saved'])==3 and len(set(c['saved']))==1)
        for k in ['live','end']:
            require(digest(Path(sys.argv[1])/(['one','two'][i]+'-'+k+'.png'))==c['screens'][k])
    return 'PASS'
rows=read(root/'ledger.json')
manifest=read(root/'hashes.json')
validate(rows,manifest)
print('70 IDs, 65 inherited, 5 reviewed')
import tempfile
from shutil import copytree
for case in ('hash','duplicate','missing','absent','build','request','contradiction','requestOnly','mock','session','secret','count','origin'):
    with tempfile.TemporaryDirectory() as tmp:
        target=Path(tmp)/'copy'
        copytree(root,target)
        rs=copy.deepcopy(rows)
        hashes=manifest.copy()
        f=target/'A04-10.json'
        e=read(f)
        if case=='duplicate': rs[1]=rs[0]
        elif case=='missing': rs.pop()
        elif case=='absent': f.unlink()
        elif case=='hash': hashes[f.name]='0'*64
        elif case=='build': e['binary']='bad'
        elif case=='request': e['cycles'][0]['stages'][0]=e['cycles'][1]['stages'][0]
        elif case=='contradiction': e['cycles'][0]['alive'][1]=True
        elif case=='requestOnly': e['cycles'][0]['stages']=e['cycles'][0]['stages'][:1]
        elif case=='mock': e['kind']='mock'
        elif case=='session': e['session']='other'
        elif case=='secret': e['test']='Bearer synthetic'
        elif case=='count': rs[0]['status']='FAIL'
        elif case=='origin': rs[0]['origin']=[]
        if case not in ('hash','absent'):
            f.write_text(json.dumps(e))
            hashes[f.name]=digest(f)
        try: validate(rs,hashes,target)
        except ValueError: print('rejected',case)
        else: raise ValueError('missed '+case)
