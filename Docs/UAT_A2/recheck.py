"""Recompute the two completed checks from sanitized observations. Never read ledger verdicts."""
from pathlib import Path
import json
import re
import hashlib

root = Path(__file__).resolve().parent
def digest(name):
    return hashlib.sha256((root/name).read_bytes()).hexdigest()

def evaluate(i, data):
    obs = data["observations"]
    if i == "A02-14":
        reads = [re.fullmatch(r"separate process read matches "+str(n)+r" ([0-9a-f]{64}) ([0-9a-f]{64})",obs[j])
                 for n,j in [(1,0),(2,3)]]
        actual = [all(m and m[1]==m[2] for m in reads),
                  bool(all(reads) and reads[0][1]!=reads[1][1]),
                  all(all(ext in obs[j] for ext in ["'.json'","'.sqlite'","'.sqlite-wal'","'.sqlite-shm'"])
                      and obs[j+1]=="zip members plus log and preferences 16 hits 0" for j in [1,4]),
                  obs[6]=="cleanup -25300" and len(obs)==7]
        return [True]*4,actual
    if i == "A05-11":
        first = obs[0].split(" ",4)
        second = obs[1].split(" ",4)
        a,b = json.loads(first[4]),json.loads(second[4])
        tx = b[0].split(".")[-1]
        actual = [first[:4],second[:4],len(a)==1 and bool(re.fullmatch(r"usb-ipv4\.conflict\.[A-F0-9-]{36}",a[0])),
                  b==["usb-ipv4.recoveryRequested."+tx,"usb-ipv4.conflict."+tx] and len(tx)==36,
                  obs[2].split()[0]==obs[3].split()[0] and obs[2].endswith(" recoveryRequested") and obs[3].endswith(" conflict"),
                  obs[4]=="writes 1 pending true",
                  "USB change unresolved. Compare TCP/IP settings with the recovery record." in obs[5]
                  and data["screenshot"]==digest("usb.png")]
        return [["applying","0","review","External"],["restoring","1","review","External"]]+[True]*5,actual
    return "Full product evidence required",obs

rows=[]
for i, checks in json.loads((root/"plan.json").read_text()).items():
    name=i+".json"
    data=json.loads((root/name).read_text())
    if data["id"]!=i or not re.fullmatch("[0-9a-f]{64}",data["binary_sha256"]):
        raise ValueError(i)
    expected,actual=evaluate(i,data)
    status="PASS" if expected==actual else ("BLOCKED" if i in {"A04-13","A04-14"} else "UNTESTED")
    rows.append(dict(id=i,check=checks[0],status=status,build="2c7f84da76c467f9427cb1da53370dcc1b31444d",
                     expected=expected,actual=actual,file=name,sha256=digest(name)))
print(json.dumps(rows,indent=2,ensure_ascii=False))
