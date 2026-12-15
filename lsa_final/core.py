"""LSA experimental detector and strict authentication validation."""
import json, ipaddress, time
from collections import defaultdict, deque, Counter
from datetime import datetime, timezone, timedelta
from pathlib import Path

RULES = {name: {'enabled': True, 'threshold': 5, 'window_seconds': 300, 'severity': severity} for name, severity in [('brute_force','high'),('username_enumeration','medium'),('success_after_failures','high')]}
def dump(path, obj):
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True); path.write_text(json.dumps(obj,indent=2)+'\n',encoding='utf-8')

def write_jsonl(path, rows):
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('w',encoding='utf-8') as f:
        for row in rows: f.write(json.dumps(row,separators=(',',':'))+'\n')

def read_jsonl(path):
    with Path(path).open(encoding='utf-8') as f:
        return [json.loads(s) for s in f if s.strip()]

def timestamp(v):
    t=datetime.fromisoformat(v.replace('Z','+00:00'))
    if t.tzinfo is None: raise ValueError('timezone required')
    return t.timestamp()

def validate_log(log):
    try:
        for k in ('timestamp','source','event_type','username','source_ip','status'):
            if not isinstance(log[k],str) or not log[k].strip(): return False
        if log['status'] not in ('success','failure') or log['event_type'] != 'login_'+log['status']: return False
        timestamp(log['timestamp']); ipaddress.ip_address(log['source_ip'])
        return True
    except (ValueError,KeyError,TypeError,AttributeError,OverflowError): return False

def load_rules(path=None):
    return json.loads(Path(path).read_text(encoding='utf-8')) if path else json.loads(json.dumps(RULES))

def validate_rules(rules):
    if set(rules)!=set(RULES): raise ValueError('Expected all three named rule types')
    for r in rules.values():
        if type(r.get('enabled')) is not bool or type(r.get('threshold')) is not int or not 1<=r['threshold']<=10000 or type(r.get('window_seconds')) is not int or not 1<=r['window_seconds']<=86400 or r.get('severity') not in ('low','medium','high'): raise ValueError('Invalid rule configuration')

def detect(rows, rules=None, baseline=False, measure=False):
    """Batch detection with sliding event-time windows; cooldown per rule/group.
    Group brute force/enumeration by source+IP; success-after-failures by source+IP+user.
    Returns alerts and service-time measurements (not end-to-end alert latency).
    """
    rules=rules if rules is not None else load_rules(); validate_rules(rules)
    ordered=sorted(((timestamp(r['timestamp']),r) for r in rows),key=lambda x:x[0])
    histories={name:defaultdict(deque) for name in RULES}; counts=defaultdict(Counter); last={}; alerts=[]; times=[]
    # Each queue also has a global expiry FIFO, so inactive groups are removed.
    expiry={name:deque() for name in RULES}
    def emit(name,key,r,t,count,sev,cooldown):
        k=(name,key)
        if cooldown and k in last and t-last[k]<=cooldown:return
        if cooldown:last[k]=t
        alerts.append({'threat_type':name,'source':r['source'],'source_ip':r['source_ip'],'username':r['username'],'timestamp':r['timestamp'],'event_count':count,'severity':sev})
    for t,r in ordered:
        start=time.perf_counter_ns() if measure else 0
        ip=(r['source'],r['source_ip']); account=ip+(r['username'],); fail=r['status']=='failure'
        if baseline:
            if fail:emit('individual_failure',ip,r,t,1,'low',0)
        else:
            for name,rule in rules.items():
                if not rule['enabled']:continue
                window=rule['window_seconds']; fifo=expiry[name]; state=histories[name]
                while fifo and fifo[0][0]<t-window:
                    _,oldkey,olduser=fifo.popleft(); q=state[oldkey]; q.popleft()
                    if name=='username_enumeration':
                        c=counts[oldkey];c[olduser]-=1
                        if not c[olduser]:del c[olduser]
                        if not c:del counts[oldkey]
                    if not q:del state[oldkey]
                key=account if name=='success_after_failures' else ip
                if fail:
                    state[key].append(t);fifo.append((t,key,r['username']))
                    if name=='username_enumeration':counts[key][r['username']]+=1
                if name=='success_after_failures':
                    count=len(state.get(key,())) if not fail else 0
                elif name=='username_enumeration':count=len(counts.get(key,{})) if fail else 0
                else:count=len(state.get(key,())) if fail else 0
                if count>=rule['threshold']:emit(name,key,r,t,count,rule['severity'],window)
        if measure: times.append((time.perf_counter_ns()-start)/1e6)
    return alerts,times
