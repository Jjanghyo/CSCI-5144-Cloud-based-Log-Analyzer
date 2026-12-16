"""Four experiments, separate public and synthetic evaluations."""
import argparse,csv,json,random,time,statistics,uuid,platform,os,sys,hashlib
from pathlib import Path
from datetime import datetime,timezone,timedelta
from collections import Counter
from .core import *
from .cloud import upload,roundtrip

ROOT=Path('lsa_runs'); DEFAULT=ROOT/'normalized.jsonl'

def csvout(path,rows):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)

def metadata(root):
    dump(root/'environment.json',{'python':sys.version,'platform':platform.platform(),'cpu_count':os.cpu_count(),'time_utc':datetime.now(timezone.utc).isoformat()})

def ingestion(a):
    from .team_adapter import team_ingest
    stats=team_ingest(a.input,a.output,ROOT,a.year)
    stats['upload_seconds']=None
    if a.s3:
        run=uuid.uuid4().hex[:12]
        stats['s3_key']=f'raw-logs/lsa-final/{run}/openssh.jsonl'
        stats['upload_seconds']=upload(a.output,stats['s3_key'])
        if (ROOT/'quarantine.jsonl').stat().st_size:
            upload(ROOT/'quarantine.jsonl',f'quarantine/lsa-final/{run}/openssh.jsonl')
    dump(ROOT/'validation_summary.json',stats);csvout(ROOT/'results/experiment_1.csv',[stats]);print(json.dumps(stats,indent=2))
    if a.s3: upload(ROOT/'validation_summary.json',f'validation/lsa-final/{run}/summary.json')
    metadata(ROOT/'results')

def scenarios(seed=5144,n=360):
    """Synthetic independent scenario labels, not real attack ground truth.
    Same source+IP per scenario, unique between scenarios. Benign and malicious
    timing/count distributions overlap intentionally. No labels in input logs.
    """
    rng=random.Random(seed); rows=[]; labels={}; categories={}; base=datetime(2020,1,1,tzinfo=timezone.utc)
    for i in range(n):
        source='controlled-'+str(i//250);ip=f'192.0.2.{i%250+1}'; key=(source,ip)
        # scenario type chosen before event generation; labels are separate.
        kind = rng.choice([
            'normal',
            'normal',
            'mistakes',
            'busy_shared_ip',
            'brute_force',
            'slow_attack',
            'enumeration',
            'compromise',
            'noisy_single_ip'
        ])        
        labels[key]=kind in ('brute_force','slow_attack','enumeration','compromise');categories[key]=kind
        k = {
            'normal': 0,
            'mistakes': rng.randint(1, 4),
            'busy_shared_ip': rng.randint(3, 12),
            'brute_force': rng.randint(4, 15),
            'slow_attack': rng.randint(4, 12),
            'enumeration': rng.randint(3, 12),
            'compromise': rng.randint(2, 10),
            'noisy_single_ip': rng.randint(3, 12)
        }[kind]        
        step=rng.randint(80,220) if kind=='slow_attack' else rng.randint(5,70)
        user='account'+str(i)
        def event(j,status,username):
            return {'timestamp':(base+timedelta(seconds=i*3600+j*step)).isoformat(),'source':source,'source_ip':ip,'username':username,'status':status,'event_type':'login_'+status}
        for j in range(k): rows.append(event(j,'failure',f'{user}_{j}' if kind in ('enumeration','busy_shared_ip') else user))
        if kind in ('normal','mistakes','busy_shared_ip','compromise'):rows.append(event(k,'success',user))
    return rows,labels,categories

def eval_metrics(alerts,labels):
    predictions={(r['source'],r['source_ip']) for r in alerts};tp=fp=tn=fn=0
    for key,y in labels.items():
        p=key in predictions;tp+=bool(y and p);fp+=bool(not y and p);tn+=bool(not y and not p);fn+=bool(y and not p)
    def div(x,y):return x/y if y else 0.0
    return dict(tp=tp,tn=tn,fp=fp,fn=fn,accuracy=div(tp+tn,len(labels)),precision=div(tp,tp+fp),recall=div(tp,tp+fn),f1=div(2*tp,2*tp+fp+fn))

def controlled(seed):
    rows,labels,categories=scenarios(seed); write_jsonl(ROOT/f'evaluation/logs_{seed}.jsonl',rows)
    csvout(ROOT/f'evaluation/ground_truth_{seed}.csv',[{'source':k[0],'source_ip':k[1],'is_threat':int(v),'scenario':categories[k]} for k,v in labels.items()]);return rows,labels

def detection(a):
    rows,labels=controlled(a.seed); results=[]
    for name,base in [('individual_failure',True),('context_based',False)]:
        alerts,_=detect(rows,rules=load_rules(a.rules),baseline=base);results.append(dict(method=name,seed=a.seed,scenarios=len(labels),alerts=len(alerts),**eval_metrics(alerts,labels)))
    csvout(ROOT/'results/experiment_2.csv',results);dump(ROOT/'results/experiment_2_rules.json',load_rules(a.rules));metadata(ROOT/'results');print(json.dumps(results,indent=2))
    if a.input and Path(a.input).exists():
        public=read_jsonl(a.input);alerts,_=detect(public,rules=load_rules(a.rules));write_jsonl(ROOT/'detected_threats.jsonl',alerts);print('Public log alerts (unverified suspicious patterns):',len(alerts))
    else: print('No public normalized input found; synthetic evaluation only.')

def p95(values):return sorted(values)[max(0, __import__('math').ceil(.95*len(values))-1)] if values else 0

def measured(rows, rules=None, baseline=False):
    import psutil, threading
    proc=psutil.Process(); peak=[proc.memory_info().rss]; stop=threading.Event()
    def sample():
        while not stop.wait(.005):peak[0]=max(peak[0],proc.memory_info().rss)
    th=threading.Thread(target=sample,daemon=True);th.start();c0=time.process_time();t0=time.perf_counter()
    try:
        alerts,times=detect(rows,rules,baseline,measure=True)
        dt=time.perf_counter()-t0;cpu=time.process_time()-c0
    finally:stop.set();th.join()
    peak[0]=max(peak[0],proc.memory_info().rss)
    return alerts,dict(detection_seconds=dt,throughput_logs_sec=len(rows)/dt,mean_service_ms=statistics.mean(times) if times else 0,p95_service_ms=p95(times),peak_rss_mb=peak[0]/1048576,process_cpu_pct=100*cpu/dt)

def scalability(a):
    rows=read_jsonl(a.input); sizes=sorted(set(n for n in a.sizes if 0<n<=len(rows))|({len(rows)} if a.include_full else set()))
    if a.repeats<1:raise ValueError('repeats must be positive')
    if not sizes:raise ValueError('No requested size fits available normalized logs; choose smaller sizes')
    results=[]; runid=uuid.uuid4().hex[:12]; rules=load_rules(a.rules);dump(ROOT/'results/experiment_3_rules.json',rules); work=ROOT/'benchmark';work.mkdir(parents=True,exist_ok=True)
    for n in sizes:
        subset=rows[:n]; path=work/'input.jsonl';write_jsonl(path,subset)
        for rep in range(1,a.repeats+1):
            for mode in (['local','s3_roundtrip'] if a.s3 else ['local']):
                t0=time.perf_counter();transfer=None
                if mode=='s3_roundtrip':
                    dest=work/'retrieved.jsonl';transfer=roundtrip(path,f'experiments/lsa-final/{runid}/{n}/{rep}.jsonl',dest); batch=read_jsonl(dest)
                else:batch=read_jsonl(path)
                valid=[r for r in batch if validate_log(r)];alerts,metrics=measured(valid,rules);total=time.perf_counter()-t0
                row=dict(workload_size=n,mode=mode,rep=rep,processed=len(valid),alerts=len(alerts),transfer_seconds=transfer,batch_seconds=total,batch_throughput_logs_sec=len(valid)/total,**metrics);results.append(row);csvout(ROOT/'results/experiment_3.csv',results);print(n,rep,mode,round(total,3),flush=True)
    metadata(ROOT/'results')

def linux_ingestion(a):
    from .linux_adapter import linux_ingest

    stats = linux_ingest(
        a.input,
        a.output,
        ROOT,
        a.year
    )

    dump(ROOT / "linux_validation_summary.json", stats)

    csvout(
        ROOT / "results/experiment_linux.csv",
        [stats]
    )

    metadata(ROOT / "results")

    print(json.dumps(stats, indent=2))

def tradeoffs(a):
    if a.repeats<1:raise ValueError('repeats must be positive')
    rows,labels,categories=scenarios(a.seed); keys={k for k,v in categories.items() if v not in ('enumeration','compromise')}; rows=[r for r in rows if (r['source'],r['source_ip']) in keys];labels={k:v for k,v in labels.items() if k in keys};results=[]
    for threshold in [3,5,10]:
        for window in [60,300,600]:
            rules=load_rules()
            for name in rules:rules[name]['enabled']=name=='brute_force'
            rules['brute_force'].update(threshold=threshold,window_seconds=window)
            for rep in range(1,a.repeats+1):
                alerts,metrics=measured(rows,rules);results.append(dict(threshold=threshold,window_seconds=window,rep=rep,seed=a.seed,scenarios=len(labels),alerts=len(alerts),**eval_metrics(alerts,labels),**metrics))
    csvout(ROOT/'results/experiment_4.csv',results);metadata(ROOT/'results'); print('Saved',len(results),'runs')

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='command',required=True)
    q=sub.add_parser('ingestion');q.add_argument('--input',required=True);q.add_argument('--output',default=str(DEFAULT));q.add_argument('--year',type=int,default=2000);q.add_argument('--s3',action='store_true');q.add_argument('--team-collector',action='store_true',help='Compatibility flag; team collector is now always used');q.set_defaults(fn=ingestion)
    q=sub.add_parser('detection');q.add_argument('--input',default=str(DEFAULT));q.add_argument('--seed',type=int,default=5144);q.add_argument('--rules',default='config/threat_rules.json');q.set_defaults(fn=detection)
    q=sub.add_parser('scalability');q.add_argument('--input',default=str(DEFAULT));q.add_argument('--sizes',type=int,nargs='+',default=[1000,5000,10000,50000,100000,500000]);q.add_argument('--repeats',type=int,default=5);q.add_argument('--include-full',action='store_true');q.add_argument('--s3',action='store_true');q.add_argument('--rules',default='config/threat_rules.json');q.set_defaults(fn=scalability)
    q=sub.add_parser('tradeoffs');q.add_argument('--seed',type=int,default=3144);q.add_argument('--repeats',type=int,default=5);q.set_defaults(fn=tradeoffs)
    a=p.parse_args();a.fn(a)
    q = sub.add_parser("linux-ingestion")
    q.add_argument("--input", required=True)
    q.add_argument("--output",default=str(ROOT / "linux_normalized.jsonl"))
    q.add_argument("--year", type=int, default=2000)
    q.set_defaults(fn=linux_ingestion)

if __name__=='__main__': main()
