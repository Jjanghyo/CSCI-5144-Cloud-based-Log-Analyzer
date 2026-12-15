"""LSA experimental detector and strict authentication validation."""
import json, ipaddress, time
from collections import defaultdict, deque, Counter
from datetime import datetime, timezone, timedelta
from pathlib import Path

RULES = {
    "brute_force": {
        "enabled": True,
        "threshold": 5,
        "window_seconds": 300,
        "severity": "high"
    },
    "password_spraying": {
        "enabled": True,
        "threshold": 5,
        "window_seconds": 600,
        "severity": "high"
    },
    "distributed_attack": {
        "enabled": True,
        "threshold": 5,
        "window_seconds": 600,
        "severity": "medium"
    },
    "success_after_failures": {
        "enabled": True,
        "threshold": 3,
        "window_seconds": 300,
        "severity": "critical"
    }
}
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
    if set(rules) != set(RULES):
        raise ValueError("Invalid rule configuration")

    for rule in rules.values():
        if type(rule.get("enabled")) is not bool:
            raise ValueError("enabled must be boolean")

        if type(rule.get("threshold")) is not int:
            raise ValueError("threshold must be integer")

        if not 1 <= rule["threshold"] <= 10000:
            raise ValueError("Invalid threshold")

        if type(rule.get("window_seconds")) is not int:
            raise ValueError("window_seconds must be integer")

        if not 1 <= rule["window_seconds"] <= 86400:
            raise ValueError("Invalid time window")

        if rule.get("severity") not in (
            "low", "medium", "high", "critical"
        ):
            raise ValueError("Invalid severity")

def calculate_severity(rule_name, event_count, threshold, configured):
    base_scores = {
        "low": 25,
        "medium": 50,
        "high": 70,
        "critical": 90
    }
    score = base_scores[configured]
    if event_count >= threshold * 2:
        score += 15
    score = min(score, 100)
    if score >= 90:
        severity = "critical"
    elif score >= 70:
        severity = "high"
    elif score >= 50:
        severity = "medium"
    else:
        severity = "low"
    return score, severity

def detect(rows, rules=None, baseline=False, measure=False):
    """Batch detection with sliding event-time windows; cooldown per rule/group.
    Group brute force/enumeration by source+IP; success-after-failures by source+IP+user.
    Returns alerts and service-time measurements (not end-to-end alert latency).
    """
    rules = rules if rules is not None else load_rules()
    validate_rules(rules)
    ordered = sorted(
        ((timestamp(r["timestamp"]), r) for r in rows),
        key=lambda x: x[0]
    )

    brute = defaultdict(deque)
    spraying = defaultdict(deque)
    distributed = defaultdict(deque)
    compromise = defaultdict(deque)
    last_alert = {}
    alerts = []
    times = []

    def prune(queue, current, window):
        while queue and queue[0][0] < current - window:
            queue.popleft()

    def emit(name, key, row, current, count):
        window = rules[name]["window_seconds"]
        alert_key = (name, key)
        if alert_key in last_alert:
            if current - last_alert[alert_key] < window:
                return
        last_alert[alert_key] = current
        score, severity = calculate_severity(
            name,
            count,
            rules[name]["threshold"],
            rules[name]["severity"]
        )
        alerts.append({
            "threat_type": name,
            "source": row["source"],
            "source_ip": row["source_ip"],
            "username": row["username"],
            "timestamp": row["timestamp"],
            "event_count": count,
            "severity_score": score,
            "severity": severity
        })
        
    for current, row in ordered:
        start = time.perf_counter_ns() if measure else 0
        source = row["source"]
        ip = row["source_ip"]
        username = row["username"]
        status = row["status"]
        ip_key = (source, ip)
        account_key = (source, username)
        brute_key = (source, ip, username)
        if baseline:
            if status == "failure":
                alerts.append({
                    "threat_type": "individual_failure",
                    "source": source,
                    "source_ip": ip,
                    "username": username,
                    "timestamp": row["timestamp"],
                    "event_count": 1,
                    "severity_score": 10,
                    "severity": "low"
                })
        else:
            # Brute force
            if rules["brute_force"]["enabled"]:
                q = brute[brute_key]
                window = rules["brute_force"]["window_seconds"]
                prune(q, current, window)
                if status == "failure":
                    q.append((current, username))

                    if len(q) >= rules["brute_force"]["threshold"]:
                        emit(
                            "brute_force",
                            brute_key,
                            row,
                            current,
                            len(q)
                        )
            # Password spraying
            if rules["password_spraying"]["enabled"]:
                q = spraying[ip_key]
                window = rules["password_spraying"]["window_seconds"]
                prune(q, current, window)
                if status == "failure":
                    q.append((current, username))

                    distinct_users = {
                        user for _, user in q
                    }
                    if len(distinct_users) >= rules["password_spraying"]["threshold"]:
                        emit(
                            "password_spraying",
                            ip_key,
                            row,
                            current,
                            len(distinct_users)
                        )
            # Distributed attack
            if rules["distributed_attack"]["enabled"]:
                q = distributed[account_key]
                window = rules["distributed_attack"]["window_seconds"]
                prune(q, current, window)
                if status == "failure":
                    q.append((current, ip))

                    distinct_ips = {
                        address for _, address in q
                    }
                    if len(distinct_ips) >= rules["distributed_attack"]["threshold"]:
                        emit(
                            "distributed_attack",
                            account_key,
                            row,
                            current,
                            len(distinct_ips)
                        )
            # Successful login after failures
            if rules["success_after_failures"]["enabled"]:
                q = compromise[brute_key]
                window = rules["success_after_failures"]["window_seconds"]
                prune(q, current, window)
                if status == "failure":
                    q.append((current, username))
                elif status == "success":

                    if len(q) >= rules["success_after_failures"]["threshold"]:
                        emit(
                            "success_after_failures",
                            brute_key,
                            row,
                            current,
                            len(q)
                        )
                    q.clear()
        if measure:
            times.append(
                (time.perf_counter_ns() - start) / 1e6
            )
    return alerts, times