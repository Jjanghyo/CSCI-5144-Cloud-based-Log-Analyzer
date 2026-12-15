def brute_force(dataframe, threshold=5, window="5min"):
    fails = dataframe[dataframe.status == "failure"].sort_values("timestamp")
    alerts = []
    for ip, g in fails.groupby("source_ip"):
        counts = (g.assign(n=1).set_index("timestamp")["n"].rolling(window).sum())
        hits = counts[counts >= threshold]
        if not hits.empty:
            alerts.append({
                "rule": "brute_force", "entity": ip,
                "first_seen": hits.index[0], "count": int(hits.max()),
                "severity": "high",
            })
    return alerts

def password_spraying(dataframe, threshold=5, window="10min"):
    fails = dataframe[dataframe.status == "failure"].sort_values("timestamp")
    alerts = []
    for ip, g in fails.groupby("source_ip"):
        counts = (g.assign(n=1).set_index("timestamp")["n"].rolling(window).sum())
        hits = counts[counts >= threshold]
        if not hits.empty:
            alerts.append({
                "rule": "password_spraying", "entity": ip,
                "first_seen": hits.index[0], "count": int(hits.max()),
                "severity": "high",
            })
    return alerts

def distribute_attack(dataframe, threshold=5, window="10min"):
    fails = dataframe[dataframe.status == "failure"].sort_values("timestamp")
    alerts = []
    for ip, g in fails.groupby("source_ip"):
        counts = (g.assign(n=1).set_index("timestamp")["n"].rolling(window).sum())
        hits = counts[counts >= threshold]
        if not hits.empty:
            alerts.append({
                "rule": "distribute_attack", "entity": ip,
                "first_seen": hits.index[0], "count": int(hits.max()),
                "severity": "high",
            })
    return alerts

def compromise(dataframe, threshold=4):
    fails = dataframe[dataframe.status == "failure"].sort_values("timestamp")