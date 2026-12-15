
from collections import defaultdict
from datetime import datetime

SEVERITY = {
    "brute_force": "medium",
    "password_spraying": "high",
    "distributed_attack": "high",
    "success_after_failures": "critical"
}

def parse_timestamp(log):
    try:
        return datetime.fromisoformat(
            log["timestamp"].replace("Z", "+00:00")
        )
    except (KeyError, TypeError, ValueError):
        return None

def get_failed_logs(logs):
    return [
        log for log in logs
        if log.get("status") == "failure"
        and parse_timestamp(log) is not None
    ]

def detect_brute_force(logs, threshold=5, window_minutes=5):
    failed_logs = get_failed_logs(logs)
    groups = defaultdict(list)

    for log in failed_logs:
        ip = log.get("source_ip")
        username = log.get("username")

        if ip and username:
            groups[(ip, username)].append(log)

    threats = []

    for (ip, username), events in groups.items():
        events.sort(key=parse_timestamp)

        for event in events:
            current_time = parse_timestamp(event)
            recent = [
                item for item in events
                if 0 <= (current_time - parse_timestamp(item)).total_seconds()
                <= window_minutes * 60
            ]

            if len(recent) >= threshold:
                threats.append({
                    "rule": "brute_force",
                    "severity": SEVERITY["brute_force"],
                    "source_ip": ip,
                    "username": username,
                    "failed_attempts": len(recent),
                    "timestamp": event["timestamp"],
                    "description": (
                        f"{len(recent)} failed login attempts for {username} from {ip}"
                    )
                })
                break
    return threats

def detect_password_spraying(logs, threshold=5, window_minutes=5):
    failed_logs = get_failed_logs(logs)
    groups = defaultdict(list)

    for log in failed_logs:
        ip = log.get("source_ip")
        username = log.get("username")

        if ip and username:
            groups[ip].append(log)

    threats = []

    for ip, events in groups.items():
        events.sort(key=parse_timestamp)

        for event in events:
            current_time = parse_timestamp(event)
            recent = [
                item for item in events
                if 0 <= (current_time - parse_timestamp(item)).total_seconds() <= window_minutes * 60
            ]

            usernames = {
                item.get("username") for item in recent
                if item.get("username")
            }

            if len(usernames) >= threshold:
                threats.append({
                    "rule": "password_spraying",
                    "severity": SEVERITY["password_spraying"],
                    "source_ip": ip,
                    "targeted_accounts": sorted(usernames),
                    "targeted_account_count": len(usernames),
                    "timestamp": event["timestamp"],
                    "description": (
                        f"One IP attempted logins against {len(usernames)} different accounts"
                    )
                })
                break
    return threats

def detect_distributed_attack(logs, threshold=3, window_minutes=5):
    failed_logs = get_failed_logs(logs)
    groups = defaultdict(list)

    for log in failed_logs:
        username = log.get("username")
        ip = log.get("source_ip")

        if username and ip:
            groups[username].append(log)

    threats = []

    for username, events in groups.items():
        events.sort(key=parse_timestamp)

        for event in events:
            current_time = parse_timestamp(event)
            recent = [
                item for item in events
                if 0 <= (current_time - parse_timestamp(item)).total_seconds()
                <= window_minutes * 60
            ]

            source_ips = {
                item.get("source_ip") for item in recent
                if item.get("source_ip")
            }

            if len(source_ips) >= threshold:
                threats.append({
                    "rule": "distributed_attack",
                    "severity": SEVERITY["distributed_attack"],
                    "username": username,
                    "source_ips": sorted(source_ips),
                    "source_ip_count": len(source_ips),
                    "timestamp": event["timestamp"],
                    "description": (
                        f"{len(source_ips)} different IPs attempted to access {username}"
                    )
                })
                break
    return threats

def detect_success_after_failures(logs, threshold=5, window_minutes=10):
    valid_logs = [
        log for log in logs
        if log.get("status") in {"failure", "success"}
        and parse_timestamp(log) is not None
        and log.get("username")
    ]

    groups = defaultdict(list)

    for log in valid_logs:
        groups[log["username"]].append(log)

    threats = []

    for username, events in groups.items():
        events.sort(key=parse_timestamp)

        for event in events:
            if event.get("status") != "success":
                continue

            success_time = parse_timestamp(event)
            recent_failures = [
                item for item in events
                if item.get("status") == "failure"
                and 0 < (success_time - parse_timestamp(item)).total_seconds()
                <= window_minutes * 60
            ]

            if len(recent_failures) >= threshold:
                threats.append({
                    "rule": "success_after_failures",
                    "severity": SEVERITY["success_after_failures"],
                    "username": username,
                    "source_ip": event.get("source_ip"),
                    "failed_attempts": len(recent_failures),
                    "timestamp": event["timestamp"],
                    "description": (
                        f"{username} successfully logged in after {len(recent_failures)} failed attempts"
                    )
                })
                break
    return threats

def detect_all(logs):
    threats = []

    threats.extend(detect_brute_force(logs))
    threats.extend(detect_password_spraying(logs))
    threats.extend(detect_distributed_attack(logs))
    threats.extend(detect_success_after_failures(logs))

    return threats
