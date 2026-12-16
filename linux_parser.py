
import json, ipaddress
from datetime import datetime, timezone
from pathlib import Path

INPUT_FILE = Path("data/Linux_2k.log")
OUTPUT_FILE = Path("data/Linux_2k.jsonl")

def parse_timestamp(value):
    try:
        dt = datetime.strptime(
            f"2005 {value}",
            "%Y %b %d %H:%M:%S"
        )
        dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    except ValueError:
        return None

def extract_ip(message):
    for field in ["rhost=", "from "]:
        if field in message:
            remaining = message.split(field, 1)[1].strip()

            if not remaining:
                continue

            value = remaining.split()[0]
            value = value.rstrip(":,;)")

            try:
                ipaddress.ip_address(value)
                return value
            except ValueError:
                continue

    return None

def extract_username(message):
    patterns = [
        "invalid user ",
        "for invalid user ",
        "for ",
        "for user ",
    ]

    for pattern in patterns:
        if pattern in message:
            value = message.split(pattern, 1)[1].split()[0]
            value = value.rstrip(",:;)")
            if value and value.lower() not in ["unknown", "none"]:
                return value

    for field in ["user="]:
        for token in message.split():
            if token.startswith(field):
                value = token[len(field):].rstrip(",:;)")
                return value if value else None

    return None

def is_login_related(message):
    msg = message.lower()

    patterns = [
        "authentication failure",
        "failed password",
        "accepted password",
        "accepted publickey",
        "invalid user",
        "too many authentication failures",
        "maximum authentication attempts exceeded",
        "session opened",
        "session closed",
        "login failed",
        "login successful",
        "pam_unix",
        "user unknown",
        "authentication succeeded",
        "password incorrect"
    ]

    return any(pattern in msg for pattern in patterns)

def classify_event(message):
    msg = message.lower()

    if "accepted password" in msg or "accepted publickey" in msg:
        return "login_success", "success"
    if "failed password" in msg or "login failed" in msg:
        return "login_failed", "failure"
    if "invalid user" in msg:
        return "invalid_user", "failure"
    if "authentication failure" in msg:
        return "authentication_failure", "failure"
    if "too many authentication failures" in msg:
        return "too_many_auth_failures", "failure"
    if "maximum authentication attempts exceeded" in msg:
        return "too_many_auth_failures", "failure"
    if "login successful" in msg or "authentication succeeded" in msg:
        return "login_success", "success"
    if "session opened" in msg:
        return "session_opened", "success"
    if "session closed" in msg:
        return "session_closed", "unknown"
    if "pam_unix" in msg:
        return "pam_event", "unknown"

    return "login_other", "unknown"

def parse_line(line):
    parts = line.strip().split()

    if len(parts) < 5:
        return None

    timestamp = parse_timestamp(" ".join(parts[:3]))
    hostname = parts[3]

    process_id = None
    message_start = 4

    if "[" in parts[4] and "]" in parts[4]:
        process_id = parts[4].split("[", 1)[1].split("]", 1)[0]
        message_start = 5
    elif parts[4].endswith(":"):
        message_start = 5

    message = " ".join(parts[message_start:])

    if not is_login_related(message):
        return None

    event_type, status = classify_event(message)

    return {
        "timestamp": timestamp,
        "username": extract_username(message),
        "source_ip": extract_ip(message),
        "event_type": event_type,
        "status": status,
        "source": "linux",
        "hostname": hostname,
        "process_id": process_id,
        "raw_message": message
    }

def main():
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    converted = 0
    filtered = 0
    unparsed = 0

    with INPUT_FILE.open("r", encoding="utf-8", errors="replace") as infile, \
            OUTPUT_FILE.open("w", encoding="utf-8") as outfile:

        for line in infile:
            if not line.strip():
                continue

            record = parse_line(line)

            if record is None:
                filtered += 1
                continue

            if record["event_type"] == "unparsed":
                unparsed += 1

            outfile.write(json.dumps(record, ensure_ascii=False) + "\n")
            converted += 1

    print(f"Converted: {converted}")
    print(f"Filtered: {filtered}")
    print(f"Unparsed: {unparsed}")
    print(f"Output: {OUTPUT_FILE}")

if __name__ == "__main__":
    main()
