
import json
from pathlib import Path
from rules import detect_all
import hashlib, os
import boto3
from datetime import datetime, timezone
from dotenv import load_dotenv

load_dotenv()

INPUT_PATH = Path("./output/OpenSSH_2k.jsonl")
OUTPUT_PATH = Path("./output/threats.jsonl")

def alert_entity(t):
    if t["rule"] == "brute_force":
        return f"{t.get('source_ip')}|{t.get('username')}"
    if t["rule"] == "password_spraying":
        return str(t.get("source_ip"))
    return str(t.get("username") or t.get("source_ip"))

def alert_id(t):
    raw = f"{t['rule']}|{alert_entity(t)}|{t['timestamp']}"
    return hashlib.sha1(raw.encode()).hexdigest()[:12]

def upload_and_notify(threats):
    bucket = os.getenv("S3_BUCKET")
    topic = os.getenv("SNS_TOPIC_ARN")
    region = os.getenv("AWS_DEFAULT_REGION", "us-east-2")
    s3 = boto3.client("s3", region_name=region)
    sns = boto3.client("sns", region_name=region)

    seen = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="alerts/"):
        for obj in page.get("Contents", []):
            body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode("utf-8")
            seen |= {json.loads(l)["alert_id"] for l in body.splitlines() if l.strip()}

    new = []
    for t in threats:
        t["alert_id"] = alert_id(t)
        if t["alert_id"] not in seen:
            new.append(t)
    if not new:
        print("No new alerts.")
        return

    now = datetime.now(timezone.utc)
    key = f"alerts/{now:%Y/%m/%d}/alerts-{now:%Y%m%dT%H%M%SZ}.jsonl"
    s3.put_object(Bucket=bucket, Key=key, ServerSideEncryption="AES256",
                  Body="\n".join(json.dumps(t) for t in new).encode())
    print(f"Stored {len(new)} new alert(s) at {key}")

    important = [t for t in new if t["severity"] in ("high", "critical")]
    for t in important[:20]:                      # cap so a big attack can't flood your inbox
        sns.publish(TopicArn=topic,
                    Subject=f"[{t['severity'].upper()}] {t['rule']}"[:100],
                    Message=f"{t['description']}\nat {t['timestamp']}\nid {t['alert_id']}")

def load_logs(file_path):
    logs = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            try:
                log = json.loads(line)
                if isinstance(log, dict):
                    logs.append(log)
            except json.JSONDecodeError:
                continue

    return logs

def save_threats(threats, file_path):
    file_path.parent.mkdir(parents=True, exist_ok=True)

    with open(file_path, "w", encoding="utf-8") as file:
        for threat in threats:
            file.write(json.dumps(threat) + "\n")

def main():
    logs = load_logs(INPUT_PATH)
    threats = detect_all(logs)

    save_threats(threats, OUTPUT_PATH)

    if os.getenv("S3_BUCKET") and os.getenv("SNS_TOPIC_ARN"):
        upload_and_notify(threats)

    print(f"Total logs: {len(logs)}")
    print(f"Detected threats: {len(threats)}")

    for threat in threats:
        print(
            f"[{threat['severity'].upper()}] {threat['rule']}: {threat['description']}"
        )

    print(f"Results saved to: {OUTPUT_PATH}")

if __name__ == "__main__":
    main()
