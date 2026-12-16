import argparse
import hashlib
import json
import os
import uuid

from datetime import datetime, timezone
from pathlib import Path

import boto3

from dotenv import load_dotenv

from .core import detect, load_rules
from .team_adapter import auth_record

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RULES = ROOT / "config" / "threat_rules.json"

def get_aws_config():
    """Load AWS configuration and create an S3 client."""

    load_dotenv()
    bucket = os.getenv("S3_BUCKET")
    region = os.getenv("AWS_DEFAULT_REGION", "us-east-2")
    if not bucket:
        raise ValueError(
            "S3_BUCKET is not configured. "
            "Add it to your .env file."
        )
    s3 = boto3.client(
        "s3",
        region_name=region
    )
    return s3, bucket, region

def load_logs_from_s3(s3, bucket, prefix):
    logs = []
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(
        Bucket=bucket,
        Prefix=prefix
    ):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if not key.endswith(".jsonl"):
                continue
            response = s3.get_object(
                Bucket=bucket,
                Key=key
            )
            content = response["Body"].read().decode("utf-8")
            for line in content.splitlines():
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                    if not isinstance(record, dict):
                        continue
                    normalized = auth_record(record)
                    if normalized is None:
                        continue
                    normalized["source_file"] = key
                    logs.append(normalized)
                except (json.JSONDecodeError, TypeError):
                    continue
    return logs

def calculate_alert_id(alert):
    """
    Generate a deterministic ID.

    Reprocessing the same detection result should not create
    another copy of the same alert.
    """

    identity = {
        "threat_type": alert.get("threat_type"),
        "source": alert.get("source"),
        "source_ip": alert.get("source_ip"),
        "username": alert.get("username"),
        "timestamp": alert.get("timestamp"),
        "event_count": alert.get("event_count")
    }
    raw = json.dumps(
        identity,
        sort_keys=True
    )
    return hashlib.sha256(
        raw.encode("utf-8")
    ).hexdigest()


def get_existing_alert_ids(s3, bucket):
    """Retrieve IDs of previously stored experimental alerts."""

    existing = set()
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(
        Bucket=bucket,
        Prefix="alerts/lsa-final/"
    ):
        for obj in page.get("Contents", []):
            response = s3.get_object(
                Bucket=bucket,
                Key=obj["Key"]
            )
            content = response["Body"].read().decode("utf-8")
            for line in content.splitlines():
                if not line.strip():
                    continue
                try:
                    alert = json.loads(line)
                    if not isinstance(alert, dict):
                        continue
                    alert_id = alert.get("alert_id")
                    if not alert_id:
                        alert_id = calculate_alert_id(alert)
                    existing.add(alert_id)
                except (json.JSONDecodeError, TypeError):
                    continue
    return existing


def deduplicate_alerts(alerts, existing_ids):
    """Remove alerts that have already been stored."""

    new_alerts = []
    for alert in alerts:
        alert_id = calculate_alert_id(alert)
        if alert_id in existing_ids:
            continue
        alert["alert_id"] = alert_id
        new_alerts.append(alert)
        existing_ids.add(alert_id)
    return new_alerts


def save_alerts_to_s3(s3, bucket, alerts):
    """Save newly generated alerts as JSONL in S3."""

    if not alerts:
        return None
    now = datetime.now(timezone.utc)
    run_id = uuid.uuid4().hex[:8]
    key = (
        f"alerts/lsa-final/"
        f"{now:%Y/%m/%d}/"
        f"alerts-{now:%Y%m%dT%H%M%SZ}-{run_id}.jsonl"
    )
    content = "\n".join(
        json.dumps(alert, ensure_ascii=False)
        for alert in alerts
    ) + "\n"
    s3.put_object(
        Bucket=bucket,
        Key=key,
        Body=content.encode("utf-8"),
        ContentType="application/x-ndjson",
        ServerSideEncryption="AES256"
    )
    print(f"Saved {len(alerts)} new alerts to S3:")
    print(key)
    return key


def send_sns_notifications(alerts, region, s3, bucket, max_notifications=20):
    topic_arn = os.getenv("SNS_TOPIC_ARN")
    if not topic_arn:
        raise ValueError(
            "SNS_TOPIC_ARN is not configured."
        )
    sns = boto3.client(
        "sns",
        region_name=region
    )
    important = [
        alert
        for alert in alerts
        if alert["severity"] in ("high", "critical")
    ]
    important = important[:max_notifications]
    for alert in important:
        severity = alert["severity"].upper()
        subject = (
            f"[{severity}] "
            f"{alert['threat_type']}"
        )[:100]
        message = (
            "Cloud Log Analyzer Security Alert\n\n"
            f"Threat: {alert['threat_type']}\n"
            f"Severity: {severity}\n"
            f"Severity Score: {alert['severity_score']}\n"
            f"Source: {alert['source']}\n"
            f"Source IP: {alert['source_ip']}\n"
            f"Username: {alert['username']}\n"
            f"Event Count: {alert['event_count']}\n"
            f"Timestamp: {alert['timestamp']}\n"
            f"Alert ID: {alert['alert_id']}\n"
        )
        sns.publish(
            TopicArn=topic_arn,
            Subject=subject,
            Message=message
        )
        s3.put_object(
            Bucket=bucket,
            Key=(
                "notifications/lsa-final/"
                f"{alert['alert_id']}.json"
            ),
            Body=json.dumps({
                "alert_id": alert["alert_id"],
                "notified_at": datetime.now(
                    timezone.utc
                ).isoformat(),
                "severity": severity
            }),
            ContentType="application/json"
        )
        print(
            f"Notification sent: {alert['alert_id']}"
        )

def main():
    parser = argparse.ArgumentParser(
        description="Cloud Log Analyzer alert pipeline"
    )
    parser.add_argument(
        "--prefix",
        default=None,
        help="S3 prefix containing JSONL authentication logs"
    )
    parser.add_argument(
        "--rules",
        default=str(DEFAULT_RULES)
    )
    parser.add_argument(
        "--notify",
        action="store_true",
        help="Send high and critical alerts through SNS"
    )
    args = parser.parse_args()
    load_dotenv()
    prefix = (
        args.prefix
        or os.getenv(
            "LSA_LOG_PREFIX",
            "raw-logs/lsa-final/"
        )
    )
    if args.notify and not os.getenv("SNS_TOPIC_ARN"):
        raise ValueError(
            "Set SNS_TOPIC_ARN before using --notify."
        )
    s3, bucket, region = get_aws_config()
    print("Cloud Log Analyzer Alert Pipeline")
    print("---------------------------------")
    print(f"Bucket: {bucket}")
    print(f"Log prefix: {prefix}")
    logs = load_logs_from_s3(
        s3,
        bucket,
        prefix
    )
    print(f"Loaded logs: {len(logs)}")
    if not logs:
        print("No valid authentication logs found.")
        return
    rules = load_rules(args.rules)
    alerts, _ = detect(
        logs,
        rules=rules
    )
    print(f"Detected patterns: {len(alerts)}")
    if not alerts:
        print("No suspicious patterns detected.")
        return
    for alert in alerts:
        alert["alert_id"] = calculate_alert_id(alert)
    existing_ids = get_existing_alert_ids(
        s3,
        bucket
    )
    new_alerts = deduplicate_alerts(
        alerts,
        existing_ids
    )
    print(f"New alerts: {len(new_alerts)}")
    if new_alerts:

        save_alerts_to_s3(
            s3,
            bucket,
            new_alerts
        )
    else:
        print("No new alerts to save.")
    if args.notify:
        notified_ids = get_notified_alert_ids(
            s3,
            bucket
        )
        pending_notifications = [
            alert
            for alert in alerts
            if (
                alert["severity"] in ("high", "critical")
                and alert["alert_id"] not in notified_ids
            )
        ]
        print(
            f"Pending notifications: "
            f"{len(pending_notifications)}"
        )
        send_sns_notifications(
            pending_notifications,
            region,
            s3,
            bucket
        )
    else:
        print(
            "SNS notifications skipped. "
            "Run with --notify to enable them."
        )
        
def get_notified_alert_ids(s3, bucket):
    notified = set()
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(
        Bucket=bucket,
        Prefix="notifications/lsa-final/"
    ):
        for obj in page.get("Contents", []):
            filename = obj["Key"].rsplit("/", 1)[-1]
            if filename.endswith(".json"):
                notified.add(filename[:-5])
    return notified

if __name__ == "__main__":
    main()