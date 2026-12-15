import json, logging, boto3, os, botocore
from datetime import datetime, timezone
from dotenv import load_dotenv
from pathlib import Path

load_dotenv()

file_path = Path("./output/OpenSSH_2k.jsonl")
logging.basicConfig(
    level=logging.INFO,
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(filename="log_collector.log", encoding="utf-8")
    ]
    )
logger = logging.getLogger(__name__)

def write_logs(read_path, write_path, quarantine_path):
    with read_path.open("r", encoding="utf-8") as read_file, \
            open(write_path, "w", encoding="utf-8") as write_file, \
            open(quarantine_path, "w", encoding="utf-8") as quarantine_file:
        valid_count = 0
        invalid_count = 0

        for line in read_file:
            try:
                tmp = json.loads(line)

                is_valid, reason = validate_log(tmp)

                if not is_valid:
                    logger.warning("Invalid log: %s", reason)
                    quarantine_file.write(json.dumps({
                        "raw_log": tmp,
                        "reason": reason
                    }) + "\n")
                    invalid_count += 1
                    continue

                valid_count += 1
                write_file.write(json.dumps(tmp) + "\n")

            except json.JSONDecodeError as e:
                logger.warning("Invalid JSON Decode: %s", e)
                quarantine_file.write(json.dumps({
                    "raw_log": line.strip()[:500],
                    "reason": f"Invalid JSON: {e.msg}"
                }) + "\n")
                invalid_count += 1
                continue

        logger.info("Successfully finished: valid: %d, invalid: %d", valid_count, invalid_count)
        return valid_count, invalid_count
def validate_log(log):
    def validate_text(value, max_length=500):
        if not isinstance(value, str):
            return False

        if not value.strip():
            return False

        if len(value) > max_length:
            return False

        if any(ord(c) < 32 and c not in "\t" for c in value):
            return False

        return True
    if not isinstance(log, dict):
        return False, "Record must be a JSON object"

    if not validate_text(log.get("username"), 100):
        return False, "Invalid username"

    if not validate_text(log.get("source"), 100):
        return False, "Invalid source"

    if not validate_text(log.get("event_type"), 100):
        return False, "Invalid event_type"

    if "username" not in log or "status" not in log:
        return False, "Missing required fields"

    status = log.get("status")
    if not isinstance(status, str):
        return False, "Invalid status"

    if status not in {"success", "failure", "unknown"}:
        return False, "Invalid status"

    if not isinstance(log.get("timestamp"), str):
        return False, "Invalid timestamp"

    try:
        dt = datetime.fromisoformat(
            log["timestamp"].replace("Z", "+00:00")
        )

        if dt.tzinfo is None:
            return False, "Timezone information is required"
    except ValueError:
        return False, "Invalid timestamp format"

    if "source_ip" not in log:
        return False, "Missing source_ip"

    if log["source_ip"] is not None:
        import ipaddress
        if not isinstance(log["source_ip"], str):
            return False, "Invalid IP address"
        try:
            ipaddress.ip_address(log["source_ip"])
        except (ValueError, TypeError):
            return False, "Invalid IP address"

    if "event_type" not in log:
        return False, "Missing event_type"

    if "source" not in log:
        return False, "Missing source"

    return True, ""

def build_s3_key(filename, prefix):
    now = datetime.now(timezone.utc)
    date_path = now.strftime("%Y/%m/%d")

    return f"{prefix}/{date_path}/{Path(filename).stem}/{Path(filename).name}"

def upload_to_s3(file_path, filename, prefix):
    bucket_name = os.getenv("S3_BUCKET")
    region = os.getenv("AWS_DEFAULT_REGION", "us-east-2")

    if not bucket_name:
        logger.error("S3_BUCKET environment variable is not set")
        raise RuntimeError("S3_BUCKET environment variable is not set")

    s3 = boto3.client("s3", region_name=region)

    s3_key = build_s3_key(filename, prefix)

    try:
        s3.upload_file(
            file_path,
            bucket_name,
            s3_key,
            ExtraArgs={"ServerSideEncryption": "AES256"}
        )
        logger.info("Successfully uploaded to S3: %s", s3_key)

    except botocore.exceptions.ClientError as e:
        logger.error("Failed to upload file to S3")
        raise RuntimeError("Failed to upload file to S3")

if __name__ == "__main__":
    data = Path("./data")
    output_dir = Path("./output")
    output_dir.mkdir(parents=True, exist_ok=True)

    valids = 0
    invalids = 0

    for input_path in sorted(data.glob("*.jsonl")):
        if not input_path.exists():
            logger.warning("File not found: %s", input_path)
            continue

        output_path = output_dir / input_path.name
        quarantine_path = Path("./output/quarantine") / input_path.name
        quarantine_path.parent.mkdir(parents=True, exist_ok=True)

        valid_count, invalid_count = write_logs(input_path, output_path, quarantine_path)

        valids += valid_count
        invalids += invalid_count

        if invalid_count > 0:
            upload_to_s3(quarantine_path, input_path.name, "quarantine")
        if valid_count > 0:
            upload_to_s3(output_path, input_path.name, "raw-logs")
        else:
            logger.info("No valid logs to upload for %s.", input_path.name)

    logger.info("Total valid logs: %d, Total invalid logs: %d", valids, invalids)
