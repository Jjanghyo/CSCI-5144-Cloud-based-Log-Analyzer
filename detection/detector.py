
import json
from pathlib import Path
from rules import detect_all

INPUT_PATH = Path("./output/OpenSSH_2k.jsonl")
OUTPUT_PATH = Path("./output/threats.jsonl")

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

    print(f"Total logs: {len(logs)}")
    print(f"Detected threats: {len(threats)}")

    for threat in threats:
        print(
            f"[{threat['severity'].upper()}] {threat['rule']}: {threat['description']}"
        )

    print(f"Results saved to: {OUTPUT_PATH}")

if __name__ == "__main__":
    main()
