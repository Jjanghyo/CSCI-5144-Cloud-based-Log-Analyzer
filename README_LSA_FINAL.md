# Adrien branch — LSA experiment extension (updated team architecture)

Repository: https://github.com/Jjanghyo/CSCI-5144-Cloud-based-Log-Analyzer.git

This is an overlay for the existing repository, not a separate project. Do not replace team files or merge Ian's open PR automatically. Based on public main source reviewed on Dec 14, 2026. Main contains `openssh_parser.py`, `log_collector.py`, `dashboard.py` and `detection/`. The contents of `detection/` and the `Adrien` branch could not be retrieved, so the experimental detector is explicitly separate; do not describe it as an evaluation of the existing team's detector unless integrated and verified. The dashboard patch checks expected placeholders and stops if the file has changed. No GitHub changes have been made remotely.

## 1. Install on Adrien branch (PowerShell, existing repo root)

```powershell
git remote -v
git switch Adrien
git status
git fetch origin
git merge origin/main
```
Stop if merge reports conflicts. Commit your intended work before merging. If Adrien doesn't exist locally, use `git switch --track origin/Adrien` if it exists remotely, otherwise `git switch -c Adrien origin/main`.

Extract the ZIP into the root of this repository. Review any same-name file before overwriting. No team file is included in the ZIP. Add these entries to the existing `.gitignore` (and exclude them from Docker context):

```
.venv/
.venv312/
.env
__pycache__/
*.pyc
data/public/
lsa_runs/
output/
.streamlit/secrets.toml
```

Use Python 3.12 (existing pinned NumPy may not support newer Python). If missing: `winget install -e --id Python.Python.3.12`, then reopen PowerShell.

```powershell
py -3.12 --version
py -3.12 -m venv .venv312
$py = (Resolve-Path .\.venv312\Scripts\python.exe).Path
& $py -m pip install --upgrade pip
& $py -m pip install --only-binary=:all: -r requirements.txt -r requirements-lsa.txt
& $py -m pip install boto3 python-dotenv
& $py -m pip check
& $py -m unittest discover -s tests -p test_lsa_extension.py -v
```
The real team integration test is skipped if team modules are absent. On your machine it should run. Repeat `$py = ...` after reopening PowerShell. Do not proceed on test errors.

## 2. Experiment 1 — ingestion and validation

Start with team's existing sample, if present:

```powershell
Get-ChildItem data -Recurse -Filter '*.log'
& $py -m lsa_final.experiment ingestion --input data/OpenSSH_2k.log
Import-Csv lsa_runs/results/experiment_1.csv | Format-List
```

If not present or for the full dataset, use LogHub's archive (public, unlabeled):

```powershell
New-Item -ItemType Directory -Force data\public
Invoke-WebRequest 'https://zenodo.org/records/8196385/files/SSH.tar.gz?download=1' -OutFile data\public\SSH.tar.gz
Get-FileHash data\public\SSH.tar.gz -Algorithm MD5
```
Expected published checksum: a44e40b4348697dabf2bba56885e0a38. If mismatched, stop.

```powershell
tar -xzf data\public\SSH.tar.gz -C data\public
$log = Get-ChildItem data\public -Recurse -File -Filter '*.log' | Sort-Object Length -Descending | Select-Object -First 1
$log.FullName
& $py -m lsa_final.experiment ingestion --input $log.FullName
Import-Csv lsa_runs/results/experiment_1.csv | Format-List
```

This now always invokes the team's `openssh_parser.parse_line` and `log_collector.write_logs(read_path, write_path, quarantine_path)`. `--team-collector` is accepted for backwards compatibility but is no longer needed. Team parser retains additional metadata and categories. The adapter assigns calendar anchor 2000 and assumed UTC, advances year on observed Dec-to-Jan transition; source year and timezone are unknown. It preserves the team parser's original timestamp. A team parser error is represented as invalid rather than dropped.

Artifacts: `team_parsed.jsonl`, `collector_validated.jsonl`, `quarantine.jsonl`, `normalized.jsonl`, `validation_summary.json` and `results/experiment_1.csv` under `lsa_runs/`. `raw = blank + team_collector_valid + team_collector_invalid`; `team_collector_valid = supported + unsupported`; `supported = valid + auth_missing_fields`. `invalid = team_collector_invalid + auth_missing_fields`, so it overlaps the supported category. Parsing rate = records with parsed timestamp/non-unparsed type divided by nonblank records. Detection eligibility rate = valid / supported (after collector validation). Repeated messages not expanded. Detection uses explicit failed-password and accepted-password/publickey lines, not related PAM/invalid-user/session messages. Hostname identifies server, and original source/type are retained. Dataset SHA256 and category counts are reported.

## 3. Experiment 2 — detection effectiveness

```powershell
& $py -m lsa_final.experiment detection
Import-Csv lsa_runs/results/experiment_2.csv | Format-Table -AutoSize
```

Same 360 synthetic source/IP scenarios for both methods, fixed seed, labels separate from inputs. Baseline flags any failed login. Proposed configurable detector uses sliding windows for repeated failures, distinct usernames, and successful login following failures; alerts suppressed per rule/group for one configured window. The proposed detector is not the verified team `detection/` implementation. Evaluation unit is one synthetic source/IP scenario, not one event. Public log patterns are separately exported to `detected_threats.jsonl` (not ground truth). Report precision, recall, F1, confusion matrix; do not claim improvement on every metric. Default rule config: `config/threat_rules.json` (5 attempts, 300s). The synthetic data is illustrative and does not establish accuracy against real attacks.

## 4. Experiment 3 — workload scaling

```powershell
& $py -m lsa_final.experiment scalability --sizes 100 500 --include-full --repeats 1
& $py -m lsa_final.experiment scalability --sizes 1000 5000 10000 50000 100000 500000 --include-full --repeats 5
Import-Csv lsa_runs/results/experiment_3.csv | Format-Table -AutoSize
```

Requested sizes larger than actual eligible records are skipped. Chronological prefix subsets; no artificial duplication. Batch time includes reading, validation and detector; excludes original raw parsing. Detector time includes sorting and detection; per-event service time excludes sorting. RSS is sampled process-wide (includes resident input, previous allocations, monitor thread); process CPU time / detection wall time may exceed 100% on multicore. Not horizontal scaling. Each run is a fresh detector state within the same Python process.

## 5. Experiment 4 — customization

```powershell
& $py -m lsa_final.experiment tradeoffs --repeats 5
Import-Csv lsa_runs/results/experiment_4.csv | Format-Table -AutoSize
```

Nine threshold/window combinations (3,5,10 x 60,300,600 seconds); 5 repetitions for performance. Separate seed from experiment 2. Only repeated-failure rule enabled; removes enumeration and compromise scenarios. Report precision/recall/false positives and runtime/memory; repeated trials of same dataset do not supply independent accuracy samples.

## 6. AWS (optional, after local tests)

Use existing team's AWS profile or .env, never commit credentials. Set actual bucket and region, not placeholders. S3 operations may incur costs. Normalized detector-eligible logs uploaded under unique `raw-logs/lsa-final/<run>/`; quarantine and summary under separate prefixes. Existing objects not overwritten. This stores only detector-eligible logs in the experimental raw prefix; existing collector workflow remains unchanged.

```powershell
& $py -m lsa_final.experiment ingestion --input $log.FullName --s3
& $py -m lsa_final.experiment scalability --sizes 1000 5000 10000 50000 100000 --include-full --repeats 5 --s3
```

For sample only, replace `$log.FullName` with `data/OpenSSH_2k.log`. With --s3, scalability compares local to upload/download through S3, still using local detector CPU. Benchmark objects are not automatically deleted; review with team after tests. This is cloud-connected, not distributed processing.

## 7. Dashboard integration

```powershell
& $py integrate_dashboard.py
git diff -- dashboard.py
$summary = Get-Content lsa_runs\validation_summary.json -Raw | ConvertFrom-Json
# After successful S3 ingestion only:
$env:LSA_LOG_PREFIX = $summary.s3_key.Substring(0, $summary.s3_key.LastIndexOf('/') + 1)
& $py -m streamlit run dashboard.py
```

Open http://localhost:8501. The patch replaces only verified old placeholders and preserves Overview/Explorer. If the actual dashboard has newer logic, patch stops without writing; manually review integration rather than overriding. Validation reads latest local summary; Threats allows selected batch, configurable thresholds, severity, batch alerts and exports. Existing dashboard requires S3 access. No continuous monitoring or email alerts claimed.

## 8. Figures and commit

```powershell
& $py -m lsa_final.plots
Get-ChildItem lsa_runs/results
git status
git add lsa_final/ config/threat_rules.json tests/test_lsa_extension.py integrate_dashboard.py requirements-lsa.txt README_LSA_FINAL.md .gitignore
git add dashboard.py  # only if you ran and reviewed the dashboard patch
git diff --cached --stat
git commit -m 'Add four LSA experiments using updated team ingestion'
git push -u origin Adrien
```

Archive experiment CSVs locally before reruns (same names overwritten); include measured summary tables in report. Do not commit fixture data, raw public logs, credentials, or virtual environments. The ZIP contains code, not fabricated results.

## Verification limitations

Local tests passed for adapter fixture contract, time-window detection, and label separation. Real team parser/collector test requires your clone. Synthetic detection and nine-config sweep, local fixture performance and plotting were exercised. No direct git clone/push, full public dataset or AWS/browser dashboard execution was possible in the preparation environment. Existing team detection files were not accessible, so coordinate the experimental detector with teammates before merging.
