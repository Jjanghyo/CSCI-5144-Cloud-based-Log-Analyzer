"""Reuse the repository's OpenSSH parser and collector; narrow detection scope explicitly."""
import hashlib
import inspect
import json
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from .core import validate_log, write_jsonl, timestamp


def auth_record(record):
    """Map explicit team authentication outcomes to detector schema; retain metadata."""
    r=dict(record); msg=str(r.get('raw_message') or '').strip().lower()
    if msg.startswith(('failed password for ', 'accepted password for ', 'accepted publickey for ')):
        r['team_source']=r.get('team_source') or r.get('source')
        r['team_event_type']=r.get('team_event_type') or r.get('event_type')
        r['source']=r.get('hostname') or r.get('source')
        r['status']='failure' if msg.startswith('failed ') else 'success'
        r['event_type']='login_'+r['status']
        try:
            dt=datetime.fromisoformat(r['timestamp'].replace('Z','+00:00'))
            if dt.tzinfo is None: r['timestamp']=dt.replace(tzinfo=timezone.utc).isoformat()
        except (ValueError,TypeError,KeyError,AttributeError): return None
    elif msg:
        return None
    return r if validate_log(r) else None


def team_ingest(input_path, output_path, run_dir, year=2000):
    from openssh_parser import parse_line
    from log_collector import write_logs
    input_path, output_path, run_dir = map(Path, (input_path, output_path, run_dir))
    run_dir.mkdir(parents=True, exist_ok=True)
    parsed_path = run_dir / 'team_parsed.jsonl'
    checked_path = run_dir / 'collector_validated.jsonl'
    quarantine = run_dir / 'quarantine.jsonl'
    if len(inspect.signature(write_logs).parameters) != 3:
        raise RuntimeError('Expected updated team collector write_logs(read_path, write_path, quarantine_path). Pull latest main first.')
    if output_path.resolve() in {p.resolve() for p in (input_path, parsed_path, checked_path, quarantine)}:
        raise ValueError('Output path must not overwrite input or team artifacts')
    stats = Counter(raw=0, blank=0, parsed=0, parser_errors=0, supported=0, unsupported=0, valid=0, invalid=0, auth_missing_fields=0, repeat_summary=0)
    events = Counter()
    start = time.perf_counter(); prior = None; anchor = year; digest = hashlib.sha256()
    with input_path.open('rb') as raw, parsed_path.open('w', encoding='utf-8') as out:
        for payload in raw:
            digest.update(payload); stats['raw'] += 1
            line = payload.decode('utf-8', errors='replace')
            if not line.strip():
                stats['blank'] += 1; continue
            try:
                record = parse_line(line)
                if not isinstance(record, dict): raise ValueError('not a record')
            except (ValueError, IndexError, TypeError, AttributeError) as exc:
                # Preserve errors as records for the team's quarantine path.
                stats['parser_errors'] += 1
                record = dict(timestamp=None, username=None, source_ip=None, status='unknown', event_type='unparsed', source='openssh', hostname=None, process_id=None, raw_message=line.strip(), parser_error=str(exc))
            # Team parser assigns 2026 without timezone. Use explicit synthetic
            # year and UTC convention for analysis, preserving original timestamp.
            original = record.get('timestamp')
            if original:
                try:
                    dt = datetime.fromisoformat(original)
                    if prior == 12 and dt.month == 1: year += 1
                    prior = dt.month
                    record['parser_timestamp'] = original
                    record['timestamp'] = dt.replace(year=year, tzinfo=timezone.utc).isoformat()
                except (ValueError, TypeError):
                    record['timestamp'] = None
            if record.get('timestamp') is not None and record.get('event_type') != 'unparsed': stats['parsed'] += 1
            events[str(record.get('event_type'))] += 1
            out.write(json.dumps(record, ensure_ascii=False)+'\n')
    parse_seconds = time.perf_counter()-start
    t = time.perf_counter()
    v, i = write_logs(parsed_path, checked_path, quarantine)
    collector_seconds = time.perf_counter()-t
    if v+i != stats['raw']-stats['blank']:
        raise RuntimeError('Collector count does not match nonblank input records')
    # Restrict experiments to explicit accepted/failed password/publickey events.
    # Do not count PAM, invalid-user and session messages as separate attempts.
    rows=[]
    with checked_path.open(encoding='utf-8') as f:
        for line in f:
            r=json.loads(line); msg=str(r.get('raw_message') or '').strip().lower()
            if msg.startswith('message repeated '): stats['repeat_summary'] += 1
            if not msg.startswith(('failed password for ', 'accepted password for ', 'accepted publickey for ')):
                stats['unsupported'] += 1; continue
            stats['supported'] += 1
            r=auth_record(r)
            if r is not None: rows.append(r); stats['valid'] += 1
            else: stats['auth_missing_fields'] += 1
    stats['invalid']=i+stats['auth_missing_fields']
    rows.sort(key=lambda r:timestamp(r['timestamp']));write_jsonl(output_path,rows)
    s=dict(stats);s.update(team_collector_valid=v, team_collector_invalid=i, parse_seconds=parse_seconds, team_collector_seconds=collector_seconds, processing_seconds=time.perf_counter()-start, sha256=digest.hexdigest(), parsing_rate=stats['parsed']/(stats['raw']-stats['blank']) if stats['raw']>stats['blank'] else None, valid_rate=stats['valid']/stats['supported'] if stats['supported'] else None, calendar_anchor_year=anchor, timezone_convention='UTC (assumed)', dataset=str(input_path), auth_scope='explicit accepted password/publickey and failed password; after team validation', team_parser='openssh_parser.parse_line', team_collector='log_collector.write_logs', event_counts=json.dumps(events,sort_keys=True))
    return s
