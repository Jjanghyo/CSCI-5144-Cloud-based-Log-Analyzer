import tempfile,unittest
from pathlib import Path
from lsa_final.core import read_jsonl,detect,load_rules
from lsa_final.team_adapter import team_ingest,auth_record
from unittest.mock import patch
from types import SimpleNamespace
import json
from lsa_final.experiment import scenarios,eval_metrics
class ExtensionTests(unittest.TestCase):
    def test_team_adapter_contract(self):
        # Fixture implementations test the integration contract; real team modules
        # are tested separately when this package is copied into the repository.
        def parse(line):
            date,kind=line.strip().split('|')
            return dict(timestamp=date if date!='bad' else None,username='demo',source_ip='192.0.2.1',source='openssh',hostname='host1',status='unknown' if kind=='other' else 'failure',event_type=kind,raw_message={'login_failed':'Failed password for demo from 192.0.2.1 port 22 ssh2','other':'Connection closed','unparsed':'bad'}[kind])
        def collect(src,dest,quarantine):
            rows=read_jsonl(src); valid=[r for r in rows if r['timestamp']]; bad=[r for r in rows if not r['timestamp']]
            from lsa_final.core import write_jsonl
            write_jsonl(dest,valid);write_jsonl(quarantine,bad);return len(valid),len(bad)
        with patch.dict('sys.modules',{'openssh_parser':SimpleNamespace(parse_line=parse),'log_collector':SimpleNamespace(write_logs=collect)}):
            with tempfile.TemporaryDirectory() as d:
                p=Path(d)/'raw.log';o=Path(d)/'out.jsonl'
                p.write_text('2026-12-31T23:59:59|login_failed\n2026-01-01T00:00:01|login_failed\n2026-01-01T00:00:02|other\nbad|unparsed\n')
                s=team_ingest(p,o,Path(d)/'run');self.assertEqual((s['raw'],s['valid'],s['unsupported'],s['team_collector_invalid']),(4,2,1,1));self.assertTrue(read_jsonl(o)[1]['timestamp'].startswith('2001'));self.assertEqual(read_jsonl(o)[0]['source'],'host1')
    def test_actual_team_modules_if_present(self):
        if not (Path('openssh_parser.py').exists() and Path('log_collector.py').exists()): self.skipTest('Run from team repository for actual integration test')
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'raw.log';o=Path(d)/'out.jsonl';p.write_text('Dec 31 23:59:59 host sshd[1]: Failed password for invalid user demo from 192.0.2.1 port 22 ssh2\nJan  1 00:00:01 host sshd[1]: Accepted publickey for demo from 192.0.2.1 port 22 ssh2\n')
            s=team_ingest(p,o,Path(d)/'run');self.assertEqual(s['valid'],2);self.assertEqual(s['team_collector_valid'],2)
    def test_window(self):
        from datetime import datetime,timezone,timedelta
        rows=[]
        for i in range(5):rows.append(dict(timestamp=(datetime(2020,1,1,tzinfo=timezone.utc)+timedelta(seconds=i*30)).isoformat(),source='test',source_ip='192.0.2.1',username='demo',event_type='login_failure',status='failure'))
        alerts,_=detect(rows);self.assertEqual([x['threat_type'] for x in alerts],['brute_force']);self.assertEqual(len(detect(rows,baseline=True)[0]),5)
        rules=load_rules();rules['brute_force']['window_seconds']=60;self.assertEqual(detect(rows,rules)[0],[])
    def test_labels(self):
        rows,labels,_=scenarios();self.assertTrue(all('is_threat' not in r for r in rows));m=eval_metrics(detect(rows)[0],labels);self.assertEqual(sum(m[k] for k in ('tp','tn','fp','fn')),len(labels))
    def make_event(self, seconds, ip, username, status="failure"):
        from datetime import datetime, timezone, timedelta

        base = datetime(
            2026, 1, 1,
            tzinfo=timezone.utc
        )
        return {
            "timestamp": (
                base + timedelta(seconds=seconds)
            ).isoformat(),

            "source": "test-server",
            "source_ip": ip,
            "username": username,
            "status": status,
            "event_type": "login_" + status
        }
    def test_password_spraying(self):
        rows = [
            self.make_event(
                i,
                "192.0.2.1",
                f"user{i}"
            )
            for i in range(5)
        ]
        alerts, _ = detect(rows)
        self.assertIn(
            "password_spraying",
            [a["threat_type"] for a in alerts]
        )
    def test_distributed_attack(self):
        rows = [
            self.make_event(
                i,
                f"192.0.2.{i + 1}",
                "admin"
            )
            for i in range(5)
        ]
        alerts, _ = detect(rows)
        self.assertIn(
            "distributed_attack",
            [a["threat_type"] for a in alerts]
        )
    def test_success_after_failures(self):
        rows = [
            self.make_event(
                i,
                "192.0.2.1",
                "admin"
            )
            for i in range(3)
        ]
        rows.append(
            self.make_event(
                4,
                "192.0.2.1",
                "admin",
                "success"
            )
        )
        alerts, _ = detect(rows)
        self.assertIn(
            "success_after_failures",
            [a["threat_type"] for a in alerts]
        )
        
if __name__=='__main__':unittest.main()
