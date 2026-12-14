import copy
import json
import unittest
from pathlib import Path
from datetime import timedelta
from soc import detect,normalize,read_alerts

ROOT=Path(__file__).resolve().parents[1]

class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.records=read_alerts(ROOT/'fixtures/synthetic-alerts.jsonl')
    def test_all_scenarios(self):
        findings=detect(self.records)
        self.assertEqual([a['rule'] for a in findings],['AUTH-01','AUTH-02','PROC-01','ACCT-01','AUDIT-01','FIM-ADDED','FIM-MODIFIED','FIM-DELETED'])
        self.assertEqual(len(findings[1]['evidence']),6)
    def test_four_failures(self):
        self.assertEqual(detect(self.records[:4]),[])
    def test_success_without_burst(self):
        self.assertEqual(detect(self.records[5:6]),[])
    def test_isolate_agents(self):
        r=copy.deepcopy(self.records[:6]);r[4]['agent']['id']='003'
        self.assertEqual(detect(r),[])
    def test_isolate_accounts(self):
        r=copy.deepcopy(self.records[:6]);r[4]['data']['win']['eventdata']['targetUserName']='other'
        self.assertEqual(detect(r),[])
    def test_isolate_ips(self):
        r=copy.deepcopy(self.records[:6]);r[4]['data']['win']['eventdata']['ipAddress']='192.0.2.11'
        self.assertEqual(detect(r),[])
    def test_expired_window(self):
        r=copy.deepcopy(self.records[:6]);r[4]['timestamp']='2026-01-01T10:06:00Z';r[5]['timestamp']='2026-01-01T10:06:01Z'
        self.assertEqual(detect(r),[])
    def test_dedup_and_sort(self):
        self.assertEqual(detect(list(reversed(self.records))+self.records),detect(self.records))
    def test_unknown_ip(self):
        r=copy.deepcopy(self.records[:6]);
        for e in r:e['data']['win']['eventdata']['ipAddress']='-'
        self.assertEqual(detect(r),[])
    def test_benign_service_event(self):
        self.assertEqual(detect(self.records[-1:]),[])
    def test_wrong_channel(self):
        r=copy.deepcopy(self.records[6]);r['data']['win']['system']['channel']='System'
        self.assertEqual(detect([r]),[])
    def test_non_powershell_process(self):
        r=copy.deepcopy(self.records[6]);r['data']['win']['eventdata']['image']=r'C:\Windows\notepad.exe'
        self.assertEqual(detect([r]),[])
    def test_indexer_hit(self):
        self.assertEqual(normalize({'_source':self.records[0]}),normalize(self.records[0]))
    def test_timezone_required(self):
        r=copy.deepcopy(self.records[0]);r['timestamp']='2026-01-01T10:00:00'
        with self.assertRaises(ValueError):normalize(r)
    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):detect([],threshold=1)
