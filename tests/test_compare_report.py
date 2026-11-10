import unittest
from exportfence.engine import scan,compare
from exportfence.policy import DEFAULT
from exportfence.parser import parse_text
from exportfence.report import render,to_sarif
import json

class CompareAndReportTests(unittest.TestCase):
    def test_introduced(self):
        d=compare(scan(parse_text('/a 192.0.2.1(ro)'),DEFAULT),scan(parse_text('/a 192.0.2.1(rw)'),DEFAULT))
        self.assertIn('NFS010',[x['rule_id'] for x in d['introduced']])
    def test_resolved(self):
        d=compare(scan(parse_text('/a *(rw)'),DEFAULT),scan(parse_text('/a 192.0.2.1(ro)'),DEFAULT))
        self.assertTrue(d['resolved'])
    def test_persistent(self):
        d=compare(scan(parse_text('/a *(ro)'),DEFAULT),scan(parse_text('/a *(ro)'),DEFAULT))
        self.assertIn('NFS008',[x['rule_id'] for x in d['persistent']])
    def test_sarif_schema(self):
        report=to_sarif(scan(parse_text('/a *(rw)'),DEFAULT))
        self.assertEqual(report['version'],'2.1.0')
    def test_sarif_rules_unique(self):
        rule_ids=[r['id'] for r in to_sarif([])['runs'][0]['tool']['driver']['rules']]
        self.assertEqual(len(rule_ids),len(set(rule_ids)))
    def test_sarif_fingerprint(self):
        result=to_sarif(scan(parse_text('/a *(rw)'),DEFAULT))['runs'][0]['results'][0]
        self.assertEqual(len(result['partialFingerprints']['nfsExportFence/v1']),24)
    def test_text_no_findings(self): self.assertIn('Nenhum',render([], 'text'))
    def test_json_count(self):
        obj=json.loads(render(scan(parse_text('/a *(rw)'),DEFAULT),'json'))
        self.assertEqual(obj['total'],len(obj['findings']))
    def test_report_deterministic(self):
        f=scan(parse_text('/a *(rw)'),DEFAULT)
        self.assertEqual(render(f,'sarif'),render(f,'sarif'))
    def test_escaped_message(self):
        obj=json.loads(render(scan(parse_text('/á 192.0.2.1(no_root_squash)'),DEFAULT),'json'))
        self.assertEqual(obj['findings'][0]['path'],'/á')
