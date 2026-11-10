import json
from pathlib import Path
import tempfile
import unittest
from exportfence.policy import DEFAULT,load_policy,beneath
from exportfence.model import ExportError

class PolicyTests(unittest.TestCase):
    def test_default(self): self.assertEqual(load_policy(None)['schema_version'],1)
    def test_boundary(self): self.assertFalse(beneath('/srv/criticality','/srv/critical'))
    def test_nested(self): self.assertTrue(beneath('/srv/critical/a','/srv/critical'))
    def test_root(self): self.assertTrue(beneath('/srv/anything','/'))
    def _try(self, value):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'policy.json'
            p.write_text(json.dumps(value),encoding='utf-8')
            return load_policy(str(p))
    def test_valid(self): self.assertEqual(self._try(DEFAULT)['schema_version'],1)
    def test_missing_field(self):
        with self.assertRaises(ExportError): self._try({'schema_version':1})
    def test_unknown_field(self):
        with self.assertRaises(ExportError): self._try({**DEFAULT,'unknown':True})
    def test_schema_bool(self):
        with self.assertRaises(ExportError): self._try({**DEFAULT,'schema_version':True})
    def test_bool_type(self):
        with self.assertRaises(ExportError): self._try({**DEFAULT,'block_anonymous':1})
    def test_bad_network(self):
        with self.assertRaises(ExportError): self._try({**DEFAULT,'allowed_client_networks':['abc']})
    def test_bad_path(self):
        with self.assertRaises(ExportError): self._try({**DEFAULT,'sensitive_paths':['relative']})
    def test_invalid_prefix(self):
        with self.assertRaises(ExportError): self._try({**DEFAULT,'minimum_ipv4_prefix':100})
    def test_invalid_list_type(self):
        with self.assertRaises(ExportError): self._try({**DEFAULT,'approved_rw_paths':'/a'})
    def test_bad_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'x.json'; p.write_text('{')
            with self.assertRaises(ExportError): load_policy(str(p))

class PolicyPathSafetyTests(unittest.TestCase):
    def test_reject_noncanonical_policy_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'policy.json'
            p.write_text(json.dumps({**DEFAULT,'sensitive_paths':['/srv//critical']}))
            with self.assertRaises(ExportError): load_policy(str(p))
