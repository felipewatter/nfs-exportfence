import unittest
from exportfence.parser import parse_text
from exportfence.engine import explain


def simulate(text, client='192.0.2.30', path='/a', hostname=None):
    return explain(parse_text(text), path, client, hostname)

class ExplanationTests(unittest.TestCase):
    def test_empty_model(self): self.assertEqual(simulate('',path='/x')['decision'],'denied-in-model')
    def test_no_match(self): self.assertEqual(simulate('/a 203.0.113.1(ro)')['decision'],'denied-in-model')
    def test_ip_exact(self): self.assertEqual(simulate('/a 192.0.2.30(ro)')['decision'],'allowed-in-model')
    def test_ip_nonmatch(self): self.assertEqual(simulate('/a 192.0.2.31(ro)')['decision'],'denied-in-model')
    def test_network(self): self.assertEqual(simulate('/a 192.0.2.0/24(ro)')['decision'],'allowed-in-model')
    def test_network_not_match(self): self.assertEqual(simulate('/a 198.51.100.0/24(ro)')['decision'],'denied-in-model')
    def test_anonymous(self): self.assertEqual(simulate('/a *(ro)')['decision'],'allowed-in-model')
    def test_host_before_network(self):
        r=simulate('/a 192.0.2.0/24(rw) 192.0.2.30(ro)')
        self.assertEqual(r['matched_selector'],'192.0.2.30'); self.assertFalse(r['effective']['writable'])
    def test_network_before_wildcard(self):
        r=simulate('/a *.example.com(rw) 192.0.2.0/24(ro)',hostname='foo.example.com')
        self.assertEqual(r['matched_selector'],'192.0.2.0/24')
    def test_wildcard_before_anonymous(self):
        r=simulate('/a *(rw) *.example.com(ro)',hostname='foo.example.com')
        self.assertEqual(r['matched_selector'],'*.example.com')
    def test_hostname_literal(self):
        r=simulate('/a foo.example.com(ro) *(rw)',hostname='foo.example.com')
        self.assertEqual(r['matched_selector'],'foo.example.com')
    def test_hostname_unknown(self):
        self.assertEqual(simulate('/a foo.example.com(ro) *(rw)')['decision'],'indeterminate')
    def test_netgroup_unknown(self):
        self.assertEqual(simulate('/a @staff(ro) *(rw)')['decision'],'indeterminate')
    def test_network_before_netgroup(self):
        r=simulate('/a @staff(rw) 192.0.2.0/24(ro)')
        self.assertEqual(r['decision'],'allowed-in-model')
    def test_duplicate_path(self):
        self.assertEqual(simulate('/a 192.0.2.30(ro)\n/a *(rw)')['decision'],'indeterminate')
    def test_mismatch_path(self):
        self.assertEqual(simulate('/b *(ro)')['decision'],'denied-in-model')
    def test_same_type_first(self):
        r=simulate('/a 192.0.2.0/16(rw) 192.0.2.0/24(ro)')
        self.assertEqual(r['matched_selector'],'192.0.2.0/16')
    def test_ipv6(self):
        r=simulate('/a 2001:db8::/32(ro)',client='2001:db8::1')
        self.assertEqual(r['decision'],'allowed-in-model')
    def test_different_ip_family(self):
        r=simulate('/a 2001:db8::/32(ro)',client='192.0.2.30')
        self.assertEqual(r['decision'],'denied-in-model')
    def test_hostname_wildcard_without_ip(self):
        r=simulate('/a *.example.org(ro)',client='alice.example.org')
        self.assertEqual(r['decision'],'allowed-in-model')
