import unittest
from exportfence.parser import parse_text
from exportfence.policy import DEFAULT
from exportfence.engine import scan


def ids(text, policy=None):
    return {f.rule_id for f in scan(parse_text(text), policy or DEFAULT)}

class EngineTests(unittest.TestCase):
    def test_insecure_root(self): self.assertIn('NFS001', ids('/a *(no_root_squash)'))
    def test_default_root_squash_safe(self): self.assertNotIn('NFS001', ids('/a *(ro)'))
    def test_writable_global(self): self.assertIn('NFS002', ids('/a *(rw)'))
    def test_readonly_global(self): self.assertNotIn('NFS002', ids('/a *(ro)'))
    def test_insecure_port(self): self.assertIn('NFS003', ids('/a 192.0.2.1(insecure)'))
    def test_async_write(self): self.assertIn('NFS004', ids('/a 192.0.2.1(rw,async)'))
    def test_async_read_only(self): self.assertNotIn('NFS004', ids('/a 192.0.2.1(ro,async)'))
    def test_sensitive_no_privacy(self): self.assertIn('NFS005', ids('/srv/critical 192.0.2.1(ro,sec=sys)'))
    def test_sensitive_privacy(self): self.assertNotIn('NFS005', ids('/srv/critical 192.0.2.1(ro,sec=krb5p)'))
    def test_sensitive_boundary(self): self.assertNotIn('NFS005', ids('/srv/criticality 192.0.2.1(ro)'))
    def test_sensitive_mtls(self): self.assertIn('NFS006', ids('/srv/critical 192.0.2.1(ro,xprtsec=none)', {**DEFAULT,'require_mtls_for_sensitive':True}))
    def test_specific_mtls_pass(self): self.assertNotIn('NFS006', ids('/srv/critical 192.0.2.1(ro,xprtsec=mtls)', {**DEFAULT,'require_mtls_for_sensitive':True}))
    def test_broad_ip_network(self): self.assertIn('NFS007', ids('/a 10.0.0.0/8(ro)'))
    def test_small_ip_network(self): self.assertNotIn('NFS007', ids('/a 192.0.2.0/28(ro)'))
    def test_broad_ipv6_network(self): self.assertIn('NFS007', ids('/a 2001:db8::/32(ro)'))
    def test_small_ipv6_network(self): self.assertNotIn('NFS007', ids('/a 2001:db8::/80(ro)'))
    def test_block_anonymous(self): self.assertIn('NFS008', ids('/a *(ro)'))
    def test_allow_anonymous(self): self.assertNotIn('NFS008', ids('/a *(ro)', {**DEFAULT,'block_anonymous':False}))
    def test_allowed_network(self): self.assertNotIn('NFS009', ids('/a 192.0.2.0/28(ro)', {**DEFAULT,'allowed_client_networks':['192.0.2.0/24']}))
    def test_disallowed_network(self): self.assertIn('NFS009', ids('/a 192.0.2.0/23(ro)', {**DEFAULT,'allowed_client_networks':['192.0.2.0/24']}))
    def test_disallowed_host(self): self.assertIn('NFS009', ids('/a 203.0.113.42(ro)', {**DEFAULT,'allowed_client_networks':['192.0.2.0/24']}))
    def test_hostname_unresolved(self): self.assertIn('NFS016', ids('/a server.example.com(ro)', {**DEFAULT,'allowed_client_networks':['192.0.2.0/24']}))
    def test_network_ipv6_with_ipv4_contract(self): self.assertIn('NFS009', ids('/a 2001:db8::/64(ro)', {**DEFAULT,'allowed_client_networks':['192.0.2.0/24']}))
    def test_unapproved_rw(self): self.assertIn('NFS010', ids('/a 192.0.2.1(rw)'))
    def test_approved_rw(self): self.assertNotIn('NFS010', ids('/a 192.0.2.1(rw)', {**DEFAULT,'approved_rw_paths':['/a']}))
    def test_readonly_no_rw_warning(self): self.assertNotIn('NFS010', ids('/a 192.0.2.1(ro)'))
    def test_crossmnt(self): self.assertIn('NFS011', ids('/a 192.0.2.1(crossmnt)'))
    def test_nlm(self): self.assertIn('NFS012', ids('/a 192.0.2.1(no_auth_nlm)'))
    def test_wildcard(self): self.assertIn('NFS013', ids('/a *.local(ro)'))
    def test_root_public(self): self.assertIn('NFS014', ids('/ 192.0.2.0/24(ro)'))
    def test_root_specific(self): self.assertNotIn('NFS014', ids('/ 192.0.2.1(ro)'))
    def test_netgroup(self): self.assertIn('NFS015', ids('/a @team(ro)'))
    def test_duplicate(self): self.assertIn('NFS017', ids('/a 192.0.2.1(ro)\n/a 192.0.2.2(ro)'))
    def test_same_line_not_duplicate(self): self.assertNotIn('NFS017', ids('/a 192.0.2.1(ro) 192.0.2.2(ro)'))
    def test_sensitive_unencrypted_transport(self): self.assertIn('NFS018', ids('/srv/critical 192.0.2.1(ro)'))
    def test_sensitive_transport_mtls(self): self.assertNotIn('NFS018', ids('/srv/critical 192.0.2.1(ro,xprtsec=mtls)'))
    def test_exceptions_path_boundary(self): self.assertIn('NFS010', ids('/abc 192.0.2.1(rw)', {**DEFAULT,'approved_rw_paths':['/ab']}))
    def test_deterministic(self):
        a=scan(parse_text('/a *(rw)'),DEFAULT)
        b=scan(parse_text('/a *(rw)'),DEFAULT)
        self.assertEqual([f.data() for f in a],[f.data() for f in b])

class PolicyNonBypassTests(unittest.TestCase):
    def test_sensitive_mixed_sys_krb5p_is_not_safe(self):
        self.assertIn('NFS005', ids('/srv/critical 192.0.2.1(ro,sec=sys:krb5p)'))

    def test_sensitive_mixed_tls_and_none_is_not_mtls_only(self):
        self.assertIn('NFS006', ids('/srv/critical 192.0.2.1(ro,xprtsec=none:mtls)', {**DEFAULT,'require_mtls_for_sensitive':True}))

    def test_strict_allowlist_unknown_hostname_is_high(self):
        self.assertIn('NFS009', ids('/a files.internal(ro)', {**DEFAULT,'allowed_client_networks':['192.0.2.0/24']}))

    def test_strict_allowlist_anonymous_is_high_even_if_anonymous_allowed(self):
        policy={**DEFAULT,'block_anonymous':False,'allowed_client_networks':['192.0.2.0/24']}
        self.assertIn('NFS009', ids('/a *(ro)', policy))

    def test_krb5p_is_not_plaintext_sec_sys(self):
        self.assertNotIn('NFS018', ids('/srv/critical 192.0.2.1(ro,sec=krb5p)'))
