import unittest
from exportfence.parser import parse_text
from exportfence.model import ExportError

class ParserTests(unittest.TestCase):
    def test_basics(self):
        r = parse_text('/data 192.0.2.1(rw,sync)')
        self.assertEqual((r[0].path, r[0].client, r[0].flags['writable']), ('/data', '192.0.2.1', True))

    def test_comments_blank(self):
        self.assertEqual(len(parse_text('\n# comment\n/data *(ro) # comment\n')), 1)

    def test_line_numbers(self):
        self.assertEqual(parse_text('\n\n/a *(ro)\n')[0].line, 3)

    def test_double_quotes_path(self):
        self.assertEqual(parse_text('"/data backup" *(ro)')[0].path, '/data backup')

    def test_two_clients(self):
        r = parse_text('/a 192.0.2.1(ro) 192.0.2.2(rw)')
        self.assertEqual([x.ordinal for x in r], [0, 1])

    def test_defaults(self):
        r = parse_text('/a -rw 192.0.2.1 192.0.2.2(ro)')
        self.assertTrue(r[0].flags['writable']); self.assertFalse(r[1].flags['writable'])

    def test_defaults_changes(self):
        r = parse_text('/a -ro 192.0.2.1 -rw 192.0.2.2')
        self.assertEqual([x.flags['writable'] for x in r], [False, True])

    def test_continuation(self):
        r = parse_text('/a 192.0.2.1(ro) \\\n 192.0.2.2(rw)\n')
        self.assertEqual(len(r), 2)

    def test_default_root_squash(self):
        self.assertTrue(parse_text('/x *(rw)')[0].flags['root_squash'])

    def test_secure_defaults(self):
        self.assertTrue(parse_text('/x *(rw)')[0].flags['secure_port'])

    def test_sec_types(self):
        e = parse_text('/a *(ro,sec=krb5i:krb5p)')[0]
        self.assertEqual(e.flags['sec'], ('krb5i', 'krb5p'))

    def test_transport_types(self):
        e = parse_text('/a *(ro,xprtsec=mtls)')[0]
        self.assertEqual(e.flags['xprtsec'], ('mtls',))

    def test_network_ipv6(self):
        self.assertEqual(parse_text('/a 2001:db8::/48(ro)')[0].client_type, 'network')

    def test_network_ipv4_mask(self):
        self.assertEqual(parse_text('/a 192.0.2.0/255.255.255.0(ro)')[0].client_type, 'network')

    def test_netgroup(self):
        self.assertEqual(parse_text('/a @trusted(rw)')[0].client_type, 'netgroup')

    def test_wildcard(self):
        self.assertEqual(parse_text('/a *.example.org(rw)')[0].client_type, 'wildcard')

    def test_ip_host(self):
        self.assertEqual(parse_text('/a 192.0.2.3(rw)')[0].client_type, 'host')

    def test_anonymous(self):
        self.assertEqual(parse_text('/a *(rw)')[0].client_type, 'anonymous')

    def test_reject_conflicting_options(self):
        for opts in ('rw,ro', 'no_root_squash,root_squash', 'insecure,secure', 'async,sync', 'crossmnt,nocrossmnt'):
            with self.subTest(opts=opts), self.assertRaises(ExportError): parse_text(f'/a *({opts})')

    def test_non_ascii_path(self):
        self.assertEqual(parse_text('/dados/ação *(ro)')[0].path, '/dados/ação')

    def test_invalid_path_cases(self):
        for text in ('abc *(rw)', '. *(ro)', '/a'):
            with self.subTest(text=text), self.assertRaises(ExportError): parse_text(text)

    def test_invalid_client_cases(self):
        for text in ('/a @', '/a 192.0.2.3/500(rw)', '/a client(ro', '/a client(ro)extra'):
            with self.subTest(text=text), self.assertRaises(ExportError): parse_text(text)

    def test_invalid_options_cases(self):
        for opt in ('hello', 'sec=invalid', 'xprtsec=plain', 'anonuid=-1', 'anonuid=abc', 'rw=yes', 'sec=', 'sec=krb5p:krb5p'):
            with self.subTest(opt=opt), self.assertRaises(ExportError): parse_text(f'/a *({opt})')

    def test_multiple_sec_unsupported(self):
        with self.assertRaises(ExportError): parse_text('/a *(sec=sys,rw,sec=krb5p,ro)')

    def test_unterminated_quote(self):
        with self.assertRaises(ExportError): parse_text('"/a *(rw)')

    def test_unfinished_backslash(self):
        with self.assertRaises(ExportError): parse_text('/a *(ro) \\')

    def test_empty_option(self):
        with self.assertRaises(ExportError): parse_text('/a *(rw,)')

    def test_no_shell_commands_run(self):
        # Not parsed as executable code. It fails explicitly.
        with self.assertRaises(ExportError): parse_text('/data $(touch /tmp/evidence)(rw)')

    def test_size_guard(self):
        with self.assertRaises(ExportError): parse_text('/a *(rw)\n' * 250000)

class PathsSafetyTests(unittest.TestCase):
    def test_reject_parent_component(self):
        with self.assertRaises(ExportError): parse_text('/srv/normal/../critical 192.0.2.1(ro)')
    def test_reject_double_slash(self):
        with self.assertRaises(ExportError): parse_text('/srv//critical 192.0.2.1(ro)')
    def test_reject_dot_component(self):
        with self.assertRaises(ExportError): parse_text('/srv/./critical 192.0.2.1(ro)')
    def test_reject_unsupported_octal_escape(self):
        with self.assertRaises(ExportError): parse_text(r'/srv/backup\040files *(ro)')
