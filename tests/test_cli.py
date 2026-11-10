import contextlib
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from exportfence.cli import main

class CliTests(unittest.TestCase):
    def _call(self,command,content='/a *(rw)'):
        with tempfile.TemporaryDirectory() as d:
            file=Path(d)/'in.exports'; file.write_text(content)
            out=StringIO(); err=StringIO()
            with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
                result=main([command,'--exports',str(file),'--format','json','--fail-on','none'])
            return result,out.getvalue(),err.getvalue()
    def test_scan_no_fail(self):
        code,stdout,stderr=self._call('scan')
        self.assertEqual(code,0); self.assertIn('NFS008',stdout)
    def test_scan_high_exit(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'e';p.write_text('/a *(rw)')
            with contextlib.redirect_stdout(StringIO()): self.assertEqual(main(['scan','--exports',str(p)]),1)
    def test_scan_safe(self):
        c,stdout,_=self._call('scan','/a 192.0.2.1(ro)')
        self.assertEqual(c,0);self.assertIn('"total": 0',stdout)
    def test_unreadable(self):
        with contextlib.redirect_stderr(StringIO()):
            self.assertEqual(main(['scan','--exports','/nonexistent1234']),2)
    def test_sarif(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'e';p.write_text('/a *(rw)')
            out=StringIO()
            with contextlib.redirect_stdout(out): code=main(['scan','--exports',str(p),'--format','sarif','--fail-on','none'])
            self.assertEqual(code,0);self.assertIn('"version": "2.1.0"',out.getvalue())
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'e';p.write_text('/a 192.0.2.1(ro)')
            out=StringIO()
            with contextlib.redirect_stdout(out): code=main(['scan','--exports',str(p),'--format','json','--inventory'])
            self.assertEqual(code,0);self.assertIn('"inventory"',out.getvalue())
    def test_reject_inventory_text(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'e';p.write_text('/a 192.0.2.1(ro)')
            with contextlib.redirect_stderr(StringIO()):
                self.assertEqual(main(['scan','--exports',str(p),'--inventory']),2)
    def test_compare_new(self):
        with tempfile.TemporaryDirectory() as d:
            a=Path(d)/'a'; b=Path(d)/'b';a.write_text('/a 192.0.2.1(ro)');b.write_text('/a 192.0.2.1(rw)')
            with contextlib.redirect_stdout(StringIO()):
                self.assertEqual(main(['compare','--baseline',str(a),'--proposed',str(b)]),1)
    def test_compare_no_gate(self):
        with tempfile.TemporaryDirectory() as d:
            a=Path(d)/'a';b=Path(d)/'b';a.write_text('/a *(ro)');b.write_text('/a *(rw)')
            with contextlib.redirect_stdout(StringIO()):
                self.assertEqual(main(['compare','--baseline',str(a),'--proposed',str(b),'--fail-on-new','none']),0)
    def test_explain_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'e';p.write_text('/a @group(rw)')
            with contextlib.redirect_stdout(StringIO()):
                self.assertEqual(main(['explain','--exports',str(p),'--path','/a','--client','192.0.2.1']),3)
    def test_explain_allow(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'e';p.write_text('/a *(ro)')
            with contextlib.redirect_stdout(StringIO()):
                self.assertEqual(main(['explain','--exports',str(p),'--path','/a','--client','192.0.2.1']),0)
    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'e';p.write_text('/a *(ro)');sym=Path(d)/'sym'
            try: sym.symlink_to(p)
            except OSError: self.skipTest('Symlinks unavailable')
            with contextlib.redirect_stderr(StringIO()):
                self.assertEqual(main(['scan','--exports',str(sym)]),2)
    def test_output_file(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'e';p.write_text('/a 192.0.2.1(ro)');dest=Path(d)/'output.json'
            self.assertEqual(main(['scan','--exports',str(p),'--format','json','--output',str(dest)]),0)
            self.assertTrue(dest.exists())
    def test_output_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'e';p.write_text('/a 192.0.2.1(ro)');target=Path(d)/'target';target.write_text('DONTWRITE');dest=Path(d)/'out'
            try: dest.symlink_to(target)
            except OSError: self.skipTest('Symlinks unavailable')
            with contextlib.redirect_stderr(StringIO()):
                self.assertEqual(main(['scan','--exports',str(p),'--output',str(dest)]),2)
            self.assertEqual(target.read_text(),'DONTWRITE')
