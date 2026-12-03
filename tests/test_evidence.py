import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parents[1] / 'ios_forensics.py'


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / 'cases'
        self.source = self.base / 'synthetic.ips'
        self.source.write_bytes(b'{"synthetic":true}\n')

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(CLI), '--root', str(self.root), *args],
                              capture_output=True, text=True)

    def ingest(self, source=None, case='test-001'):
        return self.run_cli('import', '--case', case, '--source', str(source or self.source))

    def test_import_and_verify(self):
        original = self.source.read_bytes()
        before = self.source.stat().st_mtime_ns
        r = self.ingest()
        self.assertEqual(r.returncode, 0, r.stderr)
        m = json.loads(r.stdout)
        self.assertEqual(m['sha256'], hashlib.sha256(original).hexdigest())
        self.assertEqual(self.source.read_bytes(), original)
        self.assertEqual(self.source.stat().st_mtime_ns, before)
        target = self.root / 'test-001'
        self.assertEqual((target / m['stored_path']).read_bytes(), original)
        self.assertEqual(target.stat().st_mode & 0o777, 0o700)
        self.assertEqual((target / m['stored_path']).stat().st_mode & 0o777, 0o400)
        self.assertEqual(self.run_cli('verify', '--case', 'test-001').returncode, 0)

    def test_overwrite_rejected(self):
        self.assertEqual(self.ingest().returncode, 0)
        self.source.write_bytes(b'changed')
        self.assertEqual(self.ingest().returncode, 2)
        self.assertEqual(self.run_cli('verify', '--case', 'test-001').returncode, 0)

    def test_tampering_detected(self):
        self.assertEqual(self.ingest().returncode, 0)
        p = self.root / 'test-001/evidence/E0001.bin'
        p.chmod(0o600)
        p.write_bytes(b'changed')
        self.assertEqual(self.run_cli('verify', '--case', 'test-001').returncode, 1)

    def test_traversal_rejected(self):
        self.assertEqual(self.ingest(case='../escape').returncode, 2)

    def test_symlink_rejected(self):
        link = self.base / 'link'
        link.symlink_to(self.source)
        self.assertEqual(self.ingest(link).returncode, 2)
        self.assertFalse((self.root / 'test-001').exists())

    def test_fifo_rejected(self):
        fifo = self.base / 'fifo'
        os.mkfifo(fifo)
        self.assertEqual(self.ingest(fifo).returncode, 2)

    def test_public_root_rejected(self):
        self.root.mkdir(mode=0o755)
        self.root.chmod(0o755)
        self.assertEqual(self.ingest().returncode, 2)

    def test_missing_source_rejected(self):
        self.assertEqual(self.ingest(self.base / 'missing').returncode, 2)
        self.assertFalse((self.root / 'test-001').exists())


if __name__ == '__main__':
    unittest.main()
