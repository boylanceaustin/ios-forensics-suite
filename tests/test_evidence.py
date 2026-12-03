import hashlib
import json
import os
import pwd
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

    @unittest.skipUnless(sys.platform == 'darwin', 'requires macOS ACLs')
    def test_other_account_acl_rejected_before_copy(self):
        self.root.mkdir(mode=0o700)
        principal = 'daemon' if os.getuid() == pwd.getpwnam('nobody').pw_uid else 'nobody'
        for rights in ('search,read', 'list,search,file_inherit,directory_inherit',
                       'read,file_inherit,only_inherit'):
            with self.subTest(rights=rights):
                rule = f'user:{principal} allow {rights}'
                subprocess.run(['/bin/chmod', '+a', rule, self.root], check=True)
                try:
                    self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
                    result = self.ingest()
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn('ACL', result.stderr)
                    self.assertFalse((self.root / 'test-001').exists())
                finally:
                    subprocess.run(['/bin/chmod', '-N', self.root], check=True)

    @unittest.skipUnless(sys.platform == 'darwin', 'requires macOS ACLs')
    def test_new_case_root_with_inherited_grant_rejected(self):
        parent = self.base / 'shared'
        parent.mkdir(mode=0o700)
        self.root = parent / 'cases'
        subprocess.run(['/bin/chmod', '+a',
                        'everyone allow list,search,file_inherit,directory_inherit',
                        parent], check=True)
        result = self.ingest()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('ACL', result.stderr)
        self.assertFalse((self.root / 'test-001').exists())

    @unittest.skipUnless(sys.platform == 'darwin', 'requires macOS ACLs')
    def test_owner_grant_and_deny_only_acl_preserve_privacy(self):
        self.root.mkdir(mode=0o700)
        owner = pwd.getpwuid(os.getuid()).pw_name
        for rule in ('everyone deny delete', f'user:{owner} allow list,search'):
            subprocess.run(['/bin/chmod', '+a', rule, self.root], check=True)
        self.addCleanup(subprocess.run, ['/bin/chmod', '-N', self.root], check=True)
        result = self.ingest()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.run_cli('verify', '--case', 'test-001').returncode, 0)

    def test_malformed_verification_fields_are_input_errors(self):
        for size in (0, 1):
            case = f'size-{size}'
            self.source.write_bytes(b'x' * size)
            self.assertEqual(self.ingest(case=case).returncode, 0)
            path = self.root / case / 'manifest.json'
            valid = json.loads(path.read_text())
            for field, value in (('size_bytes', bool(size)), ('size_bytes', float(size)),
                                 ('size_bytes', -1), ('schema_version', True),
                                 ('schema_version', 1.0), ('sha256', None), ('sha256', 'g' * 64)):
                with self.subTest(case=case, field=field, value=value):
                    path.write_text(json.dumps({**valid, field: value}))
                    result = self.run_cli('verify', '--case', case)
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_missing_source_rejected(self):
        self.assertEqual(self.ingest(self.base / 'missing').returncode, 2)
        self.assertFalse((self.root / 'test-001').exists())

    def test_unknown_user_paths_return_input_error(self):
        unknown = '~missing-user-for-' + self.base.name
        result = self.ingest(source=unknown + '/file')
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('Cannot expand user path', result.stderr)
        self.root = unknown + '/cases'
        result = self.run_cli('verify', '--case', 'test-001')
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('Cannot expand user path', result.stderr)

    def test_excessive_manifest_nesting_returns_input_error(self):
        self.assertEqual(self.ingest().returncode, 0)
        path = self.root / 'test-001/manifest.json'
        depth = sys.getrecursionlimit() + 100
        path.write_text('[' * depth + '0' + ']' * depth)
        result = self.run_cli('verify', '--case', 'test-001')
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('nesting limit', result.stderr)


if __name__ == '__main__':
    unittest.main()
