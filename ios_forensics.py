"""Offline evidence import and verification (Python 3.9+, POSIX)."""
import argparse
import ctypes
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

BLOCK = 1024 * 1024
EVIDENCE = 'evidence/E0001.bin'


def utc():
    return datetime.now(timezone.utc).isoformat()


def check_macos_acl(root):
    """Check the Darwin extended ACL, including grants inherited only by children."""
    libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    ptr = ctypes.c_void_p
    libc.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
    libc.acl_get_fd_np.restype = ptr
    libc.acl_get_entry.argtypes = [ptr, ctypes.c_int, ctypes.POINTER(ptr)]
    libc.acl_get_tag_type.argtypes = [ptr, ctypes.POINTER(ctypes.c_int)]
    libc.acl_get_qualifier.argtypes = [ptr]
    libc.acl_get_qualifier.restype = ptr
    libc.acl_free.argtypes = [ptr]
    libc.mbr_uid_to_uuid.argtypes = [ctypes.c_uint, ptr]

    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        acl = libc.acl_get_fd_np(fd, 0x100)  # ACL_TYPE_EXTENDED in sys/acl.h
        if not acl:
            error = ctypes.get_errno()
            if error == errno.ENOENT:  # No ACL attached to this open directory.
                return
            raise OSError(error, 'Cannot read case root ACL', str(root))
    finally:
        os.close(fd)

    try:
        owner = ctypes.create_string_buffer(16)
        error = libc.mbr_uid_to_uuid(os.getuid(), owner)
        if error:
            raise OSError(error, 'Cannot resolve case owner for ACL check')
        entry = ptr()
        tag = ctypes.c_int()
        # Darwin uses EINVAL for end of entries. Read by zero-based index.
        index = 0
        while libc.acl_get_entry(acl, index, ctypes.byref(entry)) == 0:
            index += 1
            if libc.acl_get_tag_type(entry, ctypes.byref(tag)) != 0:
                raise ValueError('Cannot read case root ACL entry')
            if tag.value == 2:  # ACL_EXTENDED_DENY
                continue
            if tag.value != 1:  # ACL_EXTENDED_ALLOW
                raise ValueError('Unknown case root ACL entry')
            principal = libc.acl_get_qualifier(entry)
            if not principal:
                raise ValueError('Cannot identify principal in case root ACL')
            try:
                if ctypes.string_at(principal, 16) != owner.raw:
                    raise ValueError('Case root ACL grants access to another principal')
            finally:
                libc.acl_free(principal)
        if ctypes.get_errno() != errno.EINVAL:
            raise ValueError('Cannot enumerate case root ACL')
    finally:
        libc.acl_free(acl)


def expand_user_path(path):
    try:
        return Path(path).expanduser()
    except RuntimeError as exc:
        raise ValueError(f'Cannot expand user path: {path}') from exc


def case_path(root, case, create=False):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', case):
        raise ValueError('Invalid case ID')
    root = expand_user_path(root).absolute()
    if create:
        root.mkdir(mode=0o700, exist_ok=True)
    s = root.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077:
        raise ValueError('Case root must be a private, owned, non-symlink directory')
    if sys.platform == 'darwin':
        check_macos_acl(root)
    return root / case


def open_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('Only regular files are supported')
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


def digest(stream):
    h = hashlib.sha256()
    size = 0
    for chunk in iter(lambda: stream.read(BLOCK), b''):
        h.update(chunk)
        size += len(chunk)
    return h.hexdigest(), size


def stamp(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def write_json(path, value):
    with path.open('x', encoding='utf-8') as f:
        json.dump(value, f, indent=2, ensure_ascii=True)
        f.write('\n')


def import_file(root, case, source):
    target = case_path(root, case, create=True)
    source = expand_user_path(source)
    with open_regular(source) as src:
        before = os.fstat(src.fileno())
        target.mkdir(mode=0o700)  # Exclusive: never reuse an existing case.
        try:
            (target / 'evidence').mkdir(mode=0o700)
            dest = target / EVIDENCE
            with dest.open('xb') as out:
                shutil.copyfileobj(src, out, BLOCK)
                out.flush()
                os.fsync(out.fileno())
            src.seek(0)
            original = digest(src)
            with open_regular(dest) as copied:
                copy = digest(copied)
            if original != copy or stamp(before) != stamp(os.fstat(src.fileno())):
                raise ValueError('Source changed or copy failed verification')
            now = utc()
            manifest = {'schema_version': 1, 'case_id': case, 'evidence_id': 'E0001',
                        'original_name': source.name, 'stored_path': EVIDENCE,
                        'acquisition': 'manual_import', 'imported_at_utc': now,
                        'source_mtime_ns': before.st_mtime_ns, 'size_bytes': copy[1],
                        'hash_algorithm': 'SHA-256', 'sha256': copy[0]}
            dest.chmod(0o400)
            write_json(target / 'case.json', {'case_id': case, 'created_at_utc': now})
            with (target / 'audit.jsonl').open('x', encoding='utf-8') as audit:
                audit.write(json.dumps({'event': 'import_verified', 'at_utc': now,
                                        'evidence_id': 'E0001', 'sha256': copy[0]}) + '\n')
            write_json(target / 'manifest.json', manifest)  # Written last.
            return manifest
        except BaseException:
            shutil.rmtree(target)
            raise


def verify(root, case):
    target = case_path(root, case)
    for directory in (target, target / 'evidence'):
        if not stat.S_ISDIR(directory.lstat().st_mode):
            raise ValueError('Invalid case directory')
    with open_regular(target / 'manifest.json') as f:
        try:
            m = json.load(f)
        except RecursionError as exc:
            raise ValueError('Manifest exceeds JSON nesting limit') from exc
    if type(m['schema_version']) is not int or m['schema_version'] != 1:
        raise ValueError('Invalid manifest schema version')
    if (m['case_id'], m['stored_path'], m['hash_algorithm']) != (case, EVIDENCE, 'SHA-256'):
        raise ValueError('Invalid manifest')
    size = m['size_bytes']
    checksum = m['sha256']
    if type(size) is not int or size < 0:
        raise ValueError('Invalid manifest size')
    if not isinstance(checksum, str) or not re.fullmatch(r'[0-9a-fA-F]{64}', checksum):
        raise ValueError('Invalid manifest SHA-256')
    with open_regular(target / EVIDENCE) as f:
        actual = digest(f)
    return actual == (checksum.lower(), size)


def main(argv=None):
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', default='~/.ios-forensics-cases')
    sub = p.add_subparsers(dest='command', required=True)
    imp = sub.add_parser('import')
    imp.add_argument('--case', required=True)
    imp.add_argument('--source', required=True)
    ver = sub.add_parser('verify')
    ver.add_argument('--case', required=True)
    a = p.parse_args(argv)
    try:
        if a.command == 'import':
            print(json.dumps(import_file(a.root, a.case, a.source), indent=2))
        elif verify(a.root, a.case):
            print('PASS: evidence matches recorded SHA-256 and size')
        else:
            print('FAIL: evidence differs from manifest', file=sys.stderr)
            return 1
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
