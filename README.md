# iOS Forensics Suite

Version 0.1.0 — experimental offline evidence foundation.

## Available now

Import one user-selected regular file per case, preserve its bytes in a private local directory, record a SHA-256 manifest and verify the stored copy. No network access, USB collection, jailbreak, root privileges or spyware detection is implemented.

## Requirements and quick start

Python 3.9+ on macOS or Linux. No third-party Python dependencies.

```sh
python3 ios_forensics.py --help
python3 -m unittest discover -s tests -v
```

Export an authorized diagnostic file from your iPhone to your Mac (for example, Settings > Privacy & Security > Analytics & Improvements > Analytics Data, then use Share if available). Save it locally, outside this repository. Replace the example path with your own file:

```sh
python3 ios_forensics.py import --case test-001 --source "$HOME/Downloads/example.ips"
python3 ios_forensics.py verify --case test-001
```

Cases default to ~/.ios-forensics-cases, outside the repository. To use another private, owned directory, put --root PATH before the subcommand. Never choose a Git checkout, cloud-synced folder or shared directory for sensitive evidence. Do not commit real evidence; .gitignore is only a safeguard, not a guarantee.

Each successful import produces:

```text
test-001/
  case.json
  evidence/E0001.bin
  manifest.json
  audit.jsonl
```

The source is opened for reading only; reading may update access-time metadata. The manifest records the original filename, source modification time, import time, byte count and SHA-256. Copies are verified against a second read of the source, and the evidence file is owner-read-only. Duplicate case IDs, final-component symbolic links, nonregular sources and invalid case names are rejected. The case root must be private and owned by the operator.

On macOS, import and verification also inspect the case root's extended access control list (ACL). Use a root that grants access only to its owner, including permissions inherited by new files and folders. The tool stops if it finds a grant to another user or group or cannot inspect the ACL.

Exit codes: 0 success; 1 evidence mismatch; 2 input or operational error. Verification returns 2 for malformed verification fields, including a non-integer schema version or size, a negative size, or an invalid SHA-256 digest. A missing manifest indicates an incomplete case. A process or system crash may leave a partial case; preserve it separately and retry with a new ID.

## Limitations

This is not a certified forensic acquisition tool. One artifact per case; no parser, device acquisition, installer or GUI. Local permissions are not encryption, and SHA-256 verification against a mutable local manifest cannot establish authenticity or detect coordinated modification of both files. The audit log is not tamper-evident. Only file bytes are preserved, not all filesystem metadata. Use a trusted local filesystem and directory hierarchy; this is not designed to defend against malicious concurrent local processes. Use authorized devices and data only. Do not infer compromise from an unexplained crash or unfamiliar domain.

The original DMG files are historical scaffolding and must not be executed; the app bundle does not exist.

## Next milestone

Add a read-only parser for exported iOS analytics and crash reports, using synthetic test data and writing derived output separately from preserved evidence.
