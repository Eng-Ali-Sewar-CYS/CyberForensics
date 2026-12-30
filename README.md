# CyberForensics

**Digital evidence and investigation workspace**

CyberForensics is a local, defensive digital-forensics case-management application. It records authorized evidence copies, calculates SHA-256 digests, documents custody transfers, and produces independently checkable case reports. It does not acquire disks, decrypt devices, execute samples or analyze malware.

## Features

- Case register with investigation ownership, scope, review and closure.
- Evidence registration with original filename, source, acquisition timestamp, custodian, file length and SHA-256.
- Immutable evidence rows and append-only custody entries during normal database/application operations.
- Hash-linked journal per case, with recorded notes, custody changes, verification and raw-copy exports.
- Evidence integrity verification against stored bytes; closing a case requires a passing check.
- JSON case report with evidence manifest, journal and current head, plus offline verifier and printable case view.
- Administrator, analyst and viewer roles; session authentication, CSRF checking, audit trail and local-only HTTP.
- SQLite persistence and responsive web console, with no external Python dependencies.

## Architecture

```mermaid
flowchart LR
    A[Authorized copy] --> B[Evidence registration]
    B --> C[SHA-256 and validation]
    C --> D[(SQLite evidence store)]
    C --> E[Hash-linked journal]
    F[Case workflow] --> E
    D --> G[Integrity verification]
    E --> G
    G --> H[Case report and manifest]
    H --> I[Offline verifier]
    J[Browser console] --> K[Session and role checks]
    K --> B
    K --> F
    K --> G
    K --> L[Audit trail]
```

## Start locally

Requirements: Python 3.10+ and a modern browser. Run in the repository directory:

```bash
python3 -m cyberforensics init --username admin
python3 -m cyberforensics serve
```

On Windows use `py -3` instead of `python3`; alternatively double-click `start-windows.bat`. Choose a 12–128-character password when initializing. No default credentials are provided.

Open http://127.0.0.1:8100. The database lives in `data/cyberforensics.db`, ignored by Git. Change port using `python3 -m cyberforensics serve --port 8101`.

## Safe training walkthrough

1. Create case LAB-001, set a lead and describe your scope.
2. Register the bundled synthetic sample (`examples/training-evidence.txt`), enter a source and initial custodian.
3. Compare its SHA-256 to the digest computed independently by `python3 -c "import hashlib; print(hashlib.sha256(open('examples/training-evidence.txt','rb').read()).hexdigest())"`.
4. Verify the stored copy, add notes, and record a custody transfer with a reason. This records operator declarations; it does not authenticate the recipient or physically transfer a device.
5. Export a raw copy for an authorized task. The output uses an inert `.evidence` name; never open or execute untrusted files. The download attempt is recorded before the HTTP response, not proof of receipt.
6. Set the case to review; an administrator can close after successful integrity verification or reopen with justification.
7. Export the JSON report. It contains metadata and journal entries, not raw evidence bytes. Record the current journal-head hash in independently controlled storage if a later trust comparison is needed.

## Offline verification

```bash
python3 -m cyberforensics.verify case-report-1.json
python3 -m cyberforensics.verify case-report-1.json --evidence 1=examples/training-evidence.txt
python3 -m cyberforensics.verify case-report-1.json --head YOUR_TRUSTED_SNAPSHOT_HASH
```

The verifier checks every sequential entry, previous hash, canonical entry SHA-256, case metadata and status, registered evidence manifest, custody transitions and final head. The optional evidence mapping checks supplied file content and length independently. A trusted head must come from a separately retained record of the exact snapshot; it is not established by reading the same report. The tool reports whether the supplied files match, not whether unexamined files are genuine.

The canonical entry is UTF-8 JSON with sorted keys, no extra spaces, non-ASCII text preserved. The genesis previous hash is 64 zeroes. The SHA-256 digest covers case_id, seq, timestamp, actor, action, evidence_id, details and previous_hash. Every new entry changes the head.

## Roles and controls

| Operation | Admin | Analyst | Viewer |
|---|---|---|---|
| View cases, manifests, reports, journal | Yes | Yes | Yes |
| Add cases, register evidence, transfer custody, notes | Yes | Yes | No |
| Verify bytes and export raw copies | Yes | Yes | No |
| Close/reopen cases | Yes | No | No |
| Create users, read operational audit | Yes | No | No |

Closed cases reject notes, new evidence and custody transfers; verification and raw-copy exports remain supported and can extend the journal. Evidence files are immutable within application operations and database triggers. Maximum 8 MiB per file, 100 MiB total. Duplicate SHA-256 values in a single case are rejected.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests exercise HTTP, actual byte hashing and export, custody transitions, report mutation detection, append-only triggers, permissions, duplicate/invalid uploads and local security headers.

## Limitations and security

**Local educational/portfolio release, not a court-certified forensic evidence platform.** No legal admissibility, forensic acquisition, recipient identity verification, tamper-proof storage, independent timestamping, external signature, formal forensic validation or production readiness is claimed. Hash chaining reveals inconsistencies but a person who controls the entire database/report can rewrite and rehash it; independently retained heads are essential for trusted comparisons.

HTTP binds only to 127.0.0.1; there is no TLS, MFA, case-level authorization or encryption at rest. All authenticated viewers can read every case's metadata and report. Do not store sensitive or real case evidence unless authorized and appropriate safeguards are in place. Never publish case reports, evidence or database files to GitHub. Independently secure the local machine, permissions, backups and database. Files are stored in SQLite and are never interpreted or executed by the app. Only authorized copies should be registered. Browser visual acceptance and performance/security audits have not been completed.

## العربية

CyberForensics نظام محلي لإدارة قضايا التحقيق الجنائي الرقمي والأدلة وتوثيق سلسلة الحيازة. يحسب بصمة SHA-256 للملفات ويتيح إعادة التحقق منها وتصدير تقرير قابل للتحقق المستقل. يدعم صلاحيات المسؤول والمحلل والمشاهد. لا يقوم بجمع الأدلة من الأجهزة أو تحليل البرمجيات الخبيثة، ولا يضمن الحجية القانونية، ويحتاج تجهيزات ومراجعة مستقلة قبل استخدامه مع أدلة حقيقية.

Portfolio maintainer: **Eng-Ali-Sewar-CYS**
