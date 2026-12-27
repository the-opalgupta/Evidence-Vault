# Evidence Vault technical guide

A local forensic case and custody system for a small team. Python 3.12, FastAPI, SQLite, HTML and JavaScript. Use synthetic evidence for demonstrations. The administrator manages case access. Only an item's current custodian can download the original or offer a transfer.

## Run

From the extracted project folder, use either Docker Compose or Python.

```sh
docker compose up --build -d
```

The Compose service listens on loopback and keeps the database and storage key in the evidence volume. Preserve this volume. Alternatively run locally.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn main:app --host 127.0.0.1 --port 8100
```

Windows activation uses `.venv\Scripts\activate`. Open http://127.0.0.1:8100 and create the administrator immediately on a trusted computer. The first account controls access. Use one worker and one private persistent VAULT_DIR, defaulting to ./data. API documentation is at /docs. API calls use the raw login token in the Authorization header. Run `python -m unittest -v` in this directory to test with a temporary database.

## Demonstrate custody

1. Create alice with a unique password of at least 12 characters. In Examiners, enable optional MFA. Save the authenticator seed securely before confirming the six-digit code. After enrollment, sign out and submit your ID and password. The code prompt appears only for MFA-enabled accounts. Wait for a new code before signing in again. Each 30-second code can be used once. Keep clocks synchronized. There is no password or MFA reset.
2. Open a case and register a test file. Record source, acquisition time, location, collector and method. Compare its hash with an independently computed SHA-256. Verify, add a signed observation and print a label. The barcode encodes the evidence ID. The QR includes the case, evidence ID and SHA-256.
3. Issue a 15-minute single-use invitation in Examiners. In a private window enroll bob with the code. Refresh Alice's view. Under Cases → Manage, grant Bob access and record why. The administrator and case creator initially have access. Existing vaults retain past registering examiners and transfer participants as members on migration. Review these grants before use.
4. Offer custody to Bob with purpose and location. Bob opens Transfers, checks the details and accepts or declines. Alice can cancel a pending offer. The original stays with Alice until acceptance. A failed integrity check blocks handoff and download. Refresh both views to compare permissions.
5. Inspect Overview for custody and integrity counts, daily event totals, retention reviews and a case-filtered timeline. Set a review date or legal hold in Cases → Manage. These policies track review obligations. All evidence remains preserved. Changing a hold to a review date is a signed administrator action. No automated disposition or deletion is provided.
6. Suspension blocks sign-in and ends sessions. Reactivate to resume custody. Resolve pending transfers and transfer owned items before removing case access or permanently revoking a user. Account changes invalidate outstanding invitations.
7. Generate a case report to recheck every file. Print or save as PDF. Export the signed case JSON. The administrator can separately export the **entire ledger across all cases**. Protect sensitive exports. Save the examiner public key directory separately and authenticate it independently.

```sh
python verify.py case.json keys.json
python verify.py ledger.json keys.json
```

The case verifier validates individual Ed25519 signatures and a signed case manifest including its report boundary. The full ledger verifier also checks the global SHA-256 sequence across cases. Compare its final digest against an independent checkpoint taken at that exact sequence. PDF is a rendering. Neither export contains the actual files.

## Storage and security model

Registration establishes a baseline from the bytes received. It cannot prove pre-acquisition authenticity. The server signs events using each authenticated examiner's Ed25519 key. Scrypt protects the password-wrapped private key. Thirty-minute sessions and invitation codes live in memory. Sign out on shared computers. Usernames, public keys and some indexes are visible in SQLite. Evidence, event bodies and authenticator seeds are protected with AES-256-GCM using a local key. Secure the host, temporary files, browser and backups. Star preferences stay in the browser.

The application replays the signed history under serialized SQLite transactions. Triggers reject ordinary updates and deletes to evidence, keys and events. Registration, enrollment, successful sign-ins, invitations, access changes, custody, notes, checks, download authorizations and reports are recorded. Page views and failed sign-ins are not individually audited. Download authorization cannot establish completed delivery.

The default file limit is 64 GiB, configurable via VAULT_MAX_BYTES. Files at least 4 MiB use separately authenticated 4 MiB chunks. Allow disk space for multipart temporary files, SQLite, verified temporary downloads and snapshots. Large downloads use the browser's file picker when available, otherwise browsers may buffer the file. Reporting and backups reread originals. Large operations can block other writers. Test realistic capacity on your hardware. No disk-image parsing or write-blocker control is included.

The previous browser-only HTML app stores data separately. Export originals manually and verify their hashes on import. The server history starts at registration. For existing server data, back up the original folder before upgrading. Preserve storage.key separately and review memberships.

See [Operations](OPERATIONS.md) for encrypted backups, recovery, hardware signing, timestamping and immutable remote storage. A privileged host operator can replace local state or roll it back. Deploying beyond a teaching lab requires independent security assessment, protected key custody, network hardening, disaster recovery drills, case policy validation and legal review.
