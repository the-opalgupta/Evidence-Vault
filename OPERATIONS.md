# Backups and independent verification

Run the Python tools on a protected host with access to the correct VAULT_DIR. The Compose volume is separate from a local ./data folder. For Docker, stop the service before copying the entire /data directory to a private recovery location, or mount the volume into a trusted backup process. Protect temporary space. Do not store keys in source control.

## Local snapshots

Create an independent backup key once. The following example creates a new file exclusively and refuses to overwrite it.

```sh
umask 077
export BACKUP_KEY_FILE="$HOME/vault-backup.key"
python -c 'import os,secrets; open(os.environ["BACKUP_KEY_FILE"],"x").write(secrets.token_hex(32))'
python archive.py save backups
```

Each run takes a consistent SQLite copy, checks the database, verifies event signatures and rehashes each original before encrypting the copy with AES-256-GCM. A failure requires investigation. Preserve the original data directory including damaged media independently. The archive excludes storage.key. Escrow that file and the backup key separately. Loss of either prevents recovery.

For automatic snapshots supervise this process and monitor exit codes and checkpoint freshness. It runs immediately and waits 86400 seconds by default between successful jobs. An error exits the process. No local backups are automatically deleted.

```sh
BACKUP_SECONDS=86400 python archive.py schedule backups
```

Every snapshot contains snapshot.enc and checkpoint.json. The latter identifies the signed ledger head, sequence count and encrypted file digest. Independently preserve the checkpoint and examiner key directory. A local checkpoint alone cannot prevent rollback. Verify an administrator ledger exported at or after the checkpoint using

```sh
python verify.py ledger.json keys.json backups/SNAPSHOT/checkpoint.json
```

## Recovery drill

Replace SNAPSHOT with the printed folder name. Verify any external signatures and timestamps first. Restore into a new directory. The command authenticates the ciphertext, verifies events and checks evidence before installing files. Never point testing at the live vault.

```sh
python archive.py restore backups/SNAPSHOT --storage-key /protected/storage.key --data restored
VAULT_DIR=restored python -m uvicorn main:app --host 127.0.0.1 --port 8101
```

Sign in, check case and custody counts, and compare a sample download against the independent registration hash. Account status and access rules reflect snapshot time. Reconcile later revocations before returning to use.

## Optional external controls

These options apply to save and schedule. They require separately provisioned resources. An external failure can leave a local snapshot or partial remote upload. Check the exit status and verify every required artifact before treating a job as complete.

* **Hardware checkpoint signature.** Set SIGNING_KEY to an OpenSSH FIDO key handle, such as one provisioned using `ssh-keygen -t ed25519-sk`. The operation signs checkpoint.json using namespace evidence-vault. Physical presence or a PIN may be required, so schedule attended signing accordingly. Application events continue to use examiner software keys. Pin the officer's public key independently in an allowed_signers file with principal officer.
* **RFC 3161 timestamp.** Set TSA_URL to an authorized HTTPS endpoint and TSA_CA to the trusted PEM chain. The tool sends a SHA-256 timestamp request for the checkpoint, verifies the response against that request with OpenSSL and saves checkpoint.json.tsr. This proves existence of the checkpoint by a time asserted by the authority. Individual event times are server UTC.
* **Immutable backup destination.** Install boto3 with `python -m pip install boto3`. Configure an authorized AWS role, region, versioned S3 Object Lock bucket and positive LOCK_DAYS. Set LOCK_BUCKET to its bucket name only. The tool uploads each snapshot object under a unique prefix with COMPLIANCE retention. This incurs storage charges and prevents deletion of protected versions through the retention date, even by administrators. Use only with approved retention settings. Inspect version IDs, checksums and retention in S3. Preserve version IDs independently to distinguish protected versions from later replacements. Download the desired versions before restoring.

```sh
ssh-keygen -Y verify -f allowed_signers -I officer -n evidence-vault -s checkpoint.json.sig < checkpoint.json
openssl ts -verify -data checkpoint.json -in checkpoint.json.tsr -CAfile "$TSA_CA"
```

## Validation scope

The automated workflow exercises the API with temporary SQLite storage, including a 26 MiB plus seven byte image, access isolation, MFA replay rejection, transfer rights, signed exports, encrypted recovery, update/delete guards and corruption handling. A Chromium smoke test exercised the container UI. A local OpenSSL test authority and a software SSH key exercised the external signing formats. No live timestamp provider, physical token or remote Object Lock bucket was used. Perform environment-specific capacity, recovery and external integration tests before operational use.
