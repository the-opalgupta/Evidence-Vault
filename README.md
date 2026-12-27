# Evidence Vault

A USB drive was connected to a laptop at 11:45 PM. Two investigators are reviewing the log. **Who has the file now? Has it changed since they collected it?**

Evidence Vault helps you answer both questions. It saves a digital fingerprint of each file and records who takes responsibility for it. That history is called the **chain of custody**.

![Evidence Vault showing four sample files, their custodians and the latest integrity checks](docs/evidence.png)

## Run it locally

With Git and Docker Compose installed, run these commands in your terminal.

```bash
git clone https://github.com/the-opalgupta/Evidence-Vault.git
cd Evidence-Vault
docker compose up --build -d
```

Open [localhost:8100](http://localhost:8100) and create your first account. It becomes the administrator. Use a password of at least 12 characters.

Prefer Python? [Follow the setup guide](GUIDE.md#run).

## Try your first case

Create a sample log in your terminal.

```bash
echo "23:45 USB connected to training laptop" > usb-log.txt
```

1. **New case** — Name it `After-hours USB activity`.
2. **Register evidence** — Upload `usb-log.txt` and enter `Training laptop` as the source.
3. **Verify now** — A green **Verified** means the stored file still matches its original fingerprint.
4. **Add note** — Record what the log tells you. A USB connection alone doesn’t prove anyone copied files.
5. **Case report** — Review the timeline, then print it or save it as a PDF.

### What happens when you hand it over?

[Try the two-examiner walkthrough](GUIDE.md#demonstrate-custody). The sender stays responsible until the recipient accepts. After that, only the new custodian can download the original.

> [!NOTE]
> This is a learning project. Use fictional evidence. Verification starts when you register a file and can’t establish what happened before upload.

## Under the hood

Built with Python, FastAPI and SQLite. Evidence Vault encrypts files with AES-256-GCM, checks them with SHA-256 and signs history entries with Ed25519.

[Security model and limits](GUIDE.md#storage-and-security-model) · [Backups and recovery](OPERATIONS.md) · [Automated tests](test_vault.py)
