"""Encrypted SQLite snapshots, independent checkpoints and optional external anchors."""

import argparse
import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import tempfile
import time
import urllib.request
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from verify import encode, verify

BLOCK = 4 * 1024**2


def inspect(path, key):
    cipher = AESGCM(key)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise ValueError("SQLite integrity failure")
        keys = dict(db.execute("SELECT name,public FROM users"))
        events = [
            json.loads(cipher.decrypt(b[:12], b[12:], b"ledger"))
            for (b,) in db.execute("SELECT event FROM ledger ORDER BY id")
        ]
        head = verify(events, keys)
        for event in events:
            b = event["body"]
            if b["action"] != "Registered":
                continue
            x = b["detail"]
            eid = b["item"]
            h = hashlib.sha256()
            rows = (
                db.execute(
                    "SELECT part,content FROM chunks WHERE id=? ORDER BY part", (eid,)
                )
                if "parts" in x
                else db.execute("SELECT -1,content FROM files WHERE id=?", (eid,))
            )
            count = 0
            for part, blob in rows:
                label = eid if part == -1 else f"{eid}/{part}"
                h.update(cipher.decrypt(blob[:12], blob[12:], label.encode()))
                count += 1
            if h.hexdigest() != x["sha256"] or count != x.get("parts", 1):
                raise ValueError("Evidence mismatch " + eid)
        return dict(head=head, entries=len(events))


def cipher():
    return AESGCM(
        bytes.fromhex(Path(os.environ["BACKUP_KEY_FILE"]).read_text().strip())
    )


def anchor(path):
    path = str(path)
    if os.getenv("SIGNING_KEY"):
        subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "sign",
                "-f",
                os.environ["SIGNING_KEY"],
                "-n",
                "evidence-vault",
                path,
            ],
            check=True,
        )
    if os.getenv("TSA_URL"):
        url = os.environ["TSA_URL"]
        if not url.startswith("https://"):
            raise ValueError("HTTPS required")
        query = subprocess.check_output(
            ["openssl", "ts", "-query", "-data", path, "-sha256", "-cert"]
        )
        req = urllib.request.Request(
            url, data=query, headers={"Content-Type": "application/timestamp-query"}
        )
        with urllib.request.urlopen(req, timeout=30) as response:
            token = response.read(1048576)
        with tempfile.TemporaryDirectory() as tmp:
            request_file = Path(tmp) / "request.tsq"
            reply_file = Path(tmp) / "reply.tsr"
            request_file.write_bytes(query)
            reply_file.write_bytes(token)
            subprocess.run(
                [
                    "openssl",
                    "ts",
                    "-verify",
                    "-queryfile",
                    request_file,
                    "-in",
                    reply_file,
                    "-CAfile",
                    os.environ["TSA_CA"],
                ],
                check=True,
            )
        Path(path + ".tsr").write_bytes(token)


def snapshot(root, directory):
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + secrets.token_hex(6)
    key = (root / "storage.key").read_bytes()
    aes = cipher()
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        temp = Path(tmp).resolve()
        db = temp / "vault.db"
        with (
            closing(
                sqlite3.connect(
                    (root / "vault.db").resolve().as_uri() + "?mode=ro", uri=True
                )
            ) as src,
            closing(sqlite3.connect(db)) as dst,
        ):
            src.backup(dst)
        info = inspect(db, key)
        packed = temp / "snapshot.enc"
        h = hashlib.sha256()
        with db.open("rb") as f, packed.open("xb") as out:
            prefix = secrets.token_bytes(8)
            out.write(prefix)
            h.update(prefix)
            i = 0
            while True:
                raw = f.read(BLOCK)
                data = aes.encrypt(prefix + i.to_bytes(4, "big"), raw, b"EV1")
                out.write(data)
                h.update(data)
                if len(raw) < BLOCK:
                    break
                i += 1
        info.update(sha256=h.hexdigest(), snapshot=name)
        db.unlink()
        manifest = temp / "checkpoint.json"
        manifest.write_bytes(encode(info))
        temp.rename(directory / name)
    dest = directory / name
    anchor(dest / "checkpoint.json")
    if os.getenv("LOCK_BUCKET"):
        import boto3

        client = boto3.client("s3")
        until = datetime.now(timezone.utc) + timedelta(
            days=int(os.environ["LOCK_DAYS"])
        )
        for p in sorted(dest.iterdir(), key=lambda x: x.name == "checkpoint.json"):
            client.upload_file(
                str(p),
                os.environ["LOCK_BUCKET"],
                name + "/" + p.name,
                ExtraArgs={
                    "ObjectLockMode": "COMPLIANCE",
                    "ObjectLockRetainUntilDate": until,
                    "ChecksumAlgorithm": "SHA256",
                },
            )
    print(dest, flush=True)
    return dest


def restore(folder, target, keyfile):
    if target.exists():
        raise FileExistsError(target)
    aes = cipher()
    key = keyfile.read_bytes()
    expected = json.loads((folder / "checkpoint.json").read_bytes())
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        dest = Path(tmp).resolve()
        db = dest / "vault.db"
        with (folder / "snapshot.enc").open("rb") as f, db.open("xb") as out:
            prefix = f.read(8)
            h = hashlib.sha256(prefix)
            i = 0
            while True:
                chunk = f.read(BLOCK + 16)
                h.update(chunk)
                out.write(aes.decrypt(prefix + i.to_bytes(4, "big"), chunk, b"EV1"))
                if len(chunk) < BLOCK + 16:
                    break
                i += 1
        if h.hexdigest() != expected["sha256"] or any(
            expected[k] != v for k, v in inspect(db, key).items()
        ):
            raise ValueError("Snapshot mismatch")
        (dest / "storage.key").write_bytes(key)
        (dest / "storage.key").chmod(0o600)
        dest.rename(target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["save", "schedule", "restore"])
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--data", type=Path, default=Path(os.getenv("VAULT_DIR", "data"))
    )
    parser.add_argument("--storage-key", type=Path)
    args = parser.parse_args()
    if args.operation == "restore":
        if not args.storage_key:
            parser.error("Provide --storage-key")
        restore(args.directory, args.data, args.storage_key)
    else:
        while True:
            snapshot(args.data, args.directory)
            if args.operation == "save":
                break
            time.sleep(max(60, int(os.getenv("BACKUP_SECONDS", "86400"))))
