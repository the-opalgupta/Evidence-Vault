import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import pyotp
from cryptography.exceptions import InvalidSignature
from fastapi.testclient import TestClient

import archive
from verify import digest, verify


class Workflow(unittest.TestCase):
    def test_custody(self):
        with tempfile.TemporaryDirectory() as folder:
            os.environ["VAULT_DIR"] = folder
            import main

            c = TestClient(main.app)

            def post(route, token="", status=200, **data):
                r = c.post("/" + route, headers={"authorization": token}, json=data)
                self.assertEqual(r.status_code, status, r.text)
                return r

            pw = "test-password-123"
            a = post("login", name="alice", password=pw).json()["token"]
            post("login", name="bob", password=pw, status=403)
            code = post("invite", a).json()["code"]
            b = post("login", name="bob", password=pw, invite=code).json()["token"]
            post("invite", b, 403)
            post("login", name="eve", password=pw, invite=code, status=403)
            case = post("cases", a, detail="Device review").json()["id"]
            r = c.post(
                "/register",
                headers={"authorization": a},
                data={"source": "lab", "case": case},
                files={"file": ("phone.txt", b"abc")},
            )
            eid = r.json()["id"]
            path = "items/" + eid + "/"
            state = lambda token: c.get(
                "/state", headers={"authorization": token}
            ).json()
            self.assertFalse(state(b)["cases"])
            post("report/" + case, b, 403)
            post(path + "note", b, 403, detail="denied")
            post("cases/" + case + "/grant", a, target="bob", detail="review")
            post("cases/" + case + "/retention", a, detail="Legal hold")
            self.assertEqual(state(b)["retention"][case], "Legal hold")
            self.assertIn(
                "barcode", c.get("/label/" + eid, headers={"authorization": b}).json()
            )
            post(path + "note", a, detail="Observed")
            post(path + "offer", b, 403, target="alice", detail="lab")
            post(path + "download", b, 403)
            post(path + "offer", a, target="bob", detail="Review")
            post(path + "accept", a, 403)
            post(path + "accept", b)
            post(path + "accept", b, 403)
            post(path + "download", a, 403)
            self.assertEqual(post(path + "download", b).content, b"abc")
            report = post("report/" + case, a).json()
            self.assertEqual(report["items"][eid]["owner"], "bob")
            self.assertEqual(report["items"][eid]["sha256"], digest(b"abc"))
            self.assertEqual(verify(report["ledger"], report["keys"]), report["head"])
            post("admin/Revoked", a, 400, target="bob", detail="test")
            post("cases/" + case + "/remove", a, 400, target="bob", detail="test")
            hidden = post("cases", a, detail="Private case").json()["id"]
            scoped = post("report/" + case, b).json()
            self.assertIsNone(scoped["ledger"])
            self.assertNotIn(hidden, json.dumps(scoped))
            temp = Path(folder)
            for filename, data in [
                ("keys", report["keys"]),
                ("case", scoped["signed"]),
                ("ledger", {"events": report["ledger"]}),
            ]:
                (temp / filename).write_text(json.dumps(data))
            for fn in ["case", "ledger"]:
                subprocess.run(
                    [sys.executable, "verify.py", temp / fn, temp / "keys"], check=True
                )
            blob = b"x" * (26 * 1024 * 1024 + 7)
            large = c.post(
                "/register",
                headers={"authorization": a},
                data={"source": "image", "case": hidden},
                files={"file": ("test.img", blob)},
            ).json()["id"]
            self.assertEqual(post("items/" + large + "/download", a).content, blob)
            post("admin/Suspended", a, target="bob", detail="leave")
            self.assertEqual(
                c.get("/state", headers={"authorization": b}).status_code, 401
            )
            post("login", name="bob", password=pw, status=403)
            post("admin/Reactivated", a, target="bob", detail="returned")
            b = post("login", name="bob", password=pw).json()["token"]
            post("login", name="bob", password=pw, otp="123456", status=403)
            otp = pyotp.TOTP(post("mfa", b).json()["key"])
            now = int(time.time())
            with patch("main.time.time", return_value=now):
                wrong = f"{(int(otp.at(now)) + 1) % 1000000:06}"
                post("mfa", b, detail=wrong, status=400)
                post("mfa", b, detail=otp.at(now))
            post("login", name="bob", password=pw, status=428)
            later = int(time.time()) + 60
            with patch("main.time.time", return_value=later):
                wrong = f"{(int(otp.at(later)) + 1) % 1000000:06}"
                post("login", name="bob", password=pw, otp=wrong, status=403)
                b = post("login", name="bob", password=pw, otp=otp.at(later)).json()[
                    "token"
                ]
                post("login", name="bob", password=pw, otp=otp.at(later), status=403)
            keyfile = temp / "backup-key"
            keyfile.write_text(os.urandom(32).hex())
            with patch.dict(
                os.environ,
                {
                    "BACKUP_KEY_FILE": str(keyfile),
                    "LOCK_BUCKET": "",
                    "TSA_URL": "",
                    "SIGNING_KEY": "",
                },
            ):
                snapshot = archive.snapshot(temp, temp / "copies")
                archive.restore(snapshot, temp / "restored", temp / "storage.key")
                self.assertEqual(
                    archive.inspect(
                        temp / "restored/vault.db", main.secret.read_bytes()
                    ),
                    archive.inspect(main.database, main.secret.read_bytes()),
                )
            report["ledger"][2]["body"]["actor"] = "bob"
            with self.assertRaises(InvalidSignature):
                verify(report["ledger"], report["keys"])
            with sqlite3.connect(main.database) as db:
                for sql in (
                    "DELETE FROM ledger",
                    "UPDATE ledger SET event=NULL",
                    "DELETE FROM files",
                ):
                    with self.assertRaises(sqlite3.IntegrityError):
                        db.execute(sql)
                db.execute("DROP TRIGGER guard_files_UPDATE")
                db.execute("UPDATE files SET content=X'01'")
            self.assertFalse(post(path + "verify", b).json()["ok"])
            post(path + "download", b, 409)
            post(path + "offer", b, 409, target="alice", detail="review")
            self.assertEqual(
                post("report/" + case, b).json()["items"][eid]["status"],
                "Integrity failure",
            )
            with sqlite3.connect(main.database) as db:
                db.execute("DROP TRIGGER guard_ledger_UPDATE")
                db.execute("UPDATE ledger SET event=X'01' WHERE id=1")
            post("cases", a, 409, detail="blocked")
