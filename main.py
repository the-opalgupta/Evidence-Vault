import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import tempfile
import time
from contextlib import closing, contextmanager
from datetime import date, datetime, timezone
from pathlib import Path

import barcode
import pyotp
import qrcode
import qrcode.image.svg
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from fastapi import FastAPI, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, Response, StreamingResponse
from pydantic import BaseModel
from starlette.background import BackgroundTask

from verify import digest, encode, verify

app = FastAPI(title="Evidence Vault", redoc_url=None)
root = Path(os.getenv("VAULT_DIR", "data"))
root.mkdir(mode=0o700, exist_ok=True)
database = root / "vault.db"
secret = root / "storage.key"
if not secret.exists():
    if database.exists():
        raise RuntimeError("Restore missing storage.key")
    with secret.open("xb") as f:
        secret.chmod(0o600)
        f.write(os.urandom(32))
storage = AESGCM(secret.read_bytes())
sessions = {}
invites = {}
challenges = {}
attempts = {}
MAX_BYTES = int(os.getenv("VAULT_MAX_BYTES", 64 * 1024**3))
BLOCK = 4 * 1024**2


def seal(cipher, raw, label):
    nonce = os.urandom(12)
    return nonce + cipher.encrypt(nonce, raw, label.encode())


def unseal(cipher, blob, label):
    return cipher.decrypt(blob[:12], blob[12:], label.encode())


with closing(sqlite3.connect(database)) as db:
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, public TEXT, salt BLOB, private BLOB);
    CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY, event BLOB);
    CREATE TABLE IF NOT EXISTS factors(name TEXT PRIMARY KEY, secret BLOB, counter INTEGER);
    CREATE TABLE IF NOT EXISTS chunks(id TEXT, part INTEGER, content BLOB, PRIMARY KEY(id,part));
    CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, content BLOB);
    """)
    for table in ("ledger", "files", "users", "chunks"):
        for op in ("UPDATE", "DELETE"):
            db.execute(f"""CREATE TRIGGER IF NOT EXISTS guard_{table}_{op}
            BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT,'Append only'); END""")


@app.middleware("http")
async def headers(request: Request, call_next):
    now = time.time()
    for token, session in sessions.copy().items():
        if session[2] <= now:
            sessions.pop(token, None)
    for token, (_, expiry) in challenges.copy().items():
        if expiry <= now:
            challenges.pop(token, None)
    for code, expiry in invites.copy().items():
        if expiry <= now:
            invites.pop(code, None)
    if request.url.path == "/register":
        if request.headers.get("authorization") not in sessions:
            return Response("Sign in again", 401)
        if (
            not request.headers.get("content-length", "").isdigit()
            or int(request.headers["content-length"]) > MAX_BYTES + 1048576
        ):
            return Response("Missing size or upload exceeds limit", 413)
    response = await call_next(request)
    response.headers.update(
        {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'",
        }
    )
    if request.url.path == "/docs":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; frame-ancestors 'none'"
        )
    return response


@app.get("/")
def home():
    return FileResponse(Path(__file__).with_name("index.html"))


def require(condition, message, code=400):
    if not condition:
        raise HTTPException(code, message)


def clean(value):
    require(value.strip() and len(value) <= 3000, "Enter 1–3000 characters.")
    return value.strip()


class Ledger:
    def __init__(self, db):
        self.db = db
        self.keys = dict(db.execute("SELECT name,public FROM users ORDER BY rowid"))
        try:
            self.events = [
                json.loads(unseal(storage, row[0], "ledger"))
                for row in db.execute("SELECT event FROM ledger ORDER BY id")
            ]
            self.head = verify(self.events, self.keys)
            enrolled = {
                e["body"]["actor"]: e["body"]["detail"]
                for e in self.events
                if e["body"]["action"] == "Examiner enrolled"
            }
            require(enrolled == self.keys, "Invalid directory")
        except Exception:
            raise HTTPException(409, "Audit verification failed. Operations suspended.")
        self.cases = {}
        self.items = {}
        self.members = {}
        self.retention = {}
        self.factors = {}
        self.disabled = {}
        self.admin = self.events[0]["body"]["actor"] if self.events else None
        for event in self.events:
            self.apply(event["body"])

    def apply(self, b):
        action, eid = b["action"], b["item"]
        c = b["case"]
        if action == "MFA enabled":
            self.factors[b["actor"]] = b["detail"]
        if action in ("Suspended", "Revoked"):
            self.disabled[b["target"]] = action
        if action == "Reactivated":
            self.disabled.pop(b["target"], None)
        if action == "Retention set":
            self.retention[c] = b["detail"]
        if action == "Access granted":
            self.members[c].add(b["target"])
        if action == "Access removed":
            self.members[c].discard(b["target"])
        if action == "Case opened":
            self.members[c] = {b["actor"], self.admin}
            self.cases[b["case"]] = b["detail"]
        if action == "Registered":
            self.items[eid] = dict(
                **b["detail"],
                case=b["case"],
                owner=b["actor"],
                pending="",
                status="Registered",
                date=b["time"],
            )
        if action == "Transfer offered":
            self.items[eid]["pending"] = b["target"]
        if action in ("Accepted", "Cancelled", "Declined"):
            self.items[eid]["pending"] = ""
            if action == "Accepted":
                self.items[eid]["owner"] = b["actor"]
        if action in ("Registered", "Accepted", "Transfer offered"):
            self.members[c].add(
                b["target"] if action == "Transfer offered" else b["actor"]
            )
        if action in ("Verified", "Integrity failure"):
            self.items[eid]["status"] = action

    def append(self, action, detail="", case="", item="", target=""):
        b = dict(
            sequence=len(self.events) + 1,
            previous=self.head,
            actor=self.name,
            time=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            action=action,
            detail=detail,
            case=case,
            item=item,
            target=target,
        )
        event = dict(body=b, signature=self.key.sign(encode(b)).hex())
        self.db.execute(
            "INSERT INTO ledger(event) VALUES(?)",
            (seal(storage, encode(event), "ledger"),),
        )
        self.events.append(event)
        self.head = digest(encode(event))
        self.apply(b)

    def authorize(self, case):
        require(self.name in self.members.get(case, set()), "Case access denied.", 403)

    def check(self, eid, download=False):
        x = self.items[eid]
        out = tempfile.TemporaryFile() if download else None
        h = hashlib.sha256()
        total = 0
        try:
            if "parts" in x:
                rows = self.db.execute(
                    "SELECT part,content FROM chunks WHERE id=? ORDER BY part", (eid,)
                )
            else:
                rows = self.db.execute(
                    "SELECT -1,content FROM files WHERE id=?", (eid,)
                )
            count = 0
            for index, blob in rows:
                label = eid if index == -1 else f"{eid}/{index}"
                block = unseal(storage, blob, label)
                h.update(block)
                total += len(block)
                count += 1
                if out:
                    out.write(block)
            actual = (
                h.hexdigest()
                if total == x["size"] and count == x.get("parts", 1)
                else "Missing or truncated file"
            )
        except (ValueError, InvalidTag):
            actual = "Unreadable ciphertext"
        ok = actual == x["sha256"]
        self.append("Verified" if ok else "Integrity failure", actual, x["case"], eid)
        if out:
            if ok:
                out.seek(0)
                return out
            out.close()
        return True if ok else None


@contextmanager
def transaction(request=None):
    with closing(sqlite3.connect(database, timeout=15)) as db, db:
        db.execute("PRAGMA recursive_triggers=ON")
        db.execute("BEGIN IMMEDIATE")
        if request:
            token = request.headers.get("authorization", "")
            session = sessions.get(token)
            require(session and session[2] > time.time(), "Sign in again.", 401)
        ledger = Ledger(db)
        if request:
            ledger.name, ledger.key, _ = session
            require(
                ledger.name not in ledger.disabled and token in sessions,
                "Session invalid.",
                401,
            )
        yield ledger


class Login(BaseModel):
    name: str
    password: str
    invite: str = ""
    otp: str = ""


@app.get("/setup")
def setup():
    with closing(sqlite3.connect(database)) as db:
        return {"first": not db.execute("SELECT 1 FROM users").fetchone()}


@app.post("/login")
def login(user: Login):
    name = user.name.strip().lower()
    require(
        re.fullmatch("[a-z0-9._-]{2,40}", name),
        "Use 2–40 letters, digits, dots, underscores or hyphens.",
    )
    require(12 <= len(user.password) <= 256, "Use a password of 12–256 characters.")
    with transaction() as l:
        require(name not in l.disabled, "Account disabled.", 403)
        recent = [t for t in attempts.get(name, []) if time.time() - t < 300]
        require(len(recent) < 8, "Too many attempts. Retry in five minutes.", 429)
        attempts[name] = recent + [time.time()]
        row = l.db.execute(
            "SELECT salt,private FROM users WHERE name=?", (name,)
        ).fetchone()
        if not row:
            require(not user.otp, "Set up MFA after creating the account.", 403)
            require(
                not l.keys or invites.get(user.invite, 0) > time.time(),
                "Invalid account or invitation.",
                403,
            )
        salt = row[0] if row else os.urandom(16)
        cipher = AESGCM(
            Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(
                user.password.encode()
            )
        )
        l.name = name
        if row:
            try:
                l.key = Ed25519PrivateKey.from_private_bytes(
                    unseal(cipher, row[1], name)
                )
                require(
                    l.key.public_key().public_bytes_raw().hex() == l.keys[name],
                    "Invalid key",
                )
            except Exception:
                raise HTTPException(403, "Invalid credentials.")
        else:
            l.key = Ed25519PrivateKey.generate()
            public = l.key.public_key().public_bytes_raw().hex()
            l.db.execute(
                "INSERT INTO users VALUES(?,?,?,?)",
                (name, public, salt, seal(cipher, l.key.private_bytes_raw(), name)),
            )
            invites.pop(user.invite, None)
            l.append("Examiner enrolled", public)
        factor = l.db.execute(
            "SELECT secret,counter FROM factors WHERE name=?", (name,)
        ).fetchone()
        if name not in l.factors:
            require(factor is None, "Invalid MFA configuration.", 409)
            require(not user.otp, "MFA is not enabled for this account.", 403)
        else:
            require(
                factor and digest(factor[0]) == l.factors[name],
                "Invalid MFA configuration.",
                409,
            )
            if not user.otp:
                attempts[name] = recent
                raise HTTPException(428, "Enter your authenticator code.")
            require(
                re.fullmatch(r"[0-9]{6}", user.otp), "Invalid authenticator code.", 403
            )
            otp = pyotp.TOTP(unseal(storage, factor[0], "otp:" + name).decode())
            counter = int(time.time()) // 30
            require(
                counter > factor[1] and otp.verify(user.otp, for_time=counter * 30),
                "Enter a fresh authenticator code.",
                403,
            )
            l.db.execute("UPDATE factors SET counter=? WHERE name=?", (counter, name))
        attempts.pop(name, None)
        l.append("Signed in")
    token = secrets.token_urlsafe(32)
    sessions[token] = (name, l.key, time.time() + 1800)
    return {"token": token}


@app.post("/logout")
def logout(request: Request):
    token = request.headers.get("authorization")
    challenges.pop(token, None)
    sessions.pop(token, None)
    return {}


@app.post("/invite")
def invite(request: Request):
    with transaction(request) as l:
        require(l.name == l.events[0]["body"]["actor"], "Administrator only.", 403)
        code = secrets.token_urlsafe(18)
        invites[code] = time.time() + 900
        l.append("Invitation issued")
        return {"code": code}


@app.get("/state")
def state(request: Request):
    with transaction(request) as l:
        cases = {c: n for c, n in l.cases.items() if l.name in l.members[c]}
        return dict(
            name=l.name,
            keys=l.keys,
            admin=l.admin,
            disabled=l.disabled,
            mfa=l.name in l.factors,
            limit=MAX_BYTES,
            members={c: sorted(l.members[c]) for c in cases},
            retention={c: l.retention.get(c, "") for c in cases},
            cases=cases,
            items={i: x for i, x in l.items.items() if x["case"] in cases},
            events=[
                e["body"]
                for e in l.events
                if l.name == l.admin
                or e["body"]["case"] in cases
                or (not e["body"]["case"] and e["body"]["actor"] == l.name)
            ],
            head=l.head,
        )


class Action(BaseModel):
    detail: str = ""
    target: str = ""


@app.post("/cases")
def create_case(request: Request, data: Action):
    with transaction(request) as l:
        cid = f"CASE-{len(l.cases) + 1:04}"
        l.append("Case opened", clean(data.detail), cid)
        return {"id": cid}


@app.post("/register")
def register(
    request: Request, file: UploadFile, case: str = Form(), source: str = Form()
):
    with transaction(request) as l:
        l.authorize(case)
        eid = f"EV-{len(l.items) + 1:05}"
        h = hashlib.sha256()
        size = parts = 0
        small = file.file.read(BLOCK)
        if len(small) < BLOCK:
            l.db.execute(
                "INSERT INTO files VALUES(?,?)", (eid, seal(storage, small, eid))
            )
            size = len(small)
            h.update(small)
        else:
            while small:
                size += len(small)
                require(size <= MAX_BYTES, "Upload exceeds limit.", 413)
                h.update(small)
                l.db.execute(
                    "INSERT INTO chunks VALUES(?,?,?)",
                    (eid, parts, seal(storage, small, f"{eid}/{parts}")),
                )
                parts += 1
                small = file.file.read(BLOCK)
        require(size <= MAX_BYTES, "Upload exceeds limit.", 413)
        meta = dict(
            name=clean(file.filename),
            source=clean(source),
            size=size,
            sha256=h.hexdigest(),
        )
        if parts:
            meta["parts"] = parts
        l.append("Registered", meta, case, eid)
        return {"id": eid}


@app.post("/items/{eid}/{operation}")
def action(request: Request, eid: str, operation: str, data: Action):
    with transaction(request) as l:
        require(eid in l.items, "Unknown evidence.", 404)
        x = l.items[eid]
        owner = l.name == x["owner"]
        case = x["case"]
        l.authorize(case)
        if operation == "note":
            l.append("Examiner note", clean(data.detail), case, eid)
        elif operation == "verify":
            return {"ok": l.check(eid) is not None}
        elif operation == "download":
            require(owner, "Only the custodian can download.", 403)
            raw = l.check(eid, True)
            if raw is not None:
                l.append("Download authorized", "", case, eid)
                return StreamingResponse(
                    iter(lambda: raw.read(262144), b""),
                    background=BackgroundTask(raw.close),
                    media_type="application/octet-stream",
                    headers={"Content-Disposition": "attachment"},
                )
            return Response("Integrity failure", status_code=409)
        elif operation == "offer":
            require(
                owner and not x["pending"],
                "Only the current custodian may initiate a transfer.",
                403,
            )
            require(
                data.target in l.members[case]
                and data.target not in l.disabled
                and data.target != l.name,
                "Choose another examiner.",
            )
            reason = clean(data.detail)
            if l.check(eid) is None:
                return Response("Integrity failure", status_code=409)
            l.append("Transfer offered", reason, case, eid, data.target)
        elif operation in ("accept", "decline", "cancel"):
            require(
                x["pending"]
                and (owner if operation == "cancel" else l.name == x["pending"]),
                "You cannot resolve this transfer.",
                403,
            )
            if operation == "accept" and l.check(eid) is None:
                return Response("Integrity failure", status_code=409)
            l.append(
                dict(accept="Accepted", decline="Declined", cancel="Cancelled")[
                    operation
                ],
                data.detail,
                case,
                eid,
                x["pending"] if owner else x["owner"],
            )
        else:
            raise HTTPException(404)
        return {}


@app.post("/report/{case}")
def report(request: Request, case: str):
    with transaction(request) as l:
        l.authorize(case)
        for eid, x in l.items.items():
            if x["case"] == case:
                l.check(eid)
        l.append("Report generated", l.cases[case], case)
        scope = [e for e in l.events if e["body"]["case"] == case]
        manifest = dict(case=case, head=l.head, actor=l.name, events=scope)
        return dict(
            events=scope,
            keys=l.keys,
            head=l.head,
            items={i: x for i, x in l.items.items() if x["case"] == case},
            signed=dict(
                manifest=manifest, signature=l.key.sign(encode(manifest)).hex()
            ),
            ledger=l.events if l.name == l.admin else None,
        )


def svg(raw):
    return "data:image/svg+xml;base64," + base64.b64encode(raw).decode()


def qr(text):
    return svg(
        qrcode.make(text, image_factory=qrcode.image.svg.SvgPathFillImage).to_string()
    )


@app.post("/mfa")
def mfa(request: Request, data: Action):
    with transaction(request) as l:
        token = request.headers["authorization"]
        require(l.name not in l.factors, "Already enabled.")
        if not data.detail:
            key = pyotp.random_base32()
            challenges[token] = (key, time.time() + 300)
            return dict(
                key=key,
                qr=qr(
                    pyotp.TOTP(key).provisioning_uri(
                        l.name, issuer_name="Evidence Vault"
                    )
                ),
            )
        key, expiry = challenges.get(token, ("", 0))
        counter = int(time.time()) // 30
        require(
            re.fullmatch(r"[0-9]{6}", data.detail)
            and expiry > time.time()
            and pyotp.TOTP(key).verify(data.detail, for_time=counter * 30),
            "Invalid or expired code.",
        )
        blob = seal(storage, key.encode(), "otp:" + l.name)
        l.db.execute("INSERT INTO factors VALUES(?,?,?)", (l.name, blob, counter))
        l.append("MFA enabled", digest(blob))
        challenges.pop(token, None)
        for t, v in sessions.copy().items():
            if v[0] == l.name and t != token:
                sessions.pop(t, None)
        return {}


@app.post("/admin/{op}")
def admin(request: Request, op: str, data: Action):
    with transaction(request) as l:
        target = data.target
        require(l.name == l.admin, "Administrator only.", 403)
        require(
            target in l.keys
            and target != l.admin
            and l.disabled.get(target) != "Revoked",
            "Invalid examiner.",
        )
        require(op in ("Suspended", "Revoked", "Reactivated"), "Invalid operation.")
        require(
            op != "Reactivated" or l.disabled.get(target) == "Suspended",
            "Account is active.",
        )
        if op == "Revoked":
            require(
                all(target not in (x["owner"], x["pending"]) for x in l.items.values()),
                "Resolve custody and pending transfers first.",
            )
        l.append(op, clean(data.detail), target=target)
        for token, session in sessions.copy().items():
            if session[0] == target:
                sessions.pop(token, None)
        invites.clear()
        return {}


@app.post("/cases/{case}/{op}")
def policy(request: Request, case: str, op: str, data: Action):
    with transaction(request) as l:
        l.authorize(case)
        require(l.name == l.admin, "Administrator only.", 403)
        t = data.target
        if op == "retention":
            try:
                value = (
                    "Legal hold"
                    if data.detail == "Legal hold"
                    else date.fromisoformat(data.detail).isoformat()
                )
            except ValueError:
                raise HTTPException(400, "Choose a review date or legal hold.")
            l.append("Retention set", value, case)
        else:
            require(t in l.keys and t != l.admin, "Invalid examiner.")
            if op == "remove":
                require(
                    t in l.members[case]
                    and all(
                        t not in (x["owner"], x["pending"])
                        for x in l.items.values()
                        if x["case"] == case
                    ),
                    "Resolve custody first.",
                )
                l.append("Access removed", clean(data.detail), case, target=t)
            else:
                require(
                    op == "grant" and t not in l.members[case] and t not in l.disabled,
                    "Invalid grant.",
                )
                l.append("Access granted", clean(data.detail), case, target=t)
        return {}


@app.get("/label/{eid}")
def label(request: Request, eid: str):
    with transaction(request) as l:
        x = l.items.get(eid)
        require(x, "Unknown evidence.", 404)
        l.authorize(x["case"])
        return dict(
            qr=qr(" ".join([x["case"], eid, x["sha256"]])),
            barcode=svg(barcode.get("code128", eid).render({"write_text": False})),
        )
