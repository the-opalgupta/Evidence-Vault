"""Verify an exported ledger using an independently trusted public key directory."""

import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify(events, keys):
    previous = "0" * 64
    for n, event in enumerate(events, 1):
        body = event["body"]
        if body["sequence"] != n or body["previous"] != previous:
            raise ValueError("Broken sequence")
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys[body["actor"]]))
        key.verify(bytes.fromhex(event["signature"]), encode(body))
        previous = digest(encode(event))
    return previous


if __name__ == "__main__":
    report = json.loads(Path(sys.argv[1]).read_text())
    keys = json.loads(Path(sys.argv[2]).read_text())
    if "manifest" in report:
        manifest = report["manifest"]

        def check(actor, signature, body):
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys[actor])).verify(
                bytes.fromhex(signature), encode(body)
            )

        check(manifest["actor"], report["signature"], manifest)
        events = manifest["events"]
        for e in events:
            b = e["body"]
            if b["case"] != manifest["case"]:
                raise ValueError("Case mismatch")
            check(b["actor"], e["signature"], b)
        head = digest(encode(events[-1]))
        if manifest["head"] != head or events[-1]["body"]["actor"] != manifest["actor"]:
            raise ValueError("Invalid report boundary")
        print("Signed case snapshot. Global sequence requires administrator ledger.")
    else:
        events = report["events"]
        head = verify(events, keys)
    if not events or events[-1]["body"]["action"] != "Report generated":
        raise ValueError("Missing signed report boundary")
    if len(sys.argv) > 3:
        if "manifest" in report:
            raise ValueError("Checkpoint comparison requires the full ledger")
        checkpoint = json.loads(Path(sys.argv[3]).read_bytes())
        n = checkpoint["entries"]
        if (
            not 1 <= n <= len(events)
            or digest(encode(events[n - 1])) != checkpoint["head"]
        ):
            raise ValueError("Checkpoint mismatch or truncated ledger")
        print("Independent checkpoint matches at entry", n)
    print("Valid signatures. Final digest", head)
