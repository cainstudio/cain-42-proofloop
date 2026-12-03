#!/usr/bin/env python3
"""Verify a signed PROOFLOOP precision ledger record. Imports nothing from CAIN (needs: cryptography).

    pip install cryptography
    python3 -I verify_proofloop_precision.py record.json

Checks:
  1. KEY      the record's public key has the pinned fingerprint (or pass --public-key)
  2. SIG      Ed25519 signature over the canonical record (sorted keys, no whitespace, minus hash/signature)
  3. HASH     record_sha256 matches
  4. COUNTS   every summary number is recomputed from the per-finding table (the summary is not trusted)
"""
import argparse
import base64
import hashlib
import json
import sys

PUBLIC_KEY_B64 = "b6hfA2rpAdV29FOdhNXGkk4t91mCV0AnfFYwq0HO0R8="
FINGERPRINT = "SHA256:2232b4add9b35d4016e5be270df4ed56e0dc9b39a0530ac69891073253aae90d"


def summarize(table):
    real = sum(1 for r in table if r["human_label"] == "REAL")
    s = {"big_findings": len(table), "real": real,
         "by_design": sum(1 for r in table if r["human_label"] == "BY_DESIGN"),
         "false_alarm": sum(1 for r in table if r["human_label"] == "FALSE"),
         "witness_confirmed": sum(1 for r in table if r["witness"] == "CONFIRMED"),
         "witness_confirmed_false_alarms": sum(1 for r in table if r["witness"] == "CONFIRMED"
                                               and r["human_label"] == "FALSE"),
         "witness_confirmed_real": sum(1 for r in table if r["witness"] == "CONFIRMED" and r["human_label"] == "REAL")}
    s["static_precision"] = round(real / len(table), 4) if table else None
    plaus = sum(1 for r in table if r["human_label"] == "PLAUSIBLE")
    if plaus:                                   # only when present, so earlier records verify unchanged
        s["plausible"] = plaus
        s["witness_confirmed_plausible"] = sum(1 for r in table if r["witness"] == "CONFIRMED"
                                               and r["human_label"] == "PLAUSIBLE")
    return s


def main(argv=None):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    ap = argparse.ArgumentParser()
    ap.add_argument("record")
    ap.add_argument("--public-key", default=PUBLIC_KEY_B64)
    a = ap.parse_args(argv)
    rec = json.load(open(a.record))
    ok = True

    def say(name, good, detail=""):
        nonlocal ok
        ok = ok and good
        print(f"{'PASS' if good else 'FAIL'} {name:7} {detail}")

    raw = base64.b64decode(a.public_key)
    fp = "SHA256:" + hashlib.sha256(raw).hexdigest()
    say("KEY", fp == FINGERPRINT or a.public_key != PUBLIC_KEY_B64, fp)
    sig = rec.get("signature") or {}
    say("KEY", sig.get("public_key_b64") == a.public_key, "record names the pinned key")
    body = {k: rec[k] for k in rec if k not in ("record_sha256", "signature")}
    payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(base64.b64decode(sig.get("sig_b64", "")), payload)
        say("SIG", True)
    except (InvalidSignature, ValueError):
        say("SIG", False, "signature does not verify")
    say("HASH", rec.get("record_sha256") == hashlib.sha256(payload).hexdigest())
    say("COUNTS", summarize(rec.get("table") or []) == rec.get("summary"), json.dumps(rec.get("summary")))
    print("VERIFIED" if ok else "NOT VERIFIED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
