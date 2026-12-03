#!/usr/bin/env python3
"""Verify a PROOFLOOP pull-request proof offline. Standard library + `cryptography`; imports no CAIN code.

    pip install cryptography
    curl -fsSLO https://cainstudio.online/verify_proofloop_pr.py
    python3 -I verify_proofloop_pr.py envelope.json            # envelope copied from the PR comment
    python3 -I verify_proofloop_pr.py envelope.json --commit <head sha> --json

Checks, all on your machine:
  1. KEY      the pinned public key has the published fingerprint (or pass --public-key / --fingerprint yourself)
  2. SIG      the DSSE envelope's Ed25519 signature is valid for that key (PAE, DSSEv1)
  3. TYPE     the statement is an in-toto Statement v1 with the PROOFLOOP pr-check predicate
  4. DIGEST   the findings in the predicate hash to the digest named in the subject (nothing added or removed)
  5. COMMIT   (with --commit) the subject commit is the commit you expect
Exit code 0 only when every check passes.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys

PUBLIC_KEY_B64 = "b6hfA2rpAdV29FOdhNXGkk4t91mCV0AnfFYwq0HO0R8="
FINGERPRINT = "SHA256:2232b4add9b35d4016e5be270df4ed56e0dc9b39a0530ac69891073253aae90d"
PREDICATE_TYPE = "https://cainstudio.online/proofloop/pr-check/v1"


def pae(payload_type: str, payload: bytes) -> bytes:
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("envelope")
    ap.add_argument("--public-key", default=PUBLIC_KEY_B64)
    ap.add_argument("--fingerprint", default=FINGERPRINT)
    ap.add_argument("--commit", default="")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    checks, stmt = [], {}

    def add(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        return ok

    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        print("no cryptography library here (e.g. Termux/Android)? Use the zero-dependency verifier instead: "
              "curl -fsSLO https://cainstudio.online/verify_proofloop_pure.py  then  "
              "python3 verify_proofloop_pure.py <record.json>. Or pip install cryptography on a normal machine.",
              file=sys.stderr)
        return 2
    raw = base64.b64decode(a.public_key)
    fp = "SHA256:" + hashlib.sha256(raw).hexdigest()
    if add("KEY", fp.lower() == a.fingerprint.strip().lower(), fp):
        try:
            env = json.load(open(a.envelope))
            payload = base64.b64decode(env["payload"], validate=True)
            sig = base64.b64decode(env["signatures"][0]["sig"], validate=True)
            Ed25519PublicKey.from_public_bytes(raw).verify(sig, pae(env["payloadType"], payload))
            add("SIG", True, env["signatures"][0].get("keyid", ""))
            stmt = json.loads(payload)
        except Exception as e:  # noqa: BLE001
            add("SIG", False, f"{type(e).__name__}")
    if stmt:
        add("TYPE", stmt.get("_type") == "https://in-toto.io/Statement/v1"
            and stmt.get("predicateType") == PREDICATE_TYPE, stmt.get("predicateType", ""))
        findings = stmt.get("predicate", {}).get("findings", [])
        digest = hashlib.sha256(json.dumps(findings, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        sub = {s.get("name"): s.get("digest", {}) for s in stmt.get("subject", [])}
        add("DIGEST", sub.get("proofloop-findings", {}).get("sha256") == digest, digest[:16])
        if a.commit:
            commits = [d.get("gitCommit") for d in sub.values() if d.get("gitCommit")]
            add("COMMIT", a.commit.strip().lower() in commits, ",".join(commits))
    ok = bool(checks) and all(c["ok"] for c in checks) and bool(stmt)
    pred = stmt.get("predicate", {}) if stmt else {}
    if a.json:
        print(json.dumps({"ok": ok, "checks": checks, "verdict": pred.get("verdict"),
                          "subject": stmt.get("subject") if stmt else None}, indent=2))
    else:
        for c in checks:
            print(f"  {'PASS' if c['ok'] else 'FAIL'}  {c['check']:7s} {c['detail']}")
        print(f"\n{'VERIFIED' if ok else 'NOT VERIFIED'}: verdict {pred.get('verdict')} for "
              f"{(stmt.get('subject') or [{}])[0].get('name') if stmt else '?'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
