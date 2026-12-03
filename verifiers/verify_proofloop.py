#!/usr/bin/env python3
"""Verify PROOFLOOP yourself: one command, no account, no contact with FIRME AI CORPORATION.

    pip install cryptography                  # on Termux/Android: pkg install python-cryptography
    curl -fsSLO https://cainstudio.online/verify_proofloop.py
    python3 -I verify_proofloop.py            # human-readable report
    python3 -I verify_proofloop.py --json     # machine-readable, for auditors' tooling and AI agents

It downloads the public PROOFLOOP sample into a temporary folder and runs seven checks on your machine:

  1. MIRRORS   the sample ZIP is byte-identical on cainstudio.online, mcpgate.online and clawx.click
  2. KEY       the signing key our site serves has the fingerprint published in our LinkedIn post (pass your own
               copy of the fingerprint with --fingerprint; the default is the one printed in the post)
  3. RECORDS   the bundle's standalone verifier accepts every signed record against that pinned key
  4. TAMPER    the same verifier REJECTS a copy with one changed byte (so check 3 is not a rubber stamp)
  5. PROOF     the independent acceptance test is the one the record names (SHA-256), FAILS on the original code
               and PASSES on the fixed code (re-run here, from the code inside the signed record)
  6. QUORUM    the four-replica CAIN-42 cluster's receipt co-signs this exact record_hash (3 of 4 signed votes)
  7. REKOR     Sigstore Rekor, a public log we do not run, holds this key and a ledger head that chains to this
               record, so it cannot have been rewritten or backdated since

Every helper it runs (the bundle's verifiers and verify_keystone_rekor.py) is short Python that imports only the
standard library and `cryptography`; their SHA-256 is printed so you can read exactly what ran. Step 5 executes the
sample's own small Python module and test in a temporary folder.
Exit code 0 only when all seven checks pass.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

SITE = "https://cainstudio.online"
MIRRORS = ("https://cainstudio.online", "https://mcpgate.online", "https://clawx.click")
SAMPLE = "/evidence/keystone-live-2026-11-05/keystone-evidence-ks-20261105T225548Z-4f35c76d.zip"
# Printed in the PROOFLOOP LinkedIn post. Pass your own copy with --fingerprint.
FINGERPRINT = "SHA256:2232b4add9b35d4016e5be270df4ed56e0dc9b39a0530ac69891073253aae90d"
CLUSTER = "cain-mr-02"

RUN_TESTS = r'''
import importlib.util, sys, traceback
spec = importlib.util.spec_from_file_location("acceptance_test", "acceptance_test.py")
mod = importlib.util.module_from_spec(spec)
sys.path.insert(0, ".")
spec.loader.exec_module(mod)
failed = passed = 0
for name in sorted(n for n in dir(mod) if n.startswith("test_")):
    try:
        getattr(mod, name)()
        passed += 1
        print("PASS", name)
    except Exception as e:
        failed += 1
        print("FAIL", name, type(e).__name__)
print("RESULT", passed, failed)
'''


def _get(url: str, binary: bool = False):
    req = urllib.request.Request(url, headers={"User-Agent": "verify-proofloop", "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=90) as r:
        data = r.read()
    return data if binary else json.loads(data)


def _run(args, cwd, timeout=120):
    r = subprocess.run([sys.executable, "-I", *args], cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fingerprint", default=FINGERPRINT, help="SHA256:<hex> of the PROOFLOOP signing key")
    ap.add_argument("--site", default=SITE)
    ap.add_argument("--json", action="store_true", help="print one JSON object instead of the report")
    a = ap.parse_args(argv)
    checks, helpers = [], {}

    def check(name, ok, detail):
        checks.append({"check": name, "pass": bool(ok), "detail": detail})
        if not a.json:
            print(f"  [{'PASS' if ok else 'FAIL'}] {name:8} {detail}")

    with tempfile.TemporaryDirectory(prefix="verify-proofloop-") as tmp:
        tmp = Path(tmp)
        # 1. mirrors
        blobs = {}
        for m in MIRRORS:
            try:
                blobs[m] = _get(m + SAMPLE, binary=True)
            except Exception as e:  # noqa: BLE001
                blobs[m] = b""
                if not a.json:
                    print(f"  (could not fetch {m}: {type(e).__name__})")
        digests = {m: hashlib.sha256(b).hexdigest() for m, b in blobs.items() if b}
        check("MIRRORS", len(digests) == len(MIRRORS) and len(set(digests.values())) == 1,
              f"{len(digests)}/{len(MIRRORS)} sites serve the sample, sha256 {next(iter(digests.values()), '')[:16]}")
        data = blobs.get(a.site) or next((b for b in blobs.values() if b), b"")
        ks = tmp / "bundle"
        ks.mkdir()
        with zipfile.ZipFile(__import__("io").BytesIO(data)) as z:
            for n in z.namelist():
                if n.startswith("/") or ".." in Path(n).parts:
                    raise SystemExit(f"unsafe path in the sample ZIP: {n}")
            z.extractall(ks)
        for n in ("verify_keystone.py", "verify_qaas_receipt.py", "verify_pbft_qc_bundle.py"):
            if (ks / n).is_file():
                helpers[n] = _sha(ks / n)

        # 2. key
        pub = _get(a.site + "/keystone/public-key")["public_key_b64"]
        fp = "SHA256:" + hashlib.sha256(base64.b64decode(pub)).hexdigest()
        want = a.fingerprint.strip().lower()
        check("KEY", fp.lower() == want, f"served key {fp[:23]}... {'matches' if fp.lower() == want else 'DIFFERS FROM'} "
                                          "the published fingerprint")

        # 3. records
        rc, out = _run(["verify_keystone.py", "--pinned-pub", pub], ks)
        check("RECORDS", rc == 0 and "RESULT: ALL RECORDS VALID" in out, out.splitlines()[-1] if out else "no output")

        # 4. tamper
        tam = tmp / "tampered"
        tam.mkdir()
        for f in ks.iterdir():
            if f.is_file():
                (tam / f.name).write_bytes(f.read_bytes())
        rec_path = tam / "record.json"
        raw = rec_path.read_bytes()
        rec_path.write_bytes(raw.replace(b"VERIFIED_FIX", b"VERIFIED_FIY", 1))
        rc2, out2 = _run(["verify_keystone.py", "--pinned-pub", pub], tam)
        check("TAMPER", rc2 != 0 and "TAMPERED OR INVALID" in out2, "one changed byte -> " + (out2.splitlines()[-1] if out2 else "no output"))

        # 5. proof: the independent test fails on the original and passes on the fix
        rec = json.loads((ks / "record.json").read_text())
        test = (ks / "acceptance_test.py").read_bytes() if (ks / "acceptance_test.py").is_file() else b""
        same = bool(test) and hashlib.sha256(test).hexdigest() == rec.get("reference_test_sha256")
        results = {}
        for label, code in (("original", rec.get("original_code", "")), ("fixed", rec.get("fixed_code", ""))):
            d = tmp / label
            d.mkdir()
            (d / rec["path"]).write_text(code)
            (d / "acceptance_test.py").write_bytes(test)
            (d / "_run_tests.py").write_text(RUN_TESTS)
            _, o = _run(["_run_tests.py"], d, timeout=60)
            last = [l for l in o.splitlines() if l.startswith("RESULT")]
            results[label] = tuple(int(x) for x in last[-1].split()[1:]) if last else (0, -1)
        (op, of), (fp_, ff) = results["original"], results["fixed"]
        check("PROOF", same and of > 0 and ff == 0 and fp_ > 0,
              f"test hash {'matches' if same else 'DOES NOT match'} the record; original: {op} passed {of} failed; "
              f"fixed: {fp_} passed {ff} failed; independence={rec.get('reference_test_independence')}")

        # 6. quorum receipt
        if (ks / "quorum-receipt.json").is_file():
            pin = _get(f"{a.site}/api/v1/live-cluster/membership?cluster={CLUSTER}")["configuration_hash"]
            rc3, out3 = _run(["verify_qaas_receipt.py", "quorum-receipt.json", "--pin", pin, "--digest",
                              rec["record_hash"]], ks)
            n_pass = sum(1 for l in out3.splitlines() if "[PASS]" in l)
            check("QUORUM", rc3 == 0 and out3.endswith("NOTARIZED"), f"{n_pass} checks passed -> "
                  + (out3.splitlines()[-1] if out3 else "no output"))
        else:
            check("QUORUM", False, "the bundle carries no quorum receipt")

        # 7. Rekor
        rk = tmp / "verify_keystone_rekor.py"
        rk.write_bytes(_get(a.site + "/evidence/keystone-rekor/verify_keystone_rekor.py", binary=True))
        helpers["verify_keystone_rekor.py"] = _sha(rk)
        rc4, out4 = _run([str(rk), "--fingerprint", a.fingerprint, "--run-id", rec["run_id"], "--site", a.site], tmp)
        check("REKOR", rc4 == 0 and "ANCHORED:" in out4, out4.splitlines()[-1] if out4 else "no output")

    passed = sum(c["pass"] for c in checks)
    verdict = "VERIFIED" if passed == len(checks) else "NOT_VERIFIED"
    if a.json:
        print(json.dumps({"tool": "verify_proofloop.py", "verdict": verdict, "passed": passed, "total": len(checks),
                          "record": rec.get("run_id"), "record_hash": rec.get("record_hash"),
                          "key_fingerprint": fp, "checks": checks, "helpers_sha256": helpers}, indent=2))
    else:
        print("\n  helpers that ran (read them; each imports only the standard library and cryptography):")
        for n, h in helpers.items():
            print(f"    {h}  {n}")
        print(f"\nPROOFLOOP {verdict}: {passed}/{len(checks)} checks passed on your machine.")
        if any("No module named 'cryptography'" in str(c["detail"]) for c in checks):
            termux = "com.termux" in sys.prefix or "TERMUX_VERSION" in os.environ
            print("\n  The failing checks did not run: the Python package `cryptography` is not installed.")
            if termux:
                print("  On Termux, pip cannot build it (no Rust for Android). Install the prebuilt package:")
                print("      pkg install python-cryptography")
            else:
                print("  Install it (python3 -m pip install cryptography) and run this script again.")
    return 0 if verdict == "VERIFIED" else 1


if __name__ == "__main__":
    sys.exit(main())
