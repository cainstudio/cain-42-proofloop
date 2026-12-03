# PROOFLOOP LIVE — signed evidence

**Generated:** 2026-11-15T15:36:31Z  
**Live cockpit:** https://cainstudio.online/proofloop-live.html  
**This pack:** https://clawx.click/evidence/proofloop-live-2026-11-15/

This is our own live evidence, not a third-party audit. Every number is read from the signed ledger or from
the live endpoints; the records are Ed25519-signed and hash-chained, and each one can be re-checked in a
browser or with the verifier in this pack.

## Right now

| Measure | Today (UTC) | All-time |
|---|---:|---:|
| Runs through the real engine + sandbox | 13 | 19 |
| Exploits CONFIRMED | 13 | 19 |
| Visitor-submitted runs | 0 | 0 |
| AI-fix attempts | 5 | 5 |
| AI fixes holding | 2 | 2 |
| AI fixes refused as unproven | 2 | 2 |
| Reference-patch proofs holding | 1 | 1 |
| Signed records in the chain | — | 25 |
| Languages exercised | — | 7 |

Load at build: `[12.84, 20.47, 22.73]` (limit `40.0`); sandbox queue `0`; AI model `claude-opus-5-5` live flag `True`.

## Per language (measured, not typed)

| Language | Runs | Findings | Attacked | Confirmed | Confirm rate | Median scan | Median witness |
|---|---:|---:|---:|---:|---:|---:|---:|
| c | 2 | 2 | 2 | 2 | 100% | 101 ms | 1607 ms |
| cpp | 1 | 1 | 1 | 1 | 100% | 84 ms | 1710 ms |
| go | 4 | 4 | 4 | 4 | 100% | 84 ms | 59424 ms |
| java | 2 | 2 | 2 | 2 | 100% | 69 ms | 1600 ms |
| javascript | 3 | 3 | 3 | 3 | 100% | 263 ms | 1478 ms |
| python | 3 | 3 | 3 | 3 | 100% | 286 ms | 439 ms |
| typescript | 4 | 4 | 4 | 4 | 100% | 212 ms | 823 ms |

## Fix proofs

| Kind | Total | Holding | Failed | Unproven |
|---|---:|---:|---:|---:|
| AI patch (local model) | 5 | 2 | 1 | 2 |
| Reference patch | 1 | 1 | 0 | 0 |

A reference patch is a known-good sample patch used to prove the prover accepts a correct fix. It is never counted as an AI fix.

## Latest signed records

| # | When (UTC) | Kind | Source | Lang | Verdict | Verified server-side | Record |
|---:|---|---|---|---|---|---|---|
| 24 | 2026-11-15T15:36:14Z | ai_fix | sample | python | FIX_HOLDS | VALID | https://cainstudio.online/proofloop/live/runs/pl-fix-bc83b17caff4b001 |
| 23 | 2026-11-15T15:26:51Z | attack | sample | java | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-d0b45aa07246904e |
| 22 | 2026-11-15T15:12:43Z | attack | sample | go | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-9489a598ffd07e15 |
| 21 | 2026-11-15T15:07:35Z | ai_fix | sample | javascript | FIX_FAILS | VALID | https://cainstudio.online/proofloop/live/runs/pl-fix-d7be2df017b96539 |
| 20 | 2026-11-15T15:05:02Z | attack | sample | typescript | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-af0efb8e6ca2d0af |
| 19 | 2026-11-15T15:04:35Z | ai_fix | sample | python | FIX_HOLDS | VALID | https://cainstudio.online/proofloop/live/runs/pl-fix-1b0a7f3155108d74 |
| 18 | 2026-11-15T14:58:45Z | ai_fix | sample | python | FIX_HOLDS | VALID | https://cainstudio.online/proofloop/live/runs/pl-fix-757c0f190bebfc8f |
| 17 | 2026-11-15T14:56:22Z | ai_fix | sample | python | UNPROVEN | VALID | https://cainstudio.online/proofloop/live/runs/pl-fix-18fec27c406c52a1 |
| 16 | 2026-11-15T14:55:05Z | ai_fix | sample | python | UNPROVEN | VALID | https://cainstudio.online/proofloop/live/runs/pl-fix-72e6bee16977ca55 |
| 15 | 2026-11-15T14:33:49Z | attack | sample | javascript | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-424bca1887fbdbdb |
| 14 | 2026-11-15T14:31:07Z | attack | sample | go | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-ee6cad620a8a14da |
| 13 | 2026-11-15T14:29:40Z | attack | sample | typescript | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-153650a79f5c36cf |
| 12 | 2026-11-15T14:29:38Z | attack | sample | javascript | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-a43993e80c793830 |
| 11 | 2026-11-15T14:29:35Z | attack | sample | python | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-87ce85ae15c88b24 |
| 10 | 2026-11-15T14:25:07Z | attack | sample | go | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-dcd0d0be60c3ac21 |
| 9 | 2026-11-15T14:24:16Z | attack | sample | typescript | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-4d60cd0d82397563 |
| 8 | 2026-11-15T14:24:14Z | attack | sample | javascript | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-88839ff4177a5920 |
| 7 | 2026-11-15T14:24:12Z | attack | sample | python | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-ef435b8e46a1bf13 |
| 6 | 2026-11-15T14:23:34Z | attack | sample | python | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-e3c6f13640d1eda2 |
| 5 | 2026-11-10T01:15:13Z | attack | sample | cpp | EXPLOIT_CONFIRMED | VALID | https://cainstudio.online/proofloop/live/runs/pl-live-b72938bef9c51930 |

## What this proves

- The scan, the attack payload, the sandboxed witness, the verdict, the AI patch and the re-attack are the real engines; the records are signed and chained.
- A CONFIRMED verdict means the payload reached a dangerous call on the finding's own line inside a sandbox with no network and a read-only filesystem.
- FIX_HOLDS means the finding is gone on re-scan and the re-attack is blocked; the model never decides.

## What it does not prove

- It does not prove a service is exposed; the witness proves reachability inside the supplied file.
- Detectors are heuristic; a clean scan is not proof the code is safe.
- Self-test sample runs are ours (`origin=sample`), not customer traffic; customer runs are `visitor`.
- The local AI model is small; its failed patches are published as UNPROVEN, not hidden.
- No third-party audit. The signing key is self-generated; pin it from a source you trust.

## Verify

```bash
python3 verify_keystone.py --pinned-fingerprint SHA256:2232b4add9b35d4016e5be270df4ed56e0dc9b39a0530ac69891073253aae90d
```

