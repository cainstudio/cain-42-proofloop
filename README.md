# PROOFLOOP — find the bug, prove it, sign it

## Current technical status — January 1, 2027

CAIN-42 is an AGI research and development platform by FIRME AI CORPORATION.
**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL · Sustained second-order RSI: NOT ESTABLISHED.**

This repository contains historical signed evidence, not the open-core CLI. Published proof bundles establish only their recorded cases. The independent evaluator handoff is a design and local fixture, not a deployed PROOFLOOP integration.

Grokbot's owner-commissioned Scan 23 passed 7/7 on December 30, 2026, on the public-evidence scope only. It is not a security or release certification or scientific replication. Private engines were not tested. Class E independent scientific replication remains open; the signed external KSR-81R frozen-engine rerun is Class D.

Directive 004 reached **Level 3 witness-observed completion** for one harmless MCPGate operation using scoped permits, authenticated witness communication, signed receipts and offline verification. The witness and evaluator shared one administrator. Directive 005 added local checkpoint, trust revision, revocation and replay checks. Neither established independent administration, cross-host trust, Level 4, or a customer production deployment. Compromised-executor and out-of-band execution risks remain unresolved.

[Dated evidence, benchmark conditions, limitations and reproduction commands](https://github.com/cainstudio/cain-42-public-evidence/blob/488458870c2714f6744527b417150028716df292/evidence/2027-01-01-research-and-engineering.md).

**CAIN-42 is an experimental research platform for governed recursive self-improvement (RSI). RSI beyond first-order gains is not shown.**
Main repo: [CAIN-42-Superorganism](https://github.com/cainstudio/CAIN-42-Superorganism) · **AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

PROOFLOOP is CAIN-42's closed proof loop for agent and MCP codebases. It works in five steps:

- **Detect:** FALSEWORK runs deterministic rules.
- **Act:** a frontier model, a human or CI writes the fix.
- **Guard:** the KEYSTONE fix-safety gate checks the fix.
- **Prove:** an independent witness test must fail on the old code and pass on the new.
- **Sign and anchor:** the record is signed and anchored in the CAIN-42 PBFT quorum, then exported with an offline verifier.

Competitors hand you a diff and say "trust me". PROOFLOOP hands you a record anyone can re-check.

| Evidence | Measured |
|---|---|
| `evidence/proofloop-fresh-eval` | Blind-labelled run over **17 serious findings in real public agent/MCP repos never used for tuning**: **8 real bugs**, 1 plausible, 8 false alarms. Precision **0.529**, real-bug recall **1.0**. The AI triage layer removed **0 of 8** false alarms and wrongly demoted **0** real bugs. Signed, and the verifier recomputes every count. |
| `evidence/proofloop-live-2026-11-15` | Live signed loop records + findings bound to the signed record |
| `evidence/proofloop-seal` | Signed tree heads (STH) and an inclusion proof for the PROOFLOOP/KEYSTONE logs |
| `evidence/ksr3-proofloop-falsework-keystone-rsi-2026-12-01` | Preregistered 5-generation FALSEWORK → PROOFLOOP → KEYSTONE loop: solved rate **0.143 → 0.929** at matched 4× compute (+0.786, CI excludes 0), out-of-distribution **0.375 → 1.0**. **PARTIAL: 5/7 hypotheses**; the efficiency hypothesis failed and is published. |
| `evidence/proofloop-bounty` | Public bounty record + verifier |
| `verifiers/` | The standalone verifiers served at cainstudio.online |


## Verify, don't trust

Everything under `evidence/` is a signed record: Ed25519 signatures, SHA-256 hashes, Merkle roots, and PBFT quorum receipts where noted. Each folder ships its own standalone verifier (`verify_*.py`), which needs only the standard library plus `pip install cryptography` and imports no CAIN code. **Pin keys from the issuer** (`https://cainstudio.online/keystone/public-key`, `/.well-known/cain-keys.json`), never from the bundle itself.

## What this repo is not

This repo contains evidence and verifiers, not the product implementation; that remains FIRME AI CORPORATION IP. Detectors are heuristic, results come from the same team that built the products, and there has been **no third-party audit and no external reviewer yet**. Read each folder's `LIMITATIONS`/README before quoting a number.


## January 1, 2027 — ClawX and governed research contracts

The new ClawX fixture verifies its own artifact projection without changing this historical evidence or independently evaluating it.

[ClawX prototype and local reproduction](https://github.com/cainstudio/clawx/blob/d43b431f9ac23c983d1ec95d021b305856deabf5/README.md) · [Engineering and acceptance report](https://github.com/cainstudio/clawx/blob/d43b431f9ac23c983d1ec95d021b305856deabf5/docs/directive-007.md) · [Evidence and status registries](https://github.com/cainstudio/clawx/blob/d43b431f9ac23c983d1ec95d021b305856deabf5/institutional/CURRENT_STATUS.json) · [GRSI draft](https://github.com/cainstudio/clawx/blob/d43b431f9ac23c983d1ec95d021b305856deabf5/standards/GRSI-1.0.json).

AGI and sustained second-order RSI are not established. RSI is experimental; Class E remains open. Governed execution remains at Level 3, not Level 4.
