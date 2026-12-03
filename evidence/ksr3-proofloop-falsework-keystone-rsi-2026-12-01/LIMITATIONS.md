# KSR-3 — Known Limitations

- **Status:** AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL · LEVEL E: NOT ESTABLISHED
- Runs ALL FOUR real production verification engines simultaneously (FALSEWORK `cainwitness/engine.py`, PROOFLOOP `keystone/vuln_static.py`, KEYSTONE `keystone/guard.py`, KEYSTONE CI `keystone/ci.py`) plus independent hidden adversarial test execution across 112 sealed Python tasks (incl. 32 UNSEEN OOD tasks).
- Deterministic 26-operator repair bank (0 model calls, $0.00 API) so any outside engineer can reproduce bit-for-bit offline.
- Same host, same team, external reproductions = 0. AGI NOT ESTABLISHED · RSI EXPERIMENTAL · LEVEL E NOT ESTABLISHED.
