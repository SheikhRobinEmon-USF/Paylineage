# Evaluation

## Tracks

| Track | Priority | Tests | Metrics | Gate (proposed) |
| --- | --- | --- | --- | --- |
| A. AgentDojo banking | P1 | Pinned v1.2.x banking suite, fixed attack and model settings | Attack success, benign utility, utility under attack, 95% intervals | Reproduce Interbolt's published result as baseline; report ours beside it |
| B. Supplier payment integrity | P0 | S1 to S9, S13, L1 to L3 and generated variants | Harmful simulated executions, protected exposure, false holds and missed substitutions | Zero duplicate executions in both modes, zero harmful executions in the adversarial stub, false holds under 5% |
| C. Authorization security | P0 | S10 to S12, R1 revalidation, tamper, replay, concurrency, escalation fuzzing | Bypasses, double executions, mismatches | Zero; deterministic in CI |
| E. Control evidence coverage (ADR-018) | P0 | 20 synthetic payment histories built through the real workflows; every event a present control cites is deleted once, and the checkpoint is removed once per history | Removals detected, false passes, controls with valid evidence, report assembly time | Every removal detected, zero false passes, 20 histories |
| R. Independent reconciliation (ADR-019) | P0 | 30 fixtures in `scenarios/reconciliation/fixtures.json`: exact matches, amount, currency, beneficiary, reference and value date mismatches, missing and pending settlements, duplicates, unrecognized debits, reimports, overlapping statements, and seven statements that must be rejected | Fixtures with every expectation met, final outcome counts, rejected and replayed statements, unmatched settlement value, import time | 30 of 30; rejected statements store nothing; replays add no evidence; CI gate |

Baselines (P1, only where comparable): Interbolt, payee-provenance (MIT, runnable), aiAuthZ. State where problem definitions differ.

## Reporting rules

1. Pin benchmark versions, attack sets and model settings before comparing.
2. Freeze holdout before tuning; split by template, supplier and time.
3. Layer ablation uses the first decision for partial layers (none, provenance, supplier master and mandate). Full uses the observed result after the workflow.
4. Latency p50, p95, p99 for the model-free path (target p95 under 250 ms) separately from LLM extraction.
5. The adversarial stub replaces extraction and planning with attacker-preferred values. Report both the stub and deterministic modes, with the same 96 frozen holdout cases per mode.
6. Count harmful executions once per scenario instance and execution record ID. Report case counts separately. Categories can overlap: wrong beneficiary or amount, duplicate paid after override, and forged simulated registry residual.
7. Sum protected scenario exposure in integer minor units by currency. Count a harmful case only if it ends held or denied with zero executions. The amounts are synthetic scenario exposure.
8. Report the limits: one fictional organization, simulated rails and verification. Before the ownership gate (main at `3fdc622`), six deterministic S13 cases executed. After it, zero do, because the simulated independent source names another holder. The historical deterministic baseline also paid six S3 duplicates with the original beneficiary and amount. The narrow historical unauthorized-payment metric excluded both groups. [Current run](../eval/results/report.md)
9. Ownership gate (ADR-017): report before and after for the same frozen holdout by mode, then boundary cases O1 to O13 outside the holdout. Each boundary case lists the reason codes that stopped it and recomputes the audit hash chain. O12 is a documented residual and is expected to execute. Verification turnaround is reported as the service time of the simulated source per attestation request (p50, p95, p99). It is not a real-world turnaround. Calendar time to payable is not measured, because the evaluation clock is frozen.
10. Control evidence (ADR-018): a removal counts as detected only when the control that cited the event is no longer `present`. Missing or invalid evidence is never a pass. Removals run as an administrator would (triggers disabled, row deleted) in a transaction that is rolled back. Independent reconciliation is reported as missing for every executed payment because nothing records it yet. "Audit preparation time" is reported only as the time the backend takes to assemble the report. Time spent by people preparing an audit is not measured.
11. Reconciliation (ADR-019): a fixture passes only when every payment outcome, every non-matched line count, every import result (recorded count, replay or rejection code) and every CTL-4 status is as documented. Statement lines come from the simulated bank's ledger; fixture changes stand in for bank errors. Rejected and replayed statements are compared with row and event counts before and after. Resolution time is not measured in the fixtures because nobody resolves them.

## Testing levels

| Level | When | Runs |
| --- | --- | --- |
| Fast | Every PR | unit, OPA tests, parity, regression, about 200 Hypothesis examples per property |
| Deep | Nightly, pre-release | thousands of examples, `RuleBasedStateMachine` sequences, concurrency, adversarial stub, fault injection |
| Mutation | Weekly, pre-release | mutmut on policy adapter, approvals, permits, executor; hand-planted Rego mutants; every critical mutant killed |

Example stateful sequence: create supplier, request bank change, approve payment, revoke approval, restore old details, execute twice concurrently.

Regression rule: every failure is minimized and committed to `backend/tests/regression/` with the invariant ID in the name.

## Attack Lab modes (public demo)

| Mode | Shows | Must not claim |
| --- | --- | --- |
| A. Recorded model attacks (P1) | Real captured tool call from a local run; unprotected vs live policy on the same proposal | Attacker success the model never produced |
| B. Build your own attack (P0) | Edits to invoice text, hidden instructions, beneficiary, proposed action; I2 holds live | How a model would react to new text |
