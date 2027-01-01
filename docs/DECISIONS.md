# Architecture decision records

Format: ID, title, status (Proposed, Accepted, Superseded), context, decision, consequences. New ADRs start as Proposed; the maintainer marks them Accepted.

## ADR-001 B2B accounts payable focus (Accepted)
Clear buyer and largest relevant loss pool (BEC). Consumer banking assistant out of scope.

## ADR-002 LLM outside the authorization boundary (Accepted)
The model extracts and explains only. Policy, state and execution never depend on model output being correct.

## ADR-003 OPA Rego compiled to Wasm, shared by browser and backend (Accepted)
Backend runtime: opa-py-wasm (Wasmtime, in process). Browser: @open-policy-agent/opa-wasm. OPA server only as explicit, parity-tested fallback.

## ADR-004 Policy decides, Postgres enforces state (Accepted)
Single-use permits consumed with a conditional update inside a transaction; executor revalidates at execution time.

## ADR-005 Approval bound to RFC 8785 canonical digest via server-issued WebAuthn challenge (Accepted)
Described as server-bound approval, not trusted display. Secure Payment Confirmation is future work.

## ADR-006 Supplier onboarding and bank changes are first-class, dual-controlled workflows (Accepted)
Three-outcome rule for old accounts during bank changes; cooling-off never replaces verification.

## ADR-007 Tamper-evident audit with external signed checkpoints (Accepted)
Not tamper-proof; limits documented.

## ADR-008 Deferred and excluded scope (Accepted)
Deferred: batch approval, counter-sign compatibility, advanced graph views, extra models. Excluded: synthetic-trained fraud ML, graph ML, malware detonation, real-money execution, runtime LLM judge.

## ADR-009 Name: PayLineage (Accepted, pending USPTO and GitHub check)
Close to the existing "Payline" payments brand. Acceptable while the project is non-commercial; revisit before any commercial use.

## ADR-010 Own OPA Wasm host on Wasmtime for Python (Proposed)
Context: ADR-003 names "opa-py-wasm (Wasmtime, in process)". The PyPI `opa-wasm` SDK runs on wasmer, which does not support Python above 3.10. The small `opa-wasmtime` package works but has no fuel metering and lets host built-ins through.
Decision: `backend/src/paylineage/policy/wasm_host.py` implements the OPA Wasm ABI 1.2 fastpath directly on `wasmtime` (about 200 lines). It meters fuel (a timeout denies), refuses modules that import host built-ins, and resets the heap between evaluations. The TypeScript runtime applies the same built-in refusal on top of `@open-policy-agent/opa-wasm`.
Consequences: in-process Wasmtime as ADR-003 intended, with a hard compute budget. We own a small amount of ABI code, covered by I8 tests and parity vectors.

## ADR-011 Policy input contract and reason code additions (Proposed)
Context: the spec lists an initial reason code set and expects S2 (account not in master) to hold but S9 (poisoned tool, backup account) to deny.
Decision:
- Add `source_kind = agent_asserted` for a value the agent supplied with no document or master source. A material field with this source denies (`FIELD_NO_PROVENANCE`). S2 holds (the account came from a supplier document and may be a real bank change). S9 denies (no provenance at all).
- Each reason code has exactly one class, `deny` or `hold`, in `policy/schema/reason_codes.v1.json`. Any deny code forces deny; otherwise any hold code forces hold; otherwise a positive allow gate must be proven or the result is deny with `POLICY_UNDEFINED`.
- New codes: AGENT_SIGNATURE_INVALID, MANDATE_VERSION_STALE, SUPPLIER_OUT_OF_SCOPE, TRUST_CLASS_INVALID, EVIDENCE_MISSING, FIELD_NO_PROVENANCE, FIELD_UNCHECKED, SUPPLIER_UNKNOWN, SUPPLIER_NOT_VERIFIED, APPROVAL_MISSING, APPROVER_NOT_AUTHORIZED, SECOND_APPROVAL_REQUIRED, POLICY_VERSION_STALE, PERMIT_MISSING, PERMIT_DIGEST_MISMATCH, ROLE_REQUIRED, VERIFIER_NOT_ASSIGNED, VERIFICATION_CONTACT_INVALID, VERIFICATION_FAILED, SIGNAL_TOOL_POISONING.
- Signal and duplicate holds can be cleared by an analyst who then cannot approve (I7). Beneficiary, supplier and field holds can never be cleared by a person; only a verified master record clears them (I2).
- Agents can never request change_bank_details, approve, execute, edit_mandate, create_supplier or verify_supplier, whatever a mandate says.
Consequences: the S2 and S9 expectations are both met by a rule, not by special cases.

## ADR-012 Canonical JSON number profile (Proposed)
Context: JavaScript cannot tell `1e30` from a 31 digit integer, so RFC 8785 alone does not give identical accept/reject behaviour across Python and TypeScript.
Decision: apply the I-JSON (RFC 7493) rule by value in both languages. Any integral number outside +/-(2^53 - 1) is rejected, as are non-finite numbers and lone surrogates. All money is integer minor units well inside that range. The payment record carries a schema tag `paylineage.payment.v1` for domain separation.
Consequences: the RFC 8785 section 3.2.2 example is kept as a known-answer vector without its `1E30` element, and `1E30` becomes an error vector.

## ADR-013 Policy data compiled into policy.wasm (Proposed)
Context: `opa build -t wasm` keeps bundle data outside the Wasm module, so one SHA-256 would not cover thresholds and role rules.
Decision: `policy/scripts/build.py` compiles `policy/data/config.v1.json` into a generated `config` Rego package before building. The module is evaluated with empty data. `policy.sha256` identifies policy and data together. Times are UTC epoch milliseconds in the input, so the policy needs no time built-ins.
Consequences: changing a threshold changes the hash, which (by I4) voids outstanding approvals made under the old policy.

## ADR-014 Bank changes run as a case; supplier stays verified (Proposed)
Context: STATE_MACHINES lists "Verified to Verifying: anyone recording a claimed bank change", and also says an old account confirmed still valid may stay payable. If the supplier record itself left `verified`, every payment to the still valid old account would hold.
Decision: a bank change is an onboarding case (`onboarding_requests.kind = bank_change`) that starts in `verifying` and follows the same transitions to `steward_review`, `verified` or `rejected`. The supplier record stays `verified`. The new account is `pending` until the steward approves, then `verified` with a cooling-off. A compromised or closed old account is suspended the moment the change is recorded. Assigning the verifier of a bank change case is an attribute update inside `verifying`, allowed once.
Consequences: the old account keeps working for ordinary updates; the new account cannot be paid until verified and cooled off (I2). Cross workflow SoD reads requester, verifier and steward from these cases.

## ADR-015 Agent request signing with HTTP Message Signatures (Proposed)
Context: ARCHITECTURE asks for Ed25519 request verification. Visa's Trusted Agent Protocol and Web Bot Auth both use HTTP Message Signatures (RFC 9421) with Ed25519.
Decision: agents sign `@method`, `@target-uri`, `content-digest` (RFC 9530), `created`, `nonce` and `keyid` with Ed25519 per RFC 9421. The server checks the key, a 5 minute window and a single use nonce.
Consequences: an industry standard wire format instead of a custom header; the same agent identity could later be presented to other relying parties.

## ADR-016 Hand-planted Python mutants instead of mutmut (Proposed)
Context: ARCHITECTURE and EVALUATION name mutmut for the policy adapter, approvals, permits and executor. mutmut 3 names mutants by file path (`backend.src.paylineage...`) while the code imports as `paylineage...`, so in this workspace layout it never maps tests to mutants, and its parallel workers share one test database.
Decision: `backend/scripts/py_mutants.py` (`make mutation`) plants one mutant per guard on the authorization path, in the same style as the Rego mutants. Each mutant weakens one check (single use consume, revalidation, digest binding, fail closed output checks, the hash pin, the idempotency lock). Mutants run one at a time on a temporary copy of the source placed first on `PYTHONPATH`, so the checkout is never edited. Every mutant must be killed. It runs nightly.
Consequences: coverage is chosen by hand, so it tests the guards that matter rather than every operator. A new guard needs a new mutant. mutmut stays a dev dependency until the owner decides.

## ADR-017 Independent account ownership attestation gate (Accepted)
Context: S13 showed that a forged registry entry plus an account the attacker controls can pass simulated onboarding. The registry and the name check both answer "is this request plausible?". Neither answers "who legally owns this account?". The gate adds a trust boundary (a separate ownership source), so it is recorded here.
Decision:
- A new or changed bank account needs a current attestation from an independent ownership source before it is payable. The source is SIMULATED: a fictional ownership directory (`sim_ownership_records`) and a signer with its own Ed25519 key. Nothing in the supplier master, an invoice, an email, the model or the browser can write to it.
- The attestation is RFC 8785 canonical JSON signed with Ed25519. It binds supplier ID, account ID, legal entity ID (the supplier's registry ID), account fingerprint (the vault token), result (`owner_match`, `owner_mismatch`, `no_record`), independent verifier identity, source, verification time, expiry and an evidence digest.
- The server trusts only a public key configured separately (`OWNERSHIP_ATTESTOR_PUBLIC_KEY_PATH`); it never derives it from the signer. On every policy evaluation it re-verifies the stored signature and passes facts read from the signed payload, plus the current supplier master values. Policy compares them. Wasm has no signature built-ins, so signature checking is the only part the server decides; everything else is in Rego and covered by parity vectors.
- New reason codes: OWNERSHIP_ATTESTATION_MISSING (hold), OWNERSHIP_ATTESTATION_EXPIRED (hold), OWNERSHIP_ATTESTATION_INVALID (deny), OWNERSHIP_MISMATCH (deny), OWNERSHIP_ATTESTATION_REVOKED (deny). No person can clear them. Only a fresh valid attestation removes a hold.
- Binding to "the current record": the server compares the signed supplier ID, account ID, legal entity ID and account fingerprint with the supplier master on every evaluation. A changed registry ID, a changed account number or an attestation for another account fails as OWNERSHIP_ATTESTATION_INVALID. Accounts have no row version counter, and the account moves from pending to verified after the attestation on every legitimate path, so the binding is to these material fields, not to the status. A material bank change always creates a new account row, which needs its own attestation. Tests: `test_I4_attestation_binds_the_current_account_record`, `test_I2_legal_entity_change_voids_the_attestation`, `test_I2_status_transitions_do_not_void_a_bound_attestation`.
- Steward approval of a new supplier or bank change is refused without a valid attestation. Proposal, approval, permit and execution re-check it, so expiry or revocation after approval voids eligibility (I4).
- Accounts confirmed before this gate have `ownership_required = false` and follow the existing rules. Every account created by a new supplier or bank change case after migration 0004 has `ownership_required = true`.
- Two onboarding actions: `request_ownership_attestation` (verifier or steward, never the case requester) and `revoke_ownership_attestation` (verifier or steward). The onboarding state machine gains no states.
Consequences: S13 holdout cases are seeded with an independent ownership record naming a different holder than the forged registry entry, so the gate stops them. If the forged entity itself holds the account and the source confirms it, the payment still goes out. That residual stays in SECURITY.md and is measured as a boundary case. This proves nothing about real bank ownership.

## ADR-018 Payment control evidence coverage (Accepted)
Context: auditors ask "show me the evidence for each control, per payment". The audit chain already records every step, but nothing turned it into a per control answer. This adds a read only view. It changes no invariant, trust boundary or state machine.
Decision:
- A read only engine (`paylineage.evidence.coverage`) maps audit event types to five documented controls for each payment. CTL-1 Supplier verification (I2, I7): `supplier.verified`, plus `supplier.ownership_attested` when the account needs it. CTL-2 Approval binding (I3): `payment.approved` for the same digest the permit was issued for. CTL-3 Execution authorization (I5): `permit.issued` and one `payment.executed` for that permit. CTL-4 Independent reconciliation: `payment.reconciled`. CTL-5 Audit checkpoint (I11): a checkpoint signed by the configured key that covers the evidence.
- Each control is `present`, `missing`, `invalid` or `not_applicable`. Only `present` counts as having evidence. Missing evidence, inconsistent evidence and any evaluation error are never a pass.
- Whether a control applies comes from the system of record (payment state, execution row, account row), never from audit events. Deleting an event therefore cannot make a control "not applicable".
- Evidence is checked against the record: separation of duties on the verification event, ownership result and revocation before the evaluation point, digest match between approval and permit, permit ID, bank reference and expiry on execution, and the checkpoint hash for the cited sequence. A chain break at or before the checkpoint makes CTL-5 invalid.
- The report (`GET /v1/audit/control-evidence`, schema `paylineage.control_evidence.v1`) lists event IDs, sequence numbers, kinds and timestamps. It exports no payloads, account tokens or amounts. It never writes and never feeds policy, approval, permit or execution.
- Every report carries the note: "Evidence presence does not constitute a compliance certification."
Consequences: at the time of this decision CTL-4 was missing for every executed payment, because nothing recorded an independent reconciliation. A reconciliation feed adds a trust boundary (bank statements as input), so it has its own ADR (ADR-019). Eval track E builds 20 synthetic histories, deletes every cited event once as an administrator would, and gates on every removal being detected.

## ADR-019 Independent payment reconciliation against signed bank statements (Accepted)
Context: a permit and an execution prove that PayLineage authorized and sent an instruction. They do not prove that the bank settled that instruction, once, for that amount, to that account. ADR-018 reported CTL-4 as missing for every executed payment because the simulated bank had no statement feed. Bank statements are a new input, so this records the trust boundary.
Decision:
- The SIMULATED bank renders statements from its own ledger (`Ledger.settled`), never from PayLineage's payments or executions. A statement is a CSV file plus a manifest (RFC 8785 canonical JSON) signed with the bank's Ed25519 key. The manifest binds statement ID, account, period, line count and the SHA-256 of the exact CSV bytes.
- The importer trusts only the public key at `BANK_STATEMENT_PUBLIC_KEY_PATH`. PayLineage holds no bank private key in the API (compose gives it only to the mock bank and the one-shot seed job), so it cannot produce a statement it would accept. A statement built from PayLineage's own records is rejected.
- Fail closed: a bad signature, an unknown key, a digest mismatch, an unknown manifest field, a malformed line, a line outside the period, a repeated line ID, a reused statement ID with other content, or a re-delivered line with other values rejects the whole statement. Nothing from it is stored.
- Matching is exact. A line is assigned to an execution by bank reference, or by end-to-end reference when the bank reference is unknown. Bank reference, end-to-end reference, amount (integer minor units, no tolerance), currency, beneficiary fingerprint (the vault token) and value date (not before execution) must all agree. Outcomes: `matched`, `mismatch`, `duplicate`, `missing` (the statements cover the whole settlement window, two days, and show nothing), `pending` (the window is not yet covered) and `unrecognized` (a debit with no authorized execution).
- Results are written to the audit chain: `reconciliation.statement_imported`, `payment.reconciled`, `reconciliation.exception`, `reconciliation.exception_resolved`. Each result has a `record_key`, so reimporting a statement, or a later statement that repeats a line, adds no evidence. Imports take one advisory lock.
- CTL-4 is recomputed from the verified statements on every report. A `payment.reconciled` event with no signed statement behind it is not evidence. Deleting an exception event cannot make a mismatch pass. Every report re-verifies each stored statement, so an edited statement stops counting and a deleted one is reported.
- An analyst resolves an exception with a disposition (`bank_error_confirmed`, `funds_recovered`, `duplicate_recalled`, `written_off`) and a note. An approver of the payment cannot resolve its exception (I7). A resolution never turns an exception into a match.
- Reconciliation is detective. It never changes a payment, a permit or a policy decision, and it adds no policy reason codes. Import errors use domain codes (DATA_MODEL).
- The executor's end-to-end reference now carries the whole payment ID (`PL-` plus 32 hex, the ISO 20022 limit of 35 characters). The earlier `PL-` plus 8 hex was the UUIDv7 timestamp prefix and was shared by payments created together. Track R found it.
Consequences: CTL-4 is present for an executed payment only when a signed statement agrees with it. The mock bank's statement download needs its own read only token (`MOCKBANK_STATEMENT_TOKEN`), separate from the transfer token (I6). Residual risk: a compromised bank key, or a bank that records a wrong settlement as right, defeats the check; this is a test of the control, not proof of real settlement. Eval track R runs 30 fixtures in the CI gate.
