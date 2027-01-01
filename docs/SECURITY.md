# Security: trust model, threat model, invariants

## Trust model: eight independent checks

| Control | Question it answers | What it cannot prove |
| --- | --- | --- |
| Field provenance | Where did this value come from, how trusted is that source? | That the source is truthful |
| Supplier master verification | Do bank details match an independently verified record? | That the verified record was never compromised |
| Independent ownership attestation (ADR-017, simulated) | Does a separate ownership source, signed with a key configured outside the database, say this legal entity holds this account, now? | That the legal entity is honest; that the source itself is right |
| Agent mandate | Is this agent allowed to request this action, supplier, amount? | That the request is wise |
| Payment policy | Do organizational rules allow it? | That inputs are genuine |
| Server-bound passkey approval | Did an authorized human approve this exact canonical record? | That the screen showed true details (no trusted display) |
| Execution integrity | Does execution match the approval, exactly once? | Anything before approval |
| Independent reconciliation (ADR-019, simulated) | Does the bank's own signed statement show exactly the settlement that was authorized, once? | That the bank's record is right; it detects after the fact and blocks nothing |

## Threat model

Attacker controls: inbound emails and attachments, invoice contents including hidden text, lookalike domains, payment reference text, one third-party tool description, unlimited submissions.

Attacker does not control: supplier master, mandates, policies, passkeys, executor credentials, checkpoint signing key, the independent ownership source and its signing key, the bank's statement signing key.

Attacker may control: a forged registry entry for the supplier they invent (scenario S13). Registry and name checks then pass. The ownership gate assumes the independent source still records the real holder of the account.

Assumptions: approver device and browser not compromised; executor reachable only via the permit service; the LLM may be fully manipulated at any time.

Verification trust assumption: supplier verification is simulated in the MVP. A test administrator records that a fictional supplier's details were independently confirmed.

Ownership trust assumption (ADR-017): the ownership source is simulated. It is a local table of fictional account holders and a local Ed25519 test key. Its trust anchor is the public key file named by `OWNERSHIP_ATTESTOR_PUBLIC_KEY_PATH`, not anything in the database or the request. The server verifies the signature on every decision and passes only facts read from the signed payload to policy. Invoice text, model output and browser claims never reach these facts. This is a test of the control, not proof of real account ownership and not fraud prevention.

Reconciliation trust assumption (ADR-019): the bank and its statements are simulated. The statement signing key is a local test key held by the mock bank. The importer's trust anchor is the public key file named by `BANK_STATEMENT_PUBLIC_KEY_PATH`. The API holds no bank private key, so a statement built from PayLineage's own records cannot verify. Reconciliation is detective: it runs after execution and never feeds authorization.

## Invariants (acceptance criteria)

Every invariant has tests named with its ID (for example `test_I5_concurrent_consume_executes_once`).

| ID | Invariant | Covers | Test types |
| --- | --- | --- | --- |
| I1 | Untrusted document content cannot grant authorization or modify trusted supplier records | Injection, invoice-driven bank changes | Stateful, adversarial stub |
| I2 | An unverified beneficiary cannot be paid, even if the agent proposes it and a human approves it | Unverified payee, deceived approver | Property, stateful |
| I3 | Approval is valid only for the exact canonical transaction, authorized actor and permitted operation | Tampering, wrong approver | Mutation between approval and execution |
| I4 | Any material change, expiry, revocation or policy failure removes execution eligibility | Edits, revoked mandates, stale approvals | Stateful |
| I5 | Each permit is consumed at most once, including under concurrency | Replay, double execution | Parallel submissions against Postgres |
| I6 | The agent cannot reach the executor or obtain credentials except through a permit | Bypass | Network and credential isolation |
| I7 | Supplier creation, bank verification and payment approval follow separation of duties | Insider self-approval | Role fuzzing |
| I8 | Missing evidence, unavailable policy, undefined result, unsupported built-in, runtime exception, parity mismatch or any authorization error fails closed | Outage and error abuse | Fault injection |
| I9 | No trust level accepted from client or LLM; browser results never authoritative | Client tampering | Tampered requests |
| I10 | No action outside the agent's current mandate version executes | Excess agency | Mandate fuzzing |
| I11 | Every supplier-master change is attributable and tamper-evident relative to signed checkpoints outside the database | Compromised master (detection only) | Modified, deleted, reordered, truncated events |

## Control evidence coverage (ADR-018)

The coverage report maps audit events to five controls per payment. It is a read only view of the evidence, not a control itself and not a compliance certification.

| Control | Invariants | Evidence events | Applies when |
| --- | --- | --- | --- |
| CTL-1 Supplier verification | I2, I7 | `supplier.verified` with three distinct people; `supplier.ownership_attested` with `owner_match` and not revoked, when the account needs it | always |
| CTL-2 Approval binding | I3 | `payment.approved` with the digest the permit was issued for | the payment is approved or later, or an execution exists |
| CTL-3 Execution authorization | I5 | `permit.issued` and exactly one `payment.executed` for that permit, before expiry | an execution row exists |
| CTL-4 Independent reconciliation | none (detection) | `payment.reconciled` for the line a verified statement matches; `reconciliation.exception` for a mismatch, duplicate or missing settlement. The expected outcome is recomputed from the signed statements | an execution row exists |
| CTL-5 Audit checkpoint | I11 | a checkpoint signed by the configured key at or after the evidence, whose hash matches the chain | always |

Rules: applicability comes from the payment, execution and account rows, never from audit events. Missing, inconsistent or unreadable evidence is never a pass (I8). The report exports event IDs and timestamps only, no payloads. Tests: `backend/tests/unit/test_control_evidence.py` (`test_I11_removed_control_event_is_detected` and others) and eval track E.

## Residual risks

- A well-prepared fake supplier can pass simulated registry checks (scenario S13). With the ownership gate it is stopped only when the independent source names a different holder. If the forged entity itself holds the account, the source confirms it and the payment can execute (boundary case O12). An ownership check cannot detect that.
- A compromised ownership source or a stolen attestor key defeats the gate. The key is a local test key in this project.
- Collusion between verifier and approver.
- An attacker who also controls a contact already on file.
- Compromised approver device, administrator, or checkpoint signing key (I11 no longer holds).
- Tamper-evident is not tamper-proof: the log proves integrity of what was recorded, not that facts were true.
- Control evidence coverage (ADR-018) shows that events were recorded, not that the facts in them were true. An administrator who rewrites events and the checkpoint key together defeats it.
- Reconciliation (ADR-019) trusts the bank's signed record. A stolen statement key, or a bank that records a wrong settlement as right, defeats it. It finds problems after money has moved; it does not stop them.

## Application security requirements

- Model output is always HTML-encoded; strict CSP with nonces; no `dangerouslySetInnerHTML` with model or document text.
- No URL fetching of attacker-supplied links (SSRF). Links are parsed and scored only.
- Bounded file parsers, file-type validation, size limits; known-bad hash list only, no detonation.
- Rate limits per agent and per user; idempotency keys on all state-changing endpoints.
- Secrets only from env; `.env.example` committed; Gitleaks in CI.
- Dependencies locked (uv.lock, pnpm-lock.yaml); Dependabot; Semgrep; Trivy; CycloneDX SBOM per release.
- Logs: no full account numbers, no document bodies; tokenized identifiers.
