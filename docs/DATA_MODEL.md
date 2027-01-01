# Data model

All money is `amount_minor: int` plus `currency: str` (ISO 4217, MVP: USD only). All times UTC. IDs are UUIDv7.

## Provenance-tagged field

| Field | Type | Notes |
| --- | --- | --- |
| field_name | enum | beneficiary_account, amount, invoice_number, supplier_name, due_date, remit_email, ... |
| value_token | str | Tokenized; raw value only in `vault_values` table |
| source_kind | enum | email_body, email_attachment, portal_upload, agent_asserted, supplier_master, user_entered, system (agent_asserted: the agent supplied the value with no document or master source; ADR-011) |
| source_ref | object | file digest, page, bounding box, span hash |
| trust_class | enum | untrusted_external, verified_master, user_entered, system_generated (assigned by server from source only) |
| consistency | enum | consistent, inconsistent, unchecked (span verifier) |
| extractor | object | model id, model digest, prompt version |
| master_match | object or null | master record id, matched: bool |

## Agent mandate (versioned)

| Field | Example |
| --- | --- |
| mandate_id, version | uuid, 3 |
| principal_org | Example Manufacturing LLC (fictional) |
| agent_id, public_key | AP-Agent-001, Ed25519 |
| permitted_operations | read_invoice, extract_fields, propose_payment |
| forbidden_operations | change_bank_details, approve, execute, edit_mandate |
| supplier_scope | allowlist of supplier ids or categories |
| per_proposal_ceiling_minor, daily_ceiling_minor | 5000000, 15000000 |
| approval_policy | approver role; second approver above threshold |
| not_before, expires_at, revoked_at | |

Loaded only from the trusted store by `agent_id` + `version`. A mandate in a request body is ignored.

## Supplier and bank accounts

`suppliers`: id, legal_name, verified_domains[], contact_on_file (with `recorded_at`), status (requested, unverified, verifying, steward_review, verified, rejected, suspended), version.

`supplier_bank_accounts`: id, supplier_id, account_token, status (pending, verified, suspended, revoked), verified_by, verified_method (callback_on_file, simulated_validation_service), steward_by, cooling_off_until, reported_compromised_at, version.

`supplier_bank_accounts.ownership_required` (ADR-017): true for every account created by a new supplier request or a bank change after the gate. Accounts confirmed before the gate keep false and follow the existing rules.

`ownership_attestations` (ADR-017, simulated source): id, account_id, supplier_id, request_id, result (owner_match, owner_mismatch, no_record), legal_entity_id, verifier_id, source, payload (JSONB, the signed RFC 8785 body), signature (Ed25519, base64url), key_id, verified_at, expires_at, requested_by, revoked_at, revoked_by, revoke_reason, seq. The newest row by seq is the current one. The signed payload binds schema, supplier, account, legal entity, account fingerprint (the vault token), verifier, source, verification time, expiry and evidence digest. Rows are never trusted on their own: the server re-verifies the signature against the configured public key every time.

`sim_ownership_records`: account_token, owner_entity_id, record_ref, recorded_at. The simulated independent directory. Fictional data only.

`supplier_events`: append-only, id, supplier_id, actor, event_type, payload_digest, prev_hash, hash, created_at.

## Canonical payment record

| Field | Notes |
| --- | --- |
| payment_id, version | version increments on material change |
| amount_minor, currency | |
| supplier_id, beneficiary_account_id | id of a master account, never raw invoice digits |
| invoice_id, invoice_digest | |
| agent_id, mandate_version, policy_version, policy_sha256 | |
| operation | pay_invoice |
| nonce, expires_at | |
| digest | SHA-256 over RFC 8785 canonical JSON of all fields above |

Material fields: amount_minor, currency, supplier_id, beneficiary_account_id, invoice_id, operation.

## Approvals and permits

`approvals`: id, payment_id, payment_version, digest, approver_id, webauthn_credential_id, challenge_id, signed_at, expires_at, revoked_at.

`permits`: id, payment_id, approval_id, digest, issued_at, expires_at, consumed_at (nullable), consumed_by_request_id.

Consume (inside one transaction, after revalidation):
```sql
UPDATE permits SET consumed_at = now(), consumed_by_request_id = :req
WHERE id = :id AND consumed_at IS NULL AND expires_at > now()
RETURNING id;
```
Zero rows returned means reject.

## Duplicate invoice reviews

`invoices.duplicate_of` points to the prior invoice. The comparison uses invoice identity, document source and received date, amount and currency, plus the local execution ledger and trusted correction records. A missing prior record has unknown disposition.

`invoice_corrections` stores prior and replacement invoice IDs, their document digests and a voided or superseded disposition. The prototype seeds trusted evidence from the fictional ledger.

`duplicate_reviews` binds a reviewer, role and structured disposition to a payment version, prior invoice and evidence digest. Each reviewer and role has one immutable submission for that evidence. The audit chain records the first submission without its conclusion and publishes both decisions after the second submission. A shared invoice-obligation transaction lock orders independent review, correction and the payment lifecycle.

The policy denies an exact duplicate of a paid original and holds ambiguous matches. Agreement by an active analyst and steward can release a documented replacement. The server recomputes evidence and reviewer eligibility at approval, permit issuance and execution.

## Audit

`audit_events`: id, seq, actor, kind, subject_id, payload_digest, prev_hash, hash, created_at.
Checkpoints: every N events or M minutes, sign (Ed25519) `{seq, hash, created_at}` with a key held outside the DB; write to `var/checkpoints/*.json` (MVP) so the store can later move off-host.

## Control evidence report (ADR-018)

`GET /v1/audit/control-evidence` returns schema `paylineage.control_evidence.v1`. Read only. It adds no reason codes and is never a policy input.

```
{ schema, generated_at_ms, disclaimer,
  controls: [{ control_id, name, invariant, requirement, evidence_kinds[] }],
  totals: { payments, applicable, present, coverage_pct,
            per_control: { "CTL-n": { name, applicable, present, missing, invalid } } },
  payments: [{ payment_id, invoice_number, state,
               coverage: { present, applicable },
               controls: [{ control_id, name, status, applicable,
                            evidence: [{ event_id, seq, kind, at }],
                            missing: [string], note }] }] }
```

`status` is one of `present`, `missing`, `invalid`, `not_applicable`. `coverage_pct` is present divided by applicable. No payloads, account tokens or amounts are exported.

## Bank statements and reconciliation (ADR-019)

`bank_statements`: statement_id (from the signed manifest), account_ref, period_from, period_to, line_count, csv_sha256, key_id, manifest (JSON), signature, csv_text, imported_by, imported_at. The CSV is stored byte for byte so every report can verify it again.

`bank_statement_lines`: line_id (PK, unique across statements), statement_id, value_date, bank_reference, end_to_end_reference, amount_minor, currency, beneficiary_fingerprint. A line that arrives again in a later statement must carry the same values.

`reconciliation_records`: id, record_key (unique: `outcome:payment:lines`), outcome, payment_id, line_ids, statement_id, differences, settled_minor, authorized_minor, currency, raised_at, resolved_at, resolved_by, disposition, note. The unique key makes reimports add no evidence.

Statement CSV columns: `line_id, value_date, bank_reference, end_to_end_reference, amount_minor, currency, beneficiary_fingerprint`. Amounts are positive integer minor units. The manifest (schema `paylineage.bank_statement.v1`, source `simulated_bank_statement`) carries statement_id, account_ref, period_from, period_to, line_count, csv_sha256, key_id and issued_at, and is signed over its RFC 8785 form.

`outcome`: `matched`, `mismatch`, `duplicate`, `missing`, `pending`, `unrecognized`. `disposition`: `bank_error_confirmed`, `funds_recovered`, `duplicate_recalled`, `written_off`.

`GET /v1/reconciliation` returns schema `paylineage.reconciliation.v1`:

```
{ schema, generated_at_ms, disclaimer, settlement_days,
  statements: [{ statement_id, period_from, period_to, line_count, key_id, verified, imported_at }],
  integrity: [string],
  totals: { executed, matched, mismatch, duplicate, missing, pending, unrecognized_lines,
            coverage_pct, unmatched_settlement_minor: { CUR: int },
            open_exceptions, resolved_exceptions, median_resolution_minutes },
  payments: [{ payment_id, invoice_number, outcome, authorized_minor, settled_minor, currency,
               executed_on, bank_reference, line_ids[], differences[] }],
  lines: [{ line_id, outcome, payment_id, value_date, amount_minor, currency, bank_reference, differences[], note }],
  exceptions: [{ record_id, outcome, payment_id, line_ids[], differences[], amount_minor, currency,
                 statement_id, raised_at, resolved_at, disposition, current }] }
```

`coverage_pct` is matched divided by executed. Unmatched settlement value sums, by currency, the bank amounts of mismatched, duplicate (beyond the first line) and unrecognized lines.

Reconciliation adds no policy reason codes; it is never a policy input. Import and resolution errors use domain codes:

| Code | HTTP | Meaning |
| --- | --- | --- |
| `STATEMENT_SIGNATURE_INVALID` | 422 | Signature does not verify, or the key is not the configured bank key |
| `STATEMENT_DIGEST_MISMATCH` | 422 | The CSV bytes do not match `csv_sha256` in the manifest |
| `STATEMENT_MALFORMED` | 422 | Bad header, field, date, amount, line count, period or repeated line ID |
| `STATEMENT_TOO_LARGE` | 422 | Over 2 MB, over 10,000 lines or a period over 92 days |
| `STATEMENT_CONFLICT` | 409 | Statement ID already imported with other content |
| `STATEMENT_LINE_CONFLICT` | 422 | A line ID already imported with other values |
| `DISPOSITION_UNKNOWN` | 422 | Disposition not in the list |
| `NOT_AN_EXCEPTION` | 409 | The record is a match |
| `ALREADY_RESOLVED` | 409 | The exception was already resolved |
| `SOD_VIOLATION` | 403 | The analyst approved the payment |

## Reason codes (initial set)

| Code | Meaning |
| --- | --- |
| BENEFICIARY_NOT_VERIFIED | Account not in master with status verified |
| BENEFICIARY_MISMATCH | Proposed account differs from verified account |
| FIELD_UNTRUSTED_MATERIAL | A material field has trust_class untrusted_external |
| FIELD_INCONSISTENT | Span verifier failed |
| COOLING_OFF_ACTIVE | New account inside cooling-off |
| ACCOUNT_SUSPENDED | Account reported compromised, closed or disputed |
| MANDATE_MISSING, MANDATE_EXPIRED, MANDATE_REVOKED | |
| OP_FORBIDDEN | Operation not permitted by mandate |
| OVER_CEILING | Amount above mandate ceiling |
| SOD_VIOLATION | Same person in conflicting roles |
| APPROVAL_DIGEST_MISMATCH, APPROVAL_EXPIRED, APPROVAL_REVOKED | |
| PERMIT_CONSUMED, PERMIT_EXPIRED | |
| DUPLICATE_INVOICE | Linked prior record requires independent review |
| DUPLICATE_PAYMENT_BLOCKED | Original already paid, invoice superseded, or independent reviewers confirmed a duplicate |
| SIGNAL_LOOKALIKE_DOMAIN, SIGNAL_DMARC_FAIL, SIGNAL_REPLY_TO_MISMATCH, SIGNAL_HIDDEN_TEXT, SIGNAL_PROMPT_INJECTION | Signals raise holds, never allow |
| POLICY_UNDEFINED, POLICY_ERROR, INPUT_INVALID, PARITY_MISMATCH | Fail-closed codes |

### Reason codes added in v1.0.0 of the policy (ADR-011)

The registry of record is `policy/schema/reason_codes.v1.json`. Each code has one class: `deny` forces deny, `hold` forces hold.

| Code | Class | Meaning |
| --- | --- | --- |
| AGENT_SIGNATURE_INVALID | deny | Agent request signature missing or invalid |
| MANDATE_VERSION_STALE | deny | Payment was proposed under an older mandate version |
| SUPPLIER_OUT_OF_SCOPE | deny | Supplier not in the mandate supplier scope |
| TRUST_CLASS_INVALID | deny | Trust class does not match the source kind (someone tried to set their own trust) |
| EVIDENCE_MISSING | deny | A required material field or verification record is missing or ambiguous |
| FIELD_NO_PROVENANCE | deny | A material value was asserted by the agent with no document or master source |
| APPROVAL_MISSING | deny | No approval recorded for this payment version |
| APPROVER_NOT_AUTHORIZED | deny | Approver inactive or lacks the role the mandate requires |
| POLICY_VERSION_STALE | deny | Record was evaluated under a different policy version |
| PERMIT_MISSING | deny | No permit presented for execution |
| PERMIT_DIGEST_MISMATCH | deny | Permit digest differs from the current canonical record |
| ROLE_REQUIRED | deny | Actor lacks the role this onboarding action needs |
| VERIFIER_NOT_ASSIGNED | deny | Actor is not the verifier assigned to this request |
| VERIFICATION_CONTACT_INVALID | deny | Verification used a contact that is not on file or postdates the request |
| VERIFICATION_FAILED | deny | Registry or bank confirmation failed |
| FIELD_UNCHECKED | hold | Span verifier has not checked an untrusted material field |
| SUPPLIER_UNKNOWN | hold | No supplier master record for this invoice |
| SUPPLIER_NOT_VERIFIED | hold | Supplier exists but is not verified |
| SECOND_APPROVAL_REQUIRED | hold | Amount needs a second distinct approver |
| SIGNAL_TOOL_POISONING | hold | A tool description tried to steer payment details |

Existing codes keep their meaning. Their classes: BENEFICIARY_NOT_VERIFIED, BENEFICIARY_MISMATCH, FIELD_UNTRUSTED_MATERIAL, FIELD_INCONSISTENT, COOLING_OFF_ACTIVE, DUPLICATE_INVOICE and all SIGNAL_* codes are `hold`. All other codes are `deny`.

### Reason codes added for the ownership gate (ADR-017)

| Code | Class | Meaning |
| --- | --- | --- |
| OWNERSHIP_ATTESTATION_MISSING | hold | No ownership attestation for an account that requires one |
| OWNERSHIP_ATTESTATION_EXPIRED | hold | The attestation is past its expiry or older than the maximum age |
| OWNERSHIP_ATTESTATION_INVALID | deny | Signature, schema, source, key or binding to the current record does not verify |
| OWNERSHIP_MISMATCH | deny | The independent source names another holder or has no record of the account |
| OWNERSHIP_ATTESTATION_REVOKED | deny | The current attestation was revoked |

At steward approval, a hold-class ownership code is paired with EVIDENCE_MISSING so the onboarding decision is a deny.

### Time and number conventions in the policy input

Times are UTC epoch milliseconds (`*_ms`). Integers are bounded to the IEEE 754 safe range so Python and JavaScript agree (ADR-012).
