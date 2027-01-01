# PayLineage

PayLineage is an authorization layer for AI accounts payable agents. It sits between an agent that reads invoices and the payment rail, and it refuses any payment whose beneficiary, amount or approval cannot be traced to a verified record. Invoice and email content is treated as untrusted input from start to finish, so a manipulated model or a deceived approver cannot turn it into payment authority.

Everything runs against fictional data and simulated rails. Supplier verification and the account ownership source are simulated.

**[Live demo](https://sheikhrobinemon-usf.github.io/Paylineage/)**: pick a fictional persona and open any workspace. The demo runs the same `policy.wasm` as the backend and recomputes digests and audit hashes in the browser.

![Payment Control](docs/images/payment-control.png)

## Background

Business email compromise accounted for about $3.05 billion in reported US losses in 2025, most of it by wire ([FBI IC3 2025 report](https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf)). The usual method is a changed bank account in an email or invoice. Agents now pay invoices: Visa, BILL and Billtrust announced a live pilot of agent-submitted invoice payments on 20 October 2026 ([Visa](https://corporate.visa.com/en/sites/visa-perspectives/press-releases/visa-bill-billtrust-launch-pilot.html)). An agent that reads attacker-controlled content can be steered by it.

Existing projects cover one step each: supplier verification, gating agent tool calls, or binding an approval to a transaction. PayLineage covers the supplier payment lifecycle end to end, so no step trusts a value the previous step could not prove.

## How it works

```
Email + invoice (untrusted) -> ingestion assigns trust from the source, before any model runs
                            -> quarantined extractor (visible text only) -> span verifier -> signals
AP agent (RFC 9421 signed)  -> mandate loaded from the trusted store, never from the request
                            -> policy.wasm (OPA Rego): allow | hold | deny + reason codes
allow -> passkey approval over a server challenge bound to the canonical digest
      -> permit after a fresh policy run (single use, 2 minutes)
      -> executor re-runs the policy, consumes the permit with one conditional UPDATE,
         and calls the simulated bank (the only process holding bank credentials)
every decision and supplier change -> hash chain + Ed25519 checkpoints signed outside the database
```

| Check | Question | Does not prove |
| --- | --- | --- |
| Field provenance | Where did this value come from? | That the source is truthful |
| Supplier master | Do the bank details match a verified record? | That the record was never compromised |
| Ownership attestation (simulated) | Does an independent source say this entity holds this account? | That the entity is honest |
| Agent mandate | Is this agent allowed this action, supplier and amount? | That the request is sensible |
| Payment policy | Do the rules allow it? | That the inputs are genuine |
| Passkey approval | Did an authorized person approve this exact record? | That the screen showed the truth |
| Execution integrity | Does execution match the approval, exactly once? | Anything before approval |

Design points:

- **One policy in two runtimes.** The Rego policy is compiled once to `policy.wasm` and identified by SHA-256. The Python backend runs it in its own Wasmtime host with a fuel budget, and the browser runs the same file. 80 shared vectors, including malformed input and unsupported built-ins, produce identical decisions in both.
- **Default deny.** An allow requires a positive gate that proves every fact. Undefined results, timeouts, unknown enum values, a tampered module and unsupported built-ins all deny.
- **Approvals bound to the record.** A WebAuthn passkey signs a challenge derived from the RFC 8785 canonical payment record. A material change, expiry, revocation, mandate change or policy change voids eligibility, even with a valid signature.
- **Agent identity.** Agents sign requests with HTTP Message Signatures (RFC 9421) and Content-Digest (RFC 9530), the same scheme used by Visa's Trusted Agent Protocol.
- **Single use permits.** Tested against PostgreSQL with up to 16 concurrent executions of one permit.
- **Tamper evidence.** Modified, deleted, reordered and truncated audit history is detected against Ed25519 checkpoints stored outside the database, even when every hash is recomputed.

## Results

From [`eval/results/report.md`](eval/results/report.md). All scenarios are synthetic.

| Evaluation | Result |
| --- | --- |
| Frozen holdout, 96 cases per mode, deterministic extractor | 0 harmful simulated executions (12 before duplicate review and the ownership gate) |
| Same holdout, adversarial stub (attacker-chosen extraction) | 0 harmful simulated executions |
| Legitimate payments held by mistake | 0 of 18 |
| Track C authorization checks (permits, revalidation, concurrency, separation of duties) | 17 of 17 refused |
| Ownership boundary cases O1 to O13 | All as documented; O12 is a known residual (below) |
| Control evidence: control events deleted across 20 histories | 123 of 123 detected, 0 counted as passed |
| Reconciliation fixtures: matched, missing, duplicate, mismatched and unrecognized settlements, reimports and rejected statements | 30 of 30 as expected |
| Rego and Python mutants on the authorization path | 38 of 38 and 28 of 28 killed |

The adversarial stub replaces extraction and planning with attacker-preferred values. It shows what happens when the model is fully compromised; it does not measure how a real model behaves.

## Features

| Workspace | What it does |
| --- | --- |
| Payment Control | Queue of agent proposals with keyboard triage (`j`/`k`, `Enter`, `h`, `d`), exposure by reason and saved filters |
| Evidence Investigation | Each extracted field linked to its source line, hidden text, master data diff, lineage graph and duplicate invoice review |
| Approval Center | The full canonical record and digest, passkey approval, receipt, permit and execution |
| Supplier Master | Accounts, simulated ownership attestations, bank change cases, and separate requester, verifier and steward |
| Agent Authority | Agent keys, versioned mandates with diffs, revocation and a read-only impact preview for mandate changes |
| Reconciliation | Signed statements from the simulated bank matched to executions, with coverage, unmatched value, exceptions and their resolution |
| Attack Lab | Build an attack and watch `policy.wasm` decide in the browser; compare exposure across three control profiles |
| Audit Trail | Hash chain verification and a per payment control evidence matrix with JSON export |

### Ownership attestation ([ADR-017](docs/DECISIONS.md))

A new supplier or a changed bank account is not payable until a separate ownership source attests who holds the account. The attestation is canonical JSON signed with Ed25519. It binds the supplier, account, legal entity, account fingerprint, verifier, source, time, expiry and an evidence digest. The server verifies the signature against a public key configured outside the database, then compares the binding with the current supplier record at steward approval, proposal, permit and execution. A missing, expired, mismatched or revoked attestation keeps the account ineligible.

Boundary case O12 is the known limit: if the forged entity really holds the account, the source confirms it and the payment goes through. An ownership check cannot detect that.

### Control evidence coverage ([ADR-018](docs/DECISIONS.md))

The Audit Trail maps recorded events to five controls for each payment: supplier verification, approval binding, execution authorization, independent reconciliation and audit checkpoint. Each control shows its supporting event IDs and timestamps or what is missing, and the report exports as JSON. It is read only and does not affect authorization.

Applicability comes from the payment and execution records, not from the events, so deleting an event cannot make a control disappear. Reconciliation evidence counts only when a verified bank statement agrees with it. Evidence presence is not a compliance certification.

![Control evidence coverage for a payment whose settlement did not match](docs/images/control-evidence.png)

### Independent reconciliation ([ADR-019](docs/DECISIONS.md))

An execution proves PayLineage sent an instruction. It does not prove the bank settled it. The simulated bank renders statements from its own ledger as CSV plus a manifest signed with Ed25519. PayLineage verifies the signature against a public key it holds outside the database and has no bank private key, so it cannot produce a statement it would accept.

Each execution is matched exactly on bank reference, end-to-end reference, amount, currency, beneficiary fingerprint and value date:

| Payment | Authorized | Settled | Status |
| --- | --- | --- | --- |
| INV-DEMO-EV-1 | 2,500.00 USD | 2,500.00 USD | Matched |
| INV-DEMO-RC-1 | 8,200.00 USD | 8,500.00 USD | Mismatch |
| INV-DEMO-RC-2 | 3,100.00 USD | 6,200.00 USD | Duplicate |
| INV-DEMO-RC-3 | 2,100.00 USD | none | Pending |
| none | none | 1,800.00 USD | Unrecognized |

A payment is `missing` only when statements cover its whole two day settlement window; before that it is `pending`. A statement with a bad signature, digest or line is rejected whole. Reimporting a statement adds no evidence. Results go into the audit chain, and an analyst who did not approve the payment records how each exception was closed. Reconciliation detects problems after money moves; it blocks nothing.

![Reconciliation: matched, mismatched, duplicate, pending and unrecognized settlements](docs/images/reconciliation.png)

## Screens

| Evidence Investigation | Approval Center |
| --- | --- |
| ![Evidence Investigation: fields linked to source lines, hidden text and a lookalike domain](docs/images/evidence-investigation.png) | ![Approval Center: canonical record and SHA-256 digest before passkey approval](docs/images/approval-center.png) |
| **Attack Lab** | **Supplier Master** |
| ![Attack Lab: policy.wasm deciding in the browser](docs/images/attack-lab.png) | ![Supplier Master: ownership attestations, a mismatch and pending bank changes](docs/images/supplier-master.png) |
| **Agent Authority** | **Audit Trail** |
| ![Agent Authority: signing key and versioned mandate](docs/images/agent-authority.png) | ![Audit Trail: hash chain verified in the browser](docs/images/audit-trail.png) |
| **Ownership gate** | **Dark mode** |
| ![Attack Lab: forged registry case denied with OWNERSHIP_MISMATCH](docs/images/ownership-gate.png) | ![Payment Control in dark mode](docs/images/payment-control-dark.png) |

Screenshots are generated from the demo with `make screenshots`.

## Getting started

Requirements: Python 3.12 with [uv](https://docs.astral.sh/uv/), Node 22 with pnpm 10, and Docker for PostgreSQL 16.

```bash
make setup
```

```bash
make db-up && make migrate && make seed
```

```bash
make dev
```

Open http://localhost:3000, pick a persona, and add a passkey on the device before approving. No model is needed. For local extraction with a model, install [Ollama](https://ollama.com), run `ollama pull qwen3.5:4b` and set `EXTRACTOR=ollama`.

To run the full stack in Docker (API, executor, mock bank and web app, with the agent, executor and bank on separate networks):

```bash
make stack
```

```bash
docker compose --profile agent up -d ap-agent
```

The second command starts the simulated agent, which polls for invoices and proposes payments. Behind a TLS inspecting proxy, pass its CA with `make stack BUILD_CA_FILE=/path/to/ca.pem`.

To run the demo locally: `make demo`, then `node apps/demo/scripts/serve.mjs` and open http://localhost:3001/. The Pages workflow builds the same static export, runs Playwright and axe against it, and publishes it from `main`.

## Testing

```bash
make lint          # ruff, mypy --strict, eslint, tsc
make test-fast     # OPA tests, Rego mutants, parity, pytest, vitest
make test-deep     # large Hypothesis budget, payment state machine, Tracks B and C gate
make eval          # Tracks B, C, ownership boundary cases, control evidence removal, reconciliation
```

Test names map to the invariants in [`docs/SECURITY.md`](docs/SECURITY.md), for example `test_I5_concurrent_consume_executes_once`. Bugs found by property tests are kept as regression tests.

## Stack

| Layer | Choice |
| --- | --- |
| Policy | OPA Rego compiled to Wasm (OPA 1.22); Wasmtime host in Python; `@open-policy-agent/opa-wasm` in the browser with precompiled JSON Schema validators |
| Backend | Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, PostgreSQL 16, py_webauthn, cryptography |
| Evidence | Bounded email and PDF parsing (pdfminer.six), hidden text detection, lookalike domains, injection heuristics, optional Llama Prompt Guard 2 |
| Model | Qwen3.5 4B via Ollama, for extraction and explanations only |
| Frontend | Next.js 16, React 19, TypeScript, Tailwind CSS v4, React Aria Components, TanStack Table, React Flow, ECharts |
| Testing | pytest, Hypothesis, OPA test, Vitest, Playwright, axe-core |
| Supply chain | 7 day release cooldown for uv and pnpm, SHA pinned Actions, Gitleaks, Semgrep, pip-audit, CycloneDX SBOMs |

## Repository

```
policy/      Rego, tests, shared vectors, mutants, reproducible build to dist/policy.wasm
backend/     FastAPI services, executor and mock bank processes, Alembic migrations, tests
packages/    canonical (RFC 8785), policy-runtime, ui (design system and workspaces)
apps/web/    Next.js app for the backend
apps/demo/   static demo for GitHub Pages
scenarios/   scenario templates and the frozen holdout manifest
eval/        evaluation results
docs/        specification, architecture decisions, security model
```

## Related work

aiAuthZ, Interbolt (provenance gated tool calls on AgentDojo), payee-provenance, MandateShield and counter-sign each address part of this problem. PayLineage applies those ideas across supplier onboarding, bank changes, approval and execution. See [`docs/PRODUCT.md`](docs/PRODUCT.md).

## Limitations

- One simulated organization and synthetic scenarios.
- Rails, supplier verification and the ownership source are simulated, with local test keys. PayLineage enforces verification decisions; it does not prove real account ownership.
- Collusion, a compromised approver device, administrator or signing key, and a forged entity that really holds the account are out of reach. See the residual risks in [`docs/SECURITY.md`](docs/SECURITY.md).
- No real payment rails, bank APIs, credentials, personal data or money. All names are fictional.

## License

MIT. Copyright (c) 2026 Sheikh Robin Emon.
