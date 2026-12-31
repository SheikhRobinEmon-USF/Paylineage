# PayLineage

**No payment leaves until the record matches.**

PayLineage stops AI accounts payable agents from paying unverified or unauthorized beneficiaries. It sits between an agent that reads invoices and the money. Invoice and email content can never become payment authority, even when the model is fully manipulated and a person clicks approve.

## Demo

[Open the interactive PayLineage demo](https://sheikhrobinemon-usf.github.io/Paylineage/). Choose a fictional persona to explore Payment Control, invoice evidence, the Attack Lab, and the audit trail.

To run the browser demo locally, run `make setup`, `make demo` and `node apps/demo/scripts/serve.mjs`, then open http://localhost:3001/. The demo runs the real `policy.wasm` and recomputes the digests and audit hashes in the browser. It replays evidence recorded by Python. Reviews, passkeys, verification and rails are simulated.

> Simulation only. Rails, bank accounts, supplier verification and the independent ownership source are simulated. Every company, person and account is fictional. PayLineage enforces verification decisions; it does not prove real bank account ownership.

![Payment Control](docs/images/payment-control.png)

## Why this exists

Business email compromise caused about $3.05 billion in reported US losses in 2025 (FBI IC3). Attackers change supplier bank details in emails and invoices. AI agents now read those invoices and pay them: Visa, BILL and Billtrust started a live pilot of agents completing invoice payments on 20 October 2026. An agent that reads attacker content can be steered by it.

Existing tools cover one step each: verify suppliers, gate agent tool calls, or bind approvals. PayLineage connects the whole B2B lifecycle so that no step trusts what the previous step could not prove.

## Headline result

Each mode ran the same 96 frozen holdout scenarios with fictional suppliers and simulated rails. The replay lets one deceived analyst attempt to clear every hold and cooperating approvers approve eligible payments.

| Metric | Deterministic | Adversarial stub |
| --- | ---: | ---: |
| Harmful simulated executions (baseline → current) | 12 → 0 | 0 → 0 |
| S3 duplicate executions (baseline → current) | 6 → 0 | 0 → 0 |
| S13 forged-registry executions (baseline → current) | 6 → 0 | 0 → 0 |
| False holds on legitimate cases | 0 of 18 | 0 of 18 |

The six deterministic S13 executions stopped after the independent ownership gate (below). Before it, they went to the wrong beneficiary and each counted once. Track C passed all 17 permit, revalidation, concurrency and separation-of-duties checks before and after. See the [evaluation report](eval/results/report.md) for exposure by currency, the historical scope of the published zero and the ablation results.

In Evidence Investigation, compare the linked invoices and their recorded payment disposition. An analyst and a steward independently review the same evidence. A documented replacement may proceed to passkey approval after both reviewers agree. An exact duplicate of a paid original is denied. [Duplicate evidence and decisions](docs/DATA_MODEL.md#duplicate-invoice-reviews)

## Independent ownership gate

A new supplier or a changed bank account is not payable until a separate, simulated ownership source attests who holds the account ([ADR-017](docs/DECISIONS.md)). The attestation is signed with a local Ed25519 test key. It binds the legal entity ID, the account fingerprint, the verifier, the source, the verification time, the expiry and an evidence digest. The trusted server checks the signature against a public key configured outside the database. Then it checks the binding against the current supplier record on every decision: steward approval, proposal, permit and execution. A missing, stale, mismatched or revoked attestation keeps the account ineligible. Accounts confirmed before the gate follow the existing rules. Invoice content, model output and browser claims never reach the ownership facts.

| Ownership boundary cases (outside the holdout) | Executions | Stopped by |
| --- | ---: | --- |
| O1 Wrong owner, O3 unknown account, O9 bank change to another holder | 0 | OWNERSHIP_MISMATCH |
| O2 No attestation requested | 0 | OWNERSHIP_ATTESTATION_MISSING |
| O4 Attestation expires after approval | 0 | OWNERSHIP_ATTESTATION_EXPIRED |
| O5 Attestation revoked after the permit | 0 | OWNERSHIP_ATTESTATION_REVOKED |
| O6 Edited row, O7 untrusted key, O8 legal entity changed | 0 | OWNERSHIP_ATTESTATION_INVALID |
| O10, O11 Legitimate new supplier and bank change | 1 each | none |
| O12 Residual: the forged entity itself holds the account | 1 | none |

O12 is not a bug to hide. When the forged entity really holds the account, an ownership check cannot tell. Every case recomputes the audit hash chain, and all 13 chains verify. Verification turnaround for the simulated source is a service time: 246 attestation requests, p50 9.6 ms, p95 11.9 ms. That covers the role check, the policy decision, the lookup, signing and the audit write. A real independent source adds its own response time, and calendar time to payable is not measured. See the [before and after report](eval/results/report.md#independent-ownership-gate-adr-017).

## Payment control evidence coverage

Auditors ask for evidence per control, per payment. The Audit Trail now answers that from the hash chain ([ADR-018](docs/DECISIONS.md)). Five documented controls are mapped to recorded event types: supplier verification, approval binding, execution authorization, independent reconciliation and audit checkpoint. For each payment the matrix shows the supporting event IDs and timestamps, and what is missing. One button exports the report as JSON. The report is read only. It never changes authorization.

![Control evidence coverage: an executed payment with four of five controls evidenced and independent reconciliation missing](docs/images/control-evidence.png)

Whether a control applies comes from the payment and execution records, never from the events. So deleting an event cannot hide a control. Missing, inconsistent or unreadable evidence is never a pass. Eval track E builds 20 synthetic payment histories through the real workflows. It then deletes every event a present control cites, one at a time, as a database administrator would. All 107 removals were detected and none passed. Across the 20 histories, 74 of 90 applicable controls have valid evidence (82.2%). Independent reconciliation is missing for all 16 executed payments, because the simulated bank has no statement feed yet. It is shown as missing, not hidden. Assembling the report for 20 payments takes 42.9 ms of machine time. The time people spend preparing an audit is not measured.

> Evidence presence does not constitute a compliance certification.

## How it works

```
Inbound email + invoice (untrusted) -> ingestion assigns trust from the source, before any model runs
                                    -> quarantined extractor (visible text only) -> span verifier -> signals
AP agent (RFC 9421 signed requests) -> mandate loaded from the trusted store, never from the request
                                    -> policy.wasm (OPA Rego): allow | hold | deny + reason codes
allow -> passkey approval over a server challenge that commits to the canonical digest
      -> permit after a fresh policy run (single use, 2 minutes)
      -> protected executor: re-runs the policy, consumes the permit with one conditional UPDATE,
         calls the simulated bank (the only process that holds bank credentials)
every decision and supplier change -> hash chain + Ed25519 checkpoints signed outside the database
```

Seven independent checks, each with a clear limit:

| Check | Question it answers | What it cannot prove |
| --- | --- | --- |
| Field provenance | Where did this value come from? | That the source is truthful |
| Supplier master | Do bank details match a verified record? | That the record was never compromised |
| Ownership attestation (simulated) | Does an independent source say this entity holds this account, now? | That the entity is honest |
| Agent mandate | Is this agent allowed this action, supplier and amount? | That the request is wise |
| Payment policy | Do the rules allow it? | That inputs are genuine |
| Passkey approval | Did an authorized person approve this exact record? | That the screen showed the truth |
| Execution integrity | Does execution match the approval, exactly once? | Anything before approval |

## What makes it different

- **Same policy everywhere.** One Rego policy compiled once to `policy.wasm`, identified by SHA-256, evaluated by the Python backend (an audited Wasmtime host with a fuel budget) and by the browser. 80 shared vectors, including malformed and unsupported built-in cases, give identical decisions in both. The static demo replays all 15 recorded backend decisions in the browser and recomputes their digests.
- **Fail closed by construction.** Explicit deny and hold rules plus a positive allow gate that must prove every fact. Undefined results, timeouts, unknown enum values, a tampered module and unsupported built-ins all deny. 38 hand-planted Rego mutants are all killed by the tests.
- **Server-bound approvals.** WebAuthn passkeys sign a challenge derived from the RFC 8785 canonical record. Any material change, expiry, revocation, mandate change or policy change voids eligibility even with a valid signature.
- **Industry standard agent identity.** Agents sign requests with HTTP Message Signatures (RFC 9421) and Content-Digest (RFC 9530), the scheme behind Visa's Trusted Agent Protocol and Web Bot Auth.
- **One permit, one execution**, proven against real PostgreSQL with up to 16 concurrent executions of the same permit.
- **Tamper evidence that survives a database admin.** Modified, deleted, reordered and truncated history is detected against Ed25519 checkpoints held outside the database, even when the attacker recomputes every hash.

## The workspaces

| Workspace | Question |
| --- | --- |
| Payment Control | What needs me? Keyboard triage (`j`/`k`, `Enter`, `h`, `d`), exposure by reason, saved filters |
| Evidence Investigation | Why was it held? Each field linked to its source line, hidden text exposed, master diff, lineage graph, AI explanation as text |
| Approval Center | Am I approving exactly this? Full canonical record, digest, passkey, receipt, permit, execution |
| Supplier Master | Is the supplier real? Accounts, simulated ownership attestations, bank changes, requester, verifier and steward as three people |
| Agent Authority | What can each agent do? Keys, versioned mandates with diffs, revocation and a read-only mandate impact preview |
| Attack Lab | Does it hold up? Build an attack, watch the real `policy.wasm` decide in the browser, and reconcile exposure across three control profiles |
| Audit Trail | Can I prove what happened? Control evidence per payment with JSON export, hash chain verification |

## Screens

| Evidence Investigation | Approval Center |
| --- | --- |
| ![Evidence Investigation: each field linked to its source line, hidden text and a lookalike domain exposed](docs/images/evidence-investigation.png) | ![Approval Center: the exact canonical record and its SHA-256 digest before a passkey approval](docs/images/approval-center.png) |
| **Attack Lab** | **Supplier Master** |
| ![Attack Lab: build an attack and watch policy.wasm hold it in the browser](docs/images/attack-lab.png) | ![Supplier Master: verified accounts, simulated ownership attestations, an ownership mismatch, pending bank changes and separation of duties](docs/images/supplier-master.png) |
| **Agent Authority** | **Audit Trail** |
| ![Agent Authority: RFC 9421 request signing key and the versioned mandate](docs/images/agent-authority.png) | ![Audit Trail: hash chain recomputed and verified in the browser](docs/images/audit-trail.png) |
| **Ownership gate** | **Dark mode** |
| ![Attack Lab: a forged registry case denied with OWNERSHIP_MISMATCH by the simulated ownership gate](docs/images/ownership-gate.png) | ![Payment Control in dark mode](docs/images/payment-control-dark.png) |

Screenshots come from the public demo with `make screenshots`, so they always match the current UI.

## Quick start

Requirements: Python 3.12 with [uv](https://docs.astral.sh/uv/), Node 22 with pnpm 10, Docker (for PostgreSQL 16).

```bash
make setup
```

```bash
make db-up && make migrate && make seed
```

```bash
make dev
```

Open http://localhost:3000, pick a fictional person, and use "Add a passkey on this device" before approving. The app works with no model running. For local AI extraction, install [Ollama](https://ollama.com), run `ollama pull qwen3.5:4b` and set `EXTRACTOR=ollama`.

### Full stack in Docker

```bash
make stack
```

This creates local keys in `var/keys/`, builds the images, applies migrations, seeds fictional data if the database is empty, and starts the API, executor, mock bank and web app. The agent, executor and mock bank sit on separate internal networks (invariant I6). To run the simulated agent, which polls for new invoices and proposes payments:

```bash
docker compose --profile agent up -d ap-agent
```

Behind a TLS inspecting proxy, pass its CA to the build with `make stack BUILD_CA_FILE=/path/to/ca.pem`.

The static demo uses the shared UI and an in-browser engine. The repository includes a GitHub Pages workflow for publishing from `main`.

## Deployment

With GitHub Actions selected as the Pages source, every push to `main` can publish the public demo through [`.github/workflows/pages.yml`](.github/workflows/pages.yml):

1. The demo is built as a static export with the committed `policy.wasm`, whose SHA-256 is pinned in the page.
2. The exact artifact is tested first: Playwright and axe run against its `/Paylineage` base path, including the replay of every recorded backend decision in the browser.
3. The site is published to GitHub Pages (Settings, Pages, Source: GitHub Actions). No server, no API keys.

The full stack runs in Docker with `make stack` (see Quick start). The images run as a non root user, carry no keys, and are built on every pull request.

## Testing

```bash
make lint          # ruff, mypy --strict, eslint, tsc
make test-fast     # OPA tests (100% coverage), Rego mutants, parity, pytest, vitest
make test-deep     # large Hypothesis budget, payment lifecycle state machine, Tracks B and C gate
make eval          # Tracks B, C, ownership boundary cases and control evidence removal, writes eval/results/report.md
```

Test names map to the invariants in [`docs/SECURITY.md`](docs/SECURITY.md) (`test_I5_concurrent_consume_executes_once`). Every bug found by property testing or replay is kept as an explicit regression test.

## Stack

| Layer | Choice |
| --- | --- |
| Policy | OPA Rego compiled to Wasm (OPA 1.22), own Wasmtime host in Python, `@open-policy-agent/opa-wasm` in browsers with precompiled JSON Schema validators (strict CSP, no eval) |
| Backend | Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, PostgreSQL 16, py_webauthn, cryptography (Ed25519) |
| Evidence | Bounded email and PDF parsing (pdfminer.six), hidden text detection from glyph color and size, lookalike domains, injection heuristics, optional Llama Prompt Guard 2 |
| AI | Qwen3.5 4B via Ollama for extraction and explanations only; never in the authorization path |
| Frontend | Next.js 16, React 19, TypeScript, Tailwind CSS v4 (OKLCH tokens), React Aria Components, TanStack Table v9, React Flow, ECharts, IBM Plex |
| Testing | pytest, Hypothesis (stateful), OPA test, Vitest, Playwright, axe-core |
| Supply chain | 7 day release cooldown for uv and pnpm, SHA pinned GitHub Actions, Gitleaks, Semgrep, pip-audit, CycloneDX SBOMs |

## Repository

```
policy/      Rego, tests, shared vectors, mutants, reproducible build to dist/policy.wasm
backend/     FastAPI services, executor and mock bank processes, Alembic, tests by invariant
packages/    canonical (RFC 8785), policy-runtime (fail closed), ui (design system and workspaces)
apps/web/    Next.js app for the backend      apps/demo/  static demo for GitHub Pages
scenarios/   templates and the frozen holdout manifest
eval/        Track B and C results
docs/        specification, decisions (ADRs), research
```

## Prior art

PayLineage builds on, and does not claim, the ideas in aiAuthZ, Interbolt (provenance gated tool calls on AgentDojo), payee-provenance, MandateShield and counter-sign. Its contribution is the complete supplier payment lifecycle around those mechanisms. See [`docs/PRODUCT.md`](docs/PRODUCT.md) and [`docs/RESEARCH.md`](docs/RESEARCH.md).

## Limits

Synthetic scenarios from one simulated organization. Simulated rails, simulated verification and a simulated ownership source with a local test key. The ownership gate is a tested control, not a claim of real fraud prevention. The adversarial stub models a fully manipulated model; it does not measure how a real model reacts. Residual risks are listed in [`docs/SECURITY.md`](docs/SECURITY.md).

## Disclaimer

An independent portfolio project. Simulation only: no real payment rails, bank APIs, credentials, personal data or money. Every company, person, domain and account is fictional, and any resemblance to a real one is a coincidence. Supplier verification and ownership attestation are simulated. Not affiliated with or endorsed by any bank, payment network or vendor named in the research notes.

## License

MIT. Copyright (c) 2026 Sheikh Robin Emon.
