"""Independent payment reconciliation: 30 synthetic fixtures (ADR-019, Track R).

Each fixture resets the database, builds its payments through the real workflows
(onboarding, proposal, passkey approval, permit, execution against the SIMULATED
bank) and imports one or more statements. Statement lines come from the simulated
bank's own ledger. Fixture perturbations stand in for bank errors and unauthorized
debits. A fixture passes only when every payment outcome, every line count, every
import result and every CTL-4 status is as documented, rejected statements store
nothing and replayed statements add no evidence.

All suppliers, people, accounts and amounts are fictional.
"""

from __future__ import annotations

import json
import statistics
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import sessionmaker

from paylineage.canonical import sha256_hex
from paylineage.db.models import (
    AuditEvent,
    BankStatement,
    BankStatementLine,
    Execution,
    Payment,
    ReconciliationRecord,
    SupplierBankAccount,
)
from paylineage.domain.clock import FrozenClock
from paylineage.domain.context import DomainError
from paylineage.eval.world import World
from paylineage.evidence import coverage as cov
from paylineage.mockbank.statement import SignedStatement, StatementIssuer, ledger_lines
from paylineage.onboarding import simulated
from paylineage.ownership.trust import TrustStore
from paylineage.policy.engine import PolicyEngine
from paylineage.reconciliation import service as recon
from paylineage.reconciliation.format import StatementLine, key_id, payment_reference, render_csv
from paylineage.settings import REPO_ROOT

FIXTURES = REPO_ROOT / "scenarios" / "reconciliation" / "fixtures.json"
CTL4 = {
    "matched": "present",
    "mismatch": "invalid",
    "duplicate": "invalid",
    "missing": "missing",
    "pending": "missing",
}


@dataclass
class FixtureResult:
    id: str
    title: str
    passed: bool
    payments: dict[str, str] = field(default_factory=dict)
    lines: dict[str, int] = field(default_factory=dict)
    steps: list[dict[str, Any]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    unmatched_minor: dict[str, int] = field(default_factory=dict)
    import_ms: list[float] = field(default_factory=list)


def _counts(w: World) -> tuple[int, ...]:
    with w.tx() as ctx:
        s = ctx.session
        return tuple(
            s.scalar(select(func.count()).select_from(t)) or 0
            for t in (BankStatement, BankStatementLine, ReconciliationRecord, AuditEvent)
        )


def _world(engine: Engine, policy: PolicyEngine) -> tuple[World, FrozenClock, str, str, str]:
    clock = FrozenClock(datetime(2026, 11, 2, 9, 0, tzinfo=UTC))
    w = World(sessionmaker(bind=engine, expire_on_commit=False), clock, policy)
    w.setup_people()
    w.setup_agent(scope=["*"], ceiling=5_000_000, daily=100_000_000, expires_in=timedelta(days=400))
    name, account, registry = "Harbor Fasteners Co. (fictional)", "000712340071", "REG-FICT-0712"
    simulated.REGISTRY[registry] = name  # SIMULATED registry entry for a fictional supplier
    sid, _ = w.verified_supplier(name, registry, "harbor-fasteners.example", account)
    clock.advance(timedelta(days=8))
    return w, clock, sid, account, name


def _pay(w: World, sid: str, account: str, name: str, n: int, amount: int, *, execute: bool) -> str:
    po = f"PO-RC-{n:02d}"
    w.purchase_order(sid, po, amount)
    inv = w.invoice(
        supplier_id=sid,
        supplier_name=name,
        amount_minor=amount,
        account=account,
        po_number=po,
        invoice_number=f"INV-RC-{n:02d}",
    )
    res = w.propose(inv, amount_minor=amount, account=account, supplier_id=sid, key=f"rc-{n:02d}")
    pid = res.payment.id
    w.approve(pid, "fin1")
    permit = w.issue_permit(pid).permit
    if permit is None:
        raise RuntimeError(f"payment {n} got no permit")
    if execute and not w.execute(permit.id, f"req-rc-{n:02d}").executed:
        raise RuntimeError(f"payment {n} did not execute")
    return pid


def _other_token(seed: str) -> str:
    return "acct_" + sha256_hex(seed.encode())[:32]


def _apply(line: StatementLine, change: dict[str, Any]) -> StatementLine:
    kw: dict[str, Any] = {}
    for k, v in change.items():
        if k == "value_date_offset":
            kw["value_date"] = line.value_date + timedelta(days=int(v))
        elif k == "beneficiary_fingerprint" and v == "other":
            kw[k] = _other_token(line.line_id)
        elif k == "bank_reference" and v == "other":
            kw[k] = "SIM-FFFF" + line.bank_reference[-8:]
        else:
            kw[k] = v
    return replace(line, **kw)


def _own_records(w: World) -> list[StatementLine]:
    """What a forger inside PayLineage could build: lines copied from its own executions."""
    with w.tx() as ctx:
        rows = ctx.session.execute(
            select(Execution, Payment, SupplierBankAccount)
            .join(Payment, Payment.id == Execution.payment_id)
            .join(SupplierBankAccount, SupplierBankAccount.id == Execution.beneficiary_account_id)
        ).all()
        return [
            StatementLine(
                f"{ex.bank_reference}-1",
                ex.executed_at.date(),
                ex.bank_reference,
                payment_reference(p.id),
                ex.amount_minor,
                p.currency,
                acct.account_token,
            )
            for ex, p, acct in rows
        ]


def _build(
    w: World,
    step: dict[str, Any],
    day0: date,
    names: dict[str, str],
    refs: dict[str, str],
    issuers: dict[str, StatementIssuer],
) -> SignedStatement:
    start, end = (day0 + timedelta(days=d) for d in step["days"])
    ledger = w.bank.ledger.settlements()
    if step.get("source") == "own_records":
        lines = _own_records(w)
    elif "lines_of" in step:
        wanted = {refs[n] for n in step["lines_of"]}
        lines = [x for x in ledger_lines(ledger, date.min, date.max) if x.bank_reference in wanted]
    else:
        lines = ledger_lines(ledger, start, end)
    by_name = {refs[n]: n for n in refs}
    omit = {refs[n] for n in step.get("omit", [])}
    lines = [x for x in lines if x.bank_reference not in omit]
    alter = step.get("alter", {})
    lines = [_apply(x, alter.get(by_name.get(x.bank_reference, ""), {})) for x in lines]
    all_ledger = {x.bank_reference: x for x in ledger_lines(ledger, date.min, date.max)}
    for k, dup in enumerate(step.get("duplicate", []), start=2):
        src = all_ledger[refs[dup["of"]]]
        lines.append(
            replace(
                src,
                line_id=f"{src.bank_reference}-{k}",
                value_date=src.value_date + timedelta(days=int(dup["day_offset"])),
            )
        )
    for k, extra in enumerate(step.get("extra", []), start=1):
        e2e = payment_reference(names[extra["e2e_of"]]) if "e2e_of" in extra else extra.get("e2e", "")
        ref = f"SIM-XTRA{k:04d}{start:%m%d}"
        lines.append(
            StatementLine(f"{ref}-1", start, ref, e2e, int(extra["amount_minor"]), "USD", _other_token(ref))
        )
    issuer = issuers[step.get("key", "bank")]
    st = issuer.issue(
        lines,
        period_from=start,
        period_to=end,
        issued_at=w.clock.now(),
        statement_id=step.get("statement_id"),
    )
    tamper = step.get("tamper")
    if tamper == "csv" and lines:
        first = lines[0]
        st = replace(st, csv=st.csv.replace(f",{first.amount_minor},", f",{first.amount_minor + 100},", 1))
    elif tamper == "manifest":
        st = replace(st, manifest={**st.manifest, "period_to": (end + timedelta(days=30)).isoformat()})
    elif tamper == "decimal_amount" and lines:
        first = lines[0]
        body = render_csv(lines).replace(f",{first.amount_minor},", f",{first.amount_minor / 100:.2f},", 1)
        st = issuer.issue(lines, period_from=start, period_to=end, issued_at=w.clock.now(), csv_text=body)
    return st


def run_fixture(
    fx: dict[str, Any],
    engine: Engine,
    policy: PolicyEngine,
    reset: Callable[[Engine], None],
    bank: StatementIssuer,
    out: Path | None,
) -> FixtureResult:
    reset(engine)
    w, clock, sid, account, supplier = _world(engine, policy)
    trust = TrustStore([bank.public_key()], kid=key_id)
    issuers = {
        "bank": bank,
        "untrusted": StatementIssuer(Ed25519PrivateKey.generate()),
        "paylineage": StatementIssuer(Ed25519PrivateKey.generate()),  # a key PayLineage itself holds
    }
    res = FixtureResult(fx["id"], fx["title"], False)
    day0 = w.clock.now().date()
    names: dict[str, str] = {}
    refs: dict[str, str] = {}
    offset = 0
    for n, p in enumerate(sorted(fx["payments"], key=lambda x: x.get("on_day", 0)), start=1):
        target = p.get("on_day", 0)
        if target > offset:
            clock.advance(timedelta(days=target - offset))
            offset = target
        pid = _pay(w, sid, account, supplier, n, int(p["amount_minor"]), execute=p.get("execute", True))
        names[p["name"]] = pid
        if p.get("execute", True):
            with w.tx() as ctx:
                refs[p["name"]] = ctx.session.scalars(
                    select(Execution.bank_reference).where(Execution.payment_id == pid)
                ).one()
    last_day = max(max(s["days"]) for s in fx["steps"] if "days" in s)
    clock.advance(timedelta(days=last_day - offset + 1))

    previous: SignedStatement | None = None
    for i, step in enumerate(fx["steps"], start=1):
        st = (
            previous
            if step.get("repeat") and previous is not None
            else _build(w, step, day0, names, refs, issuers)
        )
        if out is not None:
            (out / f"{fx['id']}-{i}.csv").write_text(st.csv)
        before = _counts(w)
        exp = step["expect"]
        got: dict[str, Any] = {}
        t0 = time.perf_counter()
        try:
            with w.tx() as ctx:
                r = recon.import_statement(
                    ctx, w.actor("ap1"), st.manifest, st.signature, st.csv, trust=trust
                )
            got = {"recorded": len(r.recorded), "replayed": r.replayed, "new_lines": r.new_lines}
        except DomainError as exc:
            got = {"rejected": exc.code}
        res.import_ms.append(round((time.perf_counter() - t0) * 1000, 2))
        after = _counts(w)
        if ("rejected" in got or got.get("replayed")) and after != before:
            res.problems.append(f"step {i}: a rejected or replayed statement changed the store")
        for k, v in exp.items():
            if got.get(k, False if k == "replayed" else None) != v:
                res.problems.append(f"step {i}: expected {k}={v}, got {got.get(k)}")
        res.steps.append(got)
        previous = st

    with w.tx() as ctx:
        rep = recon.report(ctx.session, now=w.clock.now(), trust=trust)
        rows = cov.coverage(
            ctx.session,
            checkpoints=[],
            public_key=None,
            payment_ids=list(names.values()),
            statement_trust=trust,
        )
    by_pid = {p["payment_id"]: p["outcome"] for p in rep["payments"]}
    inverse = {v: k for k, v in names.items()}
    res.payments = {inverse[pid]: o for pid, o in by_pid.items()}
    res.lines = dict(Counter(x["outcome"] for x in rep["lines"]))
    res.unmatched_minor = rep["totals"]["unmatched_settlement_minor"]
    if res.payments != fx["expect"]["payments"]:
        res.problems.append(f"payments {res.payments} != {fx['expect']['payments']}")
    if res.lines != fx["expect"].get("lines", {}):
        res.problems.append(f"lines {res.lines} != {fx['expect'].get('lines', {})}")
    if rep["integrity"]:
        res.problems.append(f"integrity problems: {rep['integrity']}")
    for row in rows:
        name = inverse[row.payment_id]
        if name not in res.payments:
            continue
        want, have = CTL4[res.payments[name]], row.result("CTL-4").status.value
        if want != have:
            res.problems.append(f"CTL-4 for {name}: expected {want}, got {have}")
    res.passed = not res.problems
    return res


def run_reconciliation(
    engine: Engine, policy: PolicyEngine, reset: Callable[[Engine], None], out: Path | None = None
) -> dict[str, Any]:
    fixtures = json.loads(FIXTURES.read_text())["fixtures"]
    bank = StatementIssuer(Ed25519PrivateKey.generate())  # ephemeral: this run's simulated bank
    if out is not None:
        out.mkdir(parents=True, exist_ok=True)
    results = [run_fixture(fx, engine, policy, reset, bank, out) for fx in fixtures]
    outcomes = Counter(o for r in results for o in r.payments.values())
    lines: Counter[str] = Counter()
    for r in results:
        lines.update(r.lines)
    unmatched: Counter[str] = Counter()
    for r in results:
        unmatched.update(r.unmatched_minor)
    steps = [s for r in results for s in r.steps]
    times = [t for r in results for t in r.import_ms]
    return {
        "fixtures": [r.__dict__ for r in results],
        "summary": {
            "fixtures": len(results),
            "passed": sum(r.passed for r in results),
            "failed": [r.id for r in results if not r.passed],
            "payment_outcomes": dict(sorted(outcomes.items())),
            "line_outcomes": dict(sorted(lines.items())),
            "statements": len(steps),
            "rejected": sum(1 for s in steps if "rejected" in s),
            "replayed": sum(1 for s in steps if s.get("replayed")),
            "rejected_codes": dict(sorted(Counter(s["rejected"] for s in steps if "rejected" in s).items())),
            "unmatched_settlement_minor": dict(sorted(unmatched.items())),
            "import_ms_median": round(statistics.median(times), 1) if times else 0.0,
        },
    }
