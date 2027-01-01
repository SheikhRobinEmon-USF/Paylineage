"""Import signed bank statements and record reconciliation evidence (ADR-019).

Reconciliation is detective. It never changes a payment, a permit or an
authorization decision. Observed settlements come only from statements that
verify against the configured bank key. Every report re-verifies the stored
statements, so a statement altered in the database stops counting.

Recording is idempotent: each result has a `record_key`, and importing the same
statement again, or a later statement that repeats a line, adds no evidence.
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from paylineage.audit.chain import append
from paylineage.db.models import (
    RECON_DISPOSITIONS,
    Approval,
    AuditEvent,
    BankStatement,
    BankStatementLine,
    Execution,
    Invoice,
    Payment,
    ReconciliationRecord,
    SupplierBankAccount,
)
from paylineage.domain.clock import to_ms
from paylineage.domain.context import Actor, ConflictError, Ctx, ForbiddenError, NotFoundError
from paylineage.domain.ids import new_id
from paylineage.ownership.trust import TrustStore
from paylineage.reconciliation.engine import (
    SETTLEMENT_DAYS,
    Expected,
    Outcome,
    Reconciliation,
    reconcile,
)
from paylineage.reconciliation.format import SOURCE, StatementLine, payment_reference
from paylineage.reconciliation.statement import (
    ParsedStatement,
    StatementRejected,
    parse_and_verify,
)
from paylineage.reconciliation.trust import get_statement_trust

SCHEMA = "paylineage.reconciliation.v1"
RECONCILER = Actor("reconciler", "system", frozenset({"system"}))
DISCLAIMER = (
    "Statements come from a SIMULATED bank. Reconciliation shows whether recorded executions agree "
    "with the bank's signed record; it does not prove real settlement. All data is synthetic."
)
# One advisory lock serializes imports and recording, so concurrent imports of the
# same statement cannot both record evidence.
_LOCK_KEY = 190_019


@dataclass(frozen=True)
class ImportResult:
    statement_id: str
    replayed: bool
    new_lines: int
    recorded: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "statement_id": self.statement_id,
            "replayed": self.replayed,
            "new_lines": self.new_lines,
            "recorded": self.recorded,
        }


@dataclass
class Current:
    """The reconciliation as of now, from verified statements only."""

    result: Reconciliation
    observed: dict[str, StatementLine]
    expected: dict[str, Expected]
    statements: list[dict[str, Any]]
    integrity: list[str]


# ---------- reading ----------


def _expected(session: Session) -> tuple[dict[str, Expected], dict[str, str]]:
    rows = session.execute(
        select(Execution, Payment, SupplierBankAccount)
        .join(Payment, Payment.id == Execution.payment_id)
        .join(SupplierBankAccount, SupplierBankAccount.id == Execution.beneficiary_account_id)
    ).all()
    expected = {
        p.id: Expected(
            payment_id=p.id,
            bank_reference=ex.bank_reference,
            end_to_end_reference=payment_reference(p.id),
            amount_minor=ex.amount_minor,
            currency=p.currency,
            beneficiary_fingerprint=acct.account_token,
            executed_on=ex.executed_at.date(),
        )
        for ex, p, acct in rows
    }
    others = {
        payment_reference(pid): pid
        for pid in session.execute(select(Payment.id)).scalars()
        if pid not in expected
    }
    return expected, others


def _verify_stored(st: BankStatement, store: TrustStore) -> ParsedStatement | str:
    """The stored statement re-verified, or the rejection code."""
    try:
        parsed = parse_and_verify(st.manifest, st.signature, st.csv, store)
    except StatementRejected as exc:
        return exc.code
    if parsed.digest != st.digest or parsed.statement_id != st.statement_id:
        return "STATEMENT_DIGEST_MISMATCH"
    return parsed


def current(session: Session, trust: TrustStore | None = None) -> Current:
    """Re-verify every stored statement and reconcile. Reads only."""
    store = trust or get_statement_trust()
    observed: dict[str, StatementLine] = {}
    covered: set[date] = set()
    statements: list[dict[str, Any]] = []
    integrity: list[str] = []
    stored = list(session.execute(select(BankStatement).order_by(BankStatement.imported_at)).scalars())
    for st in stored:
        parsed = _verify_stored(st, store)
        valid = not isinstance(parsed, str)
        if isinstance(parsed, str):
            integrity.append(f"statement {st.statement_id} no longer verifies: {parsed}")
        else:
            for line in parsed.lines:
                prior = observed.get(line.line_id)
                if prior is not None and prior != line:
                    integrity.append(f"line {line.line_id} differs between statements")
                observed[line.line_id] = line
            d = parsed.period_from
            while d <= parsed.period_to:
                covered.add(d)
                d += timedelta(days=1)
        statements.append(
            {
                "statement_id": st.statement_id,
                "period_from": st.period_from.isoformat(),
                "period_to": st.period_to.isoformat(),
                "line_count": st.line_count,
                "key_id": st.key_id,
                "verified": valid,
                "imported_at": st.imported_at.isoformat(),
            }
        )
    known = {s.digest for s in stored}
    for ev in session.execute(
        select(AuditEvent).where(AuditEvent.kind == "reconciliation.statement_imported")
    ).scalars():
        d_ = ev.payload.get("statement_digest") if isinstance(ev.payload, dict) else None
        if d_ not in known:
            integrity.append(f"imported statement {ev.payload.get('statement_id')} is missing from storage")
    expected, others = _expected(session)
    result = reconcile(list(expected.values()), observed.values(), covered, others)
    return Current(result, observed, expected, statements, integrity)


# ---------- writing ----------


def import_statement(
    ctx: Ctx,
    actor: Actor,
    manifest: Any,
    signature: Any,
    csv_text: Any,
    *,
    trust: TrustStore | None = None,
) -> ImportResult:
    """Verify, store and reconcile one statement. Rejections store nothing."""
    store = trust or get_statement_trust()
    parsed = parse_and_verify(manifest, signature, csv_text, store)
    s = ctx.session
    s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_KEY})
    existing = s.execute(
        select(BankStatement).where(BankStatement.statement_id == parsed.statement_id)
    ).scalar_one_or_none()
    if existing is not None:
        if existing.digest == parsed.digest:
            return ImportResult(parsed.statement_id, True, 0)
        raise ConflictError("STATEMENT_CONFLICT", "a different statement with this ID was already imported")
    if s.execute(select(BankStatement.id).where(BankStatement.digest == parsed.digest)).first():
        return ImportResult(parsed.statement_id, True, 0)
    new_lines: list[StatementLine] = []
    for line in parsed.lines:
        prior = s.get(BankStatementLine, line.line_id)
        if prior is None:
            new_lines.append(line)
            continue
        same = (
            prior.value_date,
            prior.bank_reference,
            prior.end_to_end_reference,
            prior.amount_minor,
            prior.currency,
            prior.beneficiary_fingerprint,
        ) == (
            line.value_date,
            line.bank_reference,
            line.end_to_end_reference,
            line.amount_minor,
            line.currency,
            line.beneficiary_fingerprint,
        )
        if not same:
            raise StatementRejected(
                "STATEMENT_LINE_CONFLICT", f"line {line.line_id} was delivered before with other values"
            )
    now = ctx.now()
    row = BankStatement(
        id=new_id(),
        statement_id=parsed.statement_id,
        digest=parsed.digest,
        manifest=dict(manifest),
        signature=str(signature),
        csv=csv_text,
        key_id=parsed.key_id,
        period_from=parsed.period_from,
        period_to=parsed.period_to,
        line_count=len(parsed.lines),
        imported_at=now,
        imported_by=actor.id,
    )
    s.add(row)
    s.flush()
    for line in new_lines:
        s.add(
            BankStatementLine(
                line_id=line.line_id,
                statement_row_id=row.id,
                value_date=line.value_date,
                bank_reference=line.bank_reference,
                end_to_end_reference=line.end_to_end_reference,
                amount_minor=line.amount_minor,
                currency=line.currency,
                beneficiary_fingerprint=line.beneficiary_fingerprint,
            )
        )
    s.flush()
    append(
        s,
        actor=actor.id,
        kind="reconciliation.statement_imported",
        subject_id=row.id,
        payload={
            "statement_id": parsed.statement_id,
            "statement_digest": parsed.digest,
            "key_id": parsed.key_id,
            "period_from": parsed.period_from.isoformat(),
            "period_to": parsed.period_to.isoformat(),
            "line_count": len(parsed.lines),
            "new_lines": len(new_lines),
            "source": SOURCE,
            "simulated": True,
        },
        now=now,
    )
    recorded = record_evidence(ctx, parsed.statement_id, trust=store)
    return ImportResult(parsed.statement_id, False, len(new_lines), recorded)


def _key(outcome: Outcome, payment_id: str | None, line_ids: list[str]) -> str:
    return f"{outcome.value}:{payment_id or '-'}:{'+'.join(line_ids)}"


def record_evidence(ctx: Ctx, statement_id: str, *, trust: TrustStore | None = None) -> list[str]:
    """Record every result not recorded before. Returns the new record keys."""
    s = ctx.session
    cur = current(s, trust)
    now = ctx.now()
    todo: list[tuple[Outcome, str | None, list[str], list[str]]] = []
    for pr in cur.result.payments.values():
        if pr.outcome is Outcome.PENDING:
            continue
        todo.append(
            (pr.outcome, pr.payment_id, [] if pr.outcome is Outcome.MISSING else pr.line_ids, pr.differences)
        )
    for lr in cur.result.lines.values():
        if lr.outcome is Outcome.UNRECOGNIZED:
            todo.append((lr.outcome, lr.payment_id, [lr.line_id], []))
    made: list[str] = []
    for outcome, pid, line_ids, diffs in todo:
        key = _key(outcome, pid, line_ids)
        if s.execute(select(ReconciliationRecord.id).where(ReconciliationRecord.record_key == key)).first():
            continue
        lines = [cur.observed[i] for i in line_ids]
        exp = cur.expected.get(pid) if pid else None
        record_id = new_id()
        if outcome is Outcome.MATCHED:
            assert exp is not None
            line = lines[0]
            payload: dict[str, Any] = {
                "record_id": record_id,
                "statement_id": statement_id,
                "line_id": line.line_id,
                "value_date": line.value_date.isoformat(),
                "bank_reference": line.bank_reference,
                "end_to_end_reference": line.end_to_end_reference,
                "amount_minor": line.amount_minor,
                "currency": line.currency,
                "beneficiary_fingerprint": line.beneficiary_fingerprint,
                "source": SOURCE,
                "simulated": True,
            }
            kind = "payment.reconciled"
        else:
            payload = {
                "record_id": record_id,
                "statement_id": statement_id,
                "outcome": outcome.value,
                "payment_id": pid,
                "line_ids": line_ids,
                "differences": diffs,
                "settled_minor": sum(x.amount_minor for x in lines),
                "authorized_minor": exp.amount_minor if exp else None,
                "source": SOURCE,
                "simulated": True,
            }
            kind = "reconciliation.exception"
        ev = append(s, actor=RECONCILER.id, kind=kind, subject_id=pid, payload=payload, now=now)
        s.execute(
            insert(ReconciliationRecord)
            .values(
                id=record_id,
                record_key=key,
                outcome=outcome.value,
                payment_id=pid,
                line_ids=line_ids,
                differences=diffs,
                amount_minor=sum(x.amount_minor for x in lines),
                currency=lines[0].currency if lines else (exp.currency if exp else None),
                statement_id=statement_id,
                event_id=ev.id,
                raised_at=now,
            )
            .on_conflict_do_nothing(index_elements=["record_key"])
        )
        made.append(key)
    return made


def resolve_exception(
    ctx: Ctx, actor: Actor, record_id: str, disposition: str, note: str
) -> ReconciliationRecord:
    """Record how a person closed an exception. It never turns an exception into a match."""
    if disposition not in RECON_DISPOSITIONS:
        raise ConflictError(
            "DISPOSITION_UNKNOWN", f"disposition must be one of {', '.join(RECON_DISPOSITIONS)}"
        )
    s = ctx.session
    rec = s.get(ReconciliationRecord, record_id, with_for_update=True)
    if rec is None:
        raise NotFoundError("NOT_FOUND", "reconciliation record not found")
    if rec.outcome == Outcome.MATCHED.value:
        raise ConflictError("NOT_AN_EXCEPTION", "a matched settlement has nothing to resolve")
    if rec.resolved_at is not None:
        raise ConflictError("ALREADY_RESOLVED", "this exception is already resolved")
    if rec.payment_id is not None:
        approvers = set(
            s.execute(select(Approval.approver_id).where(Approval.payment_id == rec.payment_id)).scalars()
        )
        if actor.id in approvers:
            raise ForbiddenError("SOD_VIOLATION", "an approver of this payment cannot resolve its exception")
    now = ctx.now()
    rec.resolved_at, rec.resolved_by = now, actor.id
    rec.disposition, rec.resolution_note = disposition, note
    append(
        s,
        actor=actor.id,
        kind="reconciliation.exception_resolved",
        subject_id=rec.payment_id,
        payload={"record_id": rec.id, "outcome": rec.outcome, "disposition": disposition, "note": note},
        now=now,
    )
    s.flush()
    return rec


# ---------- report ----------


def report(session: Session, *, now: datetime, trust: TrustStore | None = None) -> dict[str, Any]:
    cur = current(session, trust)
    records = list(
        session.execute(select(ReconciliationRecord).order_by(ReconciliationRecord.raised_at)).scalars()
    )
    live = {
        _key(pr.outcome, pr.payment_id, [] if pr.outcome is Outcome.MISSING else pr.line_ids)
        for pr in cur.result.payments.values()
    } | {_key(lr.outcome, lr.payment_id, [lr.line_id]) for lr in cur.result.lines.values()}
    exceptions = [r for r in records if r.outcome != Outcome.MATCHED.value]
    minutes = [
        (r.resolved_at - r.raised_at).total_seconds() / 60 for r in exceptions if r.resolved_at is not None
    ]
    summary = cur.result.summary(cur.observed)
    payments = []
    for pid, pr in cur.result.payments.items():
        e = cur.expected[pid]
        p = session.get(Payment, pid)
        inv = session.get(Invoice, p.invoice_id) if p is not None else None
        payments.append(
            {
                "payment_id": pid,
                "invoice_number": inv.invoice_number if inv is not None else None,
                "outcome": pr.outcome.value,
                "authorized_minor": e.amount_minor,
                "settled_minor": pr.settled_minor if pr.line_ids else None,
                "currency": e.currency,
                "executed_on": e.executed_on.isoformat(),
                "bank_reference": e.bank_reference,
                "line_ids": pr.line_ids,
                "differences": pr.differences,
            }
        )
    lines = [
        {
            "line_id": lr.line_id,
            "outcome": lr.outcome.value,
            "payment_id": lr.payment_id,
            "value_date": cur.observed[lr.line_id].value_date.isoformat(),
            "amount_minor": cur.observed[lr.line_id].amount_minor,
            "currency": cur.observed[lr.line_id].currency,
            "bank_reference": cur.observed[lr.line_id].bank_reference,
            "differences": lr.differences,
            "note": lr.note,
        }
        for lr in cur.result.lines.values()
        if lr.outcome is not Outcome.MATCHED
    ]
    return {
        "schema": SCHEMA,
        "generated_at_ms": to_ms(now),
        "disclaimer": DISCLAIMER,
        "settlement_days": SETTLEMENT_DAYS,
        "statements": cur.statements,
        "integrity": cur.integrity,
        "totals": {
            **summary,
            "open_exceptions": sum(1 for r in exceptions if r.resolved_at is None and r.record_key in live),
            "resolved_exceptions": len(minutes),
            "median_resolution_minutes": round(statistics.median(minutes), 1) if minutes else None,
        },
        "payments": payments,
        "lines": lines,
        "exceptions": [
            {
                "record_id": r.id,
                "outcome": r.outcome,
                "payment_id": r.payment_id,
                "line_ids": list(r.line_ids),
                "differences": list(r.differences),
                "amount_minor": r.amount_minor,
                "currency": r.currency,
                "statement_id": r.statement_id,
                "raised_at": r.raised_at.isoformat(),
                "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
                "disposition": r.disposition,
                "current": r.record_key in live,
            }
            for r in exceptions
        ],
    }
