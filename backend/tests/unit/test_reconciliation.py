"""Independent payment reconciliation (ADR-019; I7, I8, I9, I11).

Observed settlements come only from statements signed by the SIMULATED bank's
key. Rejected statements record nothing. Reimports add no evidence. All data
is fictional.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import date, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given
from hypothesis import strategies as st
from sqlalchemy import func, select, text

from paylineage.db.models import (
    AuditEvent,
    BankStatement,
    BankStatementLine,
    Execution,
    Payment,
    ReconciliationRecord,
    SupplierBankAccount,
)
from paylineage.domain.context import ConflictError, ForbiddenError
from paylineage.eval.world import World
from paylineage.mockbank.statement import StatementIssuer
from paylineage.reconciliation import service as recon
from paylineage.reconciliation.engine import SETTLEMENT_DAYS, Expected, Outcome, reconcile
from paylineage.reconciliation.format import StatementLine, payment_reference, render_csv
from paylineage.reconciliation.statement import StatementRejected, parse_and_verify

from .. import recon_support as rs
from ..payment_support import Shop, make_shop

D0 = date(2026, 11, 10)


def _expected(n: int = 1, amount: int = 450_000) -> Expected:
    return Expected(f"pay-{n}", f"SIM-{n:012X}", f"PL-pay-{n}", amount, "USD", "acct_" + "a" * 32, D0)


def _line(e: Expected, line_id: str | None = None, **kw: object) -> StatementLine:
    base = StatementLine(
        line_id or f"{e.bank_reference}-1",
        e.executed_on,
        e.bank_reference,
        e.end_to_end_reference,
        e.amount_minor,
        e.currency,
        e.beneficiary_fingerprint,
    )
    return replace(base, **kw)  # type: ignore[arg-type]


def _days(start: date, n: int) -> set[date]:
    return {start + timedelta(days=i) for i in range(n)}


def _counts(world: World) -> tuple[int, int, int, int]:
    with world.tx() as ctx:
        s = ctx.session
        return (
            s.scalar(select(func.count()).select_from(BankStatement)) or 0,
            s.scalar(select(func.count()).select_from(BankStatementLine)) or 0,
            s.scalar(select(func.count()).select_from(ReconciliationRecord)) or 0,
            s.scalar(select(func.count()).select_from(AuditEvent)) or 0,
        )


@pytest.fixture
def shop(world: World) -> Shop:
    return make_shop(world)


# ---------- engine (pure) ----------


def test_exact_line_matches() -> None:
    e = _expected()
    r = reconcile([e], [_line(e)], _days(D0, 3))
    assert r.payments[e.payment_id].outcome is Outcome.MATCHED
    assert r.summary({x.line_id: x for x in [_line(e)]})["coverage_pct"] == 100.0


@given(
    field=st.sampled_from(["amount_minor", "currency", "beneficiary_fingerprint", "end_to_end_reference"]),
    delta=st.integers(min_value=1, max_value=10_000_000),
)
def test_I8_any_field_difference_is_a_mismatch_never_a_match(field: str, delta: int) -> None:
    e = _expected()
    changes: dict[str, object] = {
        "amount_minor": e.amount_minor + delta,
        "currency": "EUR",
        "beneficiary_fingerprint": "acct_" + "b" * 32,
        "end_to_end_reference": "",
    }
    line = _line(e, **{field: changes[field]})
    r = reconcile([e], [line], _days(D0, 3))
    assert r.payments[e.payment_id].outcome is Outcome.MISMATCH
    assert field in r.payments[e.payment_id].differences


def test_line_found_by_end_to_end_reference_with_another_bank_reference_is_a_mismatch() -> None:
    e = _expected()
    r = reconcile([e], [_line(e, bank_reference="SIM-FFFFFFFFFFFF")], _days(D0, 3))
    assert r.payments[e.payment_id].outcome is Outcome.MISMATCH
    assert r.payments[e.payment_id].differences == ["bank_reference"]


def test_settlement_dated_before_the_execution_is_a_mismatch() -> None:
    e = _expected()
    r = reconcile([e], [_line(e, value_date=D0 - timedelta(days=1))], _days(D0 - timedelta(days=1), 4))
    assert r.payments[e.payment_id].differences == ["value_date before execution"]


def test_missing_only_when_the_whole_settlement_window_is_covered() -> None:
    e = _expected()
    assert (
        reconcile([e], [], _days(D0, SETTLEMENT_DAYS + 1)).payments[e.payment_id].outcome is Outcome.MISSING
    )
    assert reconcile([e], [], _days(D0, SETTLEMENT_DAYS)).payments[e.payment_id].outcome is Outcome.PENDING
    gap = _days(D0, SETTLEMENT_DAYS + 1) - {D0 + timedelta(days=1)}
    assert reconcile([e], [], gap).payments[e.payment_id].outcome is Outcome.PENDING


def test_two_lines_for_one_execution_are_a_duplicate_and_the_extra_value_is_unmatched() -> None:
    e = _expected()
    lines = [_line(e), _line(e, "SIM-000000000001-2")]
    r = reconcile([e], lines, _days(D0, 3))
    assert r.payments[e.payment_id].outcome is Outcome.DUPLICATE
    assert [r.lines[x.line_id].outcome for x in lines] == [Outcome.MATCHED, Outcome.DUPLICATE]
    assert r.summary({x.line_id: x for x in lines})["unmatched_settlement_minor"] == {"USD": 450_000}


def test_line_with_no_execution_is_unrecognized_and_names_an_unexecuted_payment() -> None:
    e = _expected()
    stray = replace(_line(e), line_id="SIM-00000000FFFF-1", bank_reference="SIM-00000000FFFF")
    stray = replace(stray, end_to_end_reference="PL-other")
    r = reconcile([], [stray], _days(D0, 3), {"PL-other": "pay-other"})
    lr = r.lines[stray.line_id]
    assert (lr.outcome, lr.payment_id) == (Outcome.UNRECOGNIZED, "pay-other")
    assert "never executed" in lr.note


# ---------- statement verification (fail closed, I8, I9) ----------


def _signed(
    lines: list[StatementLine], issuer: StatementIssuer = rs.BANK
) -> tuple[dict[str, object], str, str]:
    s = issuer.issue(lines, period_from=D0, period_to=D0 + timedelta(days=3))
    return s.manifest, s.signature, s.csv


def test_verified_statement_parses() -> None:
    e = _expected()
    m, sig, body = _signed([_line(e)])
    parsed = parse_and_verify(m, sig, body, rs.TRUST)
    assert parsed.lines == (_line(e),)


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ("csv", "STATEMENT_DIGEST_MISMATCH"),
        ("manifest", "STATEMENT_SIGNATURE_INVALID"),
        ("key", "STATEMENT_SIGNATURE_INVALID"),
        ("signature", "STATEMENT_SIGNATURE_INVALID"),
        ("extra_field", "STATEMENT_SIGNATURE_INVALID"),
    ],
)
def test_I9_tampered_or_untrusted_statement_is_rejected(change: str, code: str) -> None:
    e = _expected()
    issuer = StatementIssuer(Ed25519PrivateKey.generate()) if change == "key" else rs.BANK
    m, sig, body = _signed([_line(e)], issuer)
    if change == "csv":
        body = body.replace("450000", "450001")
    elif change == "manifest":
        m = {**m, "period_to": "2026-12-31"}
    elif change == "signature":
        sig = sig[:-4] + ("AAAA" if not sig.endswith("AAAA") else "BBBB")
    elif change == "extra_field":
        m = {**m, "trust_level": "verified"}
    with pytest.raises(StatementRejected) as exc:
        parse_and_verify(m, sig, body, rs.TRUST)
    assert exc.value.code == code


@pytest.mark.parametrize(
    "bad",
    [
        "12.50",  # decimal amount
        "-450000",
        "=1+1",  # spreadsheet formula
        "",
    ],
)
def test_I8_malformed_line_signed_by_the_bank_is_still_rejected(bad: str) -> None:
    e = _expected()
    body = render_csv([_line(e)]).replace(",450000,", f",{bad},")
    s = rs.BANK.issue([_line(e)], period_from=D0, period_to=D0 + timedelta(days=3), csv_text=body)
    with pytest.raises(StatementRejected) as exc:
        parse_and_verify(s.manifest, s.signature, s.csv, rs.TRUST)
    assert exc.value.code == "STATEMENT_MALFORMED"


def test_I8_line_outside_the_period_and_repeated_line_ids_are_rejected() -> None:
    e = _expected()
    for lines in ([_line(e, value_date=D0 + timedelta(days=9))], [_line(e), _line(e)]):
        m, sig, body = _signed(lines)
        with pytest.raises(StatementRejected):
            parse_and_verify(m, sig, body, rs.TRUST)


def test_I8_no_configured_bank_key_rejects_everything() -> None:
    from paylineage.ownership.trust import TrustStore

    m, sig, body = _signed([_line(_expected())])
    with pytest.raises(StatementRejected):
        parse_and_verify(m, sig, body, TrustStore([]))


# ---------- import and evidence (database) ----------


def test_import_records_a_match_in_the_audit_chain(world: World, shop: Shop) -> None:
    pid = rs.pay(world, shop, 1)
    res = rs.load(world, rs.statement(world))
    assert (res.replayed, res.new_lines) == (False, 1)
    assert [k.split(":")[0] for k in res.recorded] == ["matched"]
    with world.tx() as ctx:
        ev = ctx.session.scalars(select(AuditEvent).where(AuditEvent.kind == "payment.reconciled")).one()
        ex = ctx.session.scalars(select(Execution).where(Execution.payment_id == pid)).one()
        acct = ctx.session.get(SupplierBankAccount, ex.beneficiary_account_id)
        assert acct is not None
        assert ev.subject_id == pid and ev.actor == "reconciler"
        assert ev.payload["bank_reference"] == ex.bank_reference
        assert ev.payload["end_to_end_reference"] == payment_reference(pid)
        assert ev.payload["beneficiary_fingerprint"] == acct.account_token
        rep = recon.report(ctx.session, now=world.clock.now(), trust=rs.TRUST)
    assert rep["totals"]["matched"] == 1 and rep["totals"]["coverage_pct"] == 100.0
    assert rep["integrity"] == []


def test_reimporting_the_same_statement_adds_no_evidence(world: World, shop: Shop) -> None:
    rs.pay(world, shop, 1)
    s = rs.statement(world)
    rs.load(world, s)
    before = _counts(world)
    again = rs.load(world, s)
    assert again.replayed and again.recorded == []
    assert _counts(world) == before


def test_overlapping_statement_repeats_lines_without_duplicating_evidence(world: World, shop: Shop) -> None:
    rs.pay(world, shop, 1)
    rs.load(world, rs.statement(world, days=(0, 1)))
    world.clock.advance(timedelta(days=1))  # type: ignore[attr-defined]
    rs.pay(world, shop, 2, 900_000)
    res = rs.load(world, rs.statement(world, days=(-1, 2)))
    assert res.new_lines == 1
    assert [k.split(":")[0] for k in res.recorded] == ["matched"]
    with world.tx() as ctx:
        n = ctx.session.scalar(
            select(func.count()).select_from(AuditEvent).where(AuditEvent.kind == "payment.reconciled")
        )
    assert n == 2


def test_I8_rejected_statement_stores_nothing(world: World, shop: Shop) -> None:
    rs.pay(world, shop, 1)
    s = rs.statement(world)
    before = _counts(world)
    for manifest, sig, body in (
        (s.manifest, s.signature, s.csv.replace("-1,", "-9,", 1)),
        ({**s.manifest, "line_count": 5}, s.signature, s.csv),
    ):
        with pytest.raises(StatementRejected), world.tx() as ctx:
            recon.import_statement(ctx, world.actor("ana1"), manifest, sig, body, trust=rs.TRUST)
    assert _counts(world) == before


def test_statement_built_from_paylineage_records_is_refused(world: World, shop: Shop) -> None:
    """A statement derived from PayLineage's own executions, signed with a key PayLineage holds."""
    pid = rs.pay(world, shop, 1)
    with world.tx() as ctx:
        ex = ctx.session.scalars(select(Execution).where(Execution.payment_id == pid)).one()
        p = ctx.session.get(Payment, pid)
        acct = ctx.session.get(SupplierBankAccount, ex.beneficiary_account_id)
        assert p is not None and acct is not None
        own = StatementLine(
            f"{ex.bank_reference}-1",
            ex.executed_at.date(),
            ex.bank_reference,
            payment_reference(pid),
            ex.amount_minor,
            p.currency,
            acct.account_token,
        )
    forged = rs.statement(world, lines=[own], issuer=StatementIssuer(Ed25519PrivateKey.generate()))
    with pytest.raises(StatementRejected) as exc:
        rs.load(world, forged)
    assert exc.value.code == "STATEMENT_SIGNATURE_INVALID"


def test_statement_id_reused_with_other_content_is_a_conflict(world: World, shop: Shop) -> None:
    ref = rs.bank_ref(world, rs.pay(world, shop, 1))
    rs.load(world, rs.statement(world, statement_id="STMT-FIXED-0001"))
    before = _counts(world)
    other = rs.statement(world, statement_id="STMT-FIXED-0001", alter={ref: {"amount_minor": 1}})
    with pytest.raises(ConflictError) as exc:
        rs.load(world, other)
    assert exc.value.code == "STATEMENT_CONFLICT"
    assert _counts(world) == before


def test_redelivered_line_with_other_values_is_rejected(world: World, shop: Shop) -> None:
    ref = rs.bank_ref(world, rs.pay(world, shop, 1))
    rs.load(world, rs.statement(world, days=(0, 1)))
    before = _counts(world)
    with pytest.raises(StatementRejected) as exc:
        rs.load(world, rs.statement(world, days=(0, 2), alter={ref: {"amount_minor": 7}}))
    assert exc.value.code == "STATEMENT_LINE_CONFLICT"
    assert _counts(world) == before


def test_missing_settlement_then_late_line_becomes_matched(world: World, shop: Shop) -> None:
    pid = rs.pay(world, shop, 1)
    rs.load(world, rs.statement(world, days=(0, 3), lines=[]))
    with world.tx() as ctx:
        rep = recon.report(ctx.session, now=world.clock.now(), trust=rs.TRUST)
    assert rep["payments"][0]["outcome"] == "missing" and rep["totals"]["open_exceptions"] == 1
    today = world.clock.now().date()
    late = [
        replace(x, value_date=x.value_date + timedelta(days=4)) for x in rs.bank_lines(world, today, today)
    ]
    rs.load(world, rs.statement(world, days=(4, 5), lines=late))
    with world.tx() as ctx:
        rep = recon.report(ctx.session, now=world.clock.now(), trust=rs.TRUST)
    assert rep["payments"][0]["payment_id"] == pid
    assert rep["payments"][0]["outcome"] == "matched"
    assert rep["totals"]["open_exceptions"] == 0
    assert [x["current"] for x in rep["exceptions"]] == [False]


def test_I11_statement_altered_in_the_database_stops_counting(world: World, shop: Shop) -> None:
    rs.pay(world, shop, 1)
    rs.load(world, rs.statement(world))
    with world.tx() as ctx:
        ctx.session.execute(text("UPDATE bank_statements SET csv = replace(csv, '-1,', '-7,')"))
    with world.tx() as ctx:
        rep = recon.report(ctx.session, now=world.clock.now(), trust=rs.TRUST)
    assert rep["totals"]["matched"] == 0
    assert any("no longer verifies" in p for p in rep["integrity"])


def test_I11_deleted_statement_row_is_reported(world: World, shop: Shop) -> None:
    rs.pay(world, shop, 1)
    rs.load(world, rs.statement(world))
    with world.tx() as ctx:
        ctx.session.execute(text("DELETE FROM bank_statement_lines"))
        ctx.session.execute(text("DELETE FROM bank_statements"))
    with world.tx() as ctx:
        rep = recon.report(ctx.session, now=world.clock.now(), trust=rs.TRUST)
    assert any("missing from storage" in p for p in rep["integrity"])
    assert rep["payments"][0]["outcome"] == "pending"


# ---------- exception resolution (I7) ----------


def _mismatch(world: World, shop: Shop) -> str:
    ref = rs.bank_ref(world, rs.pay(world, shop, 1))
    rs.load(world, rs.statement(world, alter={ref: {"amount_minor": 850_000}}))
    with world.tx() as ctx:
        return ctx.session.scalars(select(ReconciliationRecord.id)).one()


def test_I7_an_approver_of_the_payment_cannot_resolve_its_exception(world: World, shop: Shop) -> None:
    rid = _mismatch(world, shop)
    with pytest.raises(ForbiddenError) as exc, world.tx() as ctx:
        recon.resolve_exception(ctx, world.actor("fin1"), rid, "bank_error_confirmed", "bank corrected")
    assert exc.value.code == "SOD_VIOLATION"


def test_resolution_is_recorded_once_and_never_becomes_a_match(world: World, shop: Shop) -> None:
    rid = _mismatch(world, shop)
    world.clock.advance(timedelta(minutes=90))  # type: ignore[attr-defined]
    with world.tx() as ctx:
        recon.resolve_exception(
            ctx, world.actor("ana1"), rid, "bank_error_confirmed", "bank corrected the fee"
        )
    with pytest.raises(ConflictError) as exc, world.tx() as ctx:
        recon.resolve_exception(ctx, world.actor("ana1"), rid, "written_off", "again")
    assert exc.value.code == "ALREADY_RESOLVED"
    with pytest.raises(ConflictError), world.tx() as ctx:
        recon.resolve_exception(ctx, world.actor("ana1"), rid, "approved_anyway", "no")
    with world.tx() as ctx:
        rep = recon.report(ctx.session, now=world.clock.now(), trust=rs.TRUST)
    assert rep["payments"][0]["outcome"] == "mismatch"
    assert rep["totals"]["resolved_exceptions"] == 1
    assert rep["totals"]["median_resolution_minutes"] == 90.0

