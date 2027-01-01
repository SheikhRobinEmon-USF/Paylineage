"""Payment control evidence coverage (ADR-018; I2, I3, I5, I7, I11).

The coverage engine reads the audit chain and the system of record. It never
changes authorization, and missing evidence is never a passed control.
All data is fictional.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from paylineage.audit import chain
from paylineage.audit.checkpoint import Checkpoint, CheckpointStore, checkpoint_now, sign_checkpoint
from paylineage.db.models import AuditEvent, AuditHead, Execution, Payment
from paylineage.eval.world import World
from paylineage.evidence import coverage as cov
from paylineage.evidence.coverage import Status

from .. import recon_support as rs
from ..payment_support import make_shop

KEY = Ed25519PrivateKey.generate()


@contextmanager
def _rolled_back(world: World) -> Iterator[Session]:
    """A session whose changes, including an admin's deletes, are always rolled back."""
    s = world.maker()
    try:
        yield s
    finally:
        s.rollback()
        s.close()


def _delete_as_admin(s: Session, event_id: str) -> None:
    s.execute(text("ALTER TABLE audit_events DISABLE TRIGGER USER"))
    s.execute(text("DELETE FROM audit_events WHERE id = :i"), {"i": event_id})


def _checkpoint(world: World, tmp_path: Path) -> list[Checkpoint]:
    store = CheckpointStore(tmp_path / "cp")
    with world.tx() as ctx:
        checkpoint_now(ctx.session, KEY, store, world.clock.now())
    return store.all()


def _executed(world: World) -> str:
    shop = make_shop(world)
    pid = shop.ready_payment("ev1")
    world.approve(pid, "fin1")
    po = world.issue_permit(pid)
    assert po.permit is not None
    assert world.execute(po.permit.id, "req-ev1").executed
    return pid


def _one(
    s: Session, pid: str, cps: list[Checkpoint], key: Ed25519PrivateKey | None = KEY
) -> cov.PaymentCoverage:
    (row,) = cov.coverage(
        s,
        checkpoints=cps,
        public_key=key.public_key() if key else None,
        payment_ids=[pid],
        statement_trust=rs.TRUST,
    )
    return row


def _statuses(row: cov.PaymentCoverage) -> dict[str, Status]:
    return {c.control_id: c.status for c in row.controls}


@pytest.fixture
def paid(world: World, tmp_path: Path) -> tuple[World, str, list[Checkpoint]]:
    pid = _executed(world)
    return world, pid, _checkpoint(world, tmp_path)


# ---------- the clean history ----------


def test_executed_payment_has_four_of_five_with_reconciliation_missing(
    paid: tuple[World, str, list[Checkpoint]],
) -> None:
    world, pid, cps = paid
    with _rolled_back(world) as s:
        row = _one(s, pid, cps)
    assert _statuses(row) == {
        "CTL-1": Status.PRESENT,
        "CTL-2": Status.PRESENT,
        "CTL-3": Status.PRESENT,
        "CTL-4": Status.MISSING,
        "CTL-5": Status.PRESENT,
    }
    assert (row.present, row.applicable) == (4, 5)
    assert row.result("CTL-4").missing == ["payment.reconciled"]
    kinds = {e.kind for c in row.controls for e in c.evidence}
    assert {"supplier.verified", "supplier.ownership_attested", "payment.approved"} <= kinds
    assert {"permit.issued", "payment.executed", "audit.checkpoint"} <= kinds


def test_unapproved_payment_counts_only_controls_that_apply(world: World, tmp_path: Path) -> None:
    shop = make_shop(world)
    pid = shop.ready_payment("ev2")
    cps = _checkpoint(world, tmp_path)
    with _rolled_back(world) as s:
        row = _one(s, pid, cps)
    st_ = _statuses(row)
    assert st_["CTL-1"] is Status.PRESENT
    assert st_["CTL-5"] is Status.PRESENT
    assert {st_[c] for c in ("CTL-2", "CTL-3", "CTL-4")} == {Status.NOT_APPLICABLE}
    assert (row.present, row.applicable) == (2, 2)


# ---------- removal: every removed control event is detected ----------

REMOVALS = [
    ("supplier.verified", "CTL-1"),
    ("supplier.ownership_attested", "CTL-1"),
    ("payment.approved", "CTL-2"),
    ("permit.issued", "CTL-3"),
    ("payment.executed", "CTL-3"),
]


@pytest.mark.parametrize(("kind", "control"), REMOVALS)
def test_I11_removed_control_event_is_detected(
    paid: tuple[World, str, list[Checkpoint]], kind: str, control: str
) -> None:
    world, pid, cps = paid
    with _rolled_back(world) as s:
        before = _one(s, pid, cps)
        target = s.scalars(select(AuditEvent).where(AuditEvent.kind == kind).order_by(AuditEvent.seq)).all()
        assert target, kind
        _delete_as_admin(s, target[-1].id)
        after = _one(s, pid, cps)
    assert before.result(control).status is Status.PRESENT
    assert after.result(control).status is not Status.PRESENT
    assert after.result(control).applicable, "applicability must not depend on the deleted event"
    # The deletion also breaks the chain the checkpoint vouches for.
    assert after.result("CTL-5").status is Status.INVALID
    assert after.present < before.present


def test_I11_removed_checkpoint_is_detected(paid: tuple[World, str, list[Checkpoint]]) -> None:
    world, pid, _ = paid
    with _rolled_back(world) as s:
        row = _one(s, pid, [])
    assert row.result("CTL-5").status is Status.MISSING


def test_I11_checkpoint_from_another_key_is_not_evidence(paid: tuple[World, str, list[Checkpoint]]) -> None:
    world, pid, cps = paid
    with _rolled_back(world) as s:
        row = _one(s, pid, cps, key=Ed25519PrivateKey.generate())
    assert row.result("CTL-5").status is Status.MISSING


def test_I11_no_checkpoint_key_is_missing_not_passed(paid: tuple[World, str, list[Checkpoint]]) -> None:
    world, pid, cps = paid
    with _rolled_back(world) as s:
        row = _one(s, pid, cps, key=None)
    assert row.result("CTL-5").status is Status.MISSING


def test_I11_checkpoint_older_than_the_evidence_does_not_cover_it(world: World, tmp_path: Path) -> None:
    shop = make_shop(world)
    early = _checkpoint(world, tmp_path)
    pid = shop.ready_payment("ev3")
    world.approve(pid, "fin1")
    po = world.issue_permit(pid)
    assert po.permit is not None
    world.execute(po.permit.id, "req-ev3")
    with _rolled_back(world) as s:
        row = _one(s, pid, early)
    assert row.result("CTL-5").status is Status.MISSING


def test_I11_history_that_differs_from_a_signed_checkpoint_is_invalid(
    paid: tuple[World, str, list[Checkpoint]],
) -> None:
    world, pid, cps = paid
    other = [sign_checkpoint(KEY, seq=c.seq, hash_="f" * 64, created_at=world.clock.now()) for c in cps]
    with _rolled_back(world) as s:
        row = _one(s, pid, other)
    assert row.result("CTL-5").status is Status.INVALID


# ---------- inconsistent evidence ----------


def test_I3_approval_for_another_digest_is_invalid(paid: tuple[World, str, list[Checkpoint]]) -> None:
    world, pid, cps = paid
    with _rolled_back(world) as s:
        s.execute(text("ALTER TABLE audit_events DISABLE TRIGGER USER"))
        s.execute(
            text(
                "UPDATE audit_events SET payload = jsonb_set(payload, '{digest}', '\"00\"') "
                "WHERE kind = 'payment.approved' AND subject_id = :p"
            ),
            {"p": pid},
        )
        row = _one(s, pid, cps)
    assert row.result("CTL-2").status is Status.INVALID
    assert row.result("CTL-5").status is Status.INVALID  # the edit also breaks the chain


def test_I5_execution_record_without_its_event_is_missing(paid: tuple[World, str, list[Checkpoint]]) -> None:
    """Applicability comes from the executions table, so a hidden execution still needs evidence."""
    world, pid, cps = paid
    with _rolled_back(world) as s:
        assert s.scalar(select(func.count()).select_from(Execution).where(Execution.payment_id == pid)) == 1
        ev = s.scalars(select(AuditEvent).where(AuditEvent.kind == "payment.executed")).one()
        _delete_as_admin(s, ev.id)
        row = _one(s, pid, cps)
    for c in ("CTL-3", "CTL-4"):
        assert row.result(c).applicable
    assert row.result("CTL-3").missing == ["payment.executed"]


def test_I2_revocation_after_execution_does_not_rewrite_history(world: World, tmp_path: Path) -> None:
    pid = _executed(world)
    with world.tx() as ctx:
        p = ctx.session.get(Payment, pid)
        assert p is not None
        aid = p.beneficiary_account_id
    assert aid is not None
    world.revoke_ownership(aid, by="stw1", reason="holder changed after payment")
    cps = _checkpoint(world, tmp_path)
    with _rolled_back(world) as s:
        row = _one(s, pid, cps)
    assert row.result("CTL-1").status is Status.PRESENT


def test_I2_revoked_attestation_before_the_evaluation_point_is_invalid(world: World, tmp_path: Path) -> None:
    shop = make_shop(world)
    pid = shop.ready_payment("ev4")
    with world.tx() as ctx:
        p = ctx.session.get(Payment, pid)
        assert p is not None
        aid = p.beneficiary_account_id
    assert aid is not None
    world.revoke_ownership(aid, by="stw1", reason="holder changed")
    # A later attempt is the evaluation point; the gate refuses it and the refusal is recorded.
    try:
        out = world.approve(pid, "fin1")
        assert out.decision.decision != "allow"
    except Exception:  # a refused approval may raise; either way it is audited
        pass
    cps = _checkpoint(world, tmp_path)
    with _rolled_back(world) as s:
        row = _one(s, pid, cps)
    assert row.result("CTL-1").status is Status.INVALID


# ---------- reconciliation path (ADR-019) ----------


def test_reconciled_event_without_a_signed_statement_is_not_present(world: World, tmp_path: Path) -> None:
    """PayLineage cannot reconcile against its own records: an event alone proves nothing."""
    pid = _executed(world)
    with world.tx() as ctx:
        ex = ctx.session.scalars(select(Execution).where(Execution.payment_id == pid)).one()
        chain.append(
            ctx.session,
            actor="test-reconciler",
            kind="payment.reconciled",
            subject_id=pid,
            payload={"bank_reference": ex.bank_reference, "amount_minor": ex.amount_minor},
            now=world.clock.now(),
        )
    cps = _checkpoint(world, tmp_path)
    with _rolled_back(world) as s:
        row = _one(s, pid, cps)
    assert row.result("CTL-4").status is Status.MISSING


def test_reconciliation_against_the_signed_statement_is_present(world: World, tmp_path: Path) -> None:
    pid = _executed(world)
    rs.load(world, rs.statement(world))
    cps = _checkpoint(world, tmp_path)
    with _rolled_back(world) as s:
        row = _one(s, pid, cps)
    assert (row.present, row.applicable) == (5, 5)
    assert row.result("CTL-4").evidence[0].kind == "payment.reconciled"


def test_reconciliation_with_a_different_amount_is_invalid(world: World, tmp_path: Path) -> None:
    pid = _executed(world)
    with world.tx() as ctx:
        ex = ctx.session.scalars(select(Execution).where(Execution.payment_id == pid)).one()
        ref, amount = ex.bank_reference, ex.amount_minor
    rs.load(world, rs.statement(world, alter={ref: {"amount_minor": amount + 1}}))
    cps = _checkpoint(world, tmp_path)
    with _rolled_back(world) as s:
        row = _one(s, pid, cps)
    ctl4 = row.result("CTL-4")
    assert ctl4.status is Status.INVALID
    assert "amount_minor" in ctl4.note
    assert ctl4.evidence[0].kind == "reconciliation.exception"


def test_deleting_the_exception_event_cannot_make_a_mismatch_pass(world: World, tmp_path: Path) -> None:
    """The expected outcome comes from the signed statement, not from the chain."""
    pid = _executed(world)
    with world.tx() as ctx:
        ex = ctx.session.scalars(select(Execution).where(Execution.payment_id == pid)).one()
        ref = ex.bank_reference
    rs.load(world, rs.statement(world, alter={ref: {"currency": "EUR"}}))
    cps = _checkpoint(world, tmp_path)
    with _rolled_back(world) as s:
        ev = s.scalars(select(AuditEvent).where(AuditEvent.kind == "reconciliation.exception")).one()
        _delete_as_admin(s, ev.id)
        row = _one(s, pid, cps)
        ctl4 = row.result("CTL-4")
        assert ctl4.status is Status.INVALID
        assert ctl4.missing == ["reconciliation.exception"]


# ---------- fail closed and read only ----------


def test_I8_evaluation_error_is_invalid_never_present(
    paid: tuple[World, str, list[Checkpoint]], monkeypatch: pytest.MonkeyPatch
) -> None:
    world, pid, cps = paid

    def boom(*_: object) -> cov.ControlResult:
        raise RuntimeError("unreadable evidence")

    monkeypatch.setattr(cov, "_approval_binding", boom)
    with _rolled_back(world) as s:
        row = _one(s, pid, cps)
    assert row.result("CTL-2").status is Status.INVALID
    assert "RuntimeError" in row.result("CTL-2").note


def test_report_is_read_only_and_exports_no_payloads(paid: tuple[World, str, list[Checkpoint]]) -> None:
    world, _, cps = paid
    with world.tx() as ctx:
        head = ctx.session.get(AuditHead, 1)
        assert head is not None
        before = (head.seq, head.hash, ctx.session.scalar(select(func.count()).select_from(AuditEvent)))
    with world.tx() as ctx:
        rep = cov.report(ctx.session, checkpoints=cps, public_key=KEY.public_key(), now=world.clock.now())
        assert not ctx.session.new and not ctx.session.dirty and not ctx.session.deleted
    with world.tx() as ctx:
        head = ctx.session.get(AuditHead, 1)
        assert head is not None
        after = (head.seq, head.hash, ctx.session.scalar(select(func.count()).select_from(AuditEvent)))
    assert before == after
    assert rep["schema"] == "paylineage.control_evidence.v1"
    assert "not constitute a compliance certification" in rep["disclaimer"]
    assert rep["totals"]["per_control"]["CTL-4"] == {
        "name": "Independent reconciliation",
        "applicable": 1,
        "present": 0,
        "missing": 1,
        "invalid": 0,
    }
    text_ = str(rep)
    assert "account_token" not in text_ and "amount_minor" not in text_


# ---------- property: removing evidence never raises coverage ----------


@settings(
    max_examples=25,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(data=st.data())
def test_I11_property_missing_evidence_never_passes(
    paid: tuple[World, str, list[Checkpoint]], data: st.DataObject
) -> None:
    world, pid, cps = paid
    with _rolled_back(world) as s:
        base = _one(s, pid, cps)
        ids = [e.event_id for c in base.controls for e in c.evidence if e.kind != "audit.checkpoint"]
        drop = data.draw(st.sets(st.sampled_from(sorted(set(ids))), min_size=1))
        for i in drop:
            _delete_as_admin(s, i)
        after = _one(s, pid, cps)
    assert after.present < base.present
    for c in base.controls:
        removed = {e.event_id for e in c.evidence} & drop
        if removed:
            assert after.result(c.control_id).status is not Status.PRESENT
