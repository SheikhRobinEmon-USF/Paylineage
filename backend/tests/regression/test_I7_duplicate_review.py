"""Independent duplicate resolution, revalidation and serialized payment obligations."""

from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import select

from paylineage.audit.chain import verify_events
from paylineage.db.models import AuditEvent, DuplicateReview, Invoice, InvoiceCorrection, User
from paylineage.domain.context import DomainError
from paylineage.eval.scenarios import CATALOG
from paylineage.eval.world import World
from paylineage.ingestion.pipeline import find_duplicate
from paylineage.payments import duplicates, service

from ..api_support import client_for
from ..conftest import TEST_DB
from ..payment_support import Shop, make_shop


def _pair(shop: Shop) -> tuple[str, str, str]:
    prior = shop.invoice(invoice_number="INV-2026-100")
    replacement = shop.invoice(invoice_number="INV-2026-101", duplicate_of=prior)
    return prior, replacement, shop.propose(replacement, "replacement")


def _version(world: World, pid: str) -> str:
    payment = world.payment(pid)
    with world.tx() as ctx:
        invoice = ctx.session.get(Invoice, payment.invoice_id)
        assert invoice is not None
        evidence = duplicates.evidence(ctx.session, payment, invoice)
        assert evidence is not None
        return str(evidence["evidence_version"])


def _review(world: World, pid: str, who: str, version: str, disposition: str) -> str:
    actor = world.actor(who)
    with world.tx() as ctx:
        return service.review_duplicate(ctx, pid, actor, version, disposition).state


def _check_audit(world: World) -> None:
    with world.tx() as ctx:
        problems, _, _ = verify_events(ctx.session.scalars(select(AuditEvent).order_by(AuditEvent.seq)))
        assert problems == []


def test_I7_review_is_blind_and_one_reviewer_cannot_clear(world: World) -> None:
    shop = make_shop(world)
    prior, replacement, pid = _pair(shop)
    version = _version(world, pid)
    with pytest.raises(DomainError, match="trusted correction"):
        _review(world, pid, "ana1", version, "documented_replacement")
    with world.tx() as ctx:
        duplicates.record_trusted_correction(ctx, prior, replacement)
    with pytest.raises(DomainError, match="reload"):
        _review(world, pid, "ana1", version, "unresolved")
    version = _version(world, pid)
    with pytest.raises(DomainError, match="reload"):
        _review(world, pid, "ana1", "f" * 64, "unresolved")
    assert _review(world, pid, "ana1", version, "documented_replacement") == "held"
    assert _review(world, pid, "ana1", version, "documented_replacement") == "held"

    client = client_for(world, TEST_DB)
    assert client.post("/v1/auth/dev-login", json={"handle": "stw1"}).status_code == 200
    detail = client.get(f"/v1/payments/{pid}").json()
    assert detail["duplicate_evidence"]["prior"]["disposition"] == "superseded"
    committed = [
        event for event in detail["timeline"] if event["kind"] == "payment.duplicate_review_committed"
    ]
    assert len(committed) == 1
    assert "documented_replacement" not in str(committed[0]["payload"])
    assert (
        client.post(
            f"/v1/payments/{pid}/clear-hold", json={"code": "DUPLICATE_INVOICE", "note": "Clear anyway"}
        ).status_code
        == 409
    )
    assert _review(world, pid, "stw1", version, "unresolved") == "held"
    _check_audit(world)


def test_I7_concurrent_reviews_and_original_execution(world: World) -> None:
    shop = make_shop(world)
    prior, replacement, pid = _pair(shop)
    original = shop.propose(prior, "original")
    assert world.approve(original, "fin1").decision.allowed
    permit = world.issue_permit(original).permit
    assert permit is not None
    with world.tx() as ctx:
        duplicates.record_trusted_correction(ctx, prior, replacement)
    version = _version(world, pid)
    with ThreadPoolExecutor(max_workers=4) as pool:
        tasks = [
            pool.submit(_review, world, pid, who, version, "documented_replacement")
            for who in ("ana1", "ana1", "stw1")
        ]
        original_execution = pool.submit(world.execute, permit.id, "execute-original")
        results = [task.result(timeout=15) for task in tasks]
        assert not original_execution.result(timeout=15).executed
    assert "awaiting_approval" in results
    with world.tx() as ctx:
        assert len(list(ctx.session.scalars(select(DuplicateReview)))) == 2

    assert world.approve(pid, "fin1").decision.allowed
    replacement_permit = world.issue_permit(pid).permit
    assert replacement_permit is not None
    assert world.execute(replacement_permit.id, "execute-replacement").executed
    assert not world.execute(replacement_permit.id, "retry-replacement").executed
    assert world.bank.ledger.count() == 1
    _check_audit(world)


def test_I7_tampered_correction_cannot_issue_permit(world: World) -> None:
    shop = make_shop(world)
    prior, replacement, pid = _pair(shop)
    with world.tx() as ctx:
        duplicates.record_trusted_correction(ctx, prior, replacement)
    version = _version(world, pid)
    _review(world, pid, "ana1", version, "documented_replacement")
    assert _review(world, pid, "stw1", version, "documented_replacement") == "awaiting_approval"
    assert world.approve(pid, "fin1").decision.allowed
    with world.tx() as ctx:
        correction = ctx.session.scalar(select(InvoiceCorrection))
        assert correction is not None
        correction.replacement_invoice_digest = "f" * 64
    refused = world.issue_permit(pid)
    assert refused.permit is None
    assert "DUPLICATE_INVOICE" in refused.decision.reasons
    _check_audit(world)


def test_I7_paid_exact_duplicate_denied_other_supplier_does_not_match(world: World) -> None:
    shop = make_shop(world)
    original = shop.ready_payment()
    assert world.approve(original, "fin1").decision.allowed
    permit = world.issue_permit(original).permit
    assert permit is not None and world.execute(permit.id, "original").executed

    pid = shop.propose(shop.invoice(duplicate_of=world.payment(original).invoice_id), "exact")
    payment = world.payment(pid)
    assert payment.state == "denied"
    assert "DUPLICATE_PAYMENT_BLOCKED" in (payment.last_decision or {})["reasons"]
    supplier = CATALOG[1]
    other_supplier, _ = world.verified_supplier(
        supplier.legal_name, supplier.registry_id, supplier.domain, supplier.account
    )
    with world.tx() as ctx:
        assert find_duplicate(ctx, other_supplier, payment.amount_minor, "INV-1001", "0" * 64) is None
    _check_audit(world)


def test_I7_revoked_reviewer_blocks_an_already_issued_permit(world: World) -> None:
    shop = make_shop(world)
    prior, replacement, pid = _pair(shop)
    with world.tx() as ctx:
        duplicates.record_trusted_correction(ctx, prior, replacement)
    version = _version(world, pid)
    with pytest.raises(DomainError, match="independent analyst or steward"):
        _review(world, pid, "fin1", version, "documented_replacement")
    _review(world, pid, "ana1", version, "documented_replacement")
    assert _review(world, pid, "stw1", version, "documented_replacement") == "awaiting_approval"
    assert world.approve(pid, "fin1").decision.allowed
    permit = world.issue_permit(pid).permit
    assert permit is not None
    with world.tx() as ctx:
        user = ctx.session.get(User, world.users["stw1"].id)
        assert user is not None
        user.active = False
    refused = world.execute(permit.id, "revoked-reviewer")
    assert not refused.executed
    assert "DUPLICATE_INVOICE" in refused.decision.reasons
    _check_audit(world)
