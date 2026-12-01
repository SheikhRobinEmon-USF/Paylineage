"""Trusted local evidence and independent review for invoice corrections."""

from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from paylineage.audit.chain import append
from paylineage.canonical import digest
from paylineage.db.models import (
    Document,
    DuplicateReview,
    Execution,
    Invoice,
    InvoiceCorrection,
    Payment,
    User,
)
from paylineage.domain.context import ConflictError, Ctx


def lock_obligation(session: Session, invoice_id: str) -> None:
    seen: set[str] = set()
    while invoice_id:
        if invoice_id in seen:
            raise LookupError("cyclic invoice duplicate link")
        seen.add(invoice_id)
        prior = session.scalar(select(Invoice.duplicate_of).where(Invoice.id == invoice_id))
        if prior is None:
            session.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                {"key": f"invoice-obligation:{invoice_id}"},
            )
            return
        invoice_id = prior


def execution_for(session: Session, invoice_id: str, exclude: str | None = None) -> str | None:
    query = select(Execution.id).join(Payment).where(Payment.invoice_id == invoice_id)
    if exclude is not None:
        query = query.where(Payment.id != exclude)
    return session.scalar(query.limit(1))


def record_trusted_correction(ctx: Ctx, prior_id: str, replacement_id: str) -> None:
    """Record a supersession from the fictional ledger fixture under the payment lock."""
    lock_obligation(ctx.session, prior_id)
    prior = ctx.session.get(Invoice, prior_id)
    replacement = ctx.session.get(Invoice, replacement_id)
    if (
        not prior
        or not replacement
        or prior.duplicate_of
        or replacement.duplicate_of != prior.id
        or not prior.supplier_id
        or prior.supplier_id != replacement.supplier_id
        or execution_for(ctx.session, prior.id)
        or execution_for(ctx.session, replacement.id)
    ):
        raise ConflictError(
            "INPUT_INVALID", "correction must replace an unpaid invoice from the same supplier"
        )
    correction = InvoiceCorrection(
        prior_invoice_id=prior.id,
        replacement_invoice_id=replacement.id,
        prior_invoice_digest=prior.invoice_digest,
        replacement_invoice_digest=replacement.invoice_digest,
        prior_disposition="superseded",
    )
    ctx.session.add(correction)
    ctx.session.flush()
    append(
        ctx.session,
        actor="fictional-ledger",
        kind="invoice.superseded",
        subject_id=prior.id,
        payload={"correction_reference": correction.id, "replacement_invoice_id": replacement.id},
        now=ctx.now(),
    )


def invoice_facts(
    session: Session, invoice: Invoice, *, correction: InvoiceCorrection | None = None
) -> dict[str, Any]:
    doc = session.get(Document, invoice.document_id)
    return {
        "id": invoice.id,
        "supplier_id": invoice.supplier_id,
        "invoice_number": invoice.invoice_number,
        "po_number": invoice.po_number,
        "amount_minor": invoice.amount_minor,
        "currency": invoice.currency,
        "source": doc.source_kind if doc else None,
        "document_digest": invoice.invoice_digest,
        "received_at": invoice.created_at.isoformat(),
        "disposition": "paid"
        if execution_for(session, invoice.id)
        else correction.prior_disposition
        if correction
        else "unpaid",
    }


def evidence(session: Session, payment: Payment, invoice: Invoice) -> dict[str, Any] | None:
    if invoice.duplicate_of is None:
        return None
    prior = session.get(Invoice, invoice.duplicate_of)
    correction = session.scalar(
        select(InvoiceCorrection).where(InvoiceCorrection.prior_invoice_id == invoice.duplicate_of)
    )
    current_facts = invoice_facts(session, invoice)
    if not prior or not correction or correction.prior_invoice_digest != prior.invoice_digest:
        correction = None
    prior_facts = invoice_facts(session, prior, correction=correction) if prior else None
    exact = bool(
        prior
        and (
            prior.invoice_digest == invoice.invoice_digest
            or (
                prior.invoice_number
                and invoice.invoice_number
                and prior.invoice_number.strip().upper() == invoice.invoice_number.strip().upper()
                and prior.amount_minor == invoice.amount_minor
                and prior.currency == invoice.currency
            )
        )
    )
    documented = bool(
        prior
        and not prior.duplicate_of
        and correction
        and correction.replacement_invoice_id == invoice.id
        and prior.supplier_id
        and prior.supplier_id == invoice.supplier_id == payment.supplier_id
        and invoice.amount_minor == payment.amount_minor
        and invoice.currency == payment.currency
        and correction.prior_invoice_digest == prior.invoice_digest
        and correction.replacement_invoice_digest == invoice.invoice_digest
        and correction.prior_disposition in {"voided", "superseded"}
        and prior_facts
        and prior_facts["disposition"] in {"voided", "superseded"}
        and not exact
    )
    facts = {
        "current": current_facts,
        "prior": prior_facts,
        "prior_disposition": prior_facts["disposition"] if prior_facts else "unknown",
        "exact_match": exact,
        "documented_replacement": documented,
        "correction_reference": correction.id if documented and correction else None,
    }
    return {
        **facts,
        "evidence_version": digest(
            {
                **facts,
                "payment_id": payment.id,
                "payment_version": payment.version,
                "payment_digest": payment.digest,
            }
        ),
    }


def current_reviews(session: Session, payment: Payment, evidence_version: str) -> list[DuplicateReview]:
    reviews = session.scalars(
        select(DuplicateReview).where(
            DuplicateReview.payment_id == payment.id,
            DuplicateReview.payment_version == payment.version,
            DuplicateReview.evidence_version == evidence_version,
        )
    )
    return [
        review
        for review in reviews
        if (user := session.get(User, review.reviewer_id))
        and user.active
        and review.reviewer_role in user.roles
        and user.id != payment.requested_by
    ]


def policy_status(
    session: Session, payment: Payment, invoice: Invoice
) -> tuple[str | None, list[dict[str, Any]]]:
    correction = session.scalar(
        select(InvoiceCorrection).where(InvoiceCorrection.prior_invoice_id == invoice.id)
    )
    if execution_for(session, invoice.id, exclude=payment.id) or (
        correction
        and correction.prior_invoice_digest == invoice.invoice_digest
        and correction.prior_disposition in {"voided", "superseded"}
    ):
        return "blocked", []
    facts = evidence(session, payment, invoice)
    if facts is None:
        return None, []
    if facts["exact_match"] and facts["prior_disposition"] == "paid":
        return "blocked", []
    reviews = current_reviews(session, payment, facts["evidence_version"])
    roles = {review.reviewer_role for review in reviews}
    if roles != {"analyst", "steward"} or len(reviews) != 2:
        return None, []
    if all(review.disposition == "confirmed_duplicate" for review in reviews):
        return "blocked", []
    if facts["documented_replacement"] and all(
        review.disposition == "documented_replacement" for review in reviews
    ):
        return "replacement", [
            {
                "code": "DUPLICATE_INVOICE",
                "cleared_by": review.reviewer_id,
                "at_ms": int(review.created_at.timestamp() * 1000),
            }
            for review in reviews
        ]
    return None, []
