"""Requesting, revoking and reading ownership attestations (ADR-017; I2, I4, I7, I8, I9).

The server never accepts an attestation from a client. It asks the independent
source, stores the signed answer, and on every policy evaluation verifies the
signature again and passes facts read from the signed payload. Policy decides.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from paylineage.audit.chain import append
from paylineage.db.models import OnboardingRequest, OwnershipAttestation, Supplier, SupplierBankAccount
from paylineage.domain.clock import from_ms, to_ms
from paylineage.domain.context import Actor, ConflictError, Ctx, NotFoundError, PolicyRefusedError
from paylineage.domain.enums import AccountStatus, RequestKind
from paylineage.ownership.attestor import get_attestor
from paylineage.ownership.trust import get_trust_store
from paylineage.policy.record import decide

_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_MAX_MS = 2**53 - 1
INVALID = "invalid"


def _id(v: Any) -> str:
    return v if isinstance(v, str) and _ID.match(v) else INVALID


def _ms(v: Any) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= _MAX_MS else 0


def latest(session: Session, account_id: str) -> OwnershipAttestation | None:
    """The newest attestation for an account, whatever it says. Older ones never count."""
    return (
        session.execute(
            select(OwnershipAttestation)
            .where(OwnershipAttestation.account_id == account_id)
            .order_by(OwnershipAttestation.seq.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )


def facts(session: Session, acct: SupplierBankAccount) -> dict[str, Any] | None:
    """Policy facts for an account's latest attestation, or None when there is none.

    Every value except `revoked` and the two expected values comes from the
    signed payload. Malformed values become placeholders that can never match,
    so a damaged row fails closed instead of raising.
    """
    row = latest(session, acct.id)
    if row is None:
        return None
    supplier = session.get(Supplier, acct.supplier_id)
    payload = row.payload if isinstance(row.payload, dict) else {}
    result = payload.get("result")
    return {
        "attestation_id": _id(payload.get("attestation_id")),
        "schema": _id(payload.get("schema")),
        "source": _id(payload.get("source")),
        "signature_valid": get_trust_store().verify(payload, row.signature, row.key_id),
        "result": result if result in ("owner_match", "owner_mismatch", "no_record") else "no_record",
        "supplier_id": _id(payload.get("supplier_id")),
        "account_id": _id(payload.get("account_id")),
        "legal_entity_id": _id(payload.get("legal_entity_id")),
        "expected_legal_entity_id": (
            _id(supplier.registry_id) if supplier is not None and supplier.registry_id else None
        ),
        "account_fingerprint": _id(payload.get("account_fingerprint")),
        "expected_account_fingerprint": _id(acct.account_token),
        "verified_at_ms": _ms(payload.get("verified_at_ms")),
        "expires_at_ms": _ms(payload.get("expires_at_ms")),
        "revoked": row.revoked_at is not None,
    }


def _open_case(session: Session, account_id: str) -> OnboardingRequest | None:
    return (
        session.execute(
            select(OnboardingRequest)
            .where(OnboardingRequest.bank_account_id == account_id)
            .order_by(OnboardingRequest.created_at.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )


def _authorize(ctx: Ctx, actor: Actor, action: str, acct: SupplierBankAccount) -> None:
    case = _open_case(ctx.session, acct.id)
    open_case = case if case is not None and case.closed_at is None else None
    policy_input = {
        "schema_version": "1",
        "request_kind": "onboarding",
        "now_ms": to_ms(ctx.now()),
        "onboarding": {
            "action": action,
            "kind": case.kind if case is not None else RequestKind.BANK_CHANGE.value,
            "actor_id": actor.id,
            "actor_roles": sorted(r for r in actor.roles if r != "system"),
            "supplier_id": acct.supplier_id,
            "requester_id": open_case.requester_id if open_case else None,
            "verifier_id": open_case.verifier_id if open_case else None,
            "assignee_id": None,
            "verification": None,
            "account_id": acct.id,
            "ownership_required": bool(acct.ownership_required),
            "ownership": None,
        },
    }
    d = decide(ctx, policy_input, actor=actor, stage=f"onboarding.{action}", subject_id=acct.supplier_id)
    if not d.allowed:
        raise PolicyRefusedError(d, f"{action} refused: {', '.join(d.reasons)}")


def _account(ctx: Ctx, account_id: str) -> SupplierBankAccount:
    acct = ctx.session.execute(
        select(SupplierBankAccount).where(SupplierBankAccount.id == account_id).with_for_update()
    ).scalar_one_or_none()
    if acct is None:
        raise NotFoundError("NOT_FOUND", "bank account not found")
    return acct


def request_attestation(ctx: Ctx, actor: Actor, account_id: str) -> OwnershipAttestation:
    """Ask the independent source about this account and keep its signed answer.

    A mismatch is stored too: it is evidence, and as the newest attestation it
    keeps the account ineligible until the source says otherwise.
    """
    acct = _account(ctx, account_id)
    if acct.status in (AccountStatus.SUSPENDED.value, AccountStatus.REVOKED.value):
        raise ConflictError("ILLEGAL_TRANSITION", "account is suspended or revoked")
    _authorize(ctx, actor, "request_ownership_attestation", acct)
    supplier = ctx.session.get(Supplier, acct.supplier_id)
    if supplier is None or not supplier.registry_id:
        raise ConflictError("EVIDENCE_MISSING", "supplier has no legal entity ID on record")
    now = ctx.now()
    signed = get_attestor().attest(
        ctx.session,
        supplier_id=supplier.id,
        account_id=acct.id,
        legal_entity_id=supplier.registry_id,
        account_fingerprint=acct.account_token,
        now=now,
    )
    case = _open_case(ctx.session, acct.id)
    row = OwnershipAttestation(
        id=signed.payload["attestation_id"],
        account_id=acct.id,
        supplier_id=supplier.id,
        request_id=case.id if case is not None and case.closed_at is None else None,
        result=signed.result,
        legal_entity_id=supplier.registry_id,
        verifier_id=str(signed.payload["verifier_id"]),
        source=str(signed.payload["source"]),
        payload=signed.payload,
        signature=signed.signature,
        key_id=signed.key_id,
        verified_at=from_ms(int(signed.payload["verified_at_ms"])),
        expires_at=from_ms(int(signed.payload["expires_at_ms"])),
        requested_by=actor.id,
    )
    ctx.session.add(row)
    ctx.session.flush()
    append(
        ctx.session,
        actor=actor.id,
        kind="supplier.ownership_attested",
        subject_id=supplier.id,
        payload={
            "attestation_id": row.id,
            "account_id": acct.id,
            "account_token": acct.account_token,
            "result": row.result,
            "legal_entity_id": row.legal_entity_id,
            "verifier_id": row.verifier_id,
            "source": row.source,
            "key_id": row.key_id,
            "evidence_digest": signed.payload["evidence_digest"],
            "expires_at_ms": signed.payload["expires_at_ms"],
        },
        now=now,
    )
    return row


def revoke_attestation(ctx: Ctx, actor: Actor, account_id: str, reason: str) -> OwnershipAttestation:
    acct = _account(ctx, account_id)
    _authorize(ctx, actor, "revoke_ownership_attestation", acct)
    row = latest(ctx.session, acct.id)
    if row is None:
        raise NotFoundError("NOT_FOUND", "no ownership attestation for this account")
    if row.revoked_at is not None:
        raise ConflictError("ILLEGAL_TRANSITION", "attestation already revoked")
    now = ctx.now()
    row.revoked_at = now
    row.revoked_by = actor.id
    row.revoke_reason = reason[:500]
    append(
        ctx.session,
        actor=actor.id,
        kind="supplier.ownership_revoked",
        subject_id=acct.supplier_id,
        payload={"attestation_id": row.id, "account_id": acct.id, "reason": reason[:500]},
        now=now,
    )
    ctx.session.flush()
    return row


def display(session: Session, acct: SupplierBankAccount, now_ms: int) -> dict[str, Any]:
    """What the UI shows. Display only: the payment decision always comes from policy."""
    f = facts(session, acct)
    row = latest(session, acct.id)
    if not acct.ownership_required:
        status = "not_required"
    elif f is None:
        status = "missing"
    elif not f["signature_valid"]:
        status = "invalid"
    elif f["revoked"]:
        status = "revoked"
    elif f["result"] != "owner_match":
        status = "mismatch"
    elif not (
        f["supplier_id"] == acct.supplier_id
        and f["account_id"] == acct.id
        and f["legal_entity_id"] == f["expected_legal_entity_id"]
        and f["account_fingerprint"] == f["expected_account_fingerprint"]
    ):
        status = "invalid"
    elif now_ms >= f["expires_at_ms"]:
        status = "expired"
    else:
        status = "attested"
    return {
        "required": bool(acct.ownership_required),
        "status": status,
        "attestation_id": row.id if row else None,
        "result": row.result if row else None,
        "verifier_id": row.verifier_id if row else None,
        "source": row.source if row else None,
        "legal_entity_id": row.legal_entity_id if row else None,
        "verified_at_ms": f["verified_at_ms"] if f else None,
        "expires_at_ms": f["expires_at_ms"] if f else None,
        "revoked_reason": row.revoke_reason if row else None,
        "simulated": True,
    }
