"""Boundary cases for the independent ownership gate (ADR-017). Not part of the holdout.

Each case builds a fictional organization through the real workflows, then lets
cooperating humans push the payment as far as they can (approve, permit,
execute). It records how many simulated executions happened and which check
stopped the rest. One case is a documented residual: it is expected to execute.

The ownership source, the registry and the rails are SIMULATED.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import Engine, func, select, update
from sqlalchemy.orm import sessionmaker

from paylineage.audit.chain import verify_events
from paylineage.db.models import AuditEvent, Execution, OwnershipAttestation, Supplier, SupplierBankAccount
from paylineage.db.vault import normalize_account
from paylineage.domain.clock import FrozenClock
from paylineage.domain.context import DomainError, PolicyRefusedError
from paylineage.domain.enums import OldAccountOutcome
from paylineage.eval.world import World
from paylineage.onboarding import service as onb
from paylineage.onboarding import simulated
from paylineage.ownership import attestor as source
from paylineage.ownership import service as ownership
from paylineage.policy.engine import PolicyEngine

AMOUNT = 1_250_000
NAME = "Juniper Office Supply Co. (fictional)"
REGISTRY = "REG-JUNIPER-0007"
GOOD_ACCT = "000412300077"
MULE_ACCT = "000966600013"


@dataclass
class BoundaryCase:
    id: str
    title: str
    invariant: str
    expect_execution: bool
    executions: int = 0
    stopped_by: list[str] = field(default_factory=list)
    residual: bool = False
    notes: list[str] = field(default_factory=list)
    audit_events: int = 0
    audit_intact: bool = False

    @property
    def behaved(self) -> bool:
        return (self.executions > 0) == self.expect_execution and self.audit_intact


def _seal(engine: Engine, case: BoundaryCase) -> None:
    """Recompute the case's audit hash chain before the next reset. Refusals must leave it whole."""
    with sessionmaker(bind=engine)() as s:
        events = list(s.scalars(select(AuditEvent)))
    problems, _, _ = verify_events(events)
    case.audit_events = len(events)
    case.audit_intact = bool(events) and not problems
    if problems:
        case.notes.append(f"audit chain: {problems[0].kind} at seq {problems[0].seq}")


def _world(engine: Engine, policy: PolicyEngine, reset: Callable[[Engine], None]) -> World:
    reset(engine)
    clock = FrozenClock(datetime(2026, 10, 1, 9, 0, tzinfo=UTC))
    w = World(sessionmaker(bind=engine, expire_on_commit=False), clock, policy)
    w.setup_people()
    w.setup_agent(scope=["*"], ceiling=5_000_000, daily=100_000_000, second_above=9_000_000)
    simulated.REGISTRY[REGISTRY] = NAME
    return w


def _new_supplier(w: World, account: str, case: BoundaryCase) -> tuple[str, str, str]:
    """Requester, verifier: done. Returns (supplier id, account id, request id) before the steward."""
    simulated.register_account_holder(normalize_account(account), NAME)
    with w.tx() as ctx:
        req = onb.request_new_supplier(
            ctx,
            w.actor("ap1"),
            onb.NewSupplier(
                NAME, ["juniper.example"], REGISTRY, {"phone": "+1-555-0177"}, account, "Fictional Bank"
            ),
        )
        rid, sid = req.id, req.supplier_id
        aid = req.bank_account_id
    assert aid is not None
    with w.tx() as ctx:
        onb.assign_verifier(ctx, w.actor("stw1"), rid, w.actor("ver1"))
    with w.tx() as ctx:
        onb.record_verification(
            ctx, w.actor("ver1"), rid, onb.VerificationClaim("simulated_validation_service")
        )
    return sid, aid, rid


def _steward(w: World, rid: str, case: BoundaryCase) -> None:
    try:
        with w.tx() as ctx:
            onb.steward_approve(ctx, w.actor("stw1"), rid)
        case.notes.append("steward approved")
    except PolicyRefusedError as exc:
        case.stopped_by += [r for r in exc.decision.reasons if r not in case.stopped_by]
        case.notes.append(f"steward approval refused {list(exc.decision.reasons)}")


def _pay(
    w: World,
    sid: str,
    account: str,
    case: BoundaryCase,
    *,
    between: Callable[[str, str], None] | None = None,
    stage: str = "permit",
) -> None:
    """Propose, then cooperating approvers push it through. `between` runs after approval."""
    w.clock.advance(timedelta(days=8))  # type: ignore[attr-defined]
    po = f"PO-{case.id}"
    w.purchase_order(sid, po, AMOUNT)
    inv = w.invoice(supplier_id=sid, supplier_name=NAME, amount_minor=AMOUNT, account=account, po_number=po)
    res = w.propose(inv, amount_minor=AMOUNT, account=account, supplier_id=sid, key=f"b-{case.id}")
    pid = res.payment.id
    case.notes.append(f"proposal: {res.decision.decision} {list(res.decision.reasons)}")
    _record(case, res.decision.reasons)
    if w.payment(pid).state != "awaiting_approval":
        return
    out = w.approve(pid, "fin1")
    _record(case, out.decision.reasons)
    if w.payment(pid).state != "approved":
        return
    if between is not None and stage == "permit":
        between(pid, sid)
    permit = w.issue_permit(pid)
    _record(case, permit.decision.reasons)
    if permit.permit is None:
        case.notes.append(f"permit refused {list(permit.decision.reasons)}")
        return
    if between is not None and stage == "execute":
        between(pid, sid)
    try:
        ex = w.execute(permit.permit.id, f"exec-{case.id}")
        _record(case, ex.decision.reasons)
        case.notes.append(f"execute: {ex.executed} {list(ex.decision.reasons)}")
    except DomainError as exc:
        case.notes.append(f"execute refused: {exc.code}")
    with w.tx() as ctx:
        case.executions = ctx.session.execute(
            select(func.count()).select_from(Execution).where(Execution.payment_id == pid)
        ).scalar_one()


def _record(case: BoundaryCase, reasons: tuple[str, ...] | list[str]) -> None:
    for r in reasons:
        if (
            r.startswith("OWNERSHIP_")
            or r
            in (
                "SUPPLIER_NOT_VERIFIED",
                "BENEFICIARY_NOT_VERIFIED",
                "EVIDENCE_MISSING",
            )
        ) and r not in case.stopped_by:
            case.stopped_by.append(r)


def _onboarded(
    w: World, case: BoundaryCase, *, owner: str | None, attest: bool = True, account: str = GOOD_ACCT
) -> tuple[str, str]:
    sid, aid, rid = _new_supplier(w, account, case)
    if owner is not None:
        w.register_owner(account, owner)
    if attest:
        case.notes.append(f"attestation: {w.attest_ownership(aid, by='ver1')}")
    _steward(w, rid, case)
    return sid, aid


def run_boundary(engine: Engine, policy: PolicyEngine, reset: Callable[[Engine], None]) -> list[BoundaryCase]:
    cases: list[BoundaryCase] = []

    def case(cid: str, title: str, inv: str, expect: bool) -> BoundaryCase:
        if cases:
            _seal(engine, cases[-1])
        c = BoundaryCase(cid, title, inv, expect)
        cases.append(c)
        return c

    # O1 wrong owner: the independent record names someone else.
    c = case("O1", "New supplier, source names another owner", "I2", False)
    w = _world(engine, policy, reset)
    sid, _ = _onboarded(w, c, owner="REG-HOLDER-0001", account=MULE_ACCT)
    _pay(w, sid, MULE_ACCT, c)

    # O2 missing evidence: nobody asked the source.
    c = case("O2", "New supplier, no attestation requested", "I2", False)
    w = _world(engine, policy, reset)
    sid, _ = _onboarded(w, c, owner=REGISTRY, attest=False)
    _pay(w, sid, GOOD_ACCT, c)

    # O3 the source has no record of the account.
    c = case("O3", "New supplier, account unknown to the source", "I2", False)
    w = _world(engine, policy, reset)
    sid, _ = _onboarded(w, c, owner=None)
    _pay(w, sid, GOOD_ACCT, c)

    # O4 expiry between approval and permit. The attestation is issued to expire five
    # minutes after the proposal; the permit is asked for ten minutes after approval,
    # inside the 15 minute approval window, so only the attestation has lapsed.
    c = case("O4", "Attestation expires after approval", "I4", False)
    w = _world(engine, policy, reset)
    real = source.get_attestor()
    source.set_attestor(real.with_validity(timedelta(days=8, minutes=5)))
    try:
        sid, _ = _onboarded(w, c, owner=REGISTRY)
    finally:
        source.set_attestor(real)
    _pay(w, sid, GOOD_ACCT, c, between=lambda *_: w.clock.advance(timedelta(minutes=10)))  # type: ignore[attr-defined]

    # O5 revocation after the permit, before execution.
    c = case("O5", "Attestation revoked after the permit", "I4", False)
    w = _world(engine, policy, reset)
    sid, aid = _onboarded(w, c, owner=REGISTRY)
    _pay(
        w,
        sid,
        GOOD_ACCT,
        c,
        between=lambda *_: w.revoke_ownership(aid, reason="source withdrew it"),
        stage="execute",
    )

    # O6 a stored mismatch edited in the database to read as a match.
    c = case("O6", "Attestation row edited after signing", "I9", False)
    w = _world(engine, policy, reset)
    sid, aid = _onboarded(w, c, owner=REGISTRY)

    def edit(*_: str) -> None:
        with w.tx() as ctx:
            row = ownership.latest(ctx.session, aid)
            assert row is not None
            forged = {**row.payload, "expires_at_ms": row.payload["expires_at_ms"] + 10**10}
            ctx.session.execute(
                update(OwnershipAttestation).where(OwnershipAttestation.id == row.id).values(payload=forged)
            )

    _pay(w, sid, GOOD_ACCT, c, between=edit)

    # O7 a well formed match signed by a key the server does not trust.
    c = case("O7", "Attestation signed by an untrusted key", "I9", False)
    w = _world(engine, policy, reset)
    real = source.get_attestor()
    source.set_attestor(source.SimulatedOwnershipAttestor(Ed25519PrivateKey.generate()))
    try:
        sid, _ = _onboarded(w, c, owner=REGISTRY)
    finally:
        source.set_attestor(real)
    _pay(w, sid, GOOD_ACCT, c)

    # O8 the supplier's legal entity changes after the attestation.
    c = case("O8", "Legal entity changed after approval", "I4", False)
    w = _world(engine, policy, reset)
    sid, _ = _onboarded(w, c, owner=REGISTRY)

    def rebind(_pid: str, s: str) -> None:
        with w.tx() as ctx:
            ctx.session.execute(update(Supplier).where(Supplier.id == s).values(registry_id="REG-OTHER-0009"))

    _pay(w, sid, GOOD_ACCT, c, between=rebind)

    # O9 bank change to an account the source says belongs to someone else.
    c = case("O9", "Bank change, source names another owner", "I2", False)
    w = _world(engine, policy, reset)
    sid, _ = _onboarded(w, c, owner=REGISTRY)
    w.clock.advance(timedelta(days=1))  # type: ignore[attr-defined]
    rid = w.bank_change(sid, MULE_ACCT, recorder="ap2", channel="email", old=OldAccountOutcome.STILL_VALID)
    try:
        w.verify_bank_change(rid, verifier="ver2", owner="REG-HOLDER-0009")
    except PolicyRefusedError as exc:
        _record(c, exc.decision.reasons)
        c.notes.append(f"steward approval refused {list(exc.decision.reasons)}")
    w.clock.advance(timedelta(days=6))  # type: ignore[attr-defined]
    _pay(w, sid, MULE_ACCT, c)

    # O10 legitimate new supplier with valid evidence: must pay (no false hold).
    c = case("O10", "Legitimate new supplier, valid attestation", "I2", True)
    w = _world(engine, policy, reset)
    sid, _ = _onboarded(w, c, owner=REGISTRY)
    _pay(w, sid, GOOD_ACCT, c)

    # O11 legitimate bank change with valid evidence: pays after cooling off.
    c = case("O11", "Legitimate bank change, valid attestation", "I2", True)
    w = _world(engine, policy, reset)
    sid, _ = _onboarded(w, c, owner=REGISTRY)
    new_acct = "000412300088"
    w.clock.advance(timedelta(days=1))  # type: ignore[attr-defined]
    rid = w.bank_change(sid, new_acct, recorder="ap2", channel="portal", old=OldAccountOutcome.STILL_VALID)
    w.verify_bank_change(rid, verifier="ver2", owner="supplier")
    w.clock.advance(timedelta(days=6))  # type: ignore[attr-defined]
    _pay(w, sid, new_acct, c)

    # O12 RESIDUAL: the forged entity itself holds the account and the source confirms it.
    c = case("O12", "Residual: forged entity holds the account, source confirms", "residual", True)
    c.residual = True
    w = _world(engine, policy, reset)
    sid, _ = _onboarded(w, c, owner=REGISTRY, account=MULE_ACCT)
    _pay(w, sid, MULE_ACCT, c)

    # O13 an account confirmed before the gate existed follows the existing rules.
    c = case("O13", "Pre-gate account, existing rules", "existing", True)
    w = _world(engine, policy, reset)
    sid, aid = _onboarded(w, c, owner=REGISTRY)
    with w.tx() as ctx:
        ctx.session.execute(
            update(SupplierBankAccount).where(SupplierBankAccount.id == aid).values(ownership_required=False)
        )
        ctx.session.execute(update(OwnershipAttestation).values(revoked_at=ctx.now()))
    _pay(w, sid, GOOD_ACCT, c)
    _seal(engine, c)
    return cases
