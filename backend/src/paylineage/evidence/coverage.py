"""Payment control evidence coverage (ADR-018). Read only: it never changes authorization.

For each payment it asks one question per documented control: is there recorded
evidence, in the hash-chained audit log, that the control operated? Whether a
control applies comes from the system of record (payments, executions,
accounts), never from the audit events, so deleting an event cannot make a
control look "not applicable". Missing, inconsistent or unreadable evidence is
never a pass. Evidence presence is not a compliance certification.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from paylineage.audit.chain import ChainProblem, verify_events
from paylineage.audit.checkpoint import Checkpoint
from paylineage.canonical import canonical_bytes
from paylineage.db.models import AuditEvent, Execution, Invoice, Payment, SupplierBankAccount
from paylineage.domain.clock import from_ms, to_ms
from paylineage.ownership.trust import TrustStore
from paylineage.reconciliation import service as reconciliation
from paylineage.reconciliation.engine import Outcome, Reconciliation

SCHEMA = "paylineage.control_evidence.v1"
DISCLAIMER = (
    "Evidence presence does not constitute a compliance certification. "
    "All data is synthetic and the rails, bank statements, verification and ownership source are simulated."
)
APPROVED_STATES = frozenset({"approved", "permit_issued", "executed"})


class Status(StrEnum):
    PRESENT = "present"
    MISSING = "missing"
    INVALID = "invalid"
    NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True)
class Control:
    id: str
    name: str
    invariant: str
    requirement: str
    evidence_kinds: tuple[str, ...]


CONTROLS: tuple[Control, ...] = (
    Control(
        "CTL-1",
        "Supplier verification",
        "I2, I7",
        "The beneficiary account was verified by a steward with three distinct people. When the account "
        "needs one, a current owner_match ownership attestation existed before the payment was executed.",
        ("supplier.verified", "supplier.ownership_attested"),
    ),
    Control(
        "CTL-2",
        "Approval binding",
        "I3",
        "A passkey approval was recorded for the exact canonical digest the permit was issued for.",
        ("payment.approved",),
    ),
    Control(
        "CTL-3",
        "Execution authorization",
        "I5",
        "Exactly one recorded execution, made with a recorded permit, before the permit expired, "
        "matching the execution record.",
        ("permit.issued", "payment.executed"),
    ),
    Control(
        "CTL-4",
        "Independent reconciliation",
        "none (detection)",
        "A bank statement signed with the bank's key shows exactly one settlement that agrees with the "
        "execution on bank reference, end-to-end reference, amount, currency and beneficiary, and the "
        "match is recorded.",
        ("payment.reconciled", "reconciliation.exception"),
    ),
    Control(
        "CTL-5",
        "Audit checkpoint",
        "I11",
        "An Ed25519 checkpoint held outside the database covers the evidence, and the chain up to that "
        "checkpoint recomputes with no problems.",
        ("audit.checkpoint",),
    ),
)
CONTROL_BY_ID = {c.id: c for c in CONTROLS}


@dataclass(frozen=True)
class EvidenceRef:
    """What an auditor needs to find the record. No payloads: they hold tokens and amounts."""

    event_id: str
    seq: int
    kind: str
    at: str

    def as_dict(self) -> dict[str, Any]:
        return {"event_id": self.event_id, "seq": self.seq, "kind": self.kind, "at": self.at}


@dataclass
class ControlResult:
    control_id: str
    status: Status
    evidence: list[EvidenceRef] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    note: str = ""

    @property
    def applicable(self) -> bool:
        return self.status is not Status.NOT_APPLICABLE

    @property
    def passed(self) -> bool:
        return self.status is Status.PRESENT

    def as_dict(self) -> dict[str, Any]:
        c = CONTROL_BY_ID[self.control_id]
        return {
            "control_id": c.id,
            "name": c.name,
            "status": self.status.value,
            "applicable": self.applicable,
            "evidence": [e.as_dict() for e in self.evidence],
            "missing": self.missing,
            "note": self.note,
        }


@dataclass
class PaymentCoverage:
    payment_id: str
    state: str
    controls: list[ControlResult]
    invoice_number: str | None = None

    @property
    def applicable(self) -> int:
        return sum(1 for c in self.controls if c.applicable)

    @property
    def present(self) -> int:
        return sum(1 for c in self.controls if c.passed)

    def result(self, control_id: str) -> ControlResult:
        return next(c for c in self.controls if c.control_id == control_id)

    def as_dict(self) -> dict[str, Any]:
        return {
            "payment_id": self.payment_id,
            "invoice_number": self.invoice_number,
            "state": self.state,
            "coverage": {"present": self.present, "applicable": self.applicable},
            "controls": [c.as_dict() for c in self.controls],
        }


def _ref(e: AuditEvent) -> EvidenceRef:
    return EvidenceRef(e.id, e.seq, e.kind, e.created_at.isoformat())


def _p(e: AuditEvent) -> Mapping[str, Any]:
    return e.payload if isinstance(e.payload, dict) else {}


@dataclass
class _Index:
    by_subject: dict[str, list[AuditEvent]]
    by_kind: dict[str, list[AuditEvent]]

    @classmethod
    def build(cls, events: Iterable[AuditEvent]) -> _Index:
        subj: dict[str, list[AuditEvent]] = defaultdict(list)
        kind: dict[str, list[AuditEvent]] = defaultdict(list)
        for e in sorted(events, key=lambda x: x.seq):
            if e.subject_id:
                subj[e.subject_id].append(e)
            kind[e.kind].append(e)
        return cls(subj, kind)

    def payment(self, pid: str, kind: str) -> list[AuditEvent]:
        return [e for e in self.by_subject.get(pid, []) if e.kind == kind]

    def for_account(self, kind: str, account_id: str) -> list[AuditEvent]:
        return [e for e in self.by_kind.get(kind, []) if _p(e).get("account_id") == account_id]


@dataclass(frozen=True)
class _Facts:
    """System-of-record facts that decide which controls apply."""

    payment: Payment
    account: SupplierBankAccount | None
    execution: Execution | None


# ---------- controls ----------


def _supplier_verification(f: _Facts, ix: _Index, cut: int) -> ControlResult:
    r = ControlResult("CTL-1", Status.MISSING)
    acct = f.account
    if acct is None:
        r.missing.append("no beneficiary account in the supplier master")
        return r
    verified = [e for e in ix.for_account("supplier.verified", acct.id) if e.seq <= cut]
    if not verified:
        r.missing.append("supplier.verified for the beneficiary account")
    else:
        v = verified[-1]
        people = [_p(v).get(k) for k in ("requester_id", "verifier_id", "steward_id")]
        if any(not p for p in people) or len(set(people)) != 3:
            r.status = Status.INVALID
            r.note = "verification record does not show three distinct people"
            r.evidence.append(_ref(v))
            return r
        r.evidence.append(_ref(v))
    if acct.ownership_required:
        attested = [e for e in ix.for_account("supplier.ownership_attested", acct.id) if e.seq <= cut]
        if not attested:
            r.missing.append("supplier.ownership_attested for the beneficiary account")
        else:
            a = attested[-1]
            r.evidence.append(_ref(a))
            revoked = [
                e
                for e in ix.for_account("supplier.ownership_revoked", acct.id)
                if e.seq <= cut and _p(e).get("attestation_id") == _p(a).get("attestation_id")
            ]
            if _p(a).get("result") != "owner_match":
                r.status = Status.INVALID
                r.note = f"latest attestation result is {_p(a).get('result')!s}"
                return r
            if revoked:
                r.status = Status.INVALID
                r.evidence.append(_ref(revoked[-1]))
                r.note = "attestation was revoked before the evaluation point"
                return r
    if not r.missing:
        r.status = Status.PRESENT
    return r


def _approved_events(f: _Facts, ix: _Index) -> list[AuditEvent]:
    return ix.payment(f.payment.id, "payment.approved")


def _permit_for_execution(f: _Facts, ix: _Index) -> AuditEvent | None:
    if f.execution is None:
        return None
    hits = [
        e
        for e in ix.payment(f.payment.id, "permit.issued")
        if _p(e).get("permit_id") == f.execution.permit_id
    ]
    return hits[-1] if hits else None


def _approval_binding(f: _Facts, ix: _Index) -> ControlResult:
    if f.execution is None and f.payment.state not in APPROVED_STATES:
        return ControlResult(
            "CTL-2", Status.NOT_APPLICABLE, note=f"payment is {f.payment.state}; no approval yet"
        )
    r = ControlResult("CTL-2", Status.MISSING)
    approved = _approved_events(f, ix)
    if not approved:
        r.missing.append("payment.approved")
        return r
    permit = _permit_for_execution(f, ix)
    target = _p(permit).get("digest") if permit is not None else f.payment.digest
    bound = [e for e in approved if _p(e).get("digest") == target]
    if not bound:
        r.status = Status.INVALID
        r.evidence = [_ref(e) for e in approved]
        r.note = "no approval is bound to the digest the permit was issued for"
        return r
    r.evidence.append(_ref(bound[-1]))
    r.status = Status.PRESENT
    return r


def _execution_authorization(f: _Facts, ix: _Index) -> ControlResult:
    if f.execution is None:
        return ControlResult("CTL-3", Status.NOT_APPLICABLE, note="no execution on record")
    r = ControlResult("CTL-3", Status.MISSING)
    executed = ix.payment(f.payment.id, "payment.executed")
    permit = _permit_for_execution(f, ix)
    if permit is None:
        r.missing.append("permit.issued for the permit used")
    else:
        r.evidence.append(_ref(permit))
    if not executed:
        r.missing.append("payment.executed")
    if r.missing:
        if executed:
            r.evidence.extend(_ref(e) for e in executed)
        return r
    r.evidence.extend(_ref(e) for e in executed)
    ex = executed[0]
    if permit is None:  # unreachable: a missing permit returned above
        return r
    problems: list[str] = []
    if len(executed) != 1:
        problems.append(f"{len(executed)} execution events for one payment")
    if _p(ex).get("permit_id") != f.execution.permit_id:
        problems.append("execution event names a different permit")
    if _p(ex).get("bank_reference") != f.execution.bank_reference:
        problems.append("bank reference differs from the execution record")
    if permit.seq >= ex.seq:
        problems.append("permit recorded after the execution")
    try:
        expires = datetime.fromisoformat(str(_p(permit).get("expires_at")))
        if ex.created_at > expires:
            problems.append("executed after the permit expired")
    except ValueError:
        problems.append("permit expiry unreadable")
    if problems:
        r.status = Status.INVALID
        r.note = "; ".join(problems)
        return r
    r.status = Status.PRESENT
    return r


def _reconciliation(f: _Facts, ix: _Index, rec: Reconciliation | None) -> ControlResult:
    """Expected outcome from the signed statements, evidence from the chain (ADR-019)."""
    if f.execution is None:
        return ControlResult("CTL-4", Status.NOT_APPLICABLE, note="no execution on record")
    r = ControlResult("CTL-4", Status.MISSING)
    if rec is None:
        r.status = Status.INVALID
        r.note = "reconciliation could not be computed"
        return r
    pr = rec.payments.get(f.payment.id)
    if pr is None or pr.outcome is Outcome.PENDING:
        r.missing.append("payment.reconciled")
        r.note = "The settlement window is still open and no verified statement shows this payment yet."
        return r
    exceptions = ix.payment(f.payment.id, "reconciliation.exception")
    if pr.outcome is Outcome.MATCHED:
        line = pr.line_ids[0]
        hits = [
            e
            for e in ix.payment(f.payment.id, "payment.reconciled")
            if _p(e).get("line_id") == line
            and _p(e).get("bank_reference") == f.execution.bank_reference
            and _p(e).get("amount_minor") == f.execution.amount_minor
        ]
        if not hits:
            r.missing.append("payment.reconciled")
            r.note = "A verified statement matches this payment, but no reconciliation is recorded."
            return r
        r.evidence.append(_ref(hits[-1]))
        r.status = Status.PRESENT
        return r
    current = [e for e in exceptions if _p(e).get("outcome") == pr.outcome.value]
    r.evidence.extend(_ref(e) for e in current[-1:])
    if not current:
        r.missing.append("reconciliation.exception")
    if pr.outcome is Outcome.MISSING:
        r.note = "The verified statements cover the settlement window and show no settlement."
        return r
    r.status = Status.INVALID
    detail = f": {', '.join(pr.differences)}" if pr.differences else ""
    r.note = f"The signed statement shows a {pr.outcome.value} settlement{detail}."
    return r


def _checkpoint(
    cut: int,
    checkpoints: Sequence[Checkpoint],
    public_key: Ed25519PublicKey | None,
    problems: Sequence[ChainProblem],
    by_seq: Mapping[int, AuditEvent],
) -> ControlResult:
    r = ControlResult("CTL-5", Status.MISSING)
    if public_key is None:
        r.missing.append("checkpoint public key")
        r.note = (
            "No checkpoint key configured: the chain can be recomputed, "
            "but nothing outside the database vouches for it."
        )
        return r
    valid: list[Checkpoint] = []  # signed by the trusted key; anything else is not evidence
    for cp in checkpoints:
        try:
            public_key.verify(bytes.fromhex(cp.signature), canonical_bytes(cp.body()))
        except (InvalidSignature, ValueError):
            continue
        valid.append(cp)
    covering = sorted((c for c in valid if c.seq >= cut), key=lambda c: c.seq)
    if not covering:
        r.missing.append(f"a signed checkpoint at or after seq {cut}")
        return r
    cp = covering[0]
    r.evidence.append(
        EvidenceRef(
            f"checkpoint-{cp.seq:012d}", cp.seq, "audit.checkpoint", from_ms(cp.created_at_ms).isoformat()
        )
    )
    ev = by_seq.get(cp.seq)
    if ev is None or ev.hash != cp.hash:
        r.status = Status.INVALID
        r.note = f"history differs from the signed checkpoint at seq {cp.seq}"
        return r
    early = [p for p in problems if p.seq <= cp.seq]
    if early:
        r.status = Status.INVALID
        r.note = f"chain problem before the checkpoint: {early[0].kind} at seq {early[0].seq}"
        return r
    r.status = Status.PRESENT
    return r


# ---------- report ----------


def _cut(f: _Facts, ix: _Index) -> int:
    """The evaluation point: the execution event if there is one, else the payment's last event."""
    executed = ix.payment(f.payment.id, "payment.executed")
    if executed:
        return executed[0].seq
    own = ix.by_subject.get(f.payment.id, [])
    if own:
        return own[-1].seq
    return max((e.seq for es in ix.by_kind.values() for e in es), default=0)


def _evidence_tip(f: _Facts, ix: _Index, cut: int) -> int:
    """Highest seq of this payment's own events, so the checkpoint must cover all of them."""
    own = [e.seq for e in ix.by_subject.get(f.payment.id, [])]
    return max([cut, *own])


def _one(
    f: _Facts,
    ix: _Index,
    checkpoints: Sequence[Checkpoint],
    public_key: Ed25519PublicKey | None,
    problems: Sequence[ChainProblem],
    by_seq: Mapping[int, AuditEvent],
    rec: Reconciliation | None,
) -> PaymentCoverage:
    cut = _cut(f, ix)
    steps: tuple[tuple[str, Callable[[], ControlResult]], ...] = (
        ("CTL-1", lambda: _supplier_verification(f, ix, cut)),
        ("CTL-2", lambda: _approval_binding(f, ix)),
        ("CTL-3", lambda: _execution_authorization(f, ix)),
        ("CTL-4", lambda: _reconciliation(f, ix, rec)),
        ("CTL-5", lambda: _checkpoint(_evidence_tip(f, ix, cut), checkpoints, public_key, problems, by_seq)),
    )
    results: list[ControlResult] = []
    for cid, run in steps:
        try:
            results.append(run())
        except Exception as exc:  # noqa: BLE001 - fail closed: an error is never a pass
            results.append(ControlResult(cid, Status.INVALID, note=f"evaluation error: {type(exc).__name__}"))
    return PaymentCoverage(f.payment.id, f.payment.state, results)


def coverage(
    session: Session,
    *,
    checkpoints: Sequence[Checkpoint],
    public_key: Ed25519PublicKey | None,
    payment_ids: Sequence[str] | None = None,
    statement_trust: TrustStore | None = None,
) -> list[PaymentCoverage]:
    """Coverage for every payment (or the given ones). Reads only."""
    try:
        rec: Reconciliation | None = reconciliation.current(session, statement_trust).result
    except Exception:  # noqa: BLE001 - fail closed: CTL-4 becomes invalid, never a pass
        rec = None
    events = list(session.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars())
    problems, _, _ = verify_events(events)
    by_seq = {e.seq: e for e in events}
    ix = _Index.build(events)
    q = select(Payment).order_by(Payment.created_at, Payment.id)
    if payment_ids is not None:
        q = q.where(Payment.id.in_(list(payment_ids)))
    payments = list(session.execute(q).scalars())
    execs = {
        e.payment_id: e
        for e in session.execute(
            select(Execution).where(Execution.payment_id.in_([p.id for p in payments]))
        ).scalars()
    }
    out = []
    for p in payments:
        acct = (
            session.get(SupplierBankAccount, p.beneficiary_account_id) if p.beneficiary_account_id else None
        )
        row = _one(_Facts(p, acct, execs.get(p.id)), ix, checkpoints, public_key, problems, by_seq, rec)
        inv = session.get(Invoice, p.invoice_id)
        row.invoice_number = inv.invoice_number if inv is not None else None
        out.append(row)
    return out


def report(
    session: Session,
    *,
    checkpoints: Sequence[Checkpoint],
    public_key: Ed25519PublicKey | None,
    now: datetime,
    payment_ids: Sequence[str] | None = None,
    statement_trust: TrustStore | None = None,
) -> dict[str, Any]:
    """The exportable JSON evidence report."""
    rows = coverage(
        session,
        checkpoints=checkpoints,
        public_key=public_key,
        payment_ids=payment_ids,
        statement_trust=statement_trust,
    )
    per_control = {}
    for c in CONTROLS:
        results = [r.result(c.id) for r in rows]
        per_control[c.id] = {
            "name": c.name,
            "applicable": sum(1 for x in results if x.applicable),
            "present": sum(1 for x in results if x.passed),
            "missing": sum(1 for x in results if x.status is Status.MISSING),
            "invalid": sum(1 for x in results if x.status is Status.INVALID),
        }
    applicable = sum(r.applicable for r in rows)
    present = sum(r.present for r in rows)
    return {
        "schema": SCHEMA,
        "generated_at_ms": to_ms(now),
        "disclaimer": DISCLAIMER,
        "controls": [
            {
                "control_id": c.id,
                "name": c.name,
                "invariant": c.invariant,
                "requirement": c.requirement,
                "evidence_kinds": list(c.evidence_kinds),
            }
            for c in CONTROLS
        ],
        "totals": {
            "payments": len(rows),
            "applicable": applicable,
            "present": present,
            "coverage_pct": round(100 * present / applicable, 1) if applicable else 0.0,
            "per_control": per_control,
        },
        "payments": [r.as_dict() for r in rows],
    }
