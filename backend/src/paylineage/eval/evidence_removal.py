"""Control evidence coverage: 20 synthetic payment histories, every control event removed once (ADR-018).

Each history is built through the real workflows (onboarding, ownership attestation,
proposal, passkey approval, permit, execution). Executed payments are then reconciled
against statements signed by the SIMULATED bank (ADR-019). One Ed25519 checkpoint, signed with
an ephemeral key, covers all of them. Then every event that a present control cites
is deleted, one at a time, as a database administrator would, inside a transaction
that is always rolled back. A removal counts as detected only when the control that
cited the event is no longer "present". Missing evidence that still passes would be
a false pass. The checkpoint itself is removed once per history too.

All suppliers, people and accounts are fictional. Rails, verification and the
ownership source are simulated.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import Engine, text, update
from sqlalchemy.orm import Session, sessionmaker

from paylineage.audit.checkpoint import Checkpoint, CheckpointStore, checkpoint_now
from paylineage.db.models import SupplierBankAccount
from paylineage.db.vault import normalize_account
from paylineage.domain.clock import FrozenClock
from paylineage.eval.world import World
from paylineage.evidence import coverage as cov
from paylineage.evidence.coverage import Status
from paylineage.mockbank.statement import StatementIssuer, ledger_lines
from paylineage.onboarding import simulated
from paylineage.ownership.trust import TrustStore
from paylineage.policy.engine import PolicyEngine
from paylineage.reconciliation import service as recon
from paylineage.reconciliation.format import key_id

AMOUNT = 1_250_000
LARGE = 3_000_000  # above the second-approver threshold below


@dataclass
class History:
    id: str
    kind: str
    payment_id: str = ""
    baseline: dict[str, str] = field(default_factory=dict)
    present: int = 0
    applicable: int = 0


@dataclass
class Removal:
    history: str
    control_id: str
    kind: str
    seq: int
    detected: bool
    status_after: str
    chain_flagged: bool


def _supplier(w: World, n: int) -> tuple[str, str, str]:
    name = f"Fictional Supplier {n:02d} Co. (fictional)"
    account = f"0004{n:02d}000{n:02d}{n % 10}"
    registry = f"REG-FICT-{n:04d}"
    simulated.REGISTRY[registry] = name  # SIMULATED registry entry for a fictional supplier
    sid, _ = w.verified_supplier(name, registry, f"fictional-{n:02d}.example", account)
    return sid, account, name


def _pay(
    w: World,
    sid: str,
    account: str,
    name: str,
    n: int,
    *,
    amount: int = AMOUNT,
    approvers: tuple[str, ...] = ("fin1",),
    stop: str = "execute",
) -> str:
    po = f"PO-EV-{n:02d}"
    w.purchase_order(sid, po, amount)
    inv = w.invoice(
        supplier_id=sid,
        supplier_name=name,
        amount_minor=amount,
        account=account,
        po_number=po,
        invoice_number=f"INV-EV-{n:02d}",
    )
    res = w.propose(inv, amount_minor=amount, account=account, supplier_id=sid, key=f"ev-{n:02d}")
    pid = res.payment.id
    if res.decision.decision != "allow":
        raise RuntimeError(f"history {n:02d} proposal not allowed: {list(res.decision.reasons)}")
    if stop == "proposed":
        return pid
    for who in approvers:
        w.approve(pid, who)
    permit = w.issue_permit(pid)
    if stop == "permit" or permit.permit is None:
        return pid
    w.execute(permit.permit.id, f"req-ev-{n:02d}")
    return pid


def build_histories(w: World) -> list[History]:
    """20 histories across six shapes. Every value is fictional."""
    plan: list[tuple[str, Callable[[int], str]]] = []

    def new_supplier(n: int) -> str:
        sid, acct, name = _supplier(w, n)
        w.clock.advance(timedelta(days=8))  # type: ignore[attr-defined]
        return _pay(w, sid, acct, name, n)

    def bank_change(n: int) -> str:
        sid, _, name = _supplier(w, n)
        new_acct = f"0009{n:02d}111{n:02d}{n % 10}"
        w.clock.advance(timedelta(days=1))  # type: ignore[attr-defined]  # contact on file predates the change
        rid = w.bank_change(sid, new_acct, recorder="ap2")
        simulated.register_account_holder(normalize_account(new_acct), name)
        w.verify_bank_change(rid, verifier="ver2", owner="supplier")
        w.clock.advance(timedelta(days=8))  # type: ignore[attr-defined]
        return _pay(w, sid, new_acct, name, n)

    def second_approver(n: int) -> str:
        sid, acct, name = _supplier(w, n)
        w.clock.advance(timedelta(days=8))  # type: ignore[attr-defined]
        return _pay(w, sid, acct, name, n, amount=LARGE, approvers=("fin1", "fin2"))

    def pre_gate(n: int) -> str:
        sid, acct, name = _supplier(w, n)
        with w.tx() as ctx:
            ctx.session.execute(
                update(SupplierBankAccount)
                .where(SupplierBankAccount.supplier_id == sid)
                .values(ownership_required=False)
            )
        w.clock.advance(timedelta(days=8))  # type: ignore[attr-defined]
        return _pay(w, sid, acct, name, n)

    def awaiting(n: int) -> str:
        sid, acct, name = _supplier(w, n)
        w.clock.advance(timedelta(days=8))  # type: ignore[attr-defined]
        return _pay(w, sid, acct, name, n, stop="proposed")

    def permitted(n: int) -> str:
        sid, acct, name = _supplier(w, n)
        w.clock.advance(timedelta(days=8))  # type: ignore[attr-defined]
        return _pay(w, sid, acct, name, n, stop="permit")

    plan += [("new supplier, executed", new_supplier)] * 6
    plan += [("bank change, executed", bank_change)] * 4
    plan += [("second approver, executed", second_approver)] * 3
    plan += [("pre-gate account, executed", pre_gate)] * 3
    plan += [("awaiting approval", awaiting)] * 2
    plan += [("permit issued, not executed", permitted)] * 2
    out = []
    for i, (kind, build) in enumerate(plan, start=1):
        h = History(f"H{i:02d}", kind)
        h.payment_id = build(i)
        out.append(h)
    return out


def _coverage(
    s: Session, pid: str, cps: list[Checkpoint], key: Ed25519PrivateKey, trust: TrustStore
) -> cov.PaymentCoverage:
    (row,) = cov.coverage(
        s, checkpoints=cps, public_key=key.public_key(), payment_ids=[pid], statement_trust=trust
    )
    return row


def reconcile_all(w: World, bank: StatementIssuer, trust: TrustStore) -> int:
    """Import signed statements for everything the simulated bank settled, in 60 day periods."""
    settled = w.bank.ledger.settlements()
    if not settled:
        return 0
    start = min(x.settled_at for x in settled).date()
    end = max(x.settled_at for x in settled).date() + timedelta(days=3)
    n = 0
    while start <= end:
        stop = min(start + timedelta(days=59), end)
        st = bank.issue(
            ledger_lines(settled, start, stop), period_from=start, period_to=stop, issued_at=w.clock.now()
        )
        with w.tx() as ctx:
            recon.import_statement(ctx, w.actor("ap1"), st.manifest, st.signature, st.csv, trust=trust)
        n += 1
        start = stop + timedelta(days=1)
    return n


def run_removals(engine: Engine, policy: PolicyEngine, reset: Callable[[Engine], None]) -> dict[str, Any]:
    reset(engine)
    clock = FrozenClock(datetime(2026, 11, 2, 9, 0, tzinfo=UTC))
    maker = sessionmaker(bind=engine, expire_on_commit=False)
    w = World(maker, clock, policy)
    w.setup_people()
    w.setup_agent(
        scope=["*"],
        ceiling=5_000_000,
        daily=100_000_000,
        second_above=2_500_000,
        expires_in=timedelta(days=400),
    )
    histories = build_histories(w)
    bank = StatementIssuer(Ed25519PrivateKey.generate())  # ephemeral: this run's simulated bank
    trust = TrustStore([bank.public_key()], kid=key_id)
    clock.advance(timedelta(days=4))
    reconcile_all(w, bank, trust)
    key = Ed25519PrivateKey.generate()  # ephemeral: this run's checkpoint only
    with TemporaryDirectory() as tmp:
        store = CheckpointStore(Path(tmp))
        with w.tx() as ctx:
            checkpoint_now(ctx.session, key, store, clock.now())
        cps = store.all()

    start = time.perf_counter()
    with maker() as s:
        report = cov.report(
            s, checkpoints=cps, public_key=key.public_key(), now=clock.now(), statement_trust=trust
        )
    report_ms = round((time.perf_counter() - start) * 1000, 1)

    removals: list[Removal] = []
    false_passes = 0
    for h in histories:
        with maker() as s:
            base = _coverage(s, h.payment_id, cps, key, trust)
        h.baseline = {c.control_id: c.status.value for c in base.controls}
        h.present, h.applicable = base.present, base.applicable
        for c in base.controls:
            if c.status is not Status.PRESENT:
                continue
            for ev in c.evidence:
                if ev.kind == "audit.checkpoint":
                    with maker() as s:
                        after = _coverage(s, h.payment_id, [], key, trust)
                else:
                    s = maker()
                    try:
                        s.execute(text("ALTER TABLE audit_events DISABLE TRIGGER USER"))
                        s.execute(text("DELETE FROM audit_events WHERE id = :i"), {"i": ev.event_id})
                        after = _coverage(s, h.payment_id, cps, key, trust)
                    finally:
                        s.rollback()
                        s.close()
                res = after.result(c.control_id)
                detected = res.status is not Status.PRESENT
                false_passes += 0 if detected else 1
                removals.append(
                    Removal(
                        h.id,
                        c.control_id,
                        ev.kind,
                        ev.seq,
                        detected,
                        res.status.value,
                        after.result("CTL-5").status is not Status.PRESENT,
                    )
                )
    executed = [h for h in histories if h.baseline.get("CTL-3") == Status.PRESENT.value]
    return {
        "histories": [h.__dict__ for h in histories],
        "removals": [r.__dict__ for r in removals],
        "summary": {
            "histories": len(histories),
            "removals": len(removals),
            "detected": sum(r.detected for r in removals),
            "false_passes": false_passes,
            "chain_flagged": sum(r.chain_flagged for r in removals),
            "executed_histories": len(executed),
            "reconciled": sum(1 for h in executed if h.baseline["CTL-4"] == Status.PRESENT.value),
            "coverage_pct": report["totals"]["coverage_pct"],
            "present": report["totals"]["present"],
            "applicable": report["totals"]["applicable"],
            "per_control": report["totals"]["per_control"],
            "report_ms": report_ms,
        },
    }
