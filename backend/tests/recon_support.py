"""Signed bank statements for tests (ADR-019). The bank is SIMULATED; all data is fictional."""

from __future__ import annotations

from dataclasses import replace
from datetime import date, timedelta
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from paylineage.eval.world import World
from paylineage.mockbank.statement import SignedStatement, StatementIssuer, ledger_lines
from paylineage.ownership.trust import TrustStore
from paylineage.reconciliation import service as recon
from paylineage.reconciliation.format import StatementLine, key_id

BANK = StatementIssuer(Ed25519PrivateKey.generate())
TRUST = TrustStore([BANK.public_key()], kid=key_id)


def bank_lines(world: World, start: date, end: date) -> list[StatementLine]:
    """What the simulated bank itself settled in the period."""
    return ledger_lines(world.bank.ledger.settlements(), start, end)


def statement(
    world: World,
    *,
    days: tuple[int, int] = (0, 3),
    lines: list[StatementLine] | None = None,
    alter: dict[str, dict[str, Any]] | None = None,
    issuer: StatementIssuer = BANK,
    statement_id: str | None = None,
) -> SignedStatement:
    """A statement for `days` relative to today, from the bank's ledger unless `lines` is given.

    `alter` maps a bank reference to field overrides, standing in for a bank error.
    """
    today = world.clock.now().date()
    start, end = today + timedelta(days=days[0]), today + timedelta(days=days[1])
    items = lines if lines is not None else bank_lines(world, start, end)
    if alter:
        items = [replace(x, **alter.get(x.bank_reference, {})) for x in items]
    return issuer.issue(
        items, period_from=start, period_to=end, issued_at=world.clock.now(), statement_id=statement_id
    )


def load(
    world: World, st: SignedStatement, *, who: str = "ana1", trust: TrustStore = TRUST
) -> recon.ImportResult:
    with world.tx() as ctx:
        return recon.import_statement(ctx, world.actor(who), st.manifest, st.signature, st.csv, trust=trust)


def pay(world: World, shop: Any, n: int, amount: int = 1_250_000, *, execute: bool = True) -> str:
    """One fictional payment through proposal, passkey approval, permit and (optionally) execution."""
    po = f"PO-R{n:02d}"
    world.purchase_order(shop.supplier_id, po, amount)
    inv = shop.invoice(amount=amount, po=po, invoice_number=f"INV-R{n:02d}")
    pid: str = shop.propose(inv, f"r{n:02d}", amount=amount)
    world.approve(pid, "fin1")
    permit = world.issue_permit(pid).permit
    assert permit is not None
    if execute:
        assert world.execute(permit.id, f"req-r{n:02d}").executed
    return pid


def bank_ref(world: World, pid: str) -> str:
    from sqlalchemy import select

    from paylineage.db.models import Execution

    with world.tx() as ctx:
        return ctx.session.scalars(select(Execution.bank_reference).where(Execution.payment_id == pid)).one()
