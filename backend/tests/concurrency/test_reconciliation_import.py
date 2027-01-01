"""Concurrent imports of one statement record its evidence once (ADR-019)."""

from __future__ import annotations

import threading

from sqlalchemy import func, select

from paylineage.db.models import AuditEvent, ReconciliationRecord
from paylineage.eval.world import World

from .. import recon_support as rs
from ..payment_support import make_shop


def test_parallel_imports_of_the_same_statement_record_evidence_once(world: World) -> None:
    shop = make_shop(world)
    for n in range(3):
        rs.pay(world, shop, n + 1, 400_000 + n)
    st = rs.statement(world)
    barrier = threading.Barrier(6)
    results: list[object] = []

    def go() -> None:
        barrier.wait()
        try:
            results.append(rs.load(world, st))
        except Exception as exc:
            results.append(exc)

    threads = [threading.Thread(target=go) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert all(not isinstance(r, Exception) for r in results), results
    assert sum(1 for r in results if not r.replayed) == 1  # type: ignore[attr-defined]
    with world.tx() as ctx:
        s = ctx.session
        assert s.scalar(select(func.count()).select_from(ReconciliationRecord)) == 3
        assert (
            s.scalar(
                select(func.count()).select_from(AuditEvent).where(AuditEvent.kind == "payment.reconciled")
            )
            == 3
        )
