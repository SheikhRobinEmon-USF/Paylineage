"""Export fixtures for the static demo (apps/demo) from the real system.

Seeds an evaluation database through the real pipeline, then exports for every
payment: the UI detail view and the exact evaluate-stage policy input the
backend used. The browser re-runs that input with the same policy.wasm and
recomputes every digest, so the demo shows parity rather than claiming it.

  uv run python -m paylineage.eval.export_demo [--db URL]
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from paylineage.api import views
from paylineage.audit.checkpoint import CheckpointStore, checkpoint_now
from paylineage.db.models import Payment, Supplier, User
from paylineage.domain.clock import FrozenClock
from paylineage.domain.context import Actor, Ctx
from paylineage.eval.run import eval_engine, migrate
from paylineage.evidence import coverage
from paylineage.payments.service import review_duplicate
from paylineage.policy.engine import build_engine, read_expected_sha
from paylineage.policy.input_builder import build_payment_input
from paylineage.reconciliation import service as reconciliation
from paylineage.settings import REPO_ROOT, get_settings

OUT = REPO_ROOT / "apps" / "demo" / "src" / "fixtures" / "demo.json"


def replacement_replay(ctx: Ctx, payment: Payment, version: str) -> dict[str, Any]:
    """Record the recheck on a savepoint, keeping the demo case initially held."""
    savepoint = ctx.session.begin_nested()
    try:
        for handle, role in (("ana1", "analyst"), ("stw1", "steward")):
            user = ctx.session.scalar(select(User).where(User.email == f"{handle}@example.test"))
            assert user is not None
            review_duplicate(
                ctx, payment.id, Actor(user.id, "user", frozenset({role})), version, "documented_replacement"
            )
        assert payment.state == "awaiting_approval"
        pin, _ = build_payment_input(ctx.session, payment, stage="evaluate", now=ctx.now())
        snapshot = payment.last_decision or {}
        return {"input": pin, "decision": snapshot["decision"], "reasons": snapshot["reasons"]}
    finally:
        savepoint.rollback()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--db",
        default=os.environ.get(
            "EVAL_DATABASE_URL",
            "postgresql+psycopg://paylineage:paylineage_dev@localhost:5432/paylineage_test",
        ),
    )
    args = ap.parse_args()
    engine = eval_engine(args.db)
    migrate(engine)
    os.environ["DATABASE_URL"] = args.db
    from paylineage.db import base

    get_settings.cache_clear()
    base.get_engine.cache_clear()
    base.get_sessionmaker.cache_clear()
    from paylineage.db.seed import seed

    seed(reset=True)
    out: dict[str, Any] = {
        "generated_by": "paylineage.eval.export_demo",
        "policy_sha256": read_expected_sha(get_settings()),
    }
    policy = build_engine()
    with Session(engine) as s:
        payments = s.execute(select(Payment).order_by(Payment.created_at)).scalars().all()
        out["payments"] = []
        for p in payments:
            if p.state == "executed":
                continue
            detail = views.payment_detail(s, p)
            op = str((p.last_decision or {}).get("requested_operation", "propose_payment"))
            pin, _ = build_payment_input(s, p, stage="evaluate", now=p.updated_at, operation=op)
            entry = {"detail": detail, "input": pin}
            evidence = detail["duplicate_evidence"]
            if evidence and evidence["documented_replacement"]:
                ctx = Ctx(s, FrozenClock(p.updated_at), policy)
                entry["replacement_replay"] = replacement_replay(ctx, p, evidence["evidence_version"])
            out["payments"].append(entry)
        out["suppliers"] = [
            views.supplier_detail(s, x)
            for x in s.execute(select(Supplier).order_by(Supplier.legal_name)).scalars()
        ]
        out["agents"] = views.agents_view(s)
        # Control evidence coverage (ADR-018), recorded at export time. The checkpoint is signed
        # with an ephemeral export key; the demo labels the report as recorded, not live.
        export_key = Ed25519PrivateKey.generate()
        with TemporaryDirectory() as tmp:
            store = CheckpointStore(Path(tmp))
            checkpoint_now(s, export_key, store, datetime.now(UTC))
            out["control_evidence"] = coverage.report(
                s, checkpoints=store.all(), public_key=export_key.public_key(), now=datetime.now(UTC)
            )
        out["reconciliation"] = reconciliation.report(s, now=datetime.now(UTC))
        out["personas"] = [
            {"handle": u.email.split("@")[0], "name": u.display_name, "roles": u.roles, "id": u.id}
            for u in s.execute(select(User).order_by(User.email)).scalars()
        ]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1, default=str) + "\n")
    print(f"wrote {OUT.relative_to(REPO_ROOT)} with {len(out['payments'])} payments")


if __name__ == "__main__":
    main()
