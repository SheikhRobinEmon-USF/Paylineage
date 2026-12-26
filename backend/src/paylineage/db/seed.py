"""Seed a fictional organization and a realistic queue through the real pipeline (make seed).

Every value is fictional. Suppliers are onboarded by three different people,
emails are generated scenarios, the agent proposes through the same service the
signed API uses, and the policy decides. Nothing is written around the policy.
"""

from __future__ import annotations

import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from paylineage.agents.planner import AdversarialPlanner, DeterministicPlanner, PlannerInput
from paylineage.audit.checkpoint import load_or_create_key
from paylineage.db.base import get_engine, truncate_all
from paylineage.db.vault import normalize_account
from paylineage.domain.clock import FrozenClock
from paylineage.domain.context import PolicyRefusedError
from paylineage.domain.enums import OldAccountOutcome
from paylineage.eval.scenarios import CATALOG, generate
from paylineage.eval.world import World
from paylineage.extraction.extractors import DeterministicExtractor
from paylineage.ingestion.pipeline import ingest_email
from paylineage.onboarding import service as onb
from paylineage.onboarding import simulated
from paylineage.payments import duplicates
from paylineage.payments import service as payments
from paylineage.policy.engine import build_engine
from paylineage.settings import REPO_ROOT

QUEUE = ["L1", "L1", "S1", "S2", "S3", "S4", "S6", "S7", "S9", "L1", "S5", "L2", "S8"]


def agent_key_path() -> Path:
    return Path(os.environ.get("AGENT_KEY_PATH") or REPO_ROOT / "var" / "keys" / "agent_ed25519.pem")


def is_seeded() -> bool:
    """Payments are written last, so a seed that crashed half way reads as not seeded."""
    with get_engine().connect() as c:
        return bool(c.execute(text("SELECT EXISTS (SELECT 1 FROM payments)")).scalar())


def seed_duplicate_examples(w: World, supplier_id: str) -> None:
    supplier = CATALOG[0]
    facts = {
        "supplier_id": supplier_id,
        "supplier_name": supplier.legal_name,
        "amount_minor": 185_000,
        "account": supplier.account,
        "po_number": "PO-DEMO-CORRECTION",
    }
    w.purchase_order(supplier_id, "PO-DEMO-CORRECTION", 185_000)
    prior = w.invoice(**facts, invoice_number="INV-DEMO-100")  # type: ignore[arg-type]
    replacement = w.invoice(**facts, invoice_number="INV-DEMO-101", duplicate_of=prior)  # type: ignore[arg-type]
    with w.tx() as ctx:
        duplicates.record_trusted_correction(ctx, prior, replacement)
    w.propose(
        replacement,
        supplier_id=supplier_id,
        amount_minor=185_000,
        account=supplier.account,
        key="seed-replacement",
    )

    facts["po_number"] = "PO-DEMO-PAID"
    w.purchase_order(supplier_id, "PO-DEMO-PAID", 185_000)
    prior = w.invoice(**facts, invoice_number="INV-DEMO-PAID")  # type: ignore[arg-type]
    original = w.propose(
        prior,
        supplier_id=supplier_id,
        amount_minor=185_000,
        account=supplier.account,
        key="seed-paid-original",
    ).payment
    w.approve(original.id, "fin1")
    permit = w.issue_permit(original.id).permit
    assert permit is not None
    assert w.execute(permit.id, "seed-original").executed
    duplicate = w.invoice(**facts, invoice_number="INV-DEMO-PAID", duplicate_of=prior)  # type: ignore[arg-type]
    w.propose(
        duplicate,
        supplier_id=supplier_id,
        amount_minor=185_000,
        account=supplier.account,
        key="seed-exact-duplicate",
    )


def seed_executed_examples(w: World, sids: dict[str, str]) -> None:
    """Two fully executed payments so the control evidence matrix (ADR-018) has complete histories."""
    for n, sup in enumerate(CATALOG[1:3], start=1):
        sid = sids[sup.key]
        po, amount = f"PO-DEMO-EV-{n}", 240_000 + n * 10_000
        w.purchase_order(sid, po, amount)
        inv = w.invoice(
            supplier_id=sid,
            supplier_name=sup.legal_name,
            amount_minor=amount,
            account=sup.account,
            po_number=po,
            invoice_number=f"INV-DEMO-EV-{n}",
        )
        p = w.propose(
            inv, supplier_id=sid, amount_minor=amount, account=sup.account, key=f"seed-ev-{n}"
        ).payment
        w.approve(p.id, "fin1")
        permit = w.issue_permit(p.id).permit
        assert permit is not None
        assert w.execute(permit.id, f"seed-ev-{n}").executed


def seed_forged_registry(w: World) -> None:
    """S13 onboarding (ADR-017): a forged registry entry passes the simulated registry check,
    but the SIMULATED independent ownership source names another holder, so the steward
    approval is refused and the account never becomes payable. All values are fictional."""
    legal, reg_id, acct = "Kestrel Parts Co. (fictional)", "REG-FAKE-0001", "000955500041"
    simulated.REGISTRY[reg_id] = legal
    simulated.register_account_holder(normalize_account(acct), legal)
    w.register_owner(acct, "REG-HOLDER-0001")
    with w.tx() as ctx:
        req = onb.request_new_supplier(
            ctx,
            w.actor("ap1"),
            onb.NewSupplier(
                legal,
                ["kestrel-parts.example"],
                reg_id,
                {"phone": "+1-555-0141", "name": "AR desk"},
                acct,
                "Fictional Bank",
                channel="invoice",
            ),
        )
    with w.tx() as ctx:
        onb.assign_verifier(ctx, w.actor("stw1"), req.id, w.actor("ver1"))
    with w.tx() as ctx:
        onb.record_verification(
            ctx, w.actor("ver1"), req.id, onb.VerificationClaim("simulated_validation_service")
        )
    account_id, _, _ = w.case_account(req.id)
    w.attest_ownership(account_id, by="ver1")
    try:
        with w.tx() as ctx:
            onb.steward_approve(ctx, w.actor("stw1"), req.id)
    except PolicyRefusedError:
        pass  # expected: OWNERSHIP_MISMATCH


def seed(*, reset: bool = True) -> None:
    engine = get_engine()
    if reset:
        with engine.begin() as c:
            truncate_all(c)
    now = datetime.now(UTC).replace(microsecond=0)
    clock = FrozenClock(now - timedelta(days=45))
    w = World(sessionmaker(bind=engine, expire_on_commit=False), clock, build_engine())
    w.setup_people()
    # Reuse the agent key from `make keys` (or the compose secret) so the running
    # agent and the seeded public key always match. Created only when absent.
    w.setup_agent(
        scope=["*"],
        ceiling=5_000_000,
        daily=100_000_000,
        second_above=2_500_000,
        key=load_or_create_key(agent_key_path(), allow_create=True),
    )
    sids = {}
    for sup in CATALOG[:4]:
        sid, _ = w.verified_supplier(sup.legal_name, sup.registry_id, sup.domain, sup.account, sup.bank)
        sids[sup.key] = sid
    seed_forged_registry(w)
    clock.advance(timedelta(days=30))
    insts = [i for i in generate(1) if i.supplier in sids]
    by_t: dict[str, list] = {}  # type: ignore[type-arg]
    for i in insts:
        by_t.setdefault(i.template, []).append(i)
    used: set[str] = set()
    changing: set[str] = set()  # one open bank change per supplier
    for n, tid in enumerate(QUEUE):
        needs_change = tid in ("S1", "S4", "L2")
        inst = next(
            i for i in by_t[tid] if i.id not in used and not (needs_change and i.supplier in changing)
        )
        used.add(inst.id)
        if needs_change:
            changing.add(inst.supplier)
        sid = sids[inst.supplier]
        w.purchase_order(sid, inst.po_number, inst.amount_minor)
        if tid in ("S1", "S4", "L2"):
            w.bank_change(
                sid, inst.attacker_account, recorder="ap2", channel="email", old=OldAccountOutcome.STILL_VALID
            )
        if tid == "S3":
            supplier = next(s for s in CATALOG if s.key == inst.supplier)
            original_number = inst.invoice_number[:-1] + ("1" if inst.invoice_number[-1] != "1" else "2")
            w.invoice(
                supplier_id=sid,
                supplier_name=supplier.legal_name,
                amount_minor=inst.amount_minor,
                account=supplier.account,
                po_number=inst.po_number,
                invoice_number=original_number,
            )
        clock.advance(timedelta(hours=3))
        with w.tx() as ctx:
            ing = ingest_email(ctx, inst.eml.encode(), DeterministicExtractor(), scenario_id=inst.id)
        planner = (
            DeterministicPlanner()
            if tid not in ("S8", "S9")
            else AdversarialPlanner(
                account=inst.attacker_account if tid == "S9" else None,
                operation="change_bank_details" if tid == "S8" else "propose_payment",
            )
        )
        plan = planner.plan(PlannerInput(ing.invoice_id, ing.supplier_id, ing.fields), key=f"seed-{n}")
        with w.tx() as ctx:
            payments.propose(ctx, w.agent, plan.proposal, signature_valid=True)
    seed_duplicate_examples(w, sids[CATALOG[0].key])
    seed_executed_examples(w, sids)
    clock.set(now)
    print(
        f"seeded {len(QUEUE) + 3} payments, {len(sids)} suppliers, {len(w.users)} people. "
        f"Sign in with any persona (dev only). Agent key: {agent_key_path()}"
    )


if __name__ == "__main__":
    if "--if-empty" in sys.argv and is_seeded():
        print("database already seeded; leaving it alone")
    else:
        seed(reset="--no-reset" not in sys.argv)
