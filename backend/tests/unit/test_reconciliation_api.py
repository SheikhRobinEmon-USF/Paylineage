"""Reconciliation over HTTP and the simulated bank's statement download (ADR-019; I6, I7, I9)."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from paylineage.eval.world import World
from paylineage.mockbank import statement as bank_statement
from paylineage.mockbank.app import create_app as bank_app
from paylineage.reconciliation.trust import set_statement_trust

from .. import recon_support as rs
from ..api_support import client_for
from ..conftest import TEST_DB
from ..payment_support import make_shop


def _login(c: TestClient, handle: str) -> None:
    assert c.post("/v1/auth/dev-login", json={"handle": handle}).status_code == 200


@pytest.fixture
def trusted() -> Iterator[None]:
    set_statement_trust(rs.TRUST)
    yield
    set_statement_trust(None)


def test_I9_statement_import_report_and_resolution_over_http(world: World, trusted: None) -> None:
    shop = make_shop(world)
    ref = rs.bank_ref(world, rs.pay(world, shop, 1))
    rs.pay(world, shop, 2, 900_000)
    st = rs.statement(world, alter={ref: {"amount_minor": 850_000}})
    c = client_for(world, TEST_DB)
    _login(c, "fin1")
    assert c.post("/v1/reconciliation/statements", json=st.as_dict()).status_code == 403
    _login(c, "ap1")
    # A client cannot add fields, and a trust level is never read from the request.
    assert c.post("/v1/reconciliation/statements", json={**st.as_dict(), "verified": True}).status_code == 422
    forged = {**st.as_dict(), "csv": st.csv.replace("850000", "450000")}
    r = c.post("/v1/reconciliation/statements", json=forged)
    assert r.status_code == 422 and r.json()["detail"]["code"] == "STATEMENT_DIGEST_MISMATCH"
    r = c.post("/v1/reconciliation/statements", json=st.as_dict())
    assert r.status_code == 200 and r.json()["new_lines"] == 2
    assert c.post("/v1/reconciliation/statements", json=st.as_dict()).json()["replayed"] is True

    rep = c.get("/v1/reconciliation").json()
    assert rep["schema"] == "paylineage.reconciliation.v1"
    assert "SIMULATED" in rep["disclaimer"]
    assert sorted(p["outcome"] for p in rep["payments"]) == ["matched", "mismatch"]
    assert rep["totals"]["unmatched_settlement_minor"] == {"USD": 850_000}
    (exc,) = rep["exceptions"]

    world.clock.advance(timedelta(minutes=30))  # type: ignore[attr-defined]
    body = {"disposition": "bank_error_confirmed", "note": "bank fee applied in error"}
    assert c.post(f"/v1/reconciliation/exceptions/{exc['record_id']}/resolve", json=body).status_code == 403
    _login(c, "ana1")
    bad = {"disposition": "accept_as_matched", "note": "no"}
    assert c.post(f"/v1/reconciliation/exceptions/{exc['record_id']}/resolve", json=bad).status_code == 422
    r = c.post(f"/v1/reconciliation/exceptions/{exc['record_id']}/resolve", json=body)
    assert r.status_code == 200
    rep = c.get("/v1/reconciliation").json()
    assert rep["totals"]["median_resolution_minutes"] == 30.0
    assert sorted(p["outcome"] for p in rep["payments"]) == ["matched", "mismatch"]


def test_I6_statement_download_needs_its_own_read_only_token(world: World) -> None:
    """The transfer token cannot read statements and the statement token cannot move money."""
    bank_statement._current["issuer"] = rs.BANK
    try:
        app = bank_app(token="transfer-token-123", statement_token="statement-token-456")
        c = TestClient(app)
        transfer = {
            "idempotency_key": "permit-000001",
            "amount_minor": 1000,
            "currency": "USD",
            "beneficiary_token": "acct_" + "c" * 32,
            "reference": "PL-test0001",
        }
        st = {"Authorization": "Bearer statement-token-456"}
        tr = {"Authorization": "Bearer transfer-token-123"}
        assert c.post("/transfers", json=transfer, headers=st).status_code == 401
        assert c.post("/transfers", json=transfer, headers=tr).status_code == 200
        today = app.state.ledger.settlements()[0].settled_at.date().isoformat()
        q = f"/statements?period_from={today}&period_to={today}"
        assert c.get(q, headers=tr).status_code == 401
        body = c.get(q, headers=st).json()
        from paylineage.reconciliation.statement import parse_and_verify

        parsed = parse_and_verify(body["manifest"], body["signature"], body["csv"], rs.TRUST)
        assert [x.end_to_end_reference for x in parsed.lines] == ["PL-test0001"]
        assert c.get(f"/statements?period_from={today}&period_to=2000-01-01", headers=st).status_code == 422
    finally:
        bank_statement._current.pop("issuer", None)
