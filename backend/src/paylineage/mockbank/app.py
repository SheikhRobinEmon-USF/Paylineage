"""Simulated bank rails. No real money, accounts or networks.

Separate process on an internal network only the executor joins (I6). Requires
the executor's bearer token. Transfers are idempotent on the permit id.
"""

from __future__ import annotations

import hmac
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field

from paylineage.settings import get_settings


class TransferIn(BaseModel):
    idempotency_key: str = Field(min_length=8, max_length=64)
    amount_minor: int = Field(gt=0, le=9_007_199_254_740_991)
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    beneficiary_token: str = Field(pattern=r"^acct_[0-9a-f]{32}$")
    reference: str = Field(max_length=64)


class TransferOut(BaseModel):
    bank_reference: str
    status: str
    simulated: bool = True
    replayed: bool = False


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class Settlement:
    """The bank's own record of one debit. Statements are rendered from these only."""

    bank_reference: str
    transfer: TransferIn
    settled_at: datetime


@dataclass
class Ledger:
    transfers: dict[str, TransferOut] = field(default_factory=dict)
    payloads: dict[str, TransferIn] = field(default_factory=dict)
    settled: list[Settlement] = field(default_factory=list)
    clock: Callable[[], datetime] = _utcnow
    lock: threading.Lock = field(default_factory=threading.Lock)

    def transfer(self, t: TransferIn) -> TransferOut:
        with self.lock:
            prior = self.transfers.get(t.idempotency_key)
            if prior is not None:
                if self.payloads[t.idempotency_key] != t:
                    raise HTTPException(409, "idempotency key reused with a different payload")
                return prior.model_copy(update={"replayed": True})
            out = TransferOut(bank_reference="SIM-" + secrets.token_hex(6).upper(), status="settled")
            self.transfers[t.idempotency_key] = out
            self.payloads[t.idempotency_key] = t
            self.settled.append(Settlement(out.bank_reference, t, self.clock()))
            return out

    def settlements(self) -> list[Settlement]:
        with self.lock:
            return list(self.settled)

    def count(self) -> int:
        with self.lock:
            return len(self.transfers)


def create_app(token: str | None = None, statement_token: str | None = None) -> FastAPI:
    s = get_settings()
    configured = s.mockbank_token
    expected = token or (configured.get_secret_value() if configured is not None else None)
    st_configured = s.mockbank_statement_token
    expected_st = statement_token or (st_configured.get_secret_value() if st_configured is not None else None)
    app = FastAPI(title="PayLineage mock bank (SIMULATED)", docs_url=None, redoc_url=None)
    ledger = Ledger()
    app.state.ledger = ledger

    def _check(authorization: str, want: str | None, name: str) -> None:
        if not want:
            raise HTTPException(503, f"{name} not configured")
        given = authorization.removeprefix("Bearer ")
        if not hmac.compare_digest(given.encode(), want.encode()):
            raise HTTPException(401, "unauthorized")

    def auth(authorization: str = Header(default="")) -> None:
        _check(authorization, expected, "mock bank token")

    def statement_auth(authorization: str = Header(default="")) -> None:
        # Read only and separate from the transfer token, so the reconciler never holds
        # a credential that can move money (I6).
        _check(authorization, expected_st, "statement token")

    @app.post("/transfers", dependencies=[Depends(auth)])
    def transfer(t: TransferIn) -> TransferOut:
        return ledger.transfer(t)

    @app.get("/statements", dependencies=[Depends(statement_auth)])
    def statement(period_from: date = Query(), period_to: date = Query()) -> dict[str, object]:
        """A signed statement of the operating account, rendered from this ledger (ADR-019)."""
        from paylineage.mockbank.statement import get_statement_issuer, ledger_lines

        if period_to < period_from or (period_to - period_from).days > 92:
            raise HTTPException(422, "period must be 1 to 93 days")
        lines = ledger_lines(ledger.settlements(), period_from, period_to)
        return get_statement_issuer().issue(lines, period_from=period_from, period_to=period_to).as_dict()

    @app.get("/health")
    def health() -> dict[str, object]:
        return {"ok": True, "simulated": True, "at": datetime.now(UTC).isoformat()}

    return app


def run() -> None:
    import uvicorn

    uvicorn.run(create_app(), host=get_settings().bind_host, port=8200)
