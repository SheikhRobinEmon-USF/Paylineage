"""SIMULATED bank statement feed (ADR-019). Fictional data only.

Stands in for the account-holding bank's own record of what left the operating
account. Lines come from the bank's ledger (`Ledger.settled`), never from
PayLineage's payments or executions, and the manifest is signed with the bank's
own Ed25519 key. PayLineage holds only the public half, so it cannot produce a
statement it would accept.
"""

from __future__ import annotations

import base64
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from paylineage.audit.checkpoint import load_or_create_key
from paylineage.canonical import canonical_bytes, sha256_hex
from paylineage.domain.clock import to_ms
from paylineage.mockbank.app import Settlement
from paylineage.reconciliation.format import (
    ACCOUNT_REF,
    SCHEMA,
    SOURCE,
    StatementLine,
    key_id,
    render_csv,
)
from paylineage.settings import get_settings


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@dataclass(frozen=True)
class SignedStatement:
    manifest: dict[str, Any]
    signature: str
    csv: str

    @property
    def statement_id(self) -> str:
        return str(self.manifest["statement_id"])

    def as_dict(self) -> dict[str, Any]:
        return {"manifest": self.manifest, "signature": self.signature, "csv": self.csv}


def ledger_lines(
    settlements: Sequence[Settlement], period_from: date, period_to: date
) -> list[StatementLine]:
    """Statement lines for debits the bank settled in the period, from its own ledger only."""
    out = []
    for s in settlements:
        day = s.settled_at.astimezone(UTC).date()
        if period_from <= day <= period_to:
            out.append(
                StatementLine(
                    line_id=f"{s.bank_reference}-1",
                    value_date=day,
                    bank_reference=s.bank_reference,
                    end_to_end_reference=s.transfer.reference,
                    amount_minor=s.transfer.amount_minor,
                    currency=s.transfer.currency,
                    beneficiary_fingerprint=s.transfer.beneficiary_token,
                )
            )
    return out


class StatementIssuer:
    """The bank's statement signer. Holds the only private key the importer trusts."""

    def __init__(self, key: Ed25519PrivateKey) -> None:
        self._key = key
        self.key_id = key_id(key.public_key())

    def public_key(self) -> Ed25519PublicKey:
        return self._key.public_key()

    def sign_manifest(self, manifest: dict[str, Any]) -> str:
        return _b64url(self._key.sign(canonical_bytes(manifest)))

    def issue(
        self,
        lines: Iterable[StatementLine],
        *,
        period_from: date,
        period_to: date,
        issued_at: datetime | None = None,
        statement_id: str | None = None,
        csv_text: str | None = None,
    ) -> SignedStatement:
        """Sign a statement. `csv_text` overrides the rendering (evaluation of malformed files)."""
        items = list(lines)
        body = csv_text if csv_text is not None else render_csv(items)
        sha = sha256_hex(body.encode())
        manifest = {
            "schema": SCHEMA,
            "statement_id": statement_id or f"STMT-{period_from:%Y%m%d}-{period_to:%Y%m%d}-{sha[:8].upper()}",
            "account_ref": ACCOUNT_REF,
            "source": SOURCE,
            "period_from": period_from.isoformat(),
            "period_to": period_to.isoformat(),
            "issued_at_ms": to_ms(issued_at or datetime.now(UTC)),
            "line_count": len(items),
            "csv_sha256": sha,
            "key_id": self.key_id,
        }
        return SignedStatement(manifest, self.sign_manifest(manifest), body)


_current: dict[str, StatementIssuer] = {}


def get_statement_issuer() -> StatementIssuer:
    """The simulated bank's signer. Development and tests create its key on first use."""
    if "issuer" not in _current:
        from paylineage.ownership.attestor import write_public_key

        s = get_settings()
        key = load_or_create_key(s.bank_statement_key_path, allow_create=s.paylineage_env != "prod")
        if s.paylineage_env != "prod" and not s.bank_statement_public_key_path.exists():
            # Development bootstrap, the same thing `make keys` does.
            write_public_key(key.public_key(), s.bank_statement_public_key_path)
        _current["issuer"] = StatementIssuer(key)
    return _current["issuer"]
