"""The bank statement format (ADR-019), shared by the SIMULATED bank and the importer.

A statement is a CSV file plus a signed manifest. The manifest is RFC 8785
canonical JSON signed with the bank's Ed25519 key. It binds the statement ID,
the account, the period, the line count and the SHA-256 of the exact CSV bytes.
"""

from __future__ import annotations

import csv
import io
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from paylineage.canonical import sha256_hex

SCHEMA = "paylineage.bank_statement.v1"
SOURCE = "simulated_bank_statement"
ACCOUNT_REF = "SIM-OPERATING-001"
HEADER = (
    "line_id",
    "value_date",
    "bank_reference",
    "end_to_end_reference",
    "amount_minor",
    "currency",
    "beneficiary_fingerprint",
)
MANIFEST_FIELDS = frozenset(
    {
        "schema",
        "statement_id",
        "account_ref",
        "source",
        "period_from",
        "period_to",
        "issued_at_ms",
        "line_count",
        "csv_sha256",
        "key_id",
    }
)


@dataclass(frozen=True)
class StatementLine:
    """One debit from the operating account, as the bank recorded it."""

    line_id: str
    value_date: date
    bank_reference: str
    end_to_end_reference: str
    amount_minor: int
    currency: str
    beneficiary_fingerprint: str

    def row(self) -> list[str]:
        return [
            self.line_id,
            self.value_date.isoformat(),
            self.bank_reference,
            self.end_to_end_reference,
            str(self.amount_minor),
            self.currency,
            self.beneficiary_fingerprint,
        ]


def render_csv(lines: Iterable[StatementLine]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(HEADER)
    for line in sorted(lines, key=lambda x: (x.value_date, x.line_id)):
        w.writerow(line.row())
    return buf.getvalue()


def key_id(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "bank-" + sha256_hex(raw)[:16]


def payment_reference(payment_id: str) -> str:
    """The end-to-end reference the executor sends with a transfer: 35 characters, the ISO 20022 limit.

    It carries the whole payment ID. A UUIDv7 prefix is a timestamp, so a shortened
    reference would be shared by payments created within the same minute.
    """
    return "PL-" + payment_id.replace("-", "")
