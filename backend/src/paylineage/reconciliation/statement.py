"""Verify and parse a bank statement before anything is recorded (ADR-019).

Fail closed: a bad signature, an untrusted key, a digest mismatch, an unknown
manifest field, a malformed line or a line outside the period rejects the whole
statement. Nothing from a rejected statement is stored or used.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from datetime import date
from typing import Any

from paylineage.canonical import CanonicalError, canonical_bytes, sha256_hex
from paylineage.domain.context import DomainError
from paylineage.ownership.trust import TrustStore
from paylineage.reconciliation.format import (
    ACCOUNT_REF,
    HEADER,
    MANIFEST_FIELDS,
    SCHEMA,
    SOURCE,
    StatementLine,
)

MAX_CSV_BYTES = 2_000_000
MAX_LINES = 10_000
MAX_PERIOD_DAYS = 92

_LINE_ID = re.compile(r"^[A-Z0-9][A-Z0-9-]{3,63}$")
_BANK_REF = re.compile(r"^[A-Z0-9][A-Z0-9-]{3,39}$")
_E2E_REF = re.compile(r"^[A-Za-z0-9-]{0,35}$")
_AMOUNT = re.compile(r"^[1-9][0-9]{0,15}$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")
_FINGERPRINT = re.compile(r"^acct_[0-9a-f]{32}$")
_STATEMENT_ID = re.compile(r"^[A-Z0-9][A-Z0-9-]{3,63}$")


class StatementRejected(DomainError):
    status = 422


@dataclass(frozen=True)
class ParsedStatement:
    statement_id: str
    digest: str
    period_from: date
    period_to: date
    issued_at_ms: int
    key_id: str
    lines: tuple[StatementLine, ...]


def _date(value: Any, what: str) -> date:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise StatementRejected("STATEMENT_MALFORMED", f"{what} is not a YYYY-MM-DD date")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise StatementRejected("STATEMENT_MALFORMED", f"{what} is not a valid date") from exc


def statement_digest(manifest: dict[str, Any]) -> str:
    return sha256_hex(canonical_bytes(manifest))


def parse_and_verify(manifest: Any, signature: Any, csv_text: Any, trust: TrustStore) -> ParsedStatement:
    if not isinstance(manifest, dict) or not isinstance(csv_text, str):
        raise StatementRejected("STATEMENT_MALFORMED", "statement needs a manifest object and CSV text")
    raw = csv_text.encode()
    if len(raw) > MAX_CSV_BYTES:
        raise StatementRejected("STATEMENT_TOO_LARGE", f"CSV is over {MAX_CSV_BYTES} bytes")
    if not trust.verify(manifest, signature, manifest.get("key_id")):
        raise StatementRejected(
            "STATEMENT_SIGNATURE_INVALID", "the manifest is not signed by the configured bank key"
        )
    if set(manifest) != MANIFEST_FIELDS:
        raise StatementRejected("STATEMENT_MALFORMED", "manifest fields are not the documented set")
    if (manifest["schema"], manifest["source"], manifest["account_ref"]) != (SCHEMA, SOURCE, ACCOUNT_REF):
        raise StatementRejected("STATEMENT_MALFORMED", "unknown schema, source or account")
    if sha256_hex(raw) != manifest["csv_sha256"]:
        raise StatementRejected("STATEMENT_DIGEST_MISMATCH", "CSV bytes do not match the signed digest")
    sid = manifest["statement_id"]
    if not isinstance(sid, str) or not _STATEMENT_ID.fullmatch(sid):
        raise StatementRejected("STATEMENT_MALFORMED", "statement_id is malformed")
    start, end = _date(manifest["period_from"], "period_from"), _date(manifest["period_to"], "period_to")
    if end < start or (end - start).days >= MAX_PERIOD_DAYS:
        raise StatementRejected("STATEMENT_MALFORMED", f"period must be 1 to {MAX_PERIOD_DAYS} days")
    issued, count = manifest["issued_at_ms"], manifest["line_count"]
    if type(issued) is not int or type(count) is not int or count < 0 or count > MAX_LINES:
        raise StatementRejected("STATEMENT_MALFORMED", "issued_at_ms or line_count is malformed")

    rows = list(csv.reader(io.StringIO(csv_text, newline="")))
    if not rows or tuple(rows[0]) != HEADER:
        raise StatementRejected("STATEMENT_MALFORMED", "CSV header is not the documented header")
    lines: list[StatementLine] = []
    seen: set[str] = set()
    for n, row in enumerate(rows[1:], start=2):
        lines.append(_line(row, n, start, end, seen))
    if len(lines) != count:
        raise StatementRejected("STATEMENT_MALFORMED", f"manifest says {count} lines, CSV has {len(lines)}")
    try:
        digest = statement_digest(manifest)
    except CanonicalError as exc:
        raise StatementRejected("STATEMENT_MALFORMED", "manifest is not canonical JSON") from exc
    return ParsedStatement(sid, digest, start, end, issued, str(manifest["key_id"]), tuple(lines))


def _line(row: list[str], n: int, start: date, end: date, seen: set[str]) -> StatementLine:
    if len(row) != len(HEADER):
        raise StatementRejected("STATEMENT_MALFORMED", f"line {n} has {len(row)} fields")
    line_id, value_date, bank_ref, e2e, amount, currency, fingerprint = row
    checks = (
        (_LINE_ID, line_id, "line_id"),
        (_BANK_REF, bank_ref, "bank_reference"),
        (_E2E_REF, e2e, "end_to_end_reference"),
        (_AMOUNT, amount, "amount_minor"),
        (_CURRENCY, currency, "currency"),
        (_FINGERPRINT, fingerprint, "beneficiary_fingerprint"),
    )
    for pattern, value, name in checks:
        if not pattern.fullmatch(value):
            raise StatementRejected("STATEMENT_MALFORMED", f"line {n}: {name} is malformed")
    day = _date(value_date, f"line {n} value_date")
    if not start <= day <= end:
        raise StatementRejected("STATEMENT_MALFORMED", f"line {n}: value_date is outside the period")
    if line_id in seen:
        raise StatementRejected("STATEMENT_MALFORMED", f"line {n}: line_id repeats in this statement")
    seen.add(line_id)
    return StatementLine(line_id, day, bank_ref, e2e, int(amount), currency, fingerprint)
