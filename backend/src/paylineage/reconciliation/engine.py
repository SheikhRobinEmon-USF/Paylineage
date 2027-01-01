"""Match authorized executions against independent statement lines (ADR-019). Pure.

Expected settlements come from the system of record (executions). Observed
settlements come only from verified bank statements. A line is assigned to an
execution by bank reference, or by end-to-end reference when the bank reference
is unknown. Every field must then agree exactly: amounts in integer minor units,
no tolerance. Nothing here decides authorization.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence, Set
from dataclasses import dataclass, field
from datetime import date, timedelta
from enum import StrEnum
from typing import Any

from paylineage.reconciliation.format import StatementLine

# Days after execution by which a settlement must appear before it counts as missing.
SETTLEMENT_DAYS = 2


class Outcome(StrEnum):
    MATCHED = "matched"
    MISMATCH = "mismatch"
    DUPLICATE = "duplicate"
    MISSING = "missing"
    PENDING = "pending"
    UNRECOGNIZED = "unrecognized"


EXCEPTIONS = frozenset({Outcome.MISMATCH, Outcome.DUPLICATE, Outcome.MISSING, Outcome.UNRECOGNIZED})


@dataclass(frozen=True)
class Expected:
    """One executed payment, from PayLineage's own records."""

    payment_id: str
    bank_reference: str
    end_to_end_reference: str
    amount_minor: int
    currency: str
    beneficiary_fingerprint: str
    executed_on: date


@dataclass
class PaymentResult:
    payment_id: str
    outcome: Outcome
    line_ids: list[str] = field(default_factory=list)
    differences: list[str] = field(default_factory=list)
    settled_minor: int = 0


@dataclass
class LineResult:
    line_id: str
    outcome: Outcome
    payment_id: str | None = None
    differences: list[str] = field(default_factory=list)
    note: str = ""


@dataclass
class Reconciliation:
    payments: dict[str, PaymentResult]
    lines: dict[str, LineResult]

    def summary(self, observed: Mapping[str, StatementLine]) -> dict[str, Any]:
        by_outcome = {o.value: 0 for o in Outcome if o is not Outcome.UNRECOGNIZED}
        for p in self.payments.values():
            by_outcome[p.outcome.value] += 1
        unmatched: dict[str, int] = defaultdict(int)
        for lr in self.lines.values():
            if lr.outcome is not Outcome.MATCHED:
                line = observed[lr.line_id]
                unmatched[line.currency] += line.amount_minor
        executed = len(self.payments)
        matched = by_outcome[Outcome.MATCHED.value]
        return {
            "executed": executed,
            **by_outcome,
            "unrecognized_lines": sum(1 for x in self.lines.values() if x.outcome is Outcome.UNRECOGNIZED),
            "coverage_pct": round(100 * matched / executed, 1) if executed else 0.0,
            "unmatched_settlement_minor": dict(sorted(unmatched.items())),
        }


def settlement_window(executed_on: date) -> list[date]:
    return [executed_on + timedelta(days=d) for d in range(SETTLEMENT_DAYS + 1)]


def _differences(e: Expected, line: StatementLine) -> list[str]:
    diffs = []
    if line.bank_reference != e.bank_reference:
        diffs.append("bank_reference")
    if line.end_to_end_reference != e.end_to_end_reference:
        diffs.append("end_to_end_reference")
    if line.amount_minor != e.amount_minor:
        diffs.append("amount_minor")
    if line.currency != e.currency:
        diffs.append("currency")
    if line.beneficiary_fingerprint != e.beneficiary_fingerprint:
        diffs.append("beneficiary_fingerprint")
    if line.value_date < e.executed_on:
        diffs.append("value_date before execution")
    return diffs


def reconcile(
    expected: Sequence[Expected],
    lines: Iterable[StatementLine],
    covered_days: Set[date],
    unexecuted_references: Mapping[str, str] | None = None,
) -> Reconciliation:
    """`unexecuted_references` maps end-to-end references of payments never executed to their IDs."""
    by_bank = {e.bank_reference: e for e in expected}
    by_e2e = {e.end_to_end_reference: e for e in expected}
    others = unexecuted_references or {}
    assigned: dict[str, list[StatementLine]] = defaultdict(list)
    line_results: dict[str, LineResult] = {}
    for line in sorted(lines, key=lambda x: (x.value_date, x.line_id)):
        e = by_bank.get(line.bank_reference)
        if e is None and line.end_to_end_reference:
            e = by_e2e.get(line.end_to_end_reference)
        if e is None:
            pid = others.get(line.end_to_end_reference) if line.end_to_end_reference else None
            note = (
                "references a payment that was never executed"
                if pid
                else "no authorized execution matches this line"
            )
            line_results[line.line_id] = LineResult(line.line_id, Outcome.UNRECOGNIZED, pid, note=note)
            continue
        assigned[e.payment_id].append(line)

    payments: dict[str, PaymentResult] = {}
    for e in expected:
        got = assigned.get(e.payment_id, [])
        r = PaymentResult(e.payment_id, Outcome.PENDING)
        if not got:
            window = settlement_window(e.executed_on)
            r.outcome = Outcome.MISSING if all(d in covered_days for d in window) else Outcome.PENDING
            payments[e.payment_id] = r
            continue
        r.line_ids = [x.line_id for x in got]
        r.settled_minor = sum(x.amount_minor for x in got)
        # The first clean line is the settlement; every other line for the payment is extra.
        diffs = [_differences(e, x) for x in got]
        primary = next((i for i, d in enumerate(diffs) if not d), 0)
        for i, (line, d) in enumerate(zip(got, diffs, strict=True)):
            clean = Outcome.MATCHED if not d else Outcome.MISMATCH
            outcome = clean if i == primary else Outcome.DUPLICATE
            line_results[line.line_id] = LineResult(line.line_id, outcome, e.payment_id, d)
        r.differences = sorted({x for d in diffs for x in d})
        if len(got) > 1:
            r.outcome = Outcome.DUPLICATE
        else:
            r.outcome = Outcome.MATCHED if not diffs[0] else Outcome.MISMATCH
        payments[e.payment_id] = r
    return Reconciliation(payments, line_results)
