"""Regression: the end-to-end payment reference must be unique per payment (found by Track R, ADR-019).

The executor sent `PL-` plus the first 8 hex digits of the payment ID. Those digits
are the UUIDv7 timestamp, so payments created within about a minute shared one
reference, and the reconciler attributed a bank line to the wrong payment.
"""

from __future__ import annotations

from paylineage.domain.ids import new_id
from paylineage.reconciliation.format import payment_reference


def test_I5_payment_reference_is_unique_for_ids_created_together() -> None:
    ids = [new_id() for _ in range(500)]
    refs = {payment_reference(i) for i in ids}
    assert len(refs) == len(ids)
    assert all(len(r) == 35 for r in refs)  # the ISO 20022 end-to-end ID limit
