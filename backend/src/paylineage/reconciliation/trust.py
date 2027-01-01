"""The importer's trust anchor for bank statements (ADR-019).

Only the public key in `BANK_STATEMENT_PUBLIC_KEY_PATH` is trusted. A key named
in a statement, offered by a client or stored with the statement is never used.
"""

from __future__ import annotations

from paylineage.ownership.trust import TrustStore, load_public_keys
from paylineage.reconciliation.format import key_id
from paylineage.settings import get_settings


def load_statement_trust() -> TrustStore:
    return TrustStore(load_public_keys(get_settings().bank_statement_public_key_path), kid=key_id)


_current: dict[str, TrustStore] = {}


def get_statement_trust() -> TrustStore:
    if "store" not in _current:
        s = get_settings()
        if s.paylineage_env != "prod" and not s.bank_statement_public_key_path.exists():
            from paylineage.mockbank.statement import get_statement_issuer

            get_statement_issuer()  # development bootstrap writes the public key file
        _current["store"] = load_statement_trust()
    return _current["store"]


def set_statement_trust(store: TrustStore | None) -> None:
    """Tests replace the trust anchor; None reloads it from configuration."""
    _current.pop("store", None)
    if store is not None:
        _current["store"] = store
