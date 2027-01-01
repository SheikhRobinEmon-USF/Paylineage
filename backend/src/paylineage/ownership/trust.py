"""The server's trust anchor for ownership attestations (ADR-017, I8, I9).

Only public keys read from the server's own configuration are trusted. A key
offered by a client, a document or the stored attestation row is never used. No
configured key, an unknown key ID, a bad signature or any parsing error all mean
"not valid": there is no path that turns an error into a valid signature.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from paylineage.canonical import CanonicalError, canonical_bytes
from paylineage.ownership.attestor import key_id
from paylineage.settings import get_settings


class TrustStore:
    """Ed25519 public keys by key ID. `kid` names keys the way the signer does."""

    def __init__(self, keys: list[Ed25519PublicKey], kid: Callable[[Ed25519PublicKey], str] = key_id) -> None:
        self._keys = {kid(k): k for k in keys}

    @property
    def key_ids(self) -> list[str]:
        return sorted(self._keys)

    def verify(self, payload: Any, signature: Any, kid: Any) -> bool:
        if not isinstance(payload, dict) or not isinstance(signature, str) or not isinstance(kid, str):
            return False
        key = self._keys.get(kid)
        # The key ID inside the signed payload must name the same key.
        if key is None or payload.get("key_id") != kid:
            return False
        try:
            sig = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
            key.verify(sig, canonical_bytes(payload))
        except (InvalidSignature, CanonicalError, binascii.Error, ValueError, TypeError):
            return False
        return True


def load_public_keys(path: Path) -> list[Ed25519PublicKey]:
    """The Ed25519 key in a PEM file. Missing or unreadable means no trusted key."""
    if not path.exists():
        return []
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except ValueError:
        return []
    return [key] if isinstance(key, Ed25519PublicKey) else []


def load_trust_store() -> TrustStore:
    return TrustStore(load_public_keys(get_settings().ownership_attestor_public_key_path))


_current: dict[str, TrustStore] = {}


def get_trust_store() -> TrustStore:
    if "store" not in _current:
        from paylineage.ownership.attestor import get_attestor

        get_attestor()  # development bootstrap writes the public key file when it is missing
        _current["store"] = load_trust_store()
    return _current["store"]


def set_trust_store(store: TrustStore | None) -> None:
    """Tests replace the trust anchor; None reloads it from configuration."""
    _current.pop("store", None)
    if store is not None:
        _current["store"] = store
