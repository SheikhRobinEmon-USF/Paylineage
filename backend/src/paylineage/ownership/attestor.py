"""SIMULATED independent account ownership source (ADR-017). Fictional data only.

Stands in for a party outside the organization, such as the account-holding bank,
that knows who legally owns an account. It answers from its own records
(`sim_ownership_records`), never from the supplier master, the invoice, the email
or the model, and signs its answer with its own Ed25519 key.

PayLineage enforces the attestation; it does not prove real bank ownership.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from paylineage.audit.checkpoint import load_or_create_key
from paylineage.canonical import canonical_bytes, sha256_hex
from paylineage.db.models import SimOwnershipRecord
from paylineage.db.vault import account_token
from paylineage.domain.clock import to_ms
from paylineage.domain.ids import new_id
from paylineage.settings import get_settings

SCHEMA = "paylineage.ownership_attestation.v1"
SOURCE = "simulated_ownership_directory"
VERIFIER_ID = "sim-ownership-desk-1"
VALIDITY = timedelta(days=180)
RESULTS = ("owner_match", "owner_mismatch", "no_record")


def key_id(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "own-" + sha256_hex(raw)[:16]


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@dataclass(frozen=True)
class SignedAttestation:
    payload: dict[str, Any]
    signature: str
    key_id: str

    @property
    def result(self) -> str:
        return str(self.payload["result"])


class SimulatedOwnershipAttestor:
    """The independent source. Holds the only private key that can sign attestations."""

    def __init__(
        self, key: Ed25519PrivateKey, *, verifier_id: str = VERIFIER_ID, validity: timedelta = VALIDITY
    ) -> None:
        self._key = key
        self.key_id = key_id(key.public_key())
        self.verifier_id = verifier_id
        self.validity = validity

    def with_validity(self, validity: timedelta) -> SimulatedOwnershipAttestor:
        """The same source and key, issuing attestations with another lifetime (tests)."""
        return SimulatedOwnershipAttestor(self._key, verifier_id=self.verifier_id, validity=validity)

    def public_key(self) -> Ed25519PublicKey:
        return self._key.public_key()

    def attest(
        self,
        session: Session,
        *,
        supplier_id: str,
        account_id: str,
        legal_entity_id: str,
        account_fingerprint: str,
        now: datetime,
    ) -> SignedAttestation:
        """Answer "does `legal_entity_id` own this account?" from the source's own records."""
        record = session.get(SimOwnershipRecord, account_fingerprint)
        if record is None:
            result = "no_record"
            evidence: dict[str, Any] = {"record_ref": None, "account_fingerprint": account_fingerprint}
        else:
            result = "owner_match" if record.owner_entity_id == legal_entity_id else "owner_mismatch"
            evidence = {
                "record_ref": record.record_ref,
                "owner_entity_id": record.owner_entity_id,
                "account_fingerprint": account_fingerprint,
                "recorded_at_ms": to_ms(record.recorded_at),
            }
        payload = {
            "schema": SCHEMA,
            "attestation_id": new_id(),
            "supplier_id": supplier_id,
            "account_id": account_id,
            "legal_entity_id": legal_entity_id,
            "account_fingerprint": account_fingerprint,
            "result": result,
            "verifier_id": self.verifier_id,
            "source": SOURCE,
            "verified_at_ms": to_ms(now),
            "expires_at_ms": to_ms(now + self.validity),
            "evidence_digest": sha256_hex(canonical_bytes(evidence)),
            "key_id": self.key_id,
        }
        signature = b64url(self._key.sign(canonical_bytes(payload)))
        return SignedAttestation(payload, signature, self.key_id)


def register_owner(
    session: Session, account_raw: str, owner_entity_id: str, *, now: datetime, record_ref: str | None = None
) -> str:
    """Simulation setup only: the independent source's record of who owns an account.

    Called by the seed and the evaluation, never by an API route (threat model:
    the attacker does not control the independent source).
    """
    token = account_token(account_raw)
    ref = record_ref or f"SIM-OWN-{sha256_hex(canonical_bytes([token, owner_entity_id]))[:12]}"
    session.execute(
        insert(SimOwnershipRecord)
        .values(account_token=token, owner_entity_id=owner_entity_id, record_ref=ref, recorded_at=now)
        .on_conflict_do_update(
            index_elements=["account_token"],
            set_={"owner_entity_id": owner_entity_id, "record_ref": ref, "recorded_at": now},
        )
    )
    return token


def write_public_key(public: Ed25519PublicKey, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )


_current: dict[str, SimulatedOwnershipAttestor] = {}


def get_attestor() -> SimulatedOwnershipAttestor:
    """The simulated source's signer. Development and tests create its key on first use."""
    if "attestor" not in _current:
        s = get_settings()
        key = load_or_create_key(s.ownership_attestor_key_path, allow_create=s.paylineage_env != "prod")
        if s.paylineage_env != "prod" and not s.ownership_attestor_public_key_path.exists():
            # Development bootstrap, the same thing `make keys` does: publish the
            # public half where the server's trust store reads it.
            write_public_key(key.public_key(), s.ownership_attestor_public_key_path)
        _current["attestor"] = SimulatedOwnershipAttestor(key)
    return _current["attestor"]


def set_attestor(attestor: SimulatedOwnershipAttestor | None) -> None:
    """Tests swap in a different signer (for example an untrusted key)."""
    _current.pop("attestor", None)
    if attestor is not None:
        _current["attestor"] = attestor
