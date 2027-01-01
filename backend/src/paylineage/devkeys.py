"""Create the local development keys (make keys). Simulation only, never production keys.

var/keys/checkpoint_ed25519.pem  signs audit checkpoints (I11), held outside the database
var/keys/agent_ed25519.pem       the simulated AP agent's request signing key (RFC 9421)
var/keys/ownership_attestor_ed25519.pem      the SIMULATED independent ownership source's key
var/keys/ownership_attestor_ed25519.pub.pem  its public half, the server's trust anchor (ADR-017)
var/keys/bank_statement_ed25519.pem          the SIMULATED bank's statement signing key
var/keys/bank_statement_ed25519.pub.pem      its public half, the importer's trust anchor (ADR-019)

Existing files are kept, so rerunning never rotates a key behind the database's back.
"""

from __future__ import annotations

import sys
from pathlib import Path

from paylineage.audit.checkpoint import load_or_create_key
from paylineage.ownership.attestor import write_public_key
from paylineage.settings import REPO_ROOT

KEYS = (
    "checkpoint_ed25519.pem",
    "agent_ed25519.pem",
    "ownership_attestor_ed25519.pem",
    "bank_statement_ed25519.pem",
)
PUBLIC = {
    "ownership_attestor_ed25519.pem": "ownership_attestor_ed25519.pub.pem",
    "bank_statement_ed25519.pem": "bank_statement_ed25519.pub.pem",
}


def ensure_keys(directory: Path) -> list[Path]:
    made = []
    for name in KEYS:
        path = directory / name
        if not path.exists():
            load_or_create_key(path, allow_create=True)
            made.append(path)
        # Owner read and write, group read: containers join this group (compose group_add).
        path.chmod(0o640)
        if name in PUBLIC and not (directory / PUBLIC[name]).exists():
            pub = directory / PUBLIC[name]
            write_public_key(load_or_create_key(path, allow_create=False).public_key(), pub)
            pub.chmod(0o640)
            made.append(pub)
    return made


def main() -> None:
    directory = Path(sys.argv[1]) if len(sys.argv) > 1 else REPO_ROOT / "var" / "keys"
    made = ensure_keys(directory)
    for p in made:
        print(f"created {p}")
    if not made:
        print(f"keys already present in {directory}")


if __name__ == "__main__":
    main()
