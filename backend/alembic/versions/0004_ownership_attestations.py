"""Independent account ownership attestation (ADR-017).

Existing accounts keep ownership_required = false and follow the earlier rules.
"""

from alembic import op
from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "supplier_bank_accounts",
        Column("ownership_required", Boolean, nullable=False, server_default=text("false")),
    )
    op.execute("CREATE SEQUENCE ownership_attestation_seq")
    op.create_table(
        "ownership_attestations",
        Column("id", String(36), primary_key=True),
        Column("account_id", String(36), ForeignKey("supplier_bank_accounts.id"), nullable=False),
        Column("supplier_id", String(36), ForeignKey("suppliers.id"), nullable=False),
        Column("request_id", String(36), ForeignKey("onboarding_requests.id")),
        Column("result", String(16), nullable=False),
        Column("legal_entity_id", String(64), nullable=False),
        Column("verifier_id", String(64), nullable=False),
        Column("source", String(64), nullable=False),
        Column("payload", JSONB, nullable=False),
        Column("signature", String(128), nullable=False),
        Column("key_id", String(64), nullable=False),
        Column("verified_at", DateTime(timezone=True), nullable=False),
        Column("expires_at", DateTime(timezone=True), nullable=False),
        Column("requested_by", String(36), nullable=False),
        Column("revoked_at", DateTime(timezone=True)),
        Column("revoked_by", String(36)),
        Column("revoke_reason", Text),
        Column(
            "seq",
            BigInteger,
            nullable=False,
            unique=True,
            server_default=text("nextval('ownership_attestation_seq')"),
        ),
        CheckConstraint("result IN ('owner_match', 'owner_mismatch', 'no_record')", name="result_known"),
    )
    op.create_index("ix_ownership_account", "ownership_attestations", ["account_id", "seq"])
    op.create_table(
        "sim_ownership_records",
        Column("account_token", String(80), primary_key=True),
        Column("owner_entity_id", String(64), nullable=False),
        Column("record_ref", String(64), nullable=False),
        Column("recorded_at", DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("sim_ownership_records")
    op.drop_index("ix_ownership_account", table_name="ownership_attestations")
    op.drop_table("ownership_attestations")
    op.execute("DROP SEQUENCE ownership_attestation_seq")
    op.drop_column("supplier_bank_accounts", "ownership_required")
