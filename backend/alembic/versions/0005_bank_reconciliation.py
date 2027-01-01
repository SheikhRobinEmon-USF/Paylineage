"""Independent payment reconciliation against signed bank statements (ADR-019)."""

from alembic import op
from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Column,
    Date,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

OUTCOMES = "('matched', 'mismatch', 'duplicate', 'missing', 'unrecognized')"
DISPOSITIONS = "('bank_error_confirmed', 'funds_recovered', 'duplicate_recalled', 'written_off')"


def upgrade() -> None:
    op.create_table(
        "bank_statements",
        Column("id", String(36), primary_key=True),
        Column("statement_id", String(64), nullable=False, unique=True),
        Column("digest", String(64), nullable=False, unique=True),
        Column("manifest", JSONB, nullable=False),
        Column("signature", String(128), nullable=False),
        Column("csv", Text, nullable=False),
        Column("key_id", String(64), nullable=False),
        Column("period_from", Date, nullable=False),
        Column("period_to", Date, nullable=False),
        Column("line_count", Integer, nullable=False),
        Column("imported_at", DateTime(timezone=True), nullable=False),
        Column("imported_by", String(36), nullable=False),
    )
    op.create_table(
        "bank_statement_lines",
        Column("line_id", String(64), primary_key=True),
        Column("statement_row_id", String(36), ForeignKey("bank_statements.id"), nullable=False),
        Column("value_date", Date, nullable=False),
        Column("bank_reference", String(40), nullable=False),
        Column("end_to_end_reference", String(35), nullable=False),
        Column("amount_minor", BigInteger, nullable=False),
        Column("currency", String(3), nullable=False),
        Column("beneficiary_fingerprint", String(80), nullable=False),
    )
    op.create_table(
        "reconciliation_records",
        Column("id", String(36), primary_key=True),
        Column("record_key", String(300), nullable=False, unique=True),
        Column("outcome", String(16), nullable=False),
        Column("payment_id", String(36), ForeignKey("payments.id")),
        Column("line_ids", ARRAY(String(64)), nullable=False),
        Column("differences", ARRAY(String(64)), nullable=False),
        Column("amount_minor", BigInteger, nullable=False),
        Column("currency", String(3)),
        Column("statement_id", String(64), nullable=False),
        Column("event_id", String(36), nullable=False),
        Column("raised_at", DateTime(timezone=True), nullable=False),
        Column("resolved_at", DateTime(timezone=True)),
        Column("resolved_by", String(36)),
        Column("disposition", String(32)),
        Column("resolution_note", Text),
        CheckConstraint(f"outcome IN {OUTCOMES}", name="recon_outcome_known"),
        CheckConstraint(
            f"disposition IS NULL OR disposition IN {DISPOSITIONS}", name="recon_disposition_known"
        ),
    )
    op.create_index("ix_recon_payment", "reconciliation_records", ["payment_id"])


def downgrade() -> None:
    op.drop_index("ix_recon_payment", table_name="reconciliation_records")
    op.drop_table("reconciliation_records")
    op.drop_table("bank_statement_lines")
    op.drop_table("bank_statements")
