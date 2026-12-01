"""Store trusted invoice corrections and separately committed reviews."""

from alembic import op
from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Integer, String, UniqueConstraint

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "invoice_corrections",
        Column("id", String(36), primary_key=True),
        Column("prior_invoice_id", String(36), ForeignKey("invoices.id"), nullable=False, unique=True),
        Column("replacement_invoice_id", String(36), ForeignKey("invoices.id"), nullable=False, unique=True),
        Column("prior_invoice_digest", String(64), nullable=False),
        Column("replacement_invoice_digest", String(64), nullable=False),
        Column("prior_disposition", String(16), nullable=False),
        CheckConstraint("prior_invoice_id <> replacement_invoice_id", name="distinct_invoices"),
        CheckConstraint("prior_disposition IN ('voided', 'superseded')", name="prior_disposition_known"),
    )
    op.create_table(
        "duplicate_reviews",
        Column("id", String(36), primary_key=True),
        Column("payment_id", String(36), ForeignKey("payments.id"), nullable=False),
        Column("payment_version", Integer, nullable=False),
        Column("prior_invoice_id", String(36), ForeignKey("invoices.id"), nullable=False),
        Column("evidence_version", String(64), nullable=False),
        Column("reviewer_id", String(36), ForeignKey("users.id"), nullable=False),
        Column("reviewer_role", String(16), nullable=False),
        Column("disposition", String(24), nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False),
        UniqueConstraint("payment_id", "payment_version", "evidence_version", "reviewer_id"),
        UniqueConstraint("payment_id", "payment_version", "evidence_version", "reviewer_role"),
        CheckConstraint("reviewer_role IN ('analyst', 'steward')", name="reviewer_role_known"),
        CheckConstraint(
            "disposition IN ('confirmed_duplicate', 'documented_replacement', 'unresolved')",
            name="disposition_known",
        ),
    )


def downgrade() -> None:
    op.drop_table("duplicate_reviews")
    op.drop_table("invoice_corrections")
