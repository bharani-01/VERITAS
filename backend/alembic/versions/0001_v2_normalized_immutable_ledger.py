"""Create VERITAS v2 normalized bitemporal append-only ledger schema, views & triggers."""

from __future__ import annotations

from alembic import op

from app.db.ledger_ddl import apply_v2_ledger_ddl, drop_v2_ledger_objects
from app.models.base import Base
from app.models import identity_v2, ledger_v2, workspace_v2  # noqa: F401

revision = "0001_v2_ledger"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind, checkfirst=True)
    apply_v2_ledger_ddl(bind)


def downgrade() -> None:
    bind = op.get_bind()
    drop_v2_ledger_objects(bind)
    Base.metadata.drop_all(bind=bind)
