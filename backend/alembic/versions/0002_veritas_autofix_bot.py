"""Add VERITAS AutoFix Bot normalized policy and job event ledger tables."""

from __future__ import annotations

from alembic import op

from app.db.ledger_ddl import apply_v2_ledger_ddl, drop_v2_ledger_objects
from app.models.base import Base
from app.models import identity_v2, ledger_v2, workspace_v2  # noqa: F401

revision = "0002_autofix_bot"
down_revision = "0001_v2_ledger"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(
        bind=bind,
        tables=[
            workspace_v2.ProjectAutofixPolicy.__table__,
            workspace_v2.AutofixJob.__table__,
            workspace_v2.AutofixJobEvent.__table__,
        ],
        checkfirst=True,
    )
    apply_v2_ledger_ddl(bind)


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    for view_name in ("v_autofix_jobs_current", "v_project_autofix_policies_current"):
        if dialect == "postgresql":
            bind.exec_driver_sql(f"DROP VIEW IF EXISTS {view_name} CASCADE")
        else:
            bind.exec_driver_sql(f"DROP VIEW IF EXISTS {view_name}")
    for tbl in ("autofix_job_events", "autofix_jobs", "project_autofix_policies"):
        if dialect == "postgresql":
            bind.exec_driver_sql(f"DROP TRIGGER IF EXISTS trg_immutable_{tbl} ON {tbl}")
            bind.exec_driver_sql(f"DROP TABLE IF EXISTS {tbl} CASCADE")
        else:
            bind.exec_driver_sql(f"DROP TRIGGER IF EXISTS trg_no_upd_{tbl}")
            bind.exec_driver_sql(f"DROP TRIGGER IF EXISTS trg_no_del_{tbl}")
            bind.exec_driver_sql(f"DROP TABLE IF EXISTS {tbl}")
    # Keep remaining v2 ledger intact cleanly
    _ = drop_v2_ledger_objects
