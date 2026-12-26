"""Add users, logins and pull request scans"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    users = op.create_table(
        "users",
        sa.Column("id", sa.BigInteger(), autoincrement=False, nullable=False),
        sa.Column("login", sa.String(length=100), nullable=False),
        sa.Column("avatar_url", sa.String(length=500), nullable=False),
        sa.Column("is_organization", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
    )
    # Until now there was no login, so everything so far belongs to the local user.
    op.execute(
        users.insert().values(
            id=0, login="local", avatar_url="", is_organization=False, created_at=sa.func.now()
        )
    )
    op.create_table(
        "logins",
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.BigInteger(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_logins_user_id_users"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("token_hash", name=op.f("pk_logins")),
    )
    with op.batch_alter_table("logins", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_logins_user_id"), ["user_id"], unique=False)

    with op.batch_alter_table("projects", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("owner_id", sa.BigInteger(), server_default="0", nullable=False)
        )
        batch_op.drop_constraint(batch_op.f("uq_projects_name"), type_="unique")
        batch_op.create_unique_constraint(batch_op.f("uq_projects_owner_id"), ["owner_id", "name"])
        batch_op.create_foreign_key(
            batch_op.f("fk_projects_owner_id_users"),
            "users",
            ["owner_id"],
            ["id"],
            ondelete="CASCADE",
        )
    with op.batch_alter_table("projects", schema=None) as batch_op:
        batch_op.alter_column("owner_id", server_default=None)

    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.add_column(sa.Column("installation_id", sa.BigInteger(), nullable=True))
        batch_op.add_column(sa.Column("pull_number", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("commit", sa.String(length=64), nullable=True))


def downgrade() -> None:
    # The older version has no users, so only the local user's own scans can stay.
    kept = (
        "SELECT scans.id FROM scans JOIN projects ON projects.id = scans.project_id "
        "WHERE projects.owner_id = 0 AND scans.pull_number IS NULL"
    )
    op.execute(f"DELETE FROM findings WHERE scan_id NOT IN ({kept})")
    op.execute(f"DELETE FROM uploads WHERE scan_id NOT IN ({kept})")
    op.execute(f"DELETE FROM scans WHERE id NOT IN ({kept})")
    op.execute("DELETE FROM projects WHERE owner_id <> 0")

    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.drop_column("commit")
        batch_op.drop_column("pull_number")
        batch_op.drop_column("installation_id")

    with op.batch_alter_table("projects", schema=None) as batch_op:
        batch_op.drop_constraint(batch_op.f("fk_projects_owner_id_users"), type_="foreignkey")
        batch_op.drop_constraint(batch_op.f("uq_projects_owner_id"), type_="unique")
        batch_op.create_unique_constraint(batch_op.f("uq_projects_name"), ["name"])
        batch_op.drop_column("owner_id")

    op.drop_table("logins")
    op.drop_table("users")
