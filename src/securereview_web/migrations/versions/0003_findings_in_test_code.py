"""Keep findings in test code apart from the others"""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Older scans did not make this difference, so theirs keep counting as before.
    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("test_findings", sa.Integer(), server_default="0", nullable=False)
        )
    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.alter_column("test_findings", server_default=None)

    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("in_test_code", sa.Boolean(), server_default=sa.false(), nullable=False)
        )
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.alter_column("in_test_code", server_default=None)


def downgrade() -> None:
    # The older version would show these as ordinary problems that are missing in the counts.
    op.execute(sa.text("DELETE FROM findings WHERE in_test_code"))

    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.drop_column("in_test_code")

    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.drop_column("test_findings")
