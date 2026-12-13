"""add admins table

Revision ID: 471a915a7b9c
Revises: 225d336aff2b
Create Date: 2026-09-15 11:58:13.630259

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '471a915a7b9c'
down_revision: Union[str, None] = '225d336aff2b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('admins',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('username', sa.String(length=64), nullable=False),
    sa.Column('password_hash', sa.String(length=255), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_admins_username'), 'admins', ['username'], unique=True)


def downgrade() -> None:
    op.drop_index(op.f('ix_admins_username'), table_name='admins')
    op.drop_table('admins')
